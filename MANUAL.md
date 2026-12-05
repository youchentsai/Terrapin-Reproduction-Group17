# Operation Manual

Full step-by-step companion to the [README](README.md). The README gives the
overview and a summary table; **this file has the exact commands for every
experiment, how to run our two tools, and troubleshooting.**

---

## Environment

Any Linux host with **Docker** and **Python 3** is enough — no particular distro
or version is required. We happened to run everything inside an Ubuntu guest in
VirtualBox, but that is not a requirement; a bare-metal Linux box or any Linux VM
works the same way. The only external tool besides the artifact is the
**Terrapin-Scanner**, which we ran straight from its container image
(`ghcr.io/rub-nds/terrapin-scanner`), so nothing extra needs installing.

`ssh_bench_stats.py` uses `scipy` if it is installed and otherwise falls back to a
normal approximation, so it runs either way.

## General tips

- **Run every command from the repo root**, so relative paths (`scripts/...`,
  `impl/...`, `traces/...`) resolve.
- **Clean up between runs.** Leftover containers hold ports 2200/2201 and make the
  next run fail: `bash scripts/cleanup-system.sh`.
- **The scanner needs a running server.** Start the server in one terminal, scan
  from another.

## Step 0 — make the images buildable (do this first)

The upstream images are based on `debian:bullseye`, which has reached
end-of-life, so `apt-get` fails with HTTP 404 and the Docker build dies.
`fix.py` rewrites every Dockerfile's package sources to `archive.debian.org` and
disables the valid-until check. **Run it once, before building anything:**

```bash
python3 fix.py
```

It prints each Dockerfile it patches and safely skips ones already fixed.

---

## Experiments — exact commands

### Experiment 1 — Baseline: the server is vulnerable

```bash
# terminal 1 — start a vulnerable server on port 2200
docker run --rm --network host terrapin-artifacts/openssh-server:9.5p1 -p 2200

# terminal 2 — scan it
docker run --rm --network host ghcr.io/rub-nds/terrapin-scanner --connect 127.0.0.1:2200
```
**Expect:** `Strict key exchange support: false` and
`The scanned peer is VULNERABLE to Terrapin.` Evidence: `results/exp1/`.

### Experiment 2 — Extension downgrade (ChaCha20-Poly1305)

```bash
bash scripts/test-ext-downgrade.sh
# choose: server 1 (OpenSSH 9.5p1), client 1 (OpenSSH 9.5p1), variant 1 (ChaCha20-Poly1305)
```
The script runs the client once directly and once through the PoC proxy, then
opens a `diff` of the two logs in `less`.
**Expect:** in the client diff, the proxied run is **missing** the
`SSH2_MSG_EXT_INFO (type 7)` block and has an extra injected
`SSH2_MSG_IGNORE (type 2)`; the server side is unchanged (the attack is invisible
to it). Evidence: `results/exp2/`.

### Experiment 3 — Cross-implementation and success rate

```bash
# cross-implementation: rerun with client 2 (PuTTY 0.79)
bash scripts/test-ext-downgrade.sh

# success-rate benchmark (CBC-EtM), 1000 trials per combination:
bash scripts/bench-ext-downgrade.sh
```
We ran all four combinations (UNKNOWN / PING variant × OpenSSH / PuTTY client),
then analysed the numbers with `ssh_bench_stats.py` (see
[Our tools](#our-tools)). Evidence: `results/exp3/`.

### Experiment 4 — Defense: strict key exchange blocks the attack

Build the patched OpenSSH 9.6p1 (the first version with strict KEX; the source is
already in the repo):

```bash
docker build impl/openssh --target openssh-server \
  -t terrapin-artifacts/openssh-server:9.6p1 --build-arg VERSION=9.6p1
docker build impl/openssh --target openssh-client \
  -t terrapin-artifacts/openssh-client:9.6p1 --build-arg VERSION=9.6p1
```

**Part A — scan the patched server:**
```bash
docker run --rm --network host terrapin-artifacts/openssh-server:9.6p1 -p 2200   # terminal 1
docker run --rm --network host ghcr.io/rub-nds/terrapin-scanner --connect 127.0.0.1:2200  # terminal 2
```
Expect `Strict key exchange support: true` and **NOT VULNERABLE**.

**Part B — run the attack against the patched pair:**
```bash
docker run -d --network host --name p-server \
  terrapin-artifacts/openssh-server:9.6p1 -p 2200 -o Ciphers=chacha20-poly1305@openssh.com
docker run -d --network host --name p-poc \
  terrapin-artifacts/ext-downgrade-chacha20-poly1305 \
  --proxy-port 2201 --server-ip 127.0.0.1 --server-port 2200
sleep 3
docker run --rm --network host terrapin-artifacts/openssh-client:9.6p1 \
  -vvv -o BatchMode=yes -o Ciphers=chacha20-poly1305@openssh.com -p 2201 victim@127.0.0.1
docker stop p-server p-poc && docker rm p-server p-poc
```
**Expect:** the client aborts during the handshake with
`strict KEX violation: unexpected packet type 2 (seqnr 1)` — the injected IGNORE
is rejected, so `EXT_INFO` is never removed. Evidence: `results/exp4/`.

### Experiment 6 — Asymmetric upgrade (strict KEX needs both sides)

Run the same PoC with a mixed pair (one side 9.5p1, the other 9.6p1):

```bash
# example: 9.6 client, 9.5 server
docker run -d --network host --name mix-server \
  terrapin-artifacts/openssh-server:9.5p1 -p 2200 -o Ciphers=chacha20-poly1305@openssh.com
docker run -d --network host --name mix-poc \
  terrapin-artifacts/ext-downgrade-chacha20-poly1305 \
  --proxy-port 2201 --server-ip 127.0.0.1 --server-port 2200
sleep 3
docker run --rm --network host terrapin-artifacts/openssh-client:9.6p1 \
  -vvv -o BatchMode=yes -o Ciphers=chacha20-poly1305@openssh.com -p 2201 victim@127.0.0.1
docker stop mix-server mix-poc && docker rm mix-server mix-poc
```
Repeat with the roles swapped (9.5 client, 9.6 server).
**Expect:** both mixed pairs — no `strict KEX violation`; the handshake completes
(reaches `Permission denied`) — **the attack still works**. Strict KEX only
engages when *both* peers announce it, so a one-sided upgrade gives no protection.
Evidence: `results/exp6/`.

> Rebuilding 9.6p1 from scratch? The source is vendored at
> `impl/openssh/source/openssh-9.6p1.tar.gz`; to fetch it again:
> ```bash
> curl -fSL -o impl/openssh/source/openssh-9.6p1.tar.gz \
>   https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-9.6p1.tar.gz
> ```

---

## Our tools

### `ssh_terrapin_analyzer.py` — wire-level forensics (Experiment 5)

A ~90-line, dependency-free Python script (no tshark, no scapy) that parses a
packet capture itself: `pcapng → Ethernet → IPv4 → TCP → SSH Binary Packet
Protocol`. For every TCP connection it reconstructs the SSH message-type timeline
of the *plaintext* handshake (up to `NEWKEYS`, after which traffic is encrypted)
and flags any message the attacker injected.

**Run it:**
```bash
python3 -I ssh_terrapin_analyzer.py traces/ext_downgrade_chacha20-poly1305.pcapng
```

**What you'll see:** two TCP connections (the MitM sits between client and
server). On the leg toward the victim, between `KEXINIT` and `NEWKEYS`, the tool
reports an injected message that is absent on the other leg — for example:
```
MitM -> client: KEXINIT  [type 2 IGNORE, 16B]  ECDH_REPLY  NEWKEYS
  >>> ATTACKER-INJECTED handshake message: type 2 (IGNORE)
  VERDICT: sequence-number manipulation detected
```
Run it on the other two traces (`ext_downgrade_cbc_unknown.pcapng`,
`ext_downgrade_cbc_ping.pcapng`) to see the other variants: an unknown message
type (which triggers `UNIMPLEMENTED`) and a 272-byte `PING` (≥ 264 bytes,
matching the paper's well-formedness argument).

### `ssh_bench_stats.py` — benchmark statistics (Experiment 3)

Checks whether our 1000-trial success rates agree with the paper's 10000-trial
rates. For each combination it prints the observed rate, a **Wilson 95%
confidence interval** (the plausible range for the true rate — robust even near
0% or 100%), the count expected under the paper's rate, and a **binomial p-value**
(how surprising our result would be if the paper's rate were exactly true;
p > 0.05 means consistent).

**Run it:**
```bash
python3 -I ssh_bench_stats.py
```

**What you'll see:** three of the four combinations are statistically consistent
with the paper; `UNKNOWN × PuTTY` is a little high (42 vs ~30 expected,
p ≈ 0.03). It also notes that the observed PING rates slightly exceed the paper's
theoretical upper estimate, i.e. that bound is conservative.

---

## Troubleshooting

### Docker build fails with `apt-get` 404 / "Release file not found"
`debian:bullseye` is end-of-life and its mirrors are gone. Run `python3 fix.py`
once before building (Step 0). It is safe to run more than once.

### Scanner says "connection refused"
No server is listening on the port you scanned. Either the server defaulted to
port 22 instead of 2200 (pass `-p 2200`), or a previous container is still
holding the port — run `bash scripts/cleanup-system.sh` and start the server
again.

### Ports 2200 / 2201 already in use
A container from an earlier run is still up: `bash scripts/cleanup-system.sh`, or
`docker ps` then `docker stop/rm` the leftovers.

### The benchmark freezes or the VM goes black on long runs
`bench-ext-downgrade.sh` opens thousands of connections; on a VM, screen-blanking
or an idle timeout can look like a freeze. We (a) turned off screen blanking /
automatic suspend in the guest's power settings, and (b) reduced the trial count
from 10000 to **1000** in `scripts/bench-ext-downgrade.sh`, which is enough to
compare against the paper's order of magnitude. If a run still stalls, lower it
further.

### PuTTY prints "Cannot answer interactive prompts in batch mode"
Expected. The PoC runs PuTTY with `-batch` and there is no password to type, so
after the (successful) key exchange the login step fails in batch mode. The
handshake — all the attack needs — already completed, so this does **not** mean
the experiment failed. Confirm the attack from the packet log (injected `IGNORE`
/ stripped `EXT_INFO`), not from the exit status.

### The OpenSSH client just prints "Permission denied"
Also expected. We never provide the victim's password, so every client run ends
at authentication with `Permission denied (publickey,password,...)`. What matters
is what happened *before* that: whether the handshake reached `NEWKEYS` (attack
proceeded) or aborted with a `strict KEX violation` (defense engaged).
