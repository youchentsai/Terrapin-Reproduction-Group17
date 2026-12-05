# Terrapin Attack — Reproduction & Original Extensions (Group 17)

Course final project reproducing and extending the **Terrapin Attack**
(Bäumer, Brinkmann, Schwenk, *"Terrapin Attack: Breaking SSH Channel Integrity by
Sequence Number Manipulation"*, USENIX Security 2024; CVE-2023-48795).

Built on the authors' official artifact
[RUB-NDS/Terrapin-Artifacts](https://github.com/RUB-NDS/Terrapin-Artifacts)
(Apache License 2.0). Our modifications and additions are listed in
[`CHANGES.md`](CHANGES.md); the upstream `LICENSE` is kept unchanged.

## Environment

- Ubuntu guest in VirtualBox, Docker Engine
- Official artifact images (OpenSSH, PuTTY) built from vendored sources
- External [RUB-NDS/Terrapin-Scanner](https://github.com/RUB-NDS/Terrapin-Scanner)
  for per-server vulnerability scanning

> **Reproducibility note.** The upstream images are based on `debian:bullseye`,
> which has reached end-of-life, so `apt-get` fails with 404. `fix.py` rewrites
> every Dockerfile's package sources to `archive.debian.org` and adds
> `Acquire::Check-Valid-Until=false`. Run it once before building:
> `python3 fix.py`

## Experiments

| # | What | How to reproduce |
|---|------|------------------|
| 1 | Baseline: server is VULNERABLE | run `openssh-server:9.5p1`, scan `127.0.0.1:2200` with Terrapin-Scanner |
| 2 | Extension downgrade (ChaCha20) | `scripts/test-ext-downgrade.sh` → server 1, client 1, variant 1 |
| 3 | Cross-implementation + success rate | same script with PuTTY client; `scripts/bench-ext-downgrade.sh` (N=1000) for all 4 CBC-EtM combos |
| 4 | **Defense**: strict KEX blocks the attack | build `openssh-{server,client}:9.6p1` (see below), scan → NOT VULNERABLE, rerun PoC → `strict KEX violation` |
| 5 | **Independent wire-level forensics** | `python3 -I ssh_terrapin_analyzer.py traces/ext_downgrade_chacha20-poly1305.pcapng` |
| 6 | **Asymmetric upgrade** | run the PoC with mixed 9.5p1/9.6p1 client+server (see `results/exp6/`) |

### Building the patched (strict KEX) OpenSSH 9.6p1

```bash
curl -fSL -o impl/openssh/source/openssh-9.6p1.tar.gz \
  https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-9.6p1.tar.gz
docker build impl/openssh --target openssh-server \
  -t terrapin-artifacts/openssh-server:9.6p1 --build-arg VERSION=9.6p1
docker build impl/openssh --target openssh-client \
  -t terrapin-artifacts/openssh-client:9.6p1 --build-arg VERSION=9.6p1
```

## Original contributions (beyond running the artifact)

1. **Defense verification (exp 4).** Built the strict-KEX patched version the
   artifact does not ship, and showed the exact mechanism: the injected
   `SSH_MSG_IGNORE` is rejected during KEX with
   `strict KEX violation: unexpected packet type 2 (seqnr 1)`.
2. **Self-made SSH BPP analyzer (exp 5).** `ssh_terrapin_analyzer.py` — a ~90-line
   pure-Python pcapng → Ethernet/IPv4/TCP → SSH Binary Packet Protocol parser (no
   tshark/scapy) that independently locates the injected handshake message for all
   three variants and measures the PING payload at 272 bytes (≥264, matching the
   paper's well-formedness argument).
3. **Asymmetric-upgrade experiment (exp 6).** Showed empirically that strict KEX
   protects only when *both* peers are upgraded; single-side upgrade is still
   exploitable.
4. **Statistical analysis.** `ssh_bench_stats.py` — binomial consistency tests
   (Wilson CI, exact p-values) of our 4 benchmark rates against the paper, and
   comparison with the paper's theoretical upper bounds.

## Results

`results/` holds the evidence per experiment (scanner output, packet-log diffs,
benchmark counts, strict-KEX disconnect logs, asymmetric-upgrade logs).

## Credits

- Attack, artifact and scanner: F. Bäumer, M. Brinkmann, J. Schwenk (RUB-NDS).
- This repository reproduces and extends their work for coursework; see
  `CHANGES.md`. Upstream artifact is Apache-2.0.
