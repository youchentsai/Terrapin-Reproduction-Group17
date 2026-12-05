# Changes relative to upstream RUB-NDS/Terrapin-Artifacts

This fork reproduces and extends the upstream artifact for a course project
(Group 17). Upstream is licensed Apache-2.0; `LICENSE` is kept unchanged.

## Modifications to the artifact
- `fix.py` — rewrites every Dockerfile's apt sources from the end-of-life
  `deb.debian.org`/`security.debian.org` to `archive.debian.org` and adds
  `Acquire::Check-Valid-Until=false`, so the `debian:bullseye`-based images build
  again.
- `impl/openssh/source/openssh-9.6p1.tar.gz` — added so the patched (strict KEX)
  server/client can be built with `--build-arg VERSION=9.6p1`.
- `scripts/bench-ext-downgrade.sh` — benchmark trial count reduced from 10000 to
  1000 for VM stability (documented as a limitation in the report).

## Additions (our original work)
- `ssh_terrapin_analyzer.py` — self-made pure-Python SSH Binary Packet Protocol
  analyzer used for independent wire-level verification (experiment 5).
- `ssh_bench_stats.py` — statistical analysis of the benchmark (experiment 3).
- `results/` — evidence for experiments 1–6 (scanner output, packet-log diffs,
  benchmark counts, strict-KEX disconnect logs, asymmetric-upgrade logs).
- `README.md`, `CHANGES.md` — this documentation.
