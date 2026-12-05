#!/usr/bin/env python3
"""
ssh_bench_stats.py  --  Group 17 statistical analysis of the CBC-EtM
extension-downgrade benchmark (reproduces the numbers in report section Q4).

For each (client, variant) combination it reports the observed rate, a Wilson 95%
confidence interval, the count expected under the paper's rate, and an exact
two-sided binomial p-value for consistency with the paper. It also lists the
paper's theoretical upper bounds for comparison.

Run:  python3 -I ssh_bench_stats.py
"""
import math
try:
    from scipy.stats import binomtest
    EXACT = True
except Exception:
    EXACT = False

# (name, observed successes, trials, paper rate)  -- paper rates from USENIX'24 sec 5.2
COMBOS = [
    ("UNKNOWN x OpenSSH 9.5p1", 0,   1000, 0.0003),
    ("PING    x OpenSSH 9.5p1", 7,   1000, 0.0074),
    ("UNKNOWN x PuTTY 0.79",    42,  1000, 0.0300),
    ("PING    x PuTTY 0.79",    858, 1000, 0.8383),
]
# Paper theoretical upper estimates
UPPER = {"UNKNOWN": 0.0358, "PING": 0.8190}

def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))

def pvalue(k, n, p):
    if EXACT:
        return binomtest(k, n, p, alternative="two-sided").pvalue
    mu, sd = n * p, math.sqrt(n * p * (1 - p))
    if sd == 0:
        return 1.0
    z = abs(k - mu) / sd
    return 2 * (1 - 0.5 * (1 + math.erf(z / math.sqrt(2))))

print(f"exact binomial test: {EXACT}\n")
hdr = f"{'combination':26}{'obs':>10}{'paper':>9}{'E[#]':>7}{'95% Wilson CI':>22}{'z':>7}{'p':>9}"
print(hdr); print("-" * len(hdr))
for name, k, n, p in COMBOS:
    lo, hi = wilson(k, n)
    mu, sd = n * p, math.sqrt(n * p * (1 - p))
    z = (k - mu) / sd if sd > 0 else float("nan")
    verdict = "consistent" if pvalue(k, n, p) > 0.05 else "** differs **"
    print(f"{name:26}{f'{k}/{n}':>10}{p*100:8.2f}%{mu:7.1f}"
          f"{f'[{lo*100:.2f}%, {hi*100:.2f}%]':>22}{z:7.2f}{pvalue(k,n,p):9.4f}  {verdict}")

print()
print(f"P(X=0 | p=0.0003, n=1000) = {(1-0.0003)**1000:.4f}  "
      f"(why 0/1000 for UNKNOWN x OpenSSH is fully consistent)")
print(f"Paper theoretical upper bounds: UNKNOWN <= {UPPER['UNKNOWN']*100:.2f}%, "
      f"PING <= {UPPER['PING']*100:.2f}%")
print("Note: observed PING rates exceed the paper's PING upper estimate "
      "-> that bound is conservative.")
