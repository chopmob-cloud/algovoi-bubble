"""Measure the compare-digest gap both ways, N trials, on the gate host.

Reports the paired instrument (the fix) against the sequential one (the defect) so the
improvement is a measurement, not an assertion. Read-only: imports the tree, edits nothing.
"""
import statistics
import sys
import time

sys.path.insert(0, ".")
import hmac

import test_timing as T

TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 10


def sequential_gap(n=T.SAMPLES, blocks=5):
    a, eq, b = T._distinct_tag_pair(1024)
    e = T._mean_microseconds(hmac.compare_digest, a, eq, n=n, blocks=blocks)
    d = T._mean_microseconds(hmac.compare_digest, a, b, n=n, blocks=blocks)
    return abs(e - d) / max(e, d) * 100


paired, seq = [], []
for i in range(TRIALS):
    a, eq, b = T._distinct_tag_pair(1024)
    paired.append(T._paired_gap_percent(hmac.compare_digest, a, eq, b))
    seq.append(sequential_gap())
    print(f"trial {i + 1:2d}  paired {paired[-1]:6.3f}%   sequential {seq[-1]:6.3f}%", flush=True)

BOUND = 5.0
print()
print(f"trials              {TRIALS}")
print(f"paired   max {max(paired):.3f}%  median {statistics.median(paired):.3f}%  "
      f"over {BOUND}%: {sum(g >= BOUND for g in paired)}/{TRIALS}")
print(f"sequential max {max(seq):.3f}%  median {statistics.median(seq):.3f}%  "
      f"over {BOUND}%: {sum(g >= BOUND for g in seq)}/{TRIALS}")
