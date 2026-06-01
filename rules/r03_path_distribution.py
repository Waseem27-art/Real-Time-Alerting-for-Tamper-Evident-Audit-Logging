"""
r03_path_distribution.py

Investigates the actual distribution of recon-path accesses during a
sensitive_enum attack run, to verify that time-window aggregation (not
per-batch counting) is the right detection unit.

For 3 sample sensitive_enum runs, reports:
  - total /etc/ openat calls
  - which R03 recon paths were touched
  - distribution across batches (max in any one batch vs total)
  - time spread (kernel_ts difference between first and last recon access)
"""

import os
import sys
import glob
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'parser'))
sys.path.insert(0, HERE)

from log_parser import parse_log
from rule_detector import RuleBasedDetector

R03_RECON_PATHS = RuleBasedDetector._R03_RECON_PATHS

# Sample 3 sensitive_enum runs
files = sorted(glob.glob(
    os.path.join(ROOT, 'logs', 'attack_data', 'sensitive_enum', 'run_*.txt')
))[:3]

for f in files:
    print(f"\n=== {os.path.basename(f)} ===")
    batches = parse_log(f)
    print(f"  total batches: {len(batches)}")

    # All recon-path openats
    recon_opens = []
    for b in batches:
        for s in b.syscalls:
            if (s.name == 'openat' and s.path
                and any(s.path.startswith(p) for p in R03_RECON_PATHS)):
                recon_opens.append({
                    'batch': b.batch_index,
                    'ts': b.kernel_ts,
                    'path': s.path,
                    'pid': s.pid,
                })

    print(f"  total recon-path openats: {len(recon_opens)}")

    if not recon_opens:
        print("  No recon-path openats at all in this run!")
        continue

    # Per-batch distribution
    by_batch = defaultdict(list)
    for op in recon_opens:
        by_batch[op['batch']].append(op['path'])

    max_per_batch = max(len(p) for p in by_batch.values())
    print(f"  batches containing recon opens: {len(by_batch)}")
    print(f"  max recon opens in any single batch: {max_per_batch}  "
          f"({'>5 → R03 would fire per-batch' if max_per_batch > 5 else '<=5 → per-batch rule cannot fire'})")

    # Time spread
    ts_values = [op['ts'] for op in recon_opens if op['ts'] > 0]
    if len(ts_values) >= 2:
        span_ns = max(ts_values) - min(ts_values)
        span_s = span_ns / 1_000_000_000
        print(f"  time span of recon opens: {span_s:.2f}s")
        # How many fit in a sliding 5-second window?
        sorted_ts = sorted(ts_values)
        max_in_5s_window = 0
        for i, t in enumerate(sorted_ts):
            count = sum(1 for tt in sorted_ts[i:] if tt - t <= 5_000_000_000)
            max_in_5s_window = max(max_in_5s_window, count)
        # And how many UNIQUE paths fit in that window?
        # (simpler: just check distinct paths across all recon opens)
        unique_paths = {op['path'] for op in recon_opens}
        print(f"  max recon opens in any 5-second window: {max_in_5s_window}")
        print(f"  unique recon paths across entire run: {len(unique_paths)}")

    # Show the unique paths
    path_counts = Counter(op['path'] for op in recon_opens)
    print(f"  unique recon paths touched:")
    for path, n in path_counts.most_common(10):
        print(f"    {n:>3d}x  {path}")
