#!/usr/bin/env python3
"""Find rule firings in the 4 full-length raw normal logs."""

import sys
from pathlib import Path
from collections import Counter

NITRO_ROOT = Path.home() / 'nitro_detector'
sys.path.insert(0, str(NITRO_ROOT))
sys.path.insert(0, str(NITRO_ROOT / 'parser'))
sys.path.insert(0, str(NITRO_ROOT / 'rules'))

from log_parser import parse_log
from feature_extractor import extract_features
from rule_detector import RuleBasedDetector

LOGS_DIR = NITRO_ROOT / 'logs'
NORMAL_LOGS = [
    'normal_dataset_15min.txt',
    'normal_dataset_nitro_r_15min.txt',
    'normal_dataset_fresh_30min.txt',
    'normal_dataset_busy_30min.txt',
]

detector = RuleBasedDetector()

for log_name in NORMAL_LOGS:
    log_path = LOGS_DIR / log_name
    if not log_path.exists():
        print(f"\nSKIP {log_name}: file not found")
        continue

    print(f"\n{'='*72}")
    print(f"Scanning: {log_name}")
    print(f"{'='*72}")

    detector.reset()  # reset ONCE per log file (not per batch)
    batches = list(parse_log(str(log_path)))
    print(f"  Total batches:  {len(batches)}")

    if not batches:
        continue

    # Establish t=0 from the first batch's kernel timestamp
    first_ts = (getattr(batches[0], 'kernel_ts', None)
                or getattr(batches[0], 'start_ts', None)
                or getattr(batches[0], 'kernel_start_ts', None)
                or 0)
    last_ts = (getattr(batches[-1], 'kernel_ts', None)
               or getattr(batches[-1], 'end_ts', None)
               or first_ts)
    duration_s = (last_ts - first_ts) / 1e9 if first_ts else 0
    print(f"  Log duration:   {duration_s:.1f}s ({duration_s/60:.1f} min)")

    rule_fires = Counter()
    firings = []  # (batch_idx, rel_sec, rule, description)

    for batch_idx, batch in enumerate(batches):
        features = extract_features(batch)
        alerts = detector.detect(features, batch) or []
        for alert in alerts:
            rule_name = (getattr(alert, 'rule_id', None)
                         or getattr(alert, 'rule_name', None)
                         or getattr(alert, 'rule', None)
                         or 'unknown')
            batch_ts = (getattr(batch, 'kernel_ts', None)
                        or getattr(batch, 'start_ts', None)
                        or 0)
            rel_sec = (batch_ts - first_ts) / 1e9 if first_ts else 0
            desc = (getattr(alert, 'description', None)
                    or getattr(alert, 'message', None)
                    or getattr(alert, 'details', None)
                    or '')
            rule_fires[rule_name] += 1
            firings.append((batch_idx, rel_sec, rule_name, desc))

    total_fires = sum(rule_fires.values())
    print(f"  Total firings:  {total_fires}")

    if rule_fires:
        print(f"  Per-rule counts:")
        for rule, count in rule_fires.most_common():
            print(f"    {rule}: {count}")

        print(f"\n  First 30 firings (batch_idx, t_seconds, rule, description):")
        for batch_idx, rel_sec, rule, desc in firings[:30]:
            desc_short = (desc[:90] + '...') if len(desc) > 90 else desc
            mm = int(rel_sec // 60)
            ss = rel_sec - mm * 60
            print(f"    b={batch_idx:5d} t={mm:02d}:{ss:05.2f} {rule}: {desc_short}")
        if len(firings) > 30:
            print(f"    ... and {len(firings) - 30} more")
