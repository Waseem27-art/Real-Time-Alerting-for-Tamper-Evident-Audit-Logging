#!/usr/bin/env python3
"""Find false positives in the 469 12s normal runs at L=12s."""

import sys
from pathlib import Path
from collections import defaultdict, Counter

NITRO_ROOT = Path.home() / 'nitro_detector'

# Same path setup as methodology_1_run_level.py
sys.path.insert(0, str(NITRO_ROOT))
sys.path.insert(0, str(NITRO_ROOT / 'parser'))
sys.path.insert(0, str(NITRO_ROOT / 'rules'))

from log_parser import parse_log
from feature_extractor import extract_features
from rule_detector import RuleBasedDetector

NORMAL_DIR = NITRO_ROOT / 'eval/optionc_data/normal'

detector = RuleBasedDetector()
results = []

normal_runs = sorted(NORMAL_DIR.glob('run_*.txt'))
print(f"Scanning {len(normal_runs)} normal runs at {NORMAL_DIR}\n")

for log_path in normal_runs:
    detector.reset()  # critical: clear R02 state between independent log files
    batches = list(parse_log(str(log_path)))
    rule_fires = Counter()
    for batch in batches:
        features = extract_features(batch)
        alerts = detector.detect(features, batch) or []
        for alert in alerts:
            # Try common attribute names defensively
            rule_name = (getattr(alert, 'rule_id', None)
                         or getattr(alert, 'rule_name', None)
                         or getattr(alert, 'rule', None)
                         or str(type(alert).__name__))
            rule_fires[rule_name] += 1
    results.append((log_path.name, rule_fires))

# === Summary ===
clean = sum(1 for _, f in results if not f)
dirty = len(results) - clean
print(f"Normal runs analyzed: {len(results)}")
print(f"  Clean (zero firings):     {clean}")
print(f"  Dirty (≥1 rule fired):    {dirty} ({dirty/len(results)*100:.1f}%)")

# === Per-rule ===
rule_run_counts = Counter()
for _, fires in results:
    for rule in fires:
        rule_run_counts[rule] += 1
print(f"\nRuns where each rule fired at least once:")
for rule, count in rule_run_counts.most_common():
    print(f"  {rule}: {count} of {len(results)} runs")

# === Per source dataset ===
ds_total = defaultdict(int)
ds_dirty = defaultdict(int)
ds_dirty_rules = defaultdict(Counter)
for name, fires in results:
    stem = name.replace('run_', '').replace('.txt', '')
    last_us = stem.rfind('_')
    source = stem[:last_us] if last_us > 0 else stem
    ds_total[source] += 1
    if fires:
        ds_dirty[source] += 1
        for rule, count in fires.items():
            ds_dirty_rules[source][rule] += 1

print(f"\nPer source dataset:")
for source in sorted(ds_total):
    pct = ds_dirty[source] / ds_total[source] * 100
    print(f"  {source}: {ds_dirty[source]}/{ds_total[source]} dirty ({pct:.1f}%)")
    if ds_dirty_rules[source]:
        rules_str = ", ".join(f"{r}:{c}" for r, c in ds_dirty_rules[source].most_common())
        print(f"      rules: {rules_str}")

# === Full list of dirty runs (so we can map them back to wall-clock time later) ===
dirty_runs = [(n, f) for n, f in results if f]
print(f"\nAll {len(dirty_runs)} dirty runs:")
for name, fires in dirty_runs:
    rules_str = ", ".join(f"{r}:{c}" for r, c in fires.most_common())
    print(f"  {name}: {rules_str}")
