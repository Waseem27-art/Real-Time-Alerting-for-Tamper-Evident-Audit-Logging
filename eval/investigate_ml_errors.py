#!/usr/bin/env python3
"""
investigate_ml_errors.py

Find the specific runs that are FPs and FNs at the chosen threshold,
so we can decide whether they're:
  - Contamination in normal data → exclude
  - Genuine borderline cases → accept
  - Fixable with feature engineering → revisit features
"""

import sys
from pathlib import Path
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
PER_RUN_CSV = REPO_ROOT / 'eval' / 'results' / 'methodology_optionc_ml_run_level.csv'
MANIFEST = REPO_ROOT / 'eval' / 'results' / 'optionc_manifest.csv'

THRESHOLD_N = 7  # best by MCC

df = pd.read_csv(PER_RUN_CSV)
manifest = pd.read_csv(MANIFEST)

# Join to get file_path for inspection
df = df.merge(manifest[['run_id', 'file_path']], on='run_id', how='left')

# False positives: normal runs predicted as attack
fps = df[(df['true_label'] == 'normal') & (df['anomalous_batches'] >= THRESHOLD_N)]
fps = fps.sort_values('anomalous_batches', ascending=False)

# False negatives: attack runs predicted as normal
fns = df[(df['true_label'] == 'attack') & (df['anomalous_batches'] < THRESHOLD_N)]
fns = fns.sort_values(['attack_type', 'anomalous_batches'])

print(f"=== False positives at threshold_n={THRESHOLD_N} ({len(fps)} runs) ===\n")
print(f"{'run_id':<50} {'anom':>5}  {'file_path'}")
print('-' * 130)
for _, row in fps.iterrows():
    print(f"{row['run_id']:<50} {row['anomalous_batches']:>5}  {row['file_path']}")

print(f"\n=== False negatives at threshold_n={THRESHOLD_N} ({len(fns)} runs) ===\n")
print(f"{'run_id':<50} {'type':<20} {'anom':>5}  {'file_path'}")
print('-' * 150)
for _, row in fns.iterrows():
    print(f"{row['run_id']:<50} {row['attack_type']:<20} {row['anomalous_batches']:>5}  {row['file_path']}")

# Also flag any normal run with a suspiciously high anomalous count, even if below threshold
print(f"\n=== Normal-run outlier audit (any normal with ≥5 anomalous batches) ===\n")
suspect_normals = df[(df['true_label'] == 'normal') & (df['anomalous_batches'] >= 5)]
suspect_normals = suspect_normals.sort_values('anomalous_batches', ascending=False)
print(f"{'run_id':<50} {'anom':>5}  {'file_path'}")
print('-' * 130)
for _, row in suspect_normals.iterrows():
    print(f"{row['run_id']:<50} {row['anomalous_batches']:>5}  {row['file_path']}")
