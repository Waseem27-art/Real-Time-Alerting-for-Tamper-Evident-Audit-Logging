#!/usr/bin/env python3
"""
build_classifier_dataset.py

Build the run-level dataset for Stage 2 (attack type classification).

Stage 1 (Isolation Forest) works on per-batch vectors. A supervised classifier
instead needs ONE vector per run, with the attack type as the label. This script
aggregates the ~220 per-batch feature vectors in each attack run into a single
run-level vector: for each of the 24 base features, its sum + max + mean across
all batches in the run (24 x 3 = 72 features).

Only the 800 attack runs are used -- normal runs are not part of the type
classification problem (Stage 1 already separates normal from anomalous).

Outputs (all in ml/results/):
  classifier_dataset_X.npy         (800 x 72 float matrix)
  classifier_dataset_y.npy         (800,  string labels = attack type)
  classifier_feature_names.json    (72 feature names, in column order)
  classifier_dataset.csv           (human-readable: run_id, type, n_batches, 72 features)
"""

import os
import sys
import json
from pathlib import Path

import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))

from log_parser import parse_log
from feature_extractor import extract_features

MANIFEST_PATH = REPO_ROOT / 'eval' / 'results' / 'optionc_manifest.csv'
RESULTS_DIR = REPO_ROOT / 'ml' / 'results'

OUT_X = RESULTS_DIR / 'classifier_dataset_X.npy'
OUT_Y = RESULTS_DIR / 'classifier_dataset_y.npy'
OUT_NAMES = RESULTS_DIR / 'classifier_feature_names.json'
OUT_CSV = RESULTS_DIR / 'classifier_dataset.csv'

# The 24 base per-batch features, in the same order the IF uses.
BASE_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone', 'count_read',
    'count_write', 'count_openat', 'count_kill', 'count_ptrace', 'count_mmap',
    'count_mprotect', 'count_connect', 'count_socket', 'count_rename', 'count_setuid',
    'count_setgid', 'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]

STATS = ('sum', 'max', 'mean')

# Run-level feature names: {base}_{stat}, grouped per base feature.
FEATURE_NAMES = [f'{base}_{stat}' for base in BASE_FEATURES for stat in STATS]


def aggregate_run(log_path):
    """Parse one run and return (72-dim aggregated vector, n_batches)."""
    batches = list(parse_log(str(log_path)))
    per_batch = []
    for batch in batches:
        feats = extract_features(batch)
        per_batch.append([float(int(feats[f])) for f in BASE_FEATURES])
    M = np.array(per_batch, dtype=np.float64)  # (n_batches, 24)

    if M.shape[0] == 0:
        return np.zeros(len(FEATURE_NAMES), dtype=np.float64), 0

    sums = M.sum(axis=0)
    maxs = M.max(axis=0)
    means = M.mean(axis=0)

    vec = np.empty(len(FEATURE_NAMES), dtype=np.float64)
    for i in range(len(BASE_FEATURES)):
        vec[3 * i + 0] = sums[i]
        vec[3 * i + 1] = maxs[i]
        vec[3 * i + 2] = means[i]
    return vec, M.shape[0]


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    print(f"Loading manifest: {MANIFEST_PATH}")
    manifest = pd.read_csv(MANIFEST_PATH)
    attacks = manifest[manifest['label'] == 'attack'].reset_index(drop=True)
    print(f"  {len(attacks)} attack runs across {attacks['attack_type'].nunique()} types")

    X_rows, y_rows, run_ids, batch_counts = [], [], [], []

    print(f"\nAggregating per-run features "
          f"({len(BASE_FEATURES)} base x {len(STATS)} stats = {len(FEATURE_NAMES)} features)...")
    for idx, row in attacks.iterrows():
        log_path = row['file_path']
        if not os.path.exists(log_path):
            print(f"  MISSING: {log_path}")
            continue
        vec, n_batches = aggregate_run(log_path)
        X_rows.append(vec)
        y_rows.append(row['attack_type'])
        run_ids.append(row['run_id'])
        batch_counts.append(n_batches)
        if (idx + 1) % 100 == 0:
            print(f"  [{idx + 1}/{len(attacks)}]")

    X = np.vstack(X_rows)
    y = np.array(y_rows, dtype=object)

    np.save(OUT_X, X)
    np.save(OUT_Y, y)
    with open(OUT_NAMES, 'w') as f:
        json.dump(FEATURE_NAMES, f, indent=2)

    df = pd.DataFrame(X, columns=FEATURE_NAMES)
    df.insert(0, 'run_id', run_ids)
    df.insert(1, 'attack_type', y)
    df.insert(2, 'n_batches', batch_counts)
    df.to_csv(OUT_CSV, index=False)

    print(f"\n=== Dataset built ===")
    print(f"  X shape: {X.shape}   (runs x features)")
    print(f"  y shape: {y.shape}")
    print(f"  Saved: {OUT_X.name}, {OUT_Y.name}, {OUT_NAMES.name}, {OUT_CSV.name}")

    print(f"\n=== Per-type run counts ===")
    for atype, n in pd.Series(y).value_counts().sort_index().items():
        print(f"  {atype:<20} {n}")

    print(f"\n=== Batch-count sanity (per run) ===")
    bc = pd.Series(batch_counts)
    print(f"  mean={bc.mean():.1f}  min={bc.min()}  max={bc.max()}  median={bc.median():.0f}")

    print(f"\n=== Feature value sanity (first 6 columns) ===")
    for j in range(6):
        col = X[:, j]
        print(f"  {FEATURE_NAMES[j]:<24} mean={col.mean():>10.2f}  min={col.min():>8.1f}  max={col.max():>10.1f}")


if __name__ == '__main__':
    main()
