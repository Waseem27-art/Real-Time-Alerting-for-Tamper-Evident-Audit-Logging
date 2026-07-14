#!/usr/bin/env python3
"""
diagnose_fresh_drift.py

Why do fresh mass_delete runs classify differently from training ones?
Compares run-level feature vectors (the 72-dim sum/max/mean representation)
between a fresh capture folder and the matching training runs, and reports
which features drifted most.

Usage:
  python3 eval/diagnose_fresh_drift.py \
      --fresh eval/fresh_verify/mass_delete \
      --type  mass_delete
"""

import os
import sys
import argparse
from pathlib import Path

import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))

from log_parser import parse_log
from feature_extractor import extract_features

BASE_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone', 'count_read',
    'count_write', 'count_openat', 'count_kill', 'count_ptrace', 'count_mmap',
    'count_mprotect', 'count_connect', 'count_socket', 'count_rename', 'count_setuid',
    'count_setgid', 'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]
STATS = ('sum', 'max', 'mean')
FEATURE_NAMES = [f'{b}_{s}' for b in BASE_FEATURES for s in STATS]


def aggregate_run(log_path):
    """Same 72-dim aggregation the classifier training used. Returns (vec, n_batches)."""
    per_batch = []
    for b in parse_log(str(log_path)):
        f = extract_features(b)
        per_batch.append([float(int(f[k])) for k in BASE_FEATURES])
    M = np.array(per_batch, dtype=np.float64)
    if M.shape[0] == 0:
        return np.zeros(len(FEATURE_NAMES)), 0
    sums, maxs, means = M.sum(0), M.max(0), M.mean(0)
    vec = np.empty(len(FEATURE_NAMES))
    for i in range(len(BASE_FEATURES)):
        vec[3*i], vec[3*i+1], vec[3*i+2] = sums[i], maxs[i], means[i]
    return vec, M.shape[0]


def load_folder(folder):
    vecs, batch_counts = [], []
    for p in sorted(Path(folder).glob('run_*.txt')):
        v, nb = aggregate_run(p)
        vecs.append(v)
        batch_counts.append(nb)
    return np.array(vecs), np.array(batch_counts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--fresh', required=True, help='fresh compressed-run folder for one type')
    ap.add_argument('--type', required=True, help='attack type (to locate training runs)')
    args = ap.parse_args()

    train_folder = REPO_ROOT / 'eval' / 'optionc_data' / args.type
    fresh_folder = Path(args.fresh)

    print(f"Training runs: {train_folder}")
    print(f"Fresh runs:    {fresh_folder}\n")

    Xtr, bc_tr = load_folder(train_folder)
    Xfr, bc_fr = load_folder(fresh_folder)
    print(f"  training: {Xtr.shape[0]} runs   fresh: {Xfr.shape[0]} runs\n")

    # Batch-count comparison (the prime suspect)
    print(f"=== Total batches per run ===")
    print(f"  training  mean={bc_tr.mean():7.1f}  min={bc_tr.min():4d}  max={bc_tr.max():4d}  std={bc_tr.std():6.1f}")
    print(f"  fresh     mean={bc_fr.mean():7.1f}  min={bc_fr.min():4d}  max={bc_fr.max():4d}  std={bc_fr.std():6.1f}")
    ratio = bc_fr.mean() / bc_tr.mean() if bc_tr.mean() else float('nan')
    print(f"  fresh/training batch-count ratio: {ratio:.2f}"
          f"   {'  <-- SUM features will drift by ~this factor' if abs(ratio-1) > 0.15 else ''}\n")

    # Per-feature drift: standardized difference of means
    tr_mean, tr_std = Xtr.mean(0), Xtr.std(0) + 1e-9
    fr_mean = Xfr.mean(0)
    z = (fr_mean - tr_mean) / tr_std  # how many training-SDs the fresh mean sits away

    drift = pd.DataFrame({
        'feature': FEATURE_NAMES,
        'train_mean': tr_mean,
        'fresh_mean': fr_mean,
        'z_shift': z,
        'stat': [n.rsplit('_', 1)[1] for n in FEATURE_NAMES],
    })
    drift['abs_z'] = drift['z_shift'].abs()

    print(f"=== Top 15 most-drifted features (|z| = training-SDs of shift) ===\n")
    top = drift.sort_values('abs_z', ascending=False).head(15)
    print(f"{'feature':<28} {'train_mean':>12} {'fresh_mean':>12} {'z_shift':>8}")
    print('-'*64)
    for _, r in top.iterrows():
        print(f"{r['feature']:<28} {r['train_mean']:>12.2f} {r['fresh_mean']:>12.2f} {r['z_shift']:>8.2f}")

    # Which stat family drifts most?
    print(f"\n=== Mean |z| by stat family (which representation is least stable) ===")
    for stat in STATS:
        sub = drift[drift['stat'] == stat]
        print(f"  {stat:<5} mean|z| = {sub['abs_z'].mean():.2f}")

    print(f"\nInterpretation:")
    print(f"  - If 'sum' has the highest mean|z| and the batch-count ratio is far from 1.0,")
    print(f"    the drift is length-driven -> retrain on max+mean only (drop sum), or")
    print(f"    normalize sums by batch count.")
    print(f"  - If max/mean also drift heavily, the fresh attack itself behaves differently")
    print(f"    (e.g. different file count, different syscall mix) -> worth inspecting the")
    print(f"    attack script or capture conditions.")


if __name__ == '__main__':
    main()
