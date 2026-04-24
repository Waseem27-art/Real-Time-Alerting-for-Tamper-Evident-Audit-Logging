"""
build_dataset.py
Parses all collected logs into a single labelled feature matrix.

Labels:
  0 = normal (from normal_baseline_15min.txt)
  1 = attack (all batches from logs/attack_data/<type>/*.txt)

Output: ml/results/dataset.npz with arrays:
  X          : (N, F) feature matrix (numeric features only)
  y          : (N,)   binary labels (0 or 1)
  attack_type: (N,)   string labels (normal, mass_delete, etc.)
  run_id     : (N,)   source log identifier for traceability
  feature_names: list of column names in X

Usage: python3 ml/build_dataset.py
"""

import sys
import os
import glob
import time
import numpy as np

# Make parser importable
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'parser'))

from log_parser import parse_log
from feature_extractor import extract_features

# ── Configuration ────────────────────────────────────────────────
REPO_ROOT = os.path.abspath(os.path.join(HERE, '..'))
LOGS_DIR  = os.path.join(REPO_ROOT, 'logs')
ATTACK_DIR = os.path.join(LOGS_DIR, 'attack_data')
OUTPUT_FILE = os.path.join(HERE, 'results', 'dataset.npz')

# Numeric features used for ML (drop path lists and sets)
NUMERIC_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone',
    'count_read', 'count_write', 'count_openat', 'count_kill',
    'count_ptrace', 'count_mmap', 'count_mprotect', 'count_connect',
    'count_socket', 'count_rename', 'count_setuid', 'count_setgid',
    'unique_syscall_types',
    # Cast booleans to int (0/1)
    'sensitive_path_access', 'log_path_access',
]

NORMAL_LOGS = [
    'normal_baseline_15min.txt',
    'normal_baseline_nitro_r_15min.txt',
]

ATTACK_TYPES = [
    'mass_delete', 'credential_dump', 'ssh_bruteforce',
    'sensitive_enum', 'reverse_shell', 'nmap_recon', 'kill_chain',
]


def batch_to_vector(batch):
    """Convert one Batch into a feature vector using NUMERIC_FEATURES."""
    feats = extract_features(batch)
    return [int(feats[f]) for f in NUMERIC_FEATURES]


def process_log(filepath, label, attack_type, run_id):
    """Parse a single log, return (features, labels, types, runs) arrays."""
    try:
        batches = parse_log(filepath)
    except Exception as e:
        print(f"  ERROR parsing {filepath}: {e}")
        return [], [], [], []

    X = [batch_to_vector(b) for b in batches]
    y = [label] * len(batches)
    t = [attack_type] * len(batches)
    r = [run_id] * len(batches)
    return X, y, t, r


def main():
    print("=" * 60)
    print("Nitro ML Dataset Builder")
    print("=" * 60)
    start = time.time()

    all_X, all_y, all_type, all_run = [], [], [], []

    # ── Normal baselines ─────────────────────────────────────────
    for normal_log in NORMAL_LOGS:
        path = os.path.join(LOGS_DIR, normal_log)
        if not os.path.exists(path):
            print(f"WARNING: {path} not found, skipping")
            continue
        print(f"\n[NORMAL] {normal_log}")
        X, y, t, r = process_log(path, label=0,
                                  attack_type='normal',
                                  run_id=normal_log)
        print(f"  {len(X)} batches")
        all_X.extend(X); all_y.extend(y); all_type.extend(t); all_run.extend(r)

    # ── Attack logs ──────────────────────────────────────────────
    for atype in ATTACK_TYPES:
        attack_dir = os.path.join(ATTACK_DIR, atype)
        runs = sorted(glob.glob(os.path.join(attack_dir, 'run_*.txt')))
        print(f"\n[ATTACK] {atype}: {len(runs)} runs")

        total_batches = 0
        for run_path in runs:
            run_id = f"{atype}/{os.path.basename(run_path)}"
            X, y, t, r = process_log(run_path, label=1,
                                      attack_type=atype,
                                      run_id=run_id)
            total_batches += len(X)
            all_X.extend(X); all_y.extend(y); all_type.extend(t); all_run.extend(r)
        print(f"  {total_batches} attack batches")

    # ── Convert to arrays ────────────────────────────────────────
    X = np.array(all_X, dtype=np.int64)
    y = np.array(all_y, dtype=np.int8)
    attack_type_arr = np.array(all_type)
    run_id_arr = np.array(all_run)

    # ── Save ─────────────────────────────────────────────────────
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    np.savez_compressed(OUTPUT_FILE,
                         X=X, y=y,
                         attack_type=attack_type_arr,
                         run_id=run_id_arr,
                         feature_names=np.array(NUMERIC_FEATURES))

    # ── Summary ──────────────────────────────────────────────────
    elapsed = time.time() - start
    print("\n" + "=" * 60)
    print("DATASET BUILD COMPLETE")
    print("=" * 60)
    print(f"Total batches    : {len(X):,}")
    print(f"Normal (label=0) : {(y==0).sum():,}")
    print(f"Attack (label=1) : {(y==1).sum():,}")
    print(f"Features         : {X.shape[1]}")
    print(f"Class balance    : {(y==1).sum() / len(y) * 100:.1f}% attack")
    print(f"")
    print(f"Per attack type:")
    for atype in ['normal'] + ATTACK_TYPES:
        n = (attack_type_arr == atype).sum()
        print(f"  {atype:18s}: {n:7,} batches")
    print(f"")
    print(f"Output           : {OUTPUT_FILE}")
    print(f"Size             : {os.path.getsize(OUTPUT_FILE) / 1024 / 1024:.1f} MB")
    print(f"Elapsed          : {elapsed:.1f}s")


if __name__ == '__main__':
    main()
