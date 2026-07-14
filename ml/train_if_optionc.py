#!/usr/bin/env python3
"""
train_if_optionc.py

Train a new Isolation Forest model on the 468 clean normal compressed runs
from Option C (L=12s).

Hyperparameters:
  - n_estimators = 100, random_state = 42 (match existing models for controlled comparison)
  - contamination = 0.001 ("strict" — matches isolation_forest_strict.joblib)
    Rationale: minimize false positives on normal traffic. A tighter contamination
    shrinks the IF decision boundary, so only the most extreme outliers are flagged.

Output:
  ml/results/isolation_forest_optionc.joblib
  ml/results/model_metadata_optionc.json
"""

import os
import sys
import time
import json
import joblib
from pathlib import Path
from typing import List
import numpy as np
from sklearn.ensemble import IsolationForest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))

from log_parser import parse_log
from feature_extractor import extract_features

NORMAL_DIR = REPO_ROOT / 'eval' / 'optionc_data' / 'normal'
RESULTS_DIR = REPO_ROOT / 'ml' / 'results'
OUTPUT_MODEL = RESULTS_DIR / 'isolation_forest_optionc.joblib'
OUTPUT_META = RESULTS_DIR / 'model_metadata_optionc.json'

# MUST match the existing model_metadata.json ordering so the new model is a
# drop-in replacement for the MLDetector code path.
FEATURE_NAMES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone', 'count_read',
    'count_write', 'count_openat', 'count_kill', 'count_ptrace', 'count_mmap',
    'count_mprotect', 'count_connect', 'count_socket', 'count_rename', 'count_setuid',
    'count_setgid', 'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]

N_ESTIMATORS = 100
CONTAMINATION = 0.001     # strict: minimize FPs at the cost of some recall
RANDOM_STATE = 42


def build_feature_matrix() -> np.ndarray:
    """Load all batches from the 468 clean normal runs and stack feature vectors."""
    normal_runs = sorted(NORMAL_DIR.glob('run_*.txt'))
    print(f"Loading {len(normal_runs)} normal runs from {NORMAL_DIR}...")

    feature_vectors: List[List[int]] = []
    for idx, log_path in enumerate(normal_runs):
        batches = list(parse_log(str(log_path)))
        for batch in batches:
            features = extract_features(batch)
            vec = [int(features[f]) for f in FEATURE_NAMES]
            feature_vectors.append(vec)
        if (idx + 1) % 50 == 0:
            print(f"  [{idx + 1}/{len(normal_runs)}]  total batches so far: {len(feature_vectors)}")

    X = np.array(feature_vectors, dtype=np.int64)
    print(f"\nTraining matrix shape: {X.shape}")
    return X


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    t0 = time.time()
    X = build_feature_matrix()
    build_time = time.time() - t0
    print(f"  Feature extraction time: {build_time:.1f}s")

    print(f"\nTraining IsolationForest...")
    print(f"  n_estimators={N_ESTIMATORS}, contamination={CONTAMINATION}, random_state={RANDOM_STATE}")
    t0 = time.time()
    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    model.fit(X)
    train_time = time.time() - t0
    print(f"  Training time: {train_time:.2f}s")

    joblib.dump(model, OUTPUT_MODEL)
    print(f"\nModel saved: {OUTPUT_MODEL}")

    metadata = {
        'feature_names': FEATURE_NAMES,
        'contamination': CONTAMINATION,
        'n_estimators': N_ESTIMATORS,
        'random_state': RANDOM_STATE,
        'training_samples': int(X.shape[0]),
        'training_runs': int(len(sorted(NORMAL_DIR.glob('run_*.txt')))),
        'training_source': str(NORMAL_DIR.relative_to(REPO_ROOT)),
        'training_time_seconds': train_time,
        'L_seconds': 12,
        'notes': (
            'Trained on Option C clean normal runs at L=12s with contamination=0.001 '
            '(strict) to minimize false positives. One contaminated 12s window excluded '
            'via EXCLUDED_NORMAL_RUNS in build_optionc_runs.py (R02 trigger from '
            'accidental sudo cat /etc/shadow during data collection).'
        ),
    }
    with open(OUTPUT_META, 'w') as f:
        json.dump(metadata, f, indent=2)
    print(f"Metadata saved: {OUTPUT_META}")

    print(f"\n=== Training summary ===")
    print(f"  Training samples (batches): {X.shape[0]}")
    print(f"  Training runs:              {metadata['training_runs']}")
    print(f"  Feature dimensions:         {X.shape[1]}")
    print(f"  Contamination:              {CONTAMINATION}")
    print(f"  Build + train time:         {build_time + train_time:.1f}s")


if __name__ == '__main__':
    main()
