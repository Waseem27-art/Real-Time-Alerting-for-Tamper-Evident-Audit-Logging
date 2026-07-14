#!/usr/bin/env python3
"""
train_eval_if_split.py

Stage 1 with a proper train/test separation (addresses the train/validation
split question from the June 24 meeting).

Previously the IF was trained on all 468 clean normal runs and evaluated on the
same set. Here:
  - normal runs are split 80/20 (stratified by source log), random_state=42
  - the IF trains ONLY on the 80% normal-train partition
  - evaluation runs on the held-out 20% normal + ALL 800 attack runs
    -> the evaluation set is disjoint from training

The 800 attacks are always in evaluation because the IF is unsupervised: it
never sees attacks during training regardless. Splitting the attacks would
serve no purpose for Stage 1 (it matters for Stage 2, which has its own split).

Consequence: FP/TN are computed over ~94 held-out normals instead of 468, so
specificity is estimated on a smaller sample (noisier, but honest).

Outputs (all in ml/results/):
  isolation_forest_optionc_split.joblib      (model trained on 80% normal)
  model_metadata_optionc_split.json
  methodology_optionc_ml_split_sweep.csv     (threshold sweep on held-out eval set)
  methodology_optionc_ml_split.md            (report)
"""

import os
import sys
import time
import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

REPO_ROOT = Path(__file__).resolve().parent.parent
EVAL_RESULTS = REPO_ROOT / 'eval' / 'results'
RESULTS_DIR = REPO_ROOT / 'ml' / 'results'

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))
sys.path.insert(0, str(REPO_ROOT / 'ml' / 'detector'))

from log_parser import parse_log
from feature_extractor import extract_features
from ml_detector import MLDetector

MANIFEST_PATH = EVAL_RESULTS / 'optionc_manifest.csv'
OUTPUT_MODEL = RESULTS_DIR / 'isolation_forest_optionc_split.joblib'
OUTPUT_META = RESULTS_DIR / 'model_metadata_optionc_split.json'
OUTPUT_SWEEP = EVAL_RESULTS / 'methodology_optionc_ml_split_sweep.csv'
OUTPUT_MD = EVAL_RESULTS / 'methodology_optionc_ml_split.md'

FEATURE_NAMES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone', 'count_read',
    'count_write', 'count_openat', 'count_kill', 'count_ptrace', 'count_mmap',
    'count_mprotect', 'count_connect', 'count_socket', 'count_rename', 'count_setuid',
    'count_setgid', 'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]

N_ESTIMATORS = 100
CONTAMINATION = 0.001
RANDOM_STATE = 42
TEST_SIZE = 0.20

L_SECONDS = 12
WINDOW_NS = 60 * 1_000_000_000
THRESHOLD_CANDIDATES = [1, 2, 3, 5, 7, 10, 15, 20, 30]


def source_of(run_id):
    """Group key for stratifying the normal split (which raw log the run came from)."""
    for tag in ('15min', 'nitro_r_15min', 'fresh_30min', 'busy_30min'):
        if tag in run_id:
            return tag
    return 'other'


def extract_run_batches(log_path):
    """Return list of per-batch 24-dim vectors for one run."""
    vectors = []
    for batch in parse_log(str(log_path)):
        feats = extract_features(batch)
        vectors.append([int(feats[f]) for f in FEATURE_NAMES])
    return vectors


def compute_metrics(tp, fn, fp, tn):
    total = tp + fn + fp + tn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) > 0 else 0.0)
    den_sq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = 0.0 if den_sq <= 0 else (tp * tn - fp * fn) / math.sqrt(den_sq)
    return precision, recall, specificity, f1, mcc, accuracy


def evaluate_at_threshold(df, threshold_n):
    pred_attack = df['anomalous_batches'] >= threshold_n
    is_attack = df['true_label'] == 'attack'
    tp = int((pred_attack & is_attack).sum())
    fn = int((~pred_attack & is_attack).sum())
    fp = int((pred_attack & ~is_attack).sum())
    tn = int((~pred_attack & ~is_attack).sum())
    prec, rec, spec, f1, mcc, acc = compute_metrics(tp, fn, fp, tn)
    return {
        'threshold_n': threshold_n, 'TP': tp, 'FN': fn, 'FP': fp, 'TN': tn,
        'Precision': prec, 'Recall': rec, 'Specificity': spec,
        'F1': f1, 'MCC': mcc, 'Accuracy': acc,
    }


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    print(f"Loading manifest: {MANIFEST_PATH}")
    manifest = pd.read_csv(MANIFEST_PATH)
    normal = manifest[manifest['label'] == 'normal'].reset_index(drop=True)
    attacks = manifest[manifest['label'] == 'attack'].reset_index(drop=True)
    print(f"  {len(normal)} normal runs, {len(attacks)} attack runs")

    # ── Split normal runs 80/20, stratified by source log ────────────────
    strata = normal['run_id'].map(source_of)
    normal_train, normal_eval = train_test_split(
        normal, test_size=TEST_SIZE, stratify=strata, random_state=RANDOM_STATE,
    )
    print(f"\n  Normal split: {len(normal_train)} train / {len(normal_eval)} held-out eval")
    print(f"  Stratification by source log:")
    for tag in sorted(strata.unique()):
        n_tr = (normal_train['run_id'].map(source_of) == tag).sum()
        n_ev = (normal_eval['run_id'].map(source_of) == tag).sum()
        print(f"    {tag:<16} train={n_tr:>3}  eval={n_ev:>3}")

    # ── Build training matrix from normal-train ONLY ─────────────────────
    print(f"\nBuilding training matrix from {len(normal_train)} normal-train runs...")
    t0 = time.time()
    train_vectors = []
    for idx, row in normal_train.iterrows():
        if not os.path.exists(row['file_path']):
            print(f"  MISSING: {row['file_path']}")
            continue
        train_vectors.extend(extract_run_batches(row['file_path']))
    X_train = np.array(train_vectors, dtype=np.int64)
    print(f"  Training matrix: {X_train.shape}  ({time.time()-t0:.1f}s)")

    # ── Train IF ─────────────────────────────────────────────────────────
    print(f"\nTraining IsolationForest (contamination={CONTAMINATION})...")
    t0 = time.time()
    model = IsolationForest(
        n_estimators=N_ESTIMATORS, contamination=CONTAMINATION,
        random_state=RANDOM_STATE, n_jobs=-1,
    )
    model.fit(X_train)
    train_time = time.time() - t0
    joblib.dump(model, OUTPUT_MODEL)
    print(f"  Trained in {train_time:.2f}s; saved {OUTPUT_MODEL.name}")

    metadata = {
        'feature_names': FEATURE_NAMES,
        'contamination': CONTAMINATION, 'n_estimators': N_ESTIMATORS,
        'random_state': RANDOM_STATE, 'training_samples': int(X_train.shape[0]),
        'training_runs': int(len(normal_train)), 'test_size': TEST_SIZE,
        'split': 'normal runs 80/20 stratified by source log; all 800 attacks in eval',
        'L_seconds': L_SECONDS, 'training_time_seconds': train_time,
    }
    with open(OUTPUT_META, 'w') as f:
        json.dump(metadata, f, indent=2)

    # ── Build evaluation set: held-out normal + ALL attacks ──────────────
    eval_runs = pd.concat([normal_eval, attacks], ignore_index=True)
    print(f"\nEvaluation set: {len(normal_eval)} held-out normal + {len(attacks)} attack "
          f"= {len(eval_runs)} runs")

    detector = MLDetector(
        model_path=str(OUTPUT_MODEL), meta_path=str(OUTPUT_META), severity='HIGH',
    )

    print(f"Counting anomalous batches per eval run (single pass)...")
    t0 = time.time()
    results = []
    for idx, row in eval_runs.iterrows():
        if not os.path.exists(row['file_path']):
            print(f"  MISSING: {row['file_path']}")
            continue
        n_anom = sum(
            1 for b in parse_log(str(row['file_path']))
            if detector.is_batch_anomalous(extract_features(b))
        )
        results.append({
            'run_id': row['run_id'],
            'true_label': row['label'],
            'attack_type': row.get('attack_type', '') if pd.notna(row.get('attack_type')) else '',
            'anomalous_batches': n_anom,
        })
        if (idx + 1) % 100 == 0:
            print(f"  [{idx + 1}/{len(eval_runs)}] elapsed={time.time()-t0:.1f}s")
    print(f"  Done in {time.time()-t0:.1f}s")

    df = pd.DataFrame(results)
    n_attack = int((df['true_label'] == 'attack').sum())
    n_normal_eval = int((df['true_label'] == 'normal').sum())

    # ── Threshold sweep on the held-out eval set ─────────────────────────
    print(f"\n=== Threshold sweep (held-out eval: {n_attack} attacks vs {n_normal_eval} normals) ===\n")
    sweep = [evaluate_at_threshold(df, t) for t in THRESHOLD_CANDIDATES]
    pd.DataFrame(sweep).to_csv(OUTPUT_SWEEP, index=False)

    print(f"{'N':>3}  {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4}  "
          f"{'Prec':>6} {'Rec':>6} {'Spec':>6} {'F1':>6} {'MCC':>6} {'Acc':>6}")
    print('-' * 72)
    for r in sweep:
        print(f"{r['threshold_n']:>3}  {r['TP']:>4} {r['FN']:>4} {r['FP']:>4} {r['TN']:>4}  "
              f"{r['Precision']:>6.3f} {r['Recall']:>6.3f} {r['Specificity']:>6.3f} "
              f"{r['F1']:>6.3f} {r['MCC']:>6.3f} {r['Accuracy']:>6.3f}")

    best = max(sweep, key=lambda r: (r['MCC'], -r['threshold_n']))
    print(f"\nBest by MCC: threshold_n={best['threshold_n']}  MCC={best['MCC']:.3f}  "
          f"TP={best['TP']}/{n_attack}  FN={best['FN']}  FP={best['FP']}/{n_normal_eval}  "
          f"Spec={best['Specificity']:.3f}")

    # ── Markdown ─────────────────────────────────────────────────────────
    with open(OUTPUT_MD, 'w') as f:
        f.write(f"# Stage 1 with 80/20 Train/Test Split (L = {L_SECONDS}s)\n\n")
        f.write(f"Addresses the train/validation separation question from the June 24 meeting. "
                f"The Isolation Forest is trained **only** on 80% of the normal runs; evaluation "
                f"is on the held-out 20% normal + all {n_attack} attack runs, so the evaluation "
                f"set is disjoint from training.\n\n")
        f.write(f"- Training: {metadata['training_runs']} normal runs "
                f"({metadata['training_samples']} batches), contamination = {CONTAMINATION}.\n")
        f.write(f"- Evaluation: {n_normal_eval} held-out normal + {n_attack} attack = "
                f"{len(df)} runs.\n")
        f.write(f"- The 800 attacks are always in evaluation (IF is unsupervised — never trains "
                f"on attacks). Split is on normal runs only, stratified by source log.\n")
        f.write(f"- Note: FP/TN estimated over {n_normal_eval} held-out normals (vs 468 in the "
                f"no-split run), so specificity is a smaller-sample estimate.\n\n")
        f.write(f"## Threshold sweep (held-out eval set)\n\n")
        f.write(f"| threshold_n | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | MCC | Accuracy |\n")
        f.write(f"|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        for r in sweep:
            mark = ' **(best MCC)**' if r['threshold_n'] == best['threshold_n'] else ''
            f.write(f"| {r['threshold_n']}{mark} | {r['TP']} | {r['FN']} | {r['FP']} | {r['TN']} | "
                    f"{r['Precision']:.3f} | {r['Recall']:.3f} | {r['Specificity']:.3f} | "
                    f"{r['F1']:.3f} | {r['MCC']:.3f} | {r['Accuracy']:.3f} |\n")
        f.write(f"\n## Result\n\n")
        f.write(f"- **Best by MCC**: threshold_n = {best['threshold_n']}, MCC = {best['MCC']:.3f}, "
                f"Recall = {best['Recall']:.3f}, Specificity = {best['Specificity']:.3f}, "
                f"FP = {best['FP']}/{n_normal_eval}.\n")
        f.write(f"- Compare to the no-split run (train = eval = 468 normals): if MCC and the "
                f"chosen threshold are stable, the earlier result was not inflated by "
                f"train/test overlap.\n")

    print(f"\nReport: {OUTPUT_MD}")
    print(f"Sweep:  {OUTPUT_SWEEP}")


if __name__ == '__main__':
    main()
