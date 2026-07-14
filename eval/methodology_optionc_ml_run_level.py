#!/usr/bin/env python3
"""
methodology_optionc_ml_run_level.py

Single-pass ML evaluation at L=12s with threshold_n sweep.

Strategy:
  1. For each run, count batches flagged anomalous by the IF model.
     This is the ONLY model-dependent step (one inference per batch).
  2. For each candidate threshold_n, predict 'attack' if
     anomalous_batches >= threshold_n. This is O(1) per run.

At L=12s this is mathematically equivalent to running the full
MLDetector(window_ns=60s, threshold_n=N) pipeline because the 60s
sliding window never evicts within a 12s run. So sweeping thresholds
in post-processing yields identical metrics to running the detector
N times — at a fraction of the cost.

Outputs:
  eval/results/methodology_optionc_ml_run_level.csv         (per-run anomaly counts)
  eval/results/methodology_optionc_ml_threshold_sweep.csv   (per-threshold metrics)
  eval/results/methodology_optionc_ml_run_level.md          (report)
"""

import os
import sys
import time
import math
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
EVAL_RESULTS = REPO_ROOT / 'eval' / 'results'

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))
sys.path.insert(0, str(REPO_ROOT / 'ml' / 'detector'))

from log_parser import parse_log
from feature_extractor import extract_features
from ml_detector import MLDetector

MANIFEST_PATH = EVAL_RESULTS / 'optionc_manifest.csv'
OUTPUT_PER_RUN = EVAL_RESULTS / 'methodology_optionc_ml_run_level.csv'
OUTPUT_SWEEP = EVAL_RESULTS / 'methodology_optionc_ml_threshold_sweep.csv'
OUTPUT_MD = EVAL_RESULTS / 'methodology_optionc_ml_run_level.md'

ML_MODEL_PATH = str(REPO_ROOT / 'ml' / 'results' / 'isolation_forest_optionc.joblib')
ML_META_PATH = str(REPO_ROOT / 'ml' / 'results' / 'model_metadata_optionc.json')

L_SECONDS = 12

# Threshold sweep candidates — chosen to cover the range from 'very sensitive'
# (≥1 anomalous batch fires) to 'conservative' (~30 anomalous batches required).
THRESHOLD_CANDIDATES = [1, 2, 3, 5, 7, 10, 15, 20, 30]


def count_anomalous_batches(log_path, detector):
    """Count batches the model flags as anomalous. Stateless — no windowing."""
    batches = list(parse_log(str(log_path)))
    n_anom = 0
    for batch in batches:
        features = extract_features(batch)
        if detector.is_batch_anomalous(features):
            n_anom += 1
    return n_anom, len(batches)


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
    """Given per-run anomalous_batches, compute confusion matrix at one threshold."""
    pred_attack = df['anomalous_batches'] >= threshold_n
    is_attack = df['true_label'] == 'attack'
    tp = int((pred_attack & is_attack).sum())
    fn = int((~pred_attack & is_attack).sum())
    fp = int((pred_attack & ~is_attack).sum())
    tn = int((~pred_attack & ~is_attack).sum())
    prec, rec, spec, f1, mcc, acc = compute_metrics(tp, fn, fp, tn)
    return {
        'threshold_n': threshold_n,
        'TP': tp, 'FN': fn, 'FP': fp, 'TN': tn,
        'Precision': prec, 'Recall': rec, 'Specificity': spec,
        'F1': f1, 'MCC': mcc, 'Accuracy': acc,
    }


def main():
    print(f"Loading manifest: {MANIFEST_PATH}")
    manifest = pd.read_csv(MANIFEST_PATH)
    n_attack = (manifest['label'] == 'attack').sum()
    n_normal = (manifest['label'] == 'normal').sum()
    print(f"  {len(manifest)} runs ({n_attack} attack, {n_normal} normal)")

    print(f"\nLoading ML model: {ML_MODEL_PATH}")
    # Detector params are irrelevant here — we only use is_batch_anomalous()
    detector = MLDetector(
        model_path=ML_MODEL_PATH,
        meta_path=ML_META_PATH,
        severity='HIGH',
    )

    # ── Single pass: count anomalous batches per run ──────────────────────
    print(f"\nCounting anomalous batches per run (single pass, model inference only)...")
    t0 = time.time()
    results = []
    for idx, row in manifest.iterrows():
        log_path = row['file_path']
        if not os.path.exists(log_path):
            print(f"  MISSING: {log_path}")
            continue
        n_anom, n_total = count_anomalous_batches(log_path, detector)
        results.append({
            'run_id': row['run_id'],
            'true_label': row['label'],
            'attack_type': row.get('attack_type', '') if pd.notna(row.get('attack_type')) else '',
            'anomalous_batches': n_anom,
            'total_batches': n_total,
        })
        if (idx + 1) % 100 == 0:
            elapsed = time.time() - t0
            print(f"  [{idx + 1}/{len(manifest)}] elapsed={elapsed:.1f}s")
    elapsed = time.time() - t0
    print(f"  Done in {elapsed:.1f}s")

    df = pd.DataFrame(results)
    df.to_csv(OUTPUT_PER_RUN, index=False)
    print(f"\nPer-run anomaly counts: {OUTPUT_PER_RUN}")

    # ── Threshold sweep ──────────────────────────────────────────────────
    print(f"\n=== Threshold sweep (OVERALL: {n_attack} attacks vs {n_normal} normals) ===\n")
    sweep_results = [evaluate_at_threshold(df, t) for t in THRESHOLD_CANDIDATES]
    sweep_df = pd.DataFrame(sweep_results)
    sweep_df.to_csv(OUTPUT_SWEEP, index=False)

    print(f"{'N':>3}  {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4}  "
          f"{'Prec':>6} {'Rec':>6} {'Spec':>6} {'F1':>6} {'MCC':>6} {'Acc':>6}")
    print('-' * 76)
    for r in sweep_results:
        print(f"{r['threshold_n']:>3}  {r['TP']:>4} {r['FN']:>4} {r['FP']:>4} {r['TN']:>4}  "
              f"{r['Precision']:>6.3f} {r['Recall']:>6.3f} {r['Specificity']:>6.3f} "
              f"{r['F1']:>6.3f} {r['MCC']:>6.3f} {r['Accuracy']:>6.3f}")

    # Recommendations: best by MCC, and strictest with FP=0
    best_by_mcc = max(sweep_results, key=lambda r: (r['MCC'], -r['threshold_n']))
    zero_fp = [r for r in sweep_results if r['FP'] == 0]
    best_zero_fp = max(zero_fp, key=lambda r: r['Recall']) if zero_fp else None

    print(f"\n=== Recommendations ===")
    print(f"  Best by MCC:       threshold_n={best_by_mcc['threshold_n']}  "
          f"MCC={best_by_mcc['MCC']:.3f}  TP={best_by_mcc['TP']}/{n_attack}  "
          f"FN={best_by_mcc['FN']}  FP={best_by_mcc['FP']}  "
          f"Spec={best_by_mcc['Specificity']:.3f}")
    if best_zero_fp:
        print(f"  Strictest (FP=0):  threshold_n={best_zero_fp['threshold_n']}  "
              f"MCC={best_zero_fp['MCC']:.3f}  TP={best_zero_fp['TP']}/{n_attack}  "
              f"FN={best_zero_fp['FN']}  Recall={best_zero_fp['Recall']:.3f}")
    else:
        print(f"  Strictest (FP=0):  NONE — every threshold candidate has at least one FP.")

    # ── Per-attack-type breakdown at best threshold ──────────────────────
    best_t = best_by_mcc['threshold_n']
    print(f"\n=== Per-attack-type confusion matrix (threshold_n={best_t}, best by MCC) ===\n")

    normal_df = df[df['true_label'] == 'normal']
    fp_at_best = int((normal_df['anomalous_batches'] >= best_t).sum())
    tn_at_best = int((normal_df['anomalous_batches'] < best_t).sum())

    print(f"{'Type':<20} {'n':>4} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4} "
          f"{'Prec':>7} {'Rec':>7} {'Spec':>7} {'F1':>7} {'MCC':>7} {'Acc':>7}")
    print('-' * 104)

    per_type_at_best = []
    attack_types = sorted(df[df['true_label'] == 'attack']['attack_type'].unique())
    for atype in attack_types:
        sub = df[(df['true_label'] == 'attack') & (df['attack_type'] == atype)]
        tp = int((sub['anomalous_batches'] >= best_t).sum())
        fn = int((sub['anomalous_batches'] < best_t).sum())
        prec, rec, spec, f1, mcc, acc = compute_metrics(tp, fn, fp_at_best, tn_at_best)
        per_type_at_best.append({
            'type': atype, 'n': len(sub), 'TP': tp, 'FN': fn,
            'FP': fp_at_best, 'TN': tn_at_best,
            'Precision': prec, 'Recall': rec, 'Specificity': spec,
            'F1': f1, 'MCC': mcc, 'Accuracy': acc,
        })
        print(f"{atype:<20} {len(sub):>4} {tp:>4} {fn:>4} {fp_at_best:>4} {tn_at_best:>4} "
              f"{prec:>7.3f} {rec:>7.3f} {spec:>7.3f} {f1:>7.3f} {mcc:>7.3f} {acc:>7.3f}")

    # ── Anomaly distributions (diagnostic) ───────────────────────────────
    print(f"\n=== Anomalous-batch distributions ===\n")
    print(f"  {'type':<20} {'n':>4}  {'mean':>6} {'std':>6} {'min':>4} {'p50':>5} {'p95':>5} {'max':>5}")
    for atype in ['__normal__'] + attack_types:
        if atype == '__normal__':
            sub = df[df['true_label'] == 'normal']
            label = 'normal'
        else:
            sub = df[(df['true_label'] == 'attack') & (df['attack_type'] == atype)]
            label = atype
        if len(sub) == 0:
            continue
        s = sub['anomalous_batches']
        print(f"  {label:<20} {len(sub):>4}  {s.mean():>6.1f} {s.std():>6.1f} "
              f"{s.min():>4} {s.median():>5.0f} {s.quantile(0.95):>5.0f} {s.max():>5}")

    # ── Markdown report ──────────────────────────────────────────────────
    with open(OUTPUT_MD, 'w') as f:
        f.write(f"# Methodology Option C: Run-Level ML-Based Detection (L = {L_SECONDS}s)\n\n")
        f.write(f"Each compressed run is classified `attack` if the count of batches flagged "
                f"anomalous by the IF model meets a chosen threshold.  \n")
        f.write(f"At L = {L_SECONDS}s, this is mathematically equivalent to running "
                f"`MLDetector(window_ns=60s, threshold_n=N)` because the 60s sliding window "
                f"never evicts within a 12s run.  \n")
        f.write(f"Model: `{Path(ML_MODEL_PATH).name}` — Isolation Forest trained on "
                f"468 clean normal runs at L = {L_SECONDS}s, contamination = 0.001 (strict).  \n")
        f.write(f"Manifest: `{MANIFEST_PATH.name}` "
                f"({len(manifest)} runs, {n_attack} attack, {n_normal} normal)\n\n")

        f.write(f"## Threshold sweep (OVERALL)\n\n")
        f.write(f"| threshold_n | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | MCC | Accuracy |\n")
        f.write(f"|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        for r in sweep_results:
            mark = ' **(best MCC)**' if r['threshold_n'] == best_by_mcc['threshold_n'] else ''
            f.write(f"| {r['threshold_n']}{mark} | {r['TP']} | {r['FN']} | {r['FP']} | {r['TN']} | "
                    f"{r['Precision']:.3f} | {r['Recall']:.3f} | {r['Specificity']:.3f} | "
                    f"{r['F1']:.3f} | {r['MCC']:.3f} | {r['Accuracy']:.3f} |\n")
        f.write(f"\n")

        f.write(f"## Recommendation\n\n")
        f.write(f"- **Best by MCC**: `threshold_n = {best_by_mcc['threshold_n']}` "
                f"(MCC = {best_by_mcc['MCC']:.3f}, Recall = {best_by_mcc['Recall']:.3f}, "
                f"Specificity = {best_by_mcc['Specificity']:.3f}, "
                f"FP = {best_by_mcc['FP']}/{n_normal})\n")
        if best_zero_fp:
            f.write(f"- **Strictest with FP = 0**: `threshold_n = {best_zero_fp['threshold_n']}` "
                    f"(Recall = {best_zero_fp['Recall']:.3f}, MCC = {best_zero_fp['MCC']:.3f}, "
                    f"FN = {best_zero_fp['FN']}/{n_attack})\n")
        else:
            f.write(f"- **Strictest with FP = 0**: not achievable at any swept threshold.\n")
        f.write(f"\n**Daemon deployment**: instantiate "
                f"`MLDetector(model_path=isolation_forest_optionc.joblib, "
                f"threshold_n={best_by_mcc['threshold_n']})`. The 60s `window_ns` default applies "
                f"unchanged — at production rates the sliding window evicts old anomalies, so "
                f"the threshold becomes 'N anomalies in any 60s window of live traffic.'\n\n")

        f.write(f"## Per-attack-type detail (at threshold_n = {best_t})\n\n")
        f.write(f"| Type | n | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | MCC | Accuracy |\n")
        f.write(f"|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        for r in per_type_at_best:
            f.write(f"| {r['type']} | {r['n']} | {r['TP']} | {r['FN']} | {r['FP']} | {r['TN']} | "
                    f"{r['Precision']:.3f} | {r['Recall']:.3f} | {r['Specificity']:.3f} | "
                    f"{r['F1']:.3f} | {r['MCC']:.3f} | {r['Accuracy']:.3f} |\n")

        f.write(f"\n## Anomalous-batch distributions\n\n")
        f.write(f"| Type | n | mean | std | min | p50 | p95 | max |\n")
        f.write(f"|---|---:|---:|---:|---:|---:|---:|---:|\n")
        for atype in ['normal'] + attack_types:
            if atype == 'normal':
                sub = df[df['true_label'] == 'normal']
            else:
                sub = df[(df['true_label'] == 'attack') & (df['attack_type'] == atype)]
            if len(sub) == 0:
                continue
            s = sub['anomalous_batches']
            f.write(f"| {atype} | {len(sub)} | {s.mean():.1f} | {s.std():.1f} | "
                    f"{s.min()} | {s.median():.0f} | {s.quantile(0.95):.0f} | {s.max()} |\n")

    print(f"\nReport:    {OUTPUT_MD}")
    print(f"Sweep CSV: {OUTPUT_SWEEP}")


if __name__ == '__main__':
    main()
