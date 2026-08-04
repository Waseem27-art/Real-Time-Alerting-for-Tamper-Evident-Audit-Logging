#!/usr/bin/env python3
"""
methodology_1_run_level.py

Methodology 1 (Dr. Le, May 22 meeting): run-level detection.

For each (attack_run, normal_slice) pair from the manifests produced by
prepare_unified_eval.py, run the tiered pipeline (RuleBasedDetector +
MLDetector) over the entire run. The run is flagged 'attack' if ANY
alert fires anywhere within it.

Confusion matrix per attack type + overall.
Primary metric: MCC (Yao & Shepperd 2021).
F1, precision, recall, accuracy reported for completeness.

Outputs:
  eval/results/methodology_1_run_level.csv  (per-run results)
  eval/results/methodology_1_run_level.md   (metrics report)
"""
import os
import sys
import time
import math
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
EVAL_RESULTS = REPO_ROOT / 'eval' / 'results'
NORMAL_DIR = REPO_ROOT / 'logs'

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))
sys.path.insert(0, str(REPO_ROOT / 'rules'))
sys.path.insert(0, str(REPO_ROOT / 'ml' / 'detector'))

from log_parser import parse_log
from feature_extractor import extract_features
from rule_detector import RuleBasedDetector
from ml_detector import MLDetector, STRICT_MODEL_PATH, LEGACY_META_PATH


def evaluate_batches(batches, rule_det, ml_det):
    """Run both detectors over a list of batches; return (rule_alerts, ml_alerts)."""
    rule_alerts = []
    ml_alerts = []
    for batch in batches:
        features = extract_features(batch)
        rule_alerts.extend(rule_det.detect(features, batch))
        ml_alerts.extend(ml_det.detect(features, batch))
    return rule_alerts, ml_alerts


def compute_metrics(tp, fn, fp, tn):
    """Precision, recall, F1, MCC, accuracy with safe edge cases."""
    total = tp + fn + fp + tn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) > 0 else 0.0)
    den_sq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    if den_sq <= 0:
        mcc = 0.0  # Yao & Shepperd convention for degenerate case
    else:
        mcc = (tp * tn - fp * fn) / math.sqrt(den_sq)
    return precision, recall, f1, mcc, accuracy


def write_report(path, per_type_metrics, overall, attack_results,
                 normal_results, attack_time, normal_time):
    tp, fn, fp, tn, prec, rec, f1, mcc, acc = overall
    attack_types = sorted(set(r['attack_type'] for r in attack_results))

    with open(path, 'w') as f:
        f.write("# Methodology 1: Run-Level Detection — Tiered Pipeline\n\n")
        f.write("A run is flagged 'attack' if any alert fires anywhere within it.\n")
        f.write("Pipeline: RuleBasedDetector (R01-R05) + MLDetector (60s window, N=10).\n\n")

        f.write("## Setup\n\n")
        f.write(f"- Attack runs: {len(attack_results)} (7 types × 100 runs)\n")
        f.write(f"- Normal slices: {len(normal_results)} (per-run duration matched)\n")
        f.write("- ML model: isolation_forest_strict.joblib (contamination=0.001)\n")
        f.write(f"- Runtime: {attack_time:.0f}s attack + {normal_time:.0f}s normal "
                f"= {attack_time+normal_time:.0f}s total\n\n")

        f.write("## Per-Attack-Type Confusion Matrix and Metrics\n\n")
        f.write("| Attack type | TP | FN | FP | TN | Precision | Recall | F1 | MCC | Accuracy |\n")
        f.write("|---|---|---|---|---|---|---|---|---|---|\n")
        for m in per_type_metrics:
            f.write(f"| {m['attack_type']} | {m['tp']} | {m['fn']} | {m['fp']} | {m['tn']} | "
                    f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
                    f"{m['mcc']:.3f} | {m['accuracy']:.3f} |\n")
        f.write(f"| **OVERALL** | **{tp}** | **{fn}** | **{fp}** | **{tn}** | "
                f"**{prec:.3f}** | **{rec:.3f}** | **{f1:.3f}** | **{mcc:.3f}** | "
                f"**{acc:.3f}** |\n\n")

        f.write("## Per-Detector Contribution (Attack Runs)\n\n")
        f.write("| Attack type | Rule only | ML only | Both | Neither |\n")
        f.write("|---|---|---|---|---|\n")
        for atype in attack_types:
            atk = [r for r in attack_results if r['attack_type'] == atype]
            ro = sum(r['rule_fired'] and not r['ml_fired'] for r in atk)
            mo = sum(r['ml_fired'] and not r['rule_fired'] for r in atk)
            both = sum(r['rule_fired'] and r['ml_fired'] for r in atk)
            nei = sum(not r['rule_fired'] and not r['ml_fired'] for r in atk)
            f.write(f"| {atype} | {ro} | {mo} | {both} | {nei} |\n")
        f.write("\n")

        f.write("## Per-Detector False Positives (Normal Slices)\n\n")
        f.write("| Attack type (matched) | Rule FP | ML FP | Either FP |\n")
        f.write("|---|---|---|---|\n")
        for atype in attack_types:
            nrm = [r for r in normal_results if r['attack_type'] == atype]
            rfp = sum(r['rule_fired'] for r in nrm)
            mfp = sum(r['ml_fired'] for r in nrm)
            eit = sum(r['rule_fired'] or r['ml_fired'] for r in nrm)
            f.write(f"| {atype} | {rfp} | {mfp} | {eit} |\n")
        f.write("\n")

        f.write("## Notes\n\n")
        f.write("- Primary metric: MCC (Yao & Shepperd 2021, arXiv:2103.10201) — robust to "
                "class balance.\n")
        f.write("- F1 reported for comparability with prior literature.\n")
        f.write("- MCC = 0 indicates a degenerate confusion matrix term (e.g., zero predicted "
                "positives or all-correct or all-wrong); not a meaningful score.\n")
        f.write("- R03 confound: R03 fires on SSH session establishment, not attack-specific "
                "enumeration. See `rules/results/r03_methodology_finding.md`. This inflates "
                "rule-side TPs across all attack types via path-based detection of standard "
                "SSH session-setup file reads.\n")


def main():
    print("=" * 70)
    print("METHODOLOGY 1: RUN-LEVEL DETECTION — Tiered Pipeline")
    print("=" * 70)
    print()

    attack_csv = EVAL_RESULTS / 'attack_runs_manifest.csv'
    normal_csv = EVAL_RESULTS / 'normal_slices_manifest.csv'
    if not attack_csv.exists() or not normal_csv.exists():
        print(f"ERROR: manifests not found. Run prepare_unified_eval.py first.")
        sys.exit(1)

    attack_df = pd.read_csv(attack_csv)
    normal_df = pd.read_csv(normal_csv)
    print(f"Loaded {len(attack_df)} attack runs and {len(normal_df)} normal slices")
    print()

    print("Initialising detectors...")
    rule_det = RuleBasedDetector()
    # Pinned explicitly: this script's committed results were produced with the
    # strict model (see eval/results/methodology_1_run_level.md). Kept explicit so
    # it stays reproducible regardless of the module-level default.
    ml_det = MLDetector(model_path=STRICT_MODEL_PATH,
                        meta_path=LEGACY_META_PATH, severity='MEDIUM')
    print(f"  Rules: {rule_det.name}")
    print(f"  ML:    {ml_det.name} (model={Path(ml_det.model_path).name})")
    print()

    # ----- Attack runs -----
    print(f"Evaluating {len(attack_df)} attack runs...")
    t0 = time.time()
    attack_results = []
    for i, row in enumerate(attack_df.itertuples(index=False), start=1):
        batches = parse_log(row.file_path)
        rule_det.reset()
        ml_det.reset()
        rule_alerts, ml_alerts = evaluate_batches(batches, rule_det, ml_det)
        attack_results.append({
            'run_id': row.run_id,
            'attack_type': row.attack_type,
            'is_attack': 1,
            'detected': int(len(rule_alerts) > 0 or len(ml_alerts) > 0),
            'rule_fired': int(len(rule_alerts) > 0),
            'ml_fired': int(len(ml_alerts) > 0),
            'n_rule_alerts': len(rule_alerts),
            'n_ml_alerts': len(ml_alerts),
        })
        if i % 50 == 0 or i == len(attack_df):
            elapsed = time.time() - t0
            rate = i / elapsed
            eta = (len(attack_df) - i) / rate
            print(f"  attack {i}/{len(attack_df)} ({rate:.1f} runs/s, ETA {eta:.0f}s)")
    attack_time = time.time() - t0
    print(f"  Attack runs: {attack_time:.1f}s")
    print()

    # ----- Normal slices -----
    print(f"Evaluating {len(normal_df)} normal slices...")
    print("Parsing normal logs (cached for reuse)...")
    normal_cache = {}
    for fname in normal_df['source_file'].unique():
        fp = NORMAL_DIR / fname
        t1 = time.time()
        normal_cache[fname] = parse_log(str(fp))
        print(f"  {fname} ... {time.time()-t1:.1f}s ({len(normal_cache[fname])} batches)")
    print()

    t0 = time.time()
    normal_results = []
    for i, row in enumerate(normal_df.itertuples(index=False), start=1):
        batches = normal_cache[row.source_file]
        slice_batches = batches[row.start_batch_idx:row.end_batch_idx + 1]
        rule_det.reset()
        ml_det.reset()
        rule_alerts, ml_alerts = evaluate_batches(slice_batches, rule_det, ml_det)
        normal_results.append({
            'pair_id': row.pair_id,
            'attack_type': row.attack_type,
            'is_attack': 0,
            'detected': int(len(rule_alerts) > 0 or len(ml_alerts) > 0),
            'rule_fired': int(len(rule_alerts) > 0),
            'ml_fired': int(len(ml_alerts) > 0),
            'n_rule_alerts': len(rule_alerts),
            'n_ml_alerts': len(ml_alerts),
        })
        if i % 100 == 0 or i == len(normal_df):
            elapsed = time.time() - t0
            rate = i / elapsed
            eta = (len(normal_df) - i) / rate
            print(f"  normal {i}/{len(normal_df)} ({rate:.1f} slices/s, ETA {eta:.0f}s)")
    normal_time = time.time() - t0
    print(f"  Normal slices: {normal_time:.1f}s")
    print()

    # ----- Save raw results -----
    all_results = pd.DataFrame(attack_results + normal_results)
    csv_out = EVAL_RESULTS / 'methodology_1_run_level.csv'
    all_results.to_csv(csv_out, index=False)

    # ----- Per-attack-type metrics -----
    print("=" * 70)
    print("RESULTS")
    print("=" * 70)
    print()
    print(f"{'Attack type':<18} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4} "
          f"{'P':>6} {'R':>6} {'F1':>6} {'MCC':>7} {'Acc':>6}")
    print("-" * 72)

    per_type_metrics = []
    attack_types = sorted(attack_df['attack_type'].unique())
    for atype in attack_types:
        atk = [r for r in attack_results if r['attack_type'] == atype]
        nrm = [r for r in normal_results if r['attack_type'] == atype]
        tp = sum(r['detected'] for r in atk)
        fn = len(atk) - tp
        fp = sum(r['detected'] for r in nrm)
        tn = len(nrm) - fp
        p, r_, f1, mcc, a = compute_metrics(tp, fn, fp, tn)
        per_type_metrics.append({
            'attack_type': atype, 'tp': tp, 'fn': fn, 'fp': fp, 'tn': tn,
            'precision': p, 'recall': r_, 'f1': f1, 'mcc': mcc, 'accuracy': a,
        })
        print(f"{atype:<18} {tp:>4} {fn:>4} {fp:>4} {tn:>4} "
              f"{p:>6.3f} {r_:>6.3f} {f1:>6.3f} {mcc:>7.3f} {a:>6.3f}")

    # ----- Overall -----
    tp = sum(r['detected'] for r in attack_results)
    fn = len(attack_results) - tp
    fp = sum(r['detected'] for r in normal_results)
    tn = len(normal_results) - fp
    p, r_, f1, mcc, a = compute_metrics(tp, fn, fp, tn)
    print("-" * 72)
    print(f"{'OVERALL':<18} {tp:>4} {fn:>4} {fp:>4} {tn:>4} "
          f"{p:>6.3f} {r_:>6.3f} {f1:>6.3f} {mcc:>7.3f} {a:>6.3f}")
    print()

    # ----- Write markdown report -----
    md_out = EVAL_RESULTS / 'methodology_1_run_level.md'
    write_report(md_out, per_type_metrics,
                 (tp, fn, fp, tn, p, r_, f1, mcc, a),
                 attack_results, normal_results, attack_time, normal_time)

    print(f"✓ Per-run CSV:     {csv_out}")
    print(f"✓ Markdown report: {md_out}")
    print(f"Total time: {attack_time + normal_time:.1f}s")


if __name__ == '__main__':
    main()
