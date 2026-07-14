#!/usr/bin/env python3
"""
methodology_optionc_run_level.py

Methodology Option C: run-level rule-based detection at L=12s.

For each compressed run in eval/results/optionc_manifest.csv, run the
rule-based detector across all batches. A run is flagged 'attack' if ANY
rule alert fires anywhere within it.

Confusion matrix per attack type + OVERALL. Primary metric: MCC.

Outputs:
  eval/results/methodology_optionc_run_level.csv   (per-run results)
  eval/results/methodology_optionc_run_level.md    (metrics report)
"""

import os
import sys
import time
import math
from pathlib import Path
from collections import Counter

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
EVAL_RESULTS = REPO_ROOT / 'eval' / 'results'

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))
sys.path.insert(0, str(REPO_ROOT / 'rules'))

from log_parser import parse_log
from feature_extractor import extract_features
from rule_detector import RuleBasedDetector

MANIFEST_PATH = EVAL_RESULTS / 'optionc_manifest.csv'
OUTPUT_CSV = EVAL_RESULTS / 'methodology_optionc_run_level.csv'
OUTPUT_MD = EVAL_RESULTS / 'methodology_optionc_run_level.md'

L_SECONDS = 12


def evaluate_run(log_path, detector):
    """Reset detector, parse log, return (alerts list, per-rule firing Counter)."""
    detector.reset()
    batches = list(parse_log(str(log_path)))
    alerts = []
    fired_rules = Counter()
    for batch in batches:
        features = extract_features(batch)
        for alert in (detector.detect(features, batch) or []):
            rule_name = (getattr(alert, 'rule_id', None)
                         or getattr(alert, 'rule_name', None)
                         or getattr(alert, 'rule', None)
                         or 'unknown')
            fired_rules[rule_name] += 1
            alerts.append(alert)
    return alerts, fired_rules


def compute_metrics(tp, fn, fp, tn):
    total = tp + fn + fp + tn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0   # NEW: TN rate, "normal-run accuracy"
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) > 0 else 0.0)
    den_sq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = 0.0 if den_sq <= 0 else (tp * tn - fp * fn) / math.sqrt(den_sq)
    return precision, recall, specificity, f1, mcc, accuracy


def main():
    print(f"Loading manifest: {MANIFEST_PATH}")
    manifest = pd.read_csv(MANIFEST_PATH)
    n_attack = (manifest['label'] == 'attack').sum()
    n_normal = (manifest['label'] == 'normal').sum()
    print(f"  {len(manifest)} runs ({n_attack} attack, {n_normal} normal)")

    detector = RuleBasedDetector()

    print(f"\nEvaluating runs (rule-based detector at L={L_SECONDS}s)...")
    t0 = time.time()
    results = []
    for idx, row in manifest.iterrows():
        log_path = row['file_path']
        if not os.path.exists(log_path):
            print(f"  MISSING: {log_path}")
            continue
        alerts, fired_rules = evaluate_run(log_path, detector)
        predicted = 'attack' if alerts else 'normal'
        results.append({
            'run_id': row['run_id'],
            'true_label': row['label'],
            'attack_type': row.get('attack_type', '') if pd.notna(row.get('attack_type')) else '',
            'predicted': predicted,
            'n_alerts': len(alerts),
            'rules_fired': ','.join(sorted(fired_rules.keys())) if fired_rules else '',
        })
        if (idx + 1) % 100 == 0:
            elapsed = time.time() - t0
            print(f"  [{idx + 1}/{len(manifest)}] elapsed={elapsed:.1f}s")

    elapsed = time.time() - t0
    print(f"  Done in {elapsed:.1f}s")

    df = pd.DataFrame(results)
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"\nPer-run results: {OUTPUT_CSV}")

    # Normals are shared across all attack-type sub-tables
    normal_df = df[df['true_label'] == 'normal']
    fp = (normal_df['predicted'] == 'attack').sum()
    tn = (normal_df['predicted'] == 'normal').sum()
    n_normal_eval = len(normal_df)

    print(f"\n=== Per-attack-type confusion matrix ===\n")
    print(f"{'Type':<20} {'n':>4} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4} {'Prec':>7} {'Rec':>7} {'Spec':>7} {'F1':>7} {'MCC':>7} {'Acc':>7}")
    print('-' * 104)

    per_type_results = []
    attack_types = sorted(df[df['true_label'] == 'attack']['attack_type'].unique())
    for atype in attack_types:
        sub = df[(df['true_label'] == 'attack') & (df['attack_type'] == atype)]
        tp = (sub['predicted'] == 'attack').sum()
        fn = (sub['predicted'] == 'normal').sum()
        prec, rec, spec, f1, mcc, acc = compute_metrics(tp, fn, fp, tn)
        per_type_results.append({
            'type': atype, 'n': len(sub), 'TP': tp, 'FN': fn, 'FP': fp, 'TN': tn,
            'Precision': prec, 'Recall': rec, 'Specificity': spec, 'F1': f1, 'MCC': mcc, 'Accuracy': acc,
        })
        print(f"{atype:<20} {len(sub):>4} {tp:>4} {fn:>4} {fp:>4} {tn:>4} {prec:>7.3f} {rec:>7.3f} {spec:>7.3f} {f1:>7.3f} {mcc:>7.3f} {acc:>7.3f}")

    attack_all = df[df['true_label'] == 'attack']
    tp_o = (attack_all['predicted'] == 'attack').sum()
    fn_o = (attack_all['predicted'] == 'normal').sum()
    prec_o, rec_o, spec_o, f1_o, mcc_o, acc_o = compute_metrics(tp_o, fn_o, fp, tn)
    print('-' * 104)
    print(f"{'OVERALL':<20} {len(attack_all):>4} {tp_o:>4} {fn_o:>4} {fp:>4} {tn:>4} {prec_o:>7.3f} {rec_o:>7.3f} {spec_o:>7.3f} {f1_o:>7.3f} {mcc_o:>7.3f} {acc_o:>7.3f}")

    # Rule firing breakdown
    print(f"\n=== Rule firing breakdown (runs where each rule fired ≥1×) ===")
    rule_counter = Counter()
    rule_attack = Counter()
    rule_normal = Counter()
    for r in results:
        if r['rules_fired']:
            for rule in r['rules_fired'].split(','):
                rule_counter[rule] += 1
                if r['true_label'] == 'attack':
                    rule_attack[rule] += 1
                else:
                    rule_normal[rule] += 1
    for rule in sorted(rule_counter):
        print(f"  {rule:<25} total={rule_counter[rule]:>4}   attack={rule_attack[rule]:>4}   normal={rule_normal[rule]:>4}")

    # Markdown report
    with open(OUTPUT_MD, 'w') as f:
        f.write(f"# Methodology Option C: Run-Level Rule-Based Detection (L = {L_SECONDS}s)\n\n")
        f.write(f"A run is flagged 'attack' if any rule alert fires anywhere within it.  \n")
        f.write(f"Detector: RuleBasedDetector (R01-R05).  \n")
        f.write(f"Manifest: `{MANIFEST_PATH.name}` ({len(manifest)} runs, {n_attack} attack, {n_normal} normal)\n\n")
        f.write(f"## Per-attack-type confusion matrix\n\n")
        f.write(f"| Type | n | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | MCC | Accuracy |\n")
        f.write(f"|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        for r in per_type_results:
            f.write(f"| {r['type']} | {r['n']} | {r['TP']} | {r['FN']} | {r['FP']} | {r['TN']} | {r['Precision']:.3f} | {r['Recall']:.3f} | {r['Specificity']:.3f} | {r['F1']:.3f} | {r['MCC']:.3f} | {r['Accuracy']:.3f} |\n")
        f.write(f"| **OVERALL** | **{len(attack_all)}** | **{tp_o}** | **{fn_o}** | **{fp}** | **{tn}** | **{prec_o:.3f}** | **{rec_o:.3f}** | **{spec_o:.3f}** | **{f1_o:.3f}** | **{mcc_o:.3f}** | **{acc_o:.3f}** |\n\n")
        f.write(f"## Rule firing breakdown\n\n")
        f.write(f"| Rule | Total runs | Attack runs | Normal runs |\n")
        f.write(f"|---|---:|---:|---:|\n")
        for rule in sorted(rule_counter):
            f.write(f"| {rule} | {rule_counter[rule]} | {rule_attack[rule]} | {rule_normal[rule]} |\n")
        f.write(f"\n## Notes\n\n")
        f.write(f"- FP and TN are computed against the full set of {n_normal_eval} normal runs and are shared across all attack-type sub-tables.\n")
        f.write(f"- For each attack-type sub-table, TP + FN sums to that type's run count (typically 100).\n")
        f.write(f"- At L = {L_SECONDS}s, R02 (credential access) cannot fire on any run because its 2-minute internal grace period exceeds the window length. Detected firings come from R01, R03, R04, and R05.\n")
        f.write(f"- Primary metric: MCC (Yao & Shepperd 2021).\n")
        f.write(f"- **Specificity** = TN / (TN + FP) is the rate at which normal runs are correctly classified as normal. Reported per Dr. Le's request.\n")

    print(f"\nReport: {OUTPUT_MD}")


if __name__ == '__main__':
    main()
