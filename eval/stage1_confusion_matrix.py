#!/usr/bin/env python3
"""
stage1_confusion_matrix.py

Produces the Stage 1 (Isolation Forest, attack DETECTION) confusion matrix,
in the same style as the Stage 2 confusion matrix, as Dr. Le requested.

Stage 1 is binary (attack vs normal), so this is a 2x2 matrix (TP/FN/FP/TN)
plus the derived metrics, at the operating threshold_n = 7.

Reads the already-computed per-run anomaly counts from the full-set evaluation
(eval/results/methodology_optionc_ml_run_level.csv), so no re-inference needed.

Output:
  eval/results/stage1_confusion_matrix.md
"""

import sys, math
from pathlib import Path
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
# The full-set per-run anomaly counts (800 attack + 468 normal), from the
# earlier single-pass evaluation.
PER_RUN = REPO / 'eval' / 'results' / 'methodology_optionc_ml_run_level.csv'
OUT = REPO / 'eval' / 'results' / 'stage1_confusion_matrix.md'

THRESHOLD_N = 7  # operating point

def main():
    if not PER_RUN.exists():
        print(f"ERROR: {PER_RUN} not found.")
        print("This should be the per-run CSV with columns: true_label, anomalous_batches.")
        print("If your filename differs, pass it as arg 1.")
        if len(sys.argv) > 1:
            path = Path(sys.argv[1])
        else:
            sys.exit(1)
    else:
        path = PER_RUN

    df = pd.read_csv(path)
    # Expect columns: true_label ('attack'/'normal'), anomalous_batches
    if 'true_label' not in df.columns or 'anomalous_batches' not in df.columns:
        print(f"Columns found: {list(df.columns)}")
        print("Need 'true_label' and 'anomalous_batches'. Adjust column names if needed.")
        sys.exit(1)

    pred_attack = df['anomalous_batches'] >= THRESHOLD_N
    is_attack = df['true_label'] == 'attack'

    TP = int((pred_attack & is_attack).sum())
    FN = int((~pred_attack & is_attack).sum())
    FP = int((pred_attack & ~is_attack).sum())
    TN = int((~pred_attack & ~is_attack).sum())

    n_attack = TP + FN
    n_normal = FP + TN
    total = TP + FN + FP + TN

    precision = TP / (TP + FP) if (TP + FP) else 0.0
    recall = TP / (TP + FN) if (TP + FN) else 0.0
    specificity = TN / (TN + FP) if (TN + FP) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    acc = (TP + TN) / total if total else 0.0
    den = (TP + FP) * (TP + FN) * (TN + FP) * (TN + FN)
    mcc = (TP * TN - FP * FN) / math.sqrt(den) if den > 0 else 0.0

    # Console
    print(f"Stage 1 (Isolation Forest) — attack detection confusion matrix")
    print(f"Operating point: threshold_n = {THRESHOLD_N}")
    print(f"Evaluated on {n_attack} attack runs + {n_normal} normal runs = {total} runs\n")
    print(f"                    Predicted attack   Predicted normal")
    print(f"  Actual attack          {TP:>5} (TP)        {FN:>5} (FN)")
    print(f"  Actual normal          {FP:>5} (FP)        {TN:>5} (TN)")
    print(f"\n  Precision={precision:.3f}  Recall={recall:.3f}  Specificity={specificity:.3f}")
    print(f"  F1={f1:.3f}  MCC={mcc:.3f}  Accuracy={acc:.3f}")

    # Markdown
    md = []
    md.append("# Stage 1 — Attack Detection Confusion Matrix (Isolation Forest)\n")
    md.append("Stage 1 decides **attack vs normal** (binary), so the confusion matrix is 2x2. "
              "This is the detection counterpart to the Stage 2 type-classification confusion "
              "matrix, presented in the same style.\n")
    md.append(f"- Model: Isolation Forest (`isolation_forest_optionc.joblib`), unsupervised, "
              f"trained on normal data only.\n")
    md.append(f"- Operating point: a run is flagged **attack** if it has >= {THRESHOLD_N} "
              f"anomalous batches.\n")
    md.append(f"- Evaluated on {n_attack} attack runs and {n_normal} normal runs "
              f"({total} total).\n")
    md.append("\n## Confusion matrix\n")
    md.append("| | Predicted: attack | Predicted: normal |")
    md.append("|---|---:|---:|")
    md.append(f"| **Actual: attack** | {TP} (TP) | {FN} (FN) |")
    md.append(f"| **Actual: normal** | {FP} (FP) | {TN} (TN) |")
    md.append("\n## Metrics\n")
    md.append("| Metric | Value |")
    md.append("|---|---:|")
    md.append(f"| Precision | {precision:.3f} |")
    md.append(f"| Recall (detection rate) | {recall:.3f} |")
    md.append(f"| Specificity | {specificity:.3f} |")
    md.append(f"| F1 | {f1:.3f} |")
    md.append(f"| MCC | {mcc:.3f} |")
    md.append(f"| Accuracy | {acc:.3f} |")
    md.append(f"\nAt threshold_n = {THRESHOLD_N}: {TP} of {n_attack} attacks detected "
              f"({FN} missed), {FP} of {n_normal} normals false-flagged.\n")

    OUT.write_text("\n".join(md))
    print(f"\nWrote {OUT}")

if __name__ == '__main__':
    main()
