#!/usr/bin/env python3
"""
build_review_package.py

Assembles a single, self-contained results document for Dr. Le's review,
reflecting the LOCKED Stage 2 configuration (sum-only features, tau=0.40),
not the original 72-feature run.

Reuses the already-saved dataset + models (no retraining). Regenerates:
  - model comparison across subsets (sum / sum_max / all)
  - the confusion matrix for the locked model (sum, 80/20 held-out)
  - per-class precision/recall/F1 + macro-F1
  - the tau setting and what it does

Output:
  eval/results/stage2_results_for_review.md
"""

import sys, json
from pathlib import Path
import numpy as np, joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_recall_fscore_support,
    classification_report, confusion_matrix, f1_score,
)

REPO = Path(__file__).resolve().parent.parent
RES = REPO / 'ml' / 'results'
X_PATH = RES / 'classifier_dataset_X.npy'
Y_PATH = RES / 'classifier_dataset_y.npy'
NAMES = RES / 'classifier_feature_names.json'
OUT = REPO / 'eval' / 'results' / 'stage2_results_for_review.md'

RANDOM_STATE = 42
TEST_SIZE = 0.20

def stat_cols(stat):
    return list(range({'sum': 0, 'max': 1, 'mean': 2}[stat], 72, 3))

SUBSETS = {
    'sum': stat_cols('sum'),
    'sum_max': sorted(stat_cols('sum') + stat_cols('max')),
    'all (72)': list(range(72)),
}

def main():
    X = np.load(X_PATH)
    y = np.load(Y_PATH, allow_pickle=True)
    names = json.load(open(NAMES))
    classes = sorted(np.unique(y).tolist())

    # Same split used everywhere
    idx = np.arange(len(y))
    itr, ite = train_test_split(idx, test_size=TEST_SIZE, stratify=y, random_state=RANDOM_STATE)
    ytr, yte = y[itr], y[ite]

    # Load the locked sum model + its calibrated tau
    sum_meta = json.load(open(RES / 'classifier_meta_sum.json'))
    tau = sum_meta.get('tau', 0.40)
    sum_cols = sum_meta['columns']
    sum_model = joblib.load(RES / 'classifier_random_forest_sum.joblib')

    lines = []
    W = lines.append

    W("# Stage 2 — Attack Type Classification: Results for Review\n")
    W("**Pipeline**: Stage 1 (Isolation Forest, unsupervised) decides anomaly vs normal. "
      "Stage 2 (this document) runs only on flagged runs and identifies the attack type, "
      "or returns UNKNOWN when confidence is too low.\n")
    W(f"**Dataset**: 800 labelled attack runs, 8 types (100 each). Each run is represented by "
      f"per-run aggregated features. **Locked configuration**: sum-only features "
      f"({len(sum_cols)} features — per-run syscall totals), Random Forest, "
      f"confidence threshold tau = {tau}.\n")
    W(f"**Split**: 80/20 stratified by type (each type: 80 train / 20 test), random_state={RANDOM_STATE}. "
      f"All metrics below are on the held-out test set the model never trained on.\n")

    # --- Model comparison across subsets ---
    W("\n## 1. Model comparison (held-out accuracy)\n")
    W("Three feature representations compared; the `sum` (per-run totals) representation was chosen "
      "because it is invariant to how Nitro groups syscalls into batches, so it stays stable across "
      "different capture sessions.\n")
    W("| Feature set | # features | Random Forest held-out accuracy | Macro-F1 |")
    W("|---|---:|---:|---:|")
    for sub_name, cols in SUBSETS.items():
        m = joblib.load(RES / f"classifier_random_forest_{'all' if '72' in sub_name else sub_name}.joblib") \
            if sub_name != 'all (72)' else joblib.load(RES / 'classifier_random_forest_all.joblib')
        Xte = X[ite][:, cols]
        yp = m.predict(Xte)
        acc = accuracy_score(yte, yp)
        mf1 = f1_score(yte, yp, average='macro')
        star = "  ← **locked**" if sub_name == 'sum' else ""
        W(f"| {sub_name}{star} | {len(cols)} | {acc:.3f} | {mf1:.3f} |")

    # --- Locked model: confusion matrix + per-class ---
    Xte_sum = X[ite][:, sum_cols]
    yp_sum = sum_model.predict(Xte_sum)
    acc = accuracy_score(yte, yp_sum)
    p, r, f1, _ = precision_recall_fscore_support(yte, yp_sum, average='macro', zero_division=0)

    W(f"\n## 2. Locked model (sum features) — held-out performance\n")
    W(f"- Accuracy: **{acc:.3f}**")
    W(f"- Macro precision / recall / F1: {p:.3f} / {r:.3f} / {f1:.3f}\n")

    W("### Confusion matrix (rows = true type, columns = predicted type)\n")
    cm = confusion_matrix(yte, yp_sum, labels=classes)
    header = "| true \\\\ pred | " + " | ".join(c[:10] for c in classes) + " |"
    W(header)
    W("|---|" + "|".join(["---:"] * len(classes)) + "|")
    for i, t in enumerate(classes):
        row = f"| {t} | " + " | ".join(str(cm[i][j]) for j in range(len(classes))) + " |"
        W(row)
    W("\nThe diagonal is correct classifications; off-diagonal cells are type confusions. "
      "The main confusion is reverse_shell vs sensitive_enum — the same behavioural overlap the "
      "rule analysis (R03) found earlier: a reverse-shell session browses sensitive files, so at the "
      "syscall level the two look alike.\n")

    W("### Per-class metrics\n```")
    W(classification_report(yte, yp_sum, labels=classes, zero_division=0))
    W("```\n")

    # --- tau explanation ---
    W(f"## 3. UNKNOWN mechanism (confidence threshold tau = {tau})\n")
    W(f"The Random Forest reports a confidence for each prediction. If the top-class confidence is "
      f"below tau = {tau}, the run is labelled **UNKNOWN** instead of being forced into one of the "
      f"8 known types. This lets the pipeline reject attacks it was not trained on, rather than "
      f"mislabelling them. The value tau = {tau} was calibrated so that correct predictions on "
      f"held-out data are retained while low-confidence predictions are held back for review.\n")

    W("## 4. Files\n")
    W("- `ml/build_classifier_dataset.py` — builds the per-run feature table + labels.")
    W("- `ml/train_classifier.py` — initial 3-way model comparison (72 features).")
    W("- `ml/retrain_classifier_robust.py` — retrains on feature subsets; produced the locked sum model.")
    W("- `eval/two_stage_pipeline.py` — chains Stage 1 → Stage 2 with the UNKNOWN threshold.")
    W("- `ml/results/classifier_random_forest_sum.joblib` + `classifier_meta_sum.json` — the locked model + its tau.\n")

    OUT.write_text("\n".join(lines))
    print(f"Wrote {OUT}")
    print(f"\nPreview (first 40 lines):\n" + "-"*60)
    print("\n".join(lines[:40]))


if __name__ == '__main__':
    main()
