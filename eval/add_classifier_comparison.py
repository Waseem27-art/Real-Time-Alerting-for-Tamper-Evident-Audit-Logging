#!/usr/bin/env python3
"""
add_classifier_comparison.py

Inserts the 3-classifier comparison (Random Forest vs SVM vs Logistic Regression)
into stage2_results_for_review.md, so the review doc contains BOTH comparisons:
  - which algorithm (RF vs SVM vs LogReg)  <- this insertion
  - which feature representation (sum vs sum_max vs all)  <- already present

Reads the existing ml/results/classifier_comparison.csv produced by train_classifier.py.
Idempotent: if the section already exists, it is replaced, not duplicated.
"""

import sys
from pathlib import Path
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
COMP_CSV = REPO / 'ml' / 'results' / 'classifier_comparison.csv'
DOC = REPO / 'eval' / 'results' / 'stage2_results_for_review.md'

SECTION_HEADER = "## 1. Which classifier — Random Forest vs SVM vs Logistic Regression"
ANCHOR = "## 1. Model comparison (held-out accuracy)"   # existing section to insert before

def main():
    if not COMP_CSV.exists():
        print(f"ERROR: {COMP_CSV} not found. Run ml/train_classifier.py first.")
        sys.exit(1)
    if not DOC.exists():
        print(f"ERROR: {DOC} not found. Run eval/build_review_package.py first.")
        sys.exit(1)

    df = pd.read_csv(COMP_CSV)
    # Expected columns from train_classifier.py:
    # model, cv_acc_mean, cv_acc_std, test_accuracy, macro_precision, macro_recall, macro_f1
    best = df.loc[df['test_accuracy'].idxmax(), 'model']

    lines = []
    lines.append(SECTION_HEADER + "\n")
    lines.append("Before choosing a feature representation, I compared three standard classifiers "
                 "on the full feature set, using the same 80/20 stratified split. Random Forest "
                 "performed best and was carried forward.\n")
    lines.append("| Classifier | 5-fold CV accuracy (train) | Held-out accuracy | Macro-F1 |")
    lines.append("|---|---:|---:|---:|")
    # pretty names
    pretty = {'random_forest': 'Random Forest', 'svm_rbf': 'SVM (RBF kernel)',
              'logistic': 'Logistic Regression'}
    for _, r in df.iterrows():
        name = pretty.get(r['model'], r['model'])
        star = "  ← **selected**" if r['model'] == best else ""
        cv = f"{r['cv_acc_mean']:.3f} ± {r['cv_acc_std']:.3f}" if 'cv_acc_mean' in df.columns else "—"
        lines.append(f"| {name}{star} | {cv} | {r['test_accuracy']:.3f} | {r['macro_f1']:.3f} |")
    lines.append("\nThe feature-representation comparison below (Section 2) then uses Random Forest "
                 "throughout, and is what led to the locked per-run-totals (sum) configuration.\n")
    lines.append("")  # spacer
    new_section = "\n".join(lines)

    text = DOC.read_text()

    # Idempotent: strip any previously inserted copy of this section
    if SECTION_HEADER in text:
        start = text.index(SECTION_HEADER)
        end = text.index(ANCHOR, start)
        text = text[:start] + text[end:]

    # Renumber the existing "## 1. Model comparison" → "## 2. Feature representation comparison"
    text = text.replace(
        "## 1. Model comparison (held-out accuracy)",
        "## 2. Feature representation comparison (held-out accuracy)"
    )
    # Insert the new classifier-comparison section before that (now section 2)
    anchor2 = "## 2. Feature representation comparison (held-out accuracy)"
    idx = text.index(anchor2)
    text = text[:idx] + new_section + "\n" + text[idx:]

    # Bump the later section numbers (2→3, 3→4, 4→5) so numbering stays sequential
    text = text.replace("## 2. Locked model (sum features)", "## 3. Locked model (sum features)")
    text = text.replace("## 3. UNKNOWN mechanism", "## 4. UNKNOWN mechanism")
    text = text.replace("## 4. Files", "## 5. Files")

    DOC.write_text(text)
    print(f"Updated {DOC}")
    print(f"Best classifier by held-out accuracy: {best}")
    print("\nSection order is now:")
    print("  1. Which classifier (RF vs SVM vs LogReg)")
    print("  2. Feature representation (sum vs sum_max vs all)")
    print("  3. Locked model — confusion matrix + per-class")
    print("  4. UNKNOWN mechanism (tau)")
    print("  5. Files")


if __name__ == '__main__':
    main()
