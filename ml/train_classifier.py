#!/usr/bin/env python3
"""
train_classifier.py

Stage 2 of the two-stage pipeline: supervised attack-type classification.

Trains and compares three classifiers (SVM-RBF, Random Forest, Logistic
Regression) on the run-level dataset built by build_classifier_dataset.py.
Reports, for each model:
  - overall accuracy on the held-out 20%
  - macro-averaged precision / recall / F1
  - per-class precision / recall / F1 (classification_report)
  - a confusion matrix (true type x predicted type) -- the LEGITIMATE
    per-attack-type table that replaces the anomaly-detector per-type matrix
    Dr. Le flagged. Off-diagonal cells are genuine type confusions.

Split: 80/20 stratified by type (each type -> 80 train / 20 test), random_state=42.

Outputs (ml/results/):
  classifier_comparison.csv            (one row per model: acc, macro-P/R/F1)
  classifier_confusion_<model>.csv     (confusion matrix per model)
  classifier_report.md                 (full human-readable report)
  classifier_<model>.joblib            (trained model, for later two-stage use)
"""

import sys
import json
from pathlib import Path

import numpy as np
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.svm import SVC
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import (
    accuracy_score, precision_recall_fscore_support,
    classification_report, confusion_matrix,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / 'ml' / 'results'

X_PATH = RESULTS_DIR / 'classifier_dataset_X.npy'
Y_PATH = RESULTS_DIR / 'classifier_dataset_y.npy'
NAMES_PATH = RESULTS_DIR / 'classifier_feature_names.json'

OUT_COMPARISON = RESULTS_DIR / 'classifier_comparison.csv'
OUT_REPORT = RESULTS_DIR / 'classifier_report.md'

RANDOM_STATE = 42
TEST_SIZE = 0.20
CV_FOLDS = 5


def build_models():
    """Three classifiers. Linear models get StandardScaler; RF does not need it."""
    return {
        'svm_rbf': make_pipeline(
            StandardScaler(),
            SVC(kernel='rbf', probability=True, random_state=RANDOM_STATE),
        ),
        'random_forest': RandomForestClassifier(
            n_estimators=200, random_state=RANDOM_STATE, n_jobs=-1,
        ),
        'logistic': make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=2000, random_state=RANDOM_STATE),
        ),
    }


def main():
    print(f"Loading dataset...")
    X = np.load(X_PATH)
    y = np.load(Y_PATH, allow_pickle=True)
    with open(NAMES_PATH) as f:
        feature_names = json.load(f)
    print(f"  X: {X.shape}   y: {y.shape}   features: {len(feature_names)}")

    classes = sorted(np.unique(y).tolist())
    print(f"  classes ({len(classes)}): {', '.join(classes)}")

    # 80/20 stratified split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, stratify=y, random_state=RANDOM_STATE,
    )
    print(f"\n  train: {X_train.shape[0]} runs   test: {X_test.shape[0]} runs")
    print(f"  (stratified: ~{int(80*(1-TEST_SIZE))} train / ~{int(80*TEST_SIZE)} test per type)")

    models = build_models()
    comparison_rows = []
    report_sections = []

    for name, model in models.items():
        print(f"\n{'='*70}")
        print(f"MODEL: {name}")
        print('='*70)

        # 5-fold stratified CV on the training set (mean ± std accuracy)
        cv_scores = cross_val_score(model, X_train, y_train, cv=CV_FOLDS, scoring='accuracy')
        print(f"  {CV_FOLDS}-fold CV accuracy (train): "
              f"{cv_scores.mean():.3f} ± {cv_scores.std():.3f}")

        # Fit on full training set, evaluate on held-out test
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)

        acc = accuracy_score(y_test, y_pred)
        p_macro, r_macro, f1_macro, _ = precision_recall_fscore_support(
            y_test, y_pred, average='macro', zero_division=0,
        )
        print(f"  Held-out accuracy:  {acc:.3f}")
        print(f"  Macro precision:    {p_macro:.3f}")
        print(f"  Macro recall:       {r_macro:.3f}")
        print(f"  Macro F1:           {f1_macro:.3f}")

        comparison_rows.append({
            'model': name,
            'cv_acc_mean': round(cv_scores.mean(), 4),
            'cv_acc_std': round(cv_scores.std(), 4),
            'test_accuracy': round(acc, 4),
            'macro_precision': round(p_macro, 4),
            'macro_recall': round(r_macro, 4),
            'macro_f1': round(f1_macro, 4),
        })

        # Per-class report
        print(f"\n  Per-class report:")
        report_txt = classification_report(y_test, y_pred, labels=classes, zero_division=0)
        print(report_txt)

        # Confusion matrix (rows = true, cols = predicted)
        cm = confusion_matrix(y_test, y_pred, labels=classes)
        cm_df = pd.DataFrame(cm, index=classes, columns=classes)
        cm_path = RESULTS_DIR / f'classifier_confusion_{name}.csv'
        cm_df.to_csv(cm_path)
        print(f"  Confusion matrix (true x pred):")
        print(cm_df.to_string())

        # Save the fitted model
        model_path = RESULTS_DIR / f'classifier_{name}.joblib'
        joblib.dump(model, model_path)

        # Collect markdown section
        section = []
        section.append(f"### {name}\n")
        section.append(f"- 5-fold CV accuracy (train): {cv_scores.mean():.3f} ± {cv_scores.std():.3f}\n")
        section.append(f"- Held-out accuracy: **{acc:.3f}**  |  Macro-F1: **{f1_macro:.3f}**  |  "
                       f"Macro-P: {p_macro:.3f}  |  Macro-R: {r_macro:.3f}\n\n")
        section.append(f"**Confusion matrix (rows = true type, columns = predicted):**\n\n")
        # markdown table
        header = "| true \\ pred | " + " | ".join(classes) + " |\n"
        sep = "|---|" + "|".join(["---:"] * len(classes)) + "|\n"
        section.append(header)
        section.append(sep)
        for t in classes:
            row = f"| {t} | " + " | ".join(str(cm_df.loc[t, p]) for p in classes) + " |\n"
            section.append(row)
        section.append("\n")
        report_sections.append("".join(section))

    # Comparison CSV
    comp_df = pd.DataFrame(comparison_rows)
    comp_df.to_csv(OUT_COMPARISON, index=False)

    # Determine best by held-out accuracy
    best = max(comparison_rows, key=lambda r: (r['test_accuracy'], r['macro_f1']))

    print(f"\n{'='*70}")
    print(f"COMPARISON SUMMARY")
    print('='*70)
    print(comp_df.to_string(index=False))
    print(f"\nBest by held-out accuracy: {best['model']} "
          f"(acc={best['test_accuracy']:.3f}, macro-F1={best['macro_f1']:.3f})")

    # Markdown report
    with open(OUT_REPORT, 'w') as f:
        f.write(f"# Stage 2: Attack Type Classification (run-level)\n\n")
        f.write(f"Supervised multi-class classification of attack runs into their type. "
                f"This is the second stage of the two-stage pipeline: Stage 1 (Isolation "
                f"Forest) decides anomaly vs normal; Stage 2 (this) identifies the attack type "
                f"of a flagged run.\n\n")
        f.write(f"- Dataset: {X.shape[0]} attack runs, {X.shape[1]} run-level features "
                f"(sum + max + mean of 24 base per-batch features).\n")
        f.write(f"- Classes ({len(classes)}): {', '.join(classes)}.\n")
        f.write(f"- Split: 80/20 stratified by type, random_state={RANDOM_STATE}.\n\n")
        f.write(f"## Model comparison\n\n")
        f.write(f"| Model | CV acc (train) | Held-out acc | Macro-P | Macro-R | Macro-F1 |\n")
        f.write(f"|---|---:|---:|---:|---:|---:|\n")
        for r in comparison_rows:
            mark = ' **(best)**' if r['model'] == best['model'] else ''
            f.write(f"| {r['model']}{mark} | {r['cv_acc_mean']:.3f} ± {r['cv_acc_std']:.3f} | "
                    f"{r['test_accuracy']:.3f} | {r['macro_precision']:.3f} | "
                    f"{r['macro_recall']:.3f} | {r['macro_f1']:.3f} |\n")
        f.write(f"\n## Per-model detail\n\n")
        for s in report_sections:
            f.write(s)
        f.write(f"## Notes\n\n")
        f.write(f"- The confusion matrix here is the **legitimate per-attack-type table**: "
                f"rows are true types, columns are predicted types, off-diagonal cells are "
                f"genuine type confusions. This is distinct from the Stage 1 anomaly detector's "
                f"per-type sub-tables, which measured per-class anomaly recall (not classification).\n")
        f.write(f"- Next step: add the UNKNOWN rejection mechanism (predict_proba confidence "
                f"threshold) so novel attack types can be abstained on rather than forced into "
                f"one of the {len(classes)} known classes.\n")

    print(f"\nReport:     {OUT_REPORT}")
    print(f"Comparison: {OUT_COMPARISON}")


if __name__ == '__main__':
    main()
