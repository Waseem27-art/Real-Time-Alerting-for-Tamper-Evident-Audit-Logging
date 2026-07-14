#!/usr/bin/env python3
"""
classifier_unknown_sweep.py

Adds the UNKNOWN rejection mechanism to Stage 2, and tunes its confidence
threshold tau.

Mechanism: the classifier's predict_proba gives a confidence per class. If the
top class's probability < tau, the run is labelled UNKNOWN instead of being
forced into one of the known types. This is what lets the pipeline abstain on
novel (out-of-distribution) attacks rather than mislabel them.

This script:
  1. Reproduces the 80/20 split and loads the trained Random Forest.
  2. Shows the max-confidence distribution for CORRECT vs INCORRECT predictions
     (if correct predictions are confident and errors are not, tau can convert
      errors into UNKNOWN -- a safer failure mode).
  3. Sweeps tau and reports, on the known-type test set:
       - retention: % of known-type runs still given a label (not rejected)
       - accuracy among retained
       - how many of the model's errors became UNKNOWN (good) vs correct
         predictions wrongly rejected (cost)
  4. Recommends a starting tau (high known-type retention, e.g. >= 0.95).

NOTE: tau is tuned here on the known-type test set only as a starting point.
The real evaluation of UNKNOWN is on the novel attack types (collected later):
those SHOULD mostly be rejected as UNKNOWN. This script sets the operating point.

Outputs (ml/results/):
  classifier_unknown_sweep.csv     (per-tau metrics)
  classifier_unknown_sweep.md      (report + recommendation)
"""

import sys
import json
from pathlib import Path

import numpy as np
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / 'ml' / 'results'

X_PATH = RESULTS_DIR / 'classifier_dataset_X.npy'
Y_PATH = RESULTS_DIR / 'classifier_dataset_y.npy'
MODEL_PATH = RESULTS_DIR / 'classifier_random_forest.joblib'

OUT_CSV = RESULTS_DIR / 'classifier_unknown_sweep.csv'
OUT_MD = RESULTS_DIR / 'classifier_unknown_sweep.md'

RANDOM_STATE = 42
TEST_SIZE = 0.20
TAU_CANDIDATES = [0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90]


def main():
    X = np.load(X_PATH)
    y = np.load(Y_PATH, allow_pickle=True)
    model = joblib.load(MODEL_PATH)
    classes = list(model.classes_)
    print(f"Loaded RF model. Classes ({len(classes)}): {', '.join(classes)}")

    # Reproduce the exact same split used in training
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, stratify=y, random_state=RANDOM_STATE,
    )
    print(f"Test set: {X_test.shape[0]} known-type runs\n")

    # Per-run prediction + confidence
    proba = model.predict_proba(X_test)          # (n_test, n_classes)
    top_idx = proba.argmax(axis=1)
    top_conf = proba.max(axis=1)
    y_pred = np.array([classes[i] for i in top_idx], dtype=object)
    correct = (y_pred == y_test)

    # ── Confidence distributions ─────────────────────────────────────────
    print("=== Max-confidence distribution ===")
    print(f"  Correct predictions   (n={correct.sum()}):  "
          f"mean={top_conf[correct].mean():.3f}  min={top_conf[correct].min():.3f}  "
          f"p10={np.percentile(top_conf[correct], 10):.3f}")
    if (~correct).sum() > 0:
        print(f"  Incorrect predictions (n={(~correct).sum()}):  "
              f"mean={top_conf[~correct].mean():.3f}  min={top_conf[~correct].min():.3f}  "
              f"max={top_conf[~correct].max():.3f}")
    print()

    # ── tau sweep ────────────────────────────────────────────────────────
    n_total = len(y_test)
    n_errors = int((~correct).sum())
    rows = []
    print("=== tau sweep (on known-type test set) ===\n")
    print(f"{'tau':>5}  {'retained':>8} {'reten%':>7}  {'acc@ret':>8}  "
          f"{'err→UNK':>8} {'correct→UNK':>11}")
    print('-' * 60)
    for tau in TAU_CANDIDATES:
        labelled = top_conf >= tau           # given a label
        rejected = ~labelled                 # sent to UNKNOWN
        n_ret = int(labelled.sum())
        reten = n_ret / n_total
        # accuracy among retained
        if n_ret > 0:
            acc_ret = float((correct & labelled).sum() / n_ret)
        else:
            acc_ret = 0.0
        err_to_unk = int((~correct & rejected).sum())      # errors correctly rejected
        correct_to_unk = int((correct & rejected).sum())   # correct preds wrongly rejected
        rows.append({
            'tau': tau,
            'retained': n_ret,
            'retention': round(reten, 4),
            'acc_among_retained': round(acc_ret, 4),
            'errors_to_unknown': err_to_unk,
            'correct_to_unknown': correct_to_unk,
        })
        print(f"{tau:>5.2f}  {n_ret:>8} {reten*100:>6.1f}%  {acc_ret:>8.3f}  "
              f"{err_to_unk:>4}/{n_errors:<3} {correct_to_unk:>11}")

    sweep_df = pd.DataFrame(rows)
    sweep_df.to_csv(OUT_CSV, index=False)

    # Recommend: highest tau that retains >= 95% of known-type runs
    ok = [r for r in rows if r['retention'] >= 0.95]
    rec = max(ok, key=lambda r: r['tau']) if ok else min(rows, key=lambda r: r['tau'])

    print(f"\n=== Recommendation ===")
    print(f"  Starting tau = {rec['tau']:.2f}  "
          f"(retains {rec['retention']*100:.1f}% of known types, "
          f"accuracy among retained {rec['acc_among_retained']:.3f})")
    print(f"  At this tau, {rec['errors_to_unknown']}/{n_errors} of the model's errors "
          f"become UNKNOWN, and {rec['correct_to_unknown']} correct predictions are lost to UNKNOWN.")
    print(f"\n  Apply this tau to the novel-attack set later: a high UNKNOWN rate there "
          f"is the success criterion for out-of-distribution rejection.")

    # ── Markdown ─────────────────────────────────────────────────────────
    with open(OUT_MD, 'w') as f:
        f.write(f"# Stage 2: UNKNOWN Rejection Threshold (tau) Tuning\n\n")
        f.write(f"The classifier abstains (labels a run **UNKNOWN**) when its top-class "
                f"confidence falls below tau. This lets the two-stage pipeline reject novel "
                f"attack types instead of forcing them into one of the {len(classes)} known "
                f"classes.\n\n")
        f.write(f"Model: Random Forest (best of the three Stage-2 classifiers). "
                f"Confidence = fraction of trees voting for the top class.\n\n")
        f.write(f"## Confidence distribution (known-type test set)\n\n")
        f.write(f"| Prediction group | n | mean conf | min conf |\n|---|---:|---:|---:|\n")
        f.write(f"| Correct | {int(correct.sum())} | {top_conf[correct].mean():.3f} | "
                f"{top_conf[correct].min():.3f} |\n")
        if (~correct).sum() > 0:
            f.write(f"| Incorrect | {int((~correct).sum())} | {top_conf[~correct].mean():.3f} | "
                    f"{top_conf[~correct].min():.3f} |\n")
        f.write(f"\n")
        f.write(f"## tau sweep\n\n")
        f.write(f"| tau | retained | retention | acc among retained | errors→UNKNOWN | correct→UNKNOWN |\n")
        f.write(f"|---:|---:|---:|---:|---:|---:|\n")
        for r in rows:
            mark = ' **(recommended)**' if r['tau'] == rec['tau'] else ''
            f.write(f"| {r['tau']:.2f}{mark} | {r['retained']} | {r['retention']:.3f} | "
                    f"{r['acc_among_retained']:.3f} | {r['errors_to_unknown']}/{n_errors} | "
                    f"{r['correct_to_unknown']} |\n")
        f.write(f"\n## Recommendation\n\n")
        f.write(f"- **Starting tau = {rec['tau']:.2f}** — retains {rec['retention']*100:.1f}% of "
                f"known-type runs with {rec['acc_among_retained']:.3f} accuracy among those retained.\n")
        f.write(f"- Trade-off at this tau: {rec['errors_to_unknown']}/{n_errors} model errors "
                f"become UNKNOWN (safer failure), at the cost of {rec['correct_to_unknown']} "
                f"correct predictions lost to UNKNOWN.\n")
        f.write(f"- **tau is provisional**: it is set here on known types. Its real test is the "
                f"novel-attack set (collected later), where a high UNKNOWN rate is the success "
                f"criterion for out-of-distribution rejection.\n")

    print(f"\nReport: {OUT_MD}")
    print(f"Sweep:  {OUT_CSV}")


if __name__ == '__main__':
    main()
