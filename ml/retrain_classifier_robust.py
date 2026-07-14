#!/usr/bin/env python3
"""
retrain_classifier_robust.py

The fresh-capture diagnostic showed drift is in the MEAN (per-batch) features,
not sum: fresh captures pack the same total activity into fewer, denser batches,
so per-batch means shift while per-run sums stay stable.

Robust representation = batching-invariant = SUM (total count of each syscall
over the run), optionally + MAX. This re-evaluates the classifier on several
feature subsets using the SAME 80/20 split as the 72-feature baseline (0.944),
so held-out accuracy is directly comparable. Saves each RF model with the column
mask it needs so the two-stage pipeline can apply the same subset at inference.

Outputs (ml/results/):
  classifier_random_forest_<subset>.joblib
  classifier_meta_<subset>.json           (column indices + feature names + tau)
  classifier_subset_comparison.csv
"""

import sys, json
from pathlib import Path
import numpy as np, pandas as pd, joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import accuracy_score, f1_score, confusion_matrix

REPO = Path(__file__).resolve().parent.parent
RES = REPO / 'ml' / 'results'
X_PATH = RES / 'classifier_dataset_X.npy'
Y_PATH = RES / 'classifier_dataset_y.npy'
NAMES = RES / 'classifier_feature_names.json'

RANDOM_STATE = 42
TEST_SIZE = 0.20

# Feature vector is 24 base x 3 stats, interleaved: [f0_sum, f0_max, f0_mean, f1_sum, ...]
# sum cols = 0,3,6,...  max = 1,4,7,...  mean = 2,5,8,...
def stat_cols(stat):
    return list(range({'sum': 0, 'max': 1, 'mean': 2}[stat], 72, 3))

SUBSETS = {
    'sum':      stat_cols('sum'),                                  # 24 feat, batching-invariant
    'sum_max':  sorted(stat_cols('sum') + stat_cols('max')),       # 48 feat
    'all':      list(range(72)),                                   # 72 feat (current baseline)
    'max_mean': sorted(stat_cols('max') + stat_cols('mean')),      # 48 feat (the contaminated idea, for contrast)
}


def main():
    X = np.load(X_PATH)
    y = np.load(Y_PATH, allow_pickle=True)
    names = json.load(open(NAMES))
    classes = sorted(np.unique(y).tolist())
    print(f"Dataset: {X.shape}, classes: {len(classes)}\n")

    # One split by index, reused across subsets so each sees identical runs.
    idx = np.arange(len(y))
    itr, ite = train_test_split(idx, test_size=TEST_SIZE, stratify=y, random_state=RANDOM_STATE)
    ytr, yte = y[itr], y[ite]

    rows = []
    for sub_name, cols in SUBSETS.items():
        Xtr, Xte = X[itr][:, cols], X[ite][:, cols]
        models = {
            'random_forest': RandomForestClassifier(n_estimators=200, random_state=RANDOM_STATE, n_jobs=-1),
            'svm_rbf': make_pipeline(StandardScaler(), SVC(kernel='rbf', probability=True, random_state=RANDOM_STATE)),
            'logistic': make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, random_state=RANDOM_STATE)),
        }
        scored = {}
        for mname, model in models.items():
            model.fit(Xtr, ytr)
            yp = model.predict(Xte)
            scored[mname] = (accuracy_score(yte, yp), f1_score(yte, yp, average='macro'), model)

        rf_acc, rf_f1, rf_model = scored['random_forest']
        joblib.dump(rf_model, RES / f'classifier_random_forest_{sub_name}.joblib')
        json.dump({
            'subset': sub_name, 'columns': cols,
            'feature_names': [names[c] for c in cols], 'n_features': len(cols),
            'classes': classes, 'held_out_accuracy': round(rf_acc, 4), 'tau': 0.5,
        }, open(RES / f'classifier_meta_{sub_name}.json', 'w'), indent=2)

        print(f"=== subset: {sub_name}  ({len(cols)} features) ===")
        for mname, (acc, f1, _) in scored.items():
            print(f"  {mname:<14} acc={acc:.3f}  macro-F1={f1:.3f}")
        yp = rf_model.predict(Xte)
        cm = confusion_matrix(yte, yp, labels=classes)
        cmdf = pd.DataFrame(cm, index=[c[:12] for c in classes], columns=[c[:6] for c in classes])
        print("  RF confusion (rows=true):")
        print("    " + cmdf.to_string().replace("\n", "\n    "))
        print()

        rows.append({'subset': sub_name, 'n_features': len(cols),
                     'rf_acc': round(rf_acc, 4), 'rf_macro_f1': round(rf_f1, 4),
                     'svm_acc': round(scored['svm_rbf'][0], 4),
                     'logistic_acc': round(scored['logistic'][0], 4)})

    comp = pd.DataFrame(rows)
    comp.to_csv(RES / 'classifier_subset_comparison.csv', index=False)
    print("=== SUBSET COMPARISON (held-out, same split as the 0.944 baseline) ===")
    print(comp.to_string(index=False))
    print(f"\nModels + masks saved in {RES}/")
    print("\nNext — test each subset on FRESH captures to see which fixes the drift:")
    for s in SUBSETS:
        print(f"  python3 eval/two_stage_pipeline.py --dir eval/fresh_verify/mass_delete/ --true-type mass_delete --subset {s}")


if __name__ == '__main__':
    main()
