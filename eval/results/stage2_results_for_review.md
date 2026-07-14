# Stage 2 — Attack Type Classification: Results for Review

**Pipeline**: Stage 1 (Isolation Forest, unsupervised) decides anomaly vs normal. Stage 2 (this document) runs only on flagged runs and identifies the attack type, or returns UNKNOWN when confidence is too low.

**Dataset**: 800 labelled attack runs, 8 types (100 each). Each run is represented by per-run aggregated features. **Locked configuration**: sum-only features (24 features — per-run syscall totals), Random Forest, confidence threshold tau = 0.4.

**Split**: 80/20 stratified by type (each type: 80 train / 20 test), random_state=42. All metrics below are on the held-out test set the model never trained on.


## 1. Which classifier — Random Forest vs SVM vs Logistic Regression

Before choosing a feature representation, I compared three standard classifiers on the full feature set, using the same 80/20 stratified split. Random Forest performed best and was carried forward.

| Classifier | 5-fold CV accuracy (train) | Held-out accuracy | Macro-F1 |
|---|---:|---:|---:|
| SVM (RBF kernel) | 0.880 ± 0.021 | 0.894 | 0.894 |
| Random Forest  ← **selected** | 0.948 ± 0.015 | 0.944 | 0.945 |
| Logistic Regression | 0.905 ± 0.026 | 0.881 | 0.880 |

The feature-representation comparison below (Section 2) then uses Random Forest throughout, and is what led to the locked per-run-totals (sum) configuration.


## 2. Feature representation comparison (held-out accuracy)

Three feature representations compared; the `sum` (per-run totals) representation was chosen because it is invariant to how Nitro groups syscalls into batches, so it stays stable across different capture sessions.

| Feature set | # features | Random Forest held-out accuracy | Macro-F1 |
|---|---:|---:|---:|
| sum  ← **locked** | 24 | 0.900 | 0.899 |
| sum_max | 48 | 0.925 | 0.926 |
| all (72) | 72 | 0.944 | 0.945 |

### Why per-run totals, despite lower held-out accuracy

The table above shows the full 72-feature set scores higher on the held-out
test set (0.944) than the 24-feature per-run totals (0.900). I still chose the
per-run totals, and the reason is that held-out accuracy on the original data
hides a generalisation problem that only appears on data captured in a separate
session.

To check generalisation I collected a small set of fresh attacks (5 runs each of
mass_delete, ssh_bruteforce, reverse_shell) in a separate capture session, and
ran the full pipeline on them. Stage 1 flagged all of them as anomalous
correctly. Stage 2 behaved very differently depending on the feature set:

| Feature set | Fresh mass_delete typed correctly | Fresh ssh_bruteforce typed correctly |
|---|---:|---:|
| all (72 features) | 1 / 5 | 5 / 5 |
| sum (24 per-run totals) | 4 / 5 | 5 / 5 |

With the 72-feature model, fresh mass_delete runs were mostly rejected as
UNKNOWN even though the model predicted the right type underneath, because its
confidence dropped. With the per-run totals, the fresh runs were classified
correctly and confidently.

The cause is how Nitro groups syscalls into batches. Batching depends on timing
and system load, so the same attack captured on a different day is split into a
different number of batches (the fresh mass_delete runs averaged 222 batches
versus 255 in the training data). Features that divide by the number of batches
(the per-batch averages) shift when that happens, even though the attack is
identical. Per-run totals do not divide by the batch count, so they stay stable.
The 72-feature set includes the per-batch averages and inherits their
instability; the 24 per-run totals do not.

So the 4.4-point difference on the original held-out set is a fair-weather
number. On data from a different capture session the totals are the more
reliable representation, which is why they are the locked configuration.


## 3. Locked model (sum features) — held-out performance

- Accuracy: **0.900**
- Macro precision / recall / F1: 0.902 / 0.900 / 0.899

### Confusion matrix (rows = true type, columns = predicted type)

| true \\ pred | credential | kill_chain | mass_delet | r04_mass_c | r05_ptrace | reverse_sh | sensitive_ | ssh_brutef |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| credential_dump | 18 | 0 | 1 | 0 | 0 | 0 | 1 | 0 |
| kill_chain | 0 | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| mass_delete | 1 | 0 | 19 | 0 | 0 | 0 | 0 | 0 |
| r04_mass_chmod | 0 | 1 | 0 | 19 | 0 | 0 | 0 | 0 |
| r05_ptrace | 0 | 0 | 0 | 0 | 18 | 2 | 0 | 0 |
| reverse_shell | 0 | 0 | 0 | 0 | 0 | 17 | 3 | 0 |
| sensitive_enum | 0 | 0 | 1 | 2 | 0 | 4 | 13 | 0 |
| ssh_bruteforce | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 20 |

The diagonal is correct classifications; off-diagonal cells are type confusions. The main confusion is reverse_shell vs sensitive_enum — the same behavioural overlap the rule analysis (R03) found earlier: a reverse-shell session browses sensitive files, so at the syscall level the two look alike.

### Per-class metrics
```
                 precision    recall  f1-score   support

credential_dump       0.95      0.90      0.92        20
     kill_chain       0.95      1.00      0.98        20
    mass_delete       0.90      0.95      0.93        20
 r04_mass_chmod       0.90      0.95      0.93        20
     r05_ptrace       1.00      0.90      0.95        20
  reverse_shell       0.74      0.85      0.79        20
 sensitive_enum       0.76      0.65      0.70        20
 ssh_bruteforce       1.00      1.00      1.00        20

       accuracy                           0.90       160
      macro avg       0.90      0.90      0.90       160
   weighted avg       0.90      0.90      0.90       160

```

## 4. UNKNOWN mechanism (confidence threshold tau = 0.4)

The Random Forest reports a confidence for each prediction. If the top-class confidence is below tau = 0.4, the run is labelled **UNKNOWN** instead of being forced into one of the 8 known types. This lets the pipeline reject attacks it was not trained on, rather than mislabelling them. The value tau = 0.4 was calibrated so that correct predictions on held-out data are retained while low-confidence predictions are held back for review.

## 5. Files

- `ml/build_classifier_dataset.py` — builds the per-run feature table + labels.
- `ml/train_classifier.py` — initial 3-way model comparison (72 features).
- `ml/retrain_classifier_robust.py` — retrains on feature subsets; produced the locked sum model.
- `eval/two_stage_pipeline.py` — chains Stage 1 → Stage 2 with the UNKNOWN threshold.
- `ml/results/classifier_random_forest_sum.joblib` + `classifier_meta_sum.json` — the locked model + its tau.
