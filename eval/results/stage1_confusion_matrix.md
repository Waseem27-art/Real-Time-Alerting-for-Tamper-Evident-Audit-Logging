# Stage 1 — Attack Detection Confusion Matrix (Isolation Forest)

Stage 1 decides **attack vs normal** (binary), so the confusion matrix is 2x2. This is the detection counterpart to the Stage 2 type-classification confusion matrix, presented in the same style.

- Model: Isolation Forest (`isolation_forest_optionc.joblib`), unsupervised, trained on normal data only.

- Operating point: a run is flagged **attack** if it has >= 7 anomalous batches.

- Evaluated on 800 attack runs and 468 normal runs (1268 total).


## Confusion matrix

| | Predicted: attack | Predicted: normal |
|---|---:|---:|
| **Actual: attack** | 793 (TP) | 7 (FN) |
| **Actual: normal** | 3 (FP) | 465 (TN) |

## Metrics

| Metric | Value |
|---|---:|
| Precision | 0.996 |
| Recall (detection rate) | 0.991 |
| Specificity | 0.994 |
| F1 | 0.994 |
| MCC | 0.983 |
| Accuracy | 0.992 |

At threshold_n = 7: 793 of 800 attacks detected (7 missed), 3 of 468 normals false-flagged.
