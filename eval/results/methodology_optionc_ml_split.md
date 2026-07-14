# Stage 1 with 80/20 Train/Test Split (L = 12s)

Addresses the train/validation separation question from the June 24 meeting. The Isolation Forest is trained **only** on 80% of the normal runs; evaluation is on the held-out 20% normal + all 800 attack runs, so the evaluation set is disjoint from training.

- Training: 374 normal runs (87000 batches), contamination = 0.001.
- Evaluation: 94 held-out normal + 800 attack = 894 runs.
- The 800 attacks are always in evaluation (IF is unsupervised — never trains on attacks). Split is on normal runs only, stratified by source log.
- Note: FP/TN estimated over 94 held-out normals (vs 468 in the no-split run), so specificity is a smaller-sample estimate.

## Threshold sweep (held-out eval set)

| threshold_n | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | MCC | Accuracy |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 795 | 5 | 2 | 92 | 0.997 | 0.994 | 0.979 | 0.996 | 0.959 | 0.992 |
| 2 | 795 | 5 | 1 | 93 | 0.999 | 0.994 | 0.989 | 0.996 | 0.965 | 0.993 |
| 3 **(best MCC)** | 795 | 5 | 0 | 94 | 1.000 | 0.994 | 1.000 | 0.997 | 0.971 | 0.994 |
| 5 | 794 | 6 | 0 | 94 | 1.000 | 0.993 | 1.000 | 0.996 | 0.966 | 0.993 |
| 7 | 791 | 9 | 0 | 94 | 1.000 | 0.989 | 1.000 | 0.994 | 0.950 | 0.990 |
| 10 | 772 | 28 | 0 | 94 | 1.000 | 0.965 | 1.000 | 0.982 | 0.862 | 0.969 |
| 15 | 437 | 363 | 0 | 94 | 1.000 | 0.546 | 1.000 | 0.707 | 0.335 | 0.594 |
| 20 | 30 | 770 | 0 | 94 | 1.000 | 0.037 | 1.000 | 0.072 | 0.064 | 0.139 |
| 30 | 1 | 799 | 0 | 94 | 1.000 | 0.001 | 1.000 | 0.002 | 0.011 | 0.106 |

## Result

- **Best by MCC**: threshold_n = 3, MCC = 0.971, Recall = 0.994, Specificity = 1.000, FP = 0/94.
- Compare to the no-split run (train = eval = 468 normals): if MCC and the chosen threshold are stable, the earlier result was not inflated by train/test overlap.
