# Permutation Feature Importance — Isolation Forest

## Methodology

Permutation importance measures each feature's contribution to the model's attack detection. For each feature in turn, its values across all samples are randomly shuffled and the F1 score on the attack class is recomputed. A larger drop in F1 indicates a more important feature.

Configuration:
- Model: `isolation_forest_strict.joblib` (contamination=0.001)
- Dataset: 1,320,317 labelled batches (44,501 normal, 1,275,816 attack)
- Repeats per feature: 10
- Random seed: 42

Baseline F1 (attack class, full dataset): **0.0188**

## Results (ranked by importance)

| Rank | Feature | Importance (mean drop in F1) | Std |
|---|---|---|---|
| 1 | `count_socket` | 0.01288 | 0.00003 |
| 2 | `unique_paths` | 0.01216 | 0.00003 |
| 3 | `unique_syscall_types` | 0.01081 | 0.00004 |
| 4 | `count_mmap` | 0.01042 | 0.00003 |
| 5 | `count_connect` | 0.00372 | 0.00001 |
| 6 | `count_execve` | 0.00321 | 0.00001 |
| 7 | `count_clone` | 0.00240 | 0.00001 |
| 8 | `unique_pids` | 0.00189 | 0.00002 |
| 9 | `count_openat` | 0.00166 | 0.00001 |
| 10 | `count_kill` | 0.00137 | 0.00001 |
| 11 | `total_syscalls` | 0.00119 | 0.00001 |
| 12 | `unique_fds` | 0.00106 | 0.00001 |
| 13 | `size` | 0.00101 | 0.00002 |
| 14 | `count_write` | 0.00085 | 0.00002 |
| 15 | `count_unlink` | 0.00083 | 0.00002 |
| 16 | `sensitive_path_access` | 0.00054 | 0.00000 |
| 17 | `count_setgid` | 0.00054 | 0.00000 |
| 18 | `count_chmod` | 0.00050 | 0.00001 |
| 19 | `count_mprotect` | 0.00018 | 0.00001 |
| 20 | `log_path_access` | 0.00007 | 0.00000 |
| 21 | `count_read` | 0.00003 | 0.00002 |
| 22 | `count_ptrace` | 0.00000 | 0.00000 |
| 23 | `count_setuid` | 0.00000 | 0.00000 |
| 24 | `count_rename` | 0.00000 | 0.00000 |

## Interpretation

Features with a high mean importance and small standard deviation are robust drivers of the model's anomaly decisions. Features with importance close to zero are either redundant with other features (the model gets the same information elsewhere) or are not used by the model at all.
