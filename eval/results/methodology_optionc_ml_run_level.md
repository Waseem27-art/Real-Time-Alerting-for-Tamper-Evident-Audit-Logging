# Methodology Option C: Run-Level ML-Based Detection (L = 12s)

Each compressed run is classified `attack` if the count of batches flagged anomalous by the IF model meets a chosen threshold.  
At L = 12s, this is mathematically equivalent to running `MLDetector(window_ns=60s, threshold_n=N)` because the 60s sliding window never evicts within a 12s run.  
Model: `isolation_forest_optionc.joblib` — Isolation Forest trained on 468 clean normal runs at L = 12s, contamination = 0.001 (strict).  
Manifest: `optionc_manifest.csv` (1268 runs, 800 attack, 468 normal)

## Threshold sweep (OVERALL)

| threshold_n | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | MCC | Accuracy |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 795 | 5 | 18 | 450 | 0.978 | 0.994 | 0.962 | 0.986 | 0.961 | 0.982 |
| 2 | 795 | 5 | 9 | 459 | 0.989 | 0.994 | 0.981 | 0.991 | 0.976 | 0.989 |
| 3 | 795 | 5 | 7 | 461 | 0.991 | 0.994 | 0.985 | 0.993 | 0.980 | 0.991 |
| 5 | 794 | 6 | 4 | 464 | 0.995 | 0.993 | 0.991 | 0.994 | 0.983 | 0.992 |
| 7 **(best MCC)** | 793 | 7 | 3 | 465 | 0.996 | 0.991 | 0.994 | 0.994 | 0.983 | 0.992 |
| 10 | 777 | 23 | 3 | 465 | 0.996 | 0.971 | 0.994 | 0.984 | 0.957 | 0.979 |
| 15 | 502 | 298 | 2 | 466 | 0.996 | 0.627 | 0.996 | 0.770 | 0.615 | 0.763 |
| 20 | 58 | 742 | 2 | 466 | 0.967 | 0.072 | 0.996 | 0.135 | 0.155 | 0.413 |
| 30 | 1 | 799 | 1 | 467 | 0.500 | 0.001 | 0.998 | 0.002 | -0.011 | 0.369 |

## Recommendation

- **Best by MCC**: `threshold_n = 7` (MCC = 0.983, Recall = 0.991, Specificity = 0.994, FP = 3/468)
- **Strictest with FP = 0**: not achievable at any swept threshold.

**Daemon deployment**: instantiate `MLDetector(model_path=isolation_forest_optionc.joblib, threshold_n=7)`. The 60s `window_ns` default applies unchanged — at production rates the sliding window evicts old anomalies, so the threshold becomes 'N anomalies in any 60s window of live traffic.'

## Per-attack-type detail (at threshold_n = 7)

| Type | n | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | MCC | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| credential_dump | 100 | 99 | 1 | 3 | 465 | 0.971 | 0.990 | 0.994 | 0.980 | 0.976 | 0.993 |
| kill_chain | 100 | 100 | 0 | 3 | 465 | 0.971 | 1.000 | 0.994 | 0.985 | 0.982 | 0.995 |
| mass_delete | 100 | 99 | 1 | 3 | 465 | 0.971 | 0.990 | 0.994 | 0.980 | 0.976 | 0.993 |
| r04_mass_chmod | 100 | 100 | 0 | 3 | 465 | 0.971 | 1.000 | 0.994 | 0.985 | 0.982 | 0.995 |
| r05_ptrace | 100 | 97 | 3 | 3 | 465 | 0.970 | 0.970 | 0.994 | 0.970 | 0.964 | 0.989 |
| reverse_shell | 100 | 98 | 2 | 3 | 465 | 0.970 | 0.980 | 0.994 | 0.975 | 0.970 | 0.991 |
| sensitive_enum | 100 | 100 | 0 | 3 | 465 | 0.971 | 1.000 | 0.994 | 0.985 | 0.982 | 0.995 |
| ssh_bruteforce | 100 | 100 | 0 | 3 | 465 | 0.971 | 1.000 | 0.994 | 0.985 | 0.982 | 0.995 |

## Anomalous-batch distributions

| Type | n | mean | std | min | p50 | p95 | max |
|---|---:|---:|---:|---:|---:|---:|---:|
| normal | 468 | 0.2 | 2.4 | 0 | 0 | 0 | 46 |
| credential_dump | 100 | 14.1 | 2.6 | 4 | 14 | 18 | 21 |
| kill_chain | 100 | 18.6 | 4.8 | 13 | 18 | 22 | 60 |
| mass_delete | 100 | 14.8 | 2.8 | 6 | 15 | 19 | 20 |
| r04_mass_chmod | 100 | 15.9 | 2.3 | 8 | 16 | 19 | 21 |
| r05_ptrace | 100 | 15.0 | 3.7 | 0 | 16 | 20 | 22 |
| reverse_shell | 100 | 15.9 | 3.3 | 0 | 16 | 20 | 21 |
| sensitive_enum | 100 | 15.4 | 2.3 | 10 | 15 | 19 | 22 |
| ssh_bruteforce | 100 | 13.5 | 2.2 | 7 | 14 | 17 | 18 |
