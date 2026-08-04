> **⚠️ SUPERSEDED — Generation 1, pre-Option-C. Historical record only.**
> This report predates the Option C recollection. It uses a **different dataset**
> (700 attack runs over **7 attack types** + 700 duration-matched normal slices,
> before r04_mass_chmod / r05_ptrace existed) and the **strict** Stage-1 model
> (`isolation_forest_strict.joblib`).
> **Its MCC figures (0.880 at N≥1, 0.809 at N≥10) are NOT comparable to, and do
> not supersede, the final Generation-2 result of MCC 0.983** (Option C: 800
> attack runs over 8 types + 468 normal runs at L=12s,
> `isolation_forest_optionc.joblib`, threshold_n = 7 — see
> `stage1_confusion_matrix.md`). Retained as the experimental record of the
> pre-Option-C evaluation; do not cite these figures as the system's results.

# Methodology 2: Window-Level Detection — Tiered Pipeline

A run is flagged 'attack' if any 60s sliding window contains >= N anomalous batches.
Pipeline: RuleBasedDetector (R01–R05) + MLDetector.

## Setup
- Attack runs: 700 (7 types × 100 runs)
- Normal slices: 700 (per-run duration matched)
- Window: 60s sliding, anchored on each anomalous-batch kernel_ts
- Thresholds evaluated: [1, 10]
  - N >= 1 reproduces M1 run-level (sanity check)
  - N >= 10 is Dr. Le's specified threshold
- ML model: isolation_forest_strict.joblib (contamination=0.001)
- Runtime: 4155s attack + 6617s normal = 10771s total

## Threshold N >= 1

### Per-Attack-Type Confusion Matrix and Metrics

| Attack type | TP | FN | FP | TN | Precision | Recall | F1 | MCC | Accuracy |
|---|---|---|---|---|---|---|---|---|---|
| credential_dump | 100 | 0 | 15 | 85 | 0.870 | 1.000 | 0.930 | 0.860 | 0.925 |
| kill_chain | 100 | 0 | 20 | 80 | 0.833 | 1.000 | 0.909 | 0.816 | 0.900 |
| mass_delete | 100 | 0 | 10 | 90 | 0.909 | 1.000 | 0.952 | 0.905 | 0.950 |
| nmap_recon | 100 | 0 | 12 | 88 | 0.893 | 1.000 | 0.943 | 0.886 | 0.940 |
| reverse_shell | 100 | 0 | 9 | 91 | 0.917 | 1.000 | 0.957 | 0.914 | 0.955 |
| sensitive_enum | 100 | 0 | 9 | 91 | 0.917 | 1.000 | 0.957 | 0.914 | 0.955 |
| ssh_bruteforce | 100 | 0 | 14 | 86 | 0.877 | 1.000 | 0.935 | 0.869 | 0.930 |
| **OVERALL** | **700** | **0** | **89** | **611** | **0.887** | **1.000** | **0.940** | **0.880** | **0.936** |

### Per-Detector Contribution (Attack Runs)

| Attack type | Rule only | ML only | Both | Neither alone |
|---|---|---|---|---|
| credential_dump | 0 | 0 | 100 | 0 |
| kill_chain | 0 | 0 | 100 | 0 |
| mass_delete | 0 | 0 | 100 | 0 |
| nmap_recon | 0 | 0 | 100 | 0 |
| reverse_shell | 0 | 0 | 100 | 0 |
| sensitive_enum | 0 | 0 | 100 | 0 |
| ssh_bruteforce | 0 | 0 | 100 | 0 |

### Per-Detector False Positives (Normal Slices)

| Attack type (matched) | Rule FP | ML FP | Combined FP |
|---|---|---|---|
| credential_dump | 0 | 15 | 15 |
| kill_chain | 0 | 20 | 20 |
| mass_delete | 0 | 10 | 10 |
| nmap_recon | 0 | 12 | 12 |
| reverse_shell | 0 | 9 | 9 |
| sensitive_enum | 0 | 9 | 9 |
| ssh_bruteforce | 0 | 14 | 14 |

## Threshold N >= 10

### Per-Attack-Type Confusion Matrix and Metrics

| Attack type | TP | FN | FP | TN | Precision | Recall | F1 | MCC | Accuracy |
|---|---|---|---|---|---|---|---|---|---|
| credential_dump | 100 | 0 | 6 | 94 | 0.943 | 1.000 | 0.971 | 0.942 | 0.970 |
| kill_chain | 100 | 0 | 6 | 94 | 0.943 | 1.000 | 0.971 | 0.942 | 0.970 |
| mass_delete | 98 | 2 | 2 | 98 | 0.980 | 0.980 | 0.980 | 0.960 | 0.980 |
| nmap_recon | 2 | 98 | 3 | 97 | 0.400 | 0.020 | 0.038 | -0.032 | 0.495 |
| reverse_shell | 92 | 8 | 2 | 98 | 0.979 | 0.920 | 0.948 | 0.902 | 0.950 |
| sensitive_enum | 97 | 3 | 2 | 98 | 0.980 | 0.970 | 0.975 | 0.950 | 0.975 |
| ssh_bruteforce | 100 | 0 | 6 | 94 | 0.943 | 1.000 | 0.971 | 0.942 | 0.970 |
| **OVERALL** | **589** | **111** | **27** | **673** | **0.956** | **0.841** | **0.895** | **0.809** | **0.901** |

### Per-Detector Contribution (Attack Runs)

| Attack type | Rule only | ML only | Both | Neither alone |
|---|---|---|---|---|
| credential_dump | 0 | 98 | 2 | 0 |
| kill_chain | 0 | 2 | 98 | 0 |
| mass_delete | 0 | 98 | 0 | 2 |
| nmap_recon | 0 | 2 | 0 | 98 |
| reverse_shell | 0 | 92 | 0 | 8 |
| sensitive_enum | 0 | 96 | 0 | 4 |
| ssh_bruteforce | 0 | 96 | 3 | 1 |

### Per-Detector False Positives (Normal Slices)

| Attack type (matched) | Rule FP | ML FP | Combined FP |
|---|---|---|---|
| credential_dump | 0 | 6 | 6 |
| kill_chain | 0 | 6 | 6 |
| mass_delete | 0 | 2 | 2 |
| nmap_recon | 0 | 3 | 3 |
| reverse_shell | 0 | 2 | 2 |
| sensitive_enum | 0 | 2 | 2 |
| ssh_bruteforce | 0 | 6 | 6 |

## Notes
- Primary metric: MCC (Yao & Shepperd 2021, arXiv:2103.10201) — robust to class balance.
- F1 reported for comparability with prior literature.
- Window: 60s sliding over kernel_ts; fires if >= N anomalous batches.
- A batch counts at most once per detector per window (multi-alert batches deduped).
- 'Combined': a batch counts once if either detector fired on it (set union).
- Run-level decision = `combined_window_fired_n{N}`.
- 'Both' (contribution table) = rule_window_fired AND ml_window_fired (each crossed threshold independently).
- N>=1 should reproduce M1 confusion matrix exactly — any deviation indicates a bug.
- N>=10 is Dr. Le's spec; threshold gap reveals which attacks have sparse vs dense anomaly bursts.
- R03 confound (see `rules/results/r03_methodology_finding.md`) — SSH host-key cluster fires 3 rule alerts within milliseconds. With N>=1 it always fires; with N>=10 it depends on whether the broader run contains enough other anomalous batches to clear threshold.
