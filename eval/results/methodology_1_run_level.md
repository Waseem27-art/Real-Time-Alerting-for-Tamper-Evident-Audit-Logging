> **⚠️ SUPERSEDED — Generation 1, pre-Option-C. Historical record only.**
> This report predates the Option C recollection. It uses a **different dataset**
> (700 attack runs over **7 attack types** + 700 duration-matched normal slices,
> before r04_mass_chmod / r05_ptrace existed), the **strict** Stage-1 model
> (`isolation_forest_strict.joblib`), and the daemon's alert-correlation setting
> (60s window, N=10) rather than the run-level detection threshold.
> **Its MCC 0.962 is NOT comparable to, and does not supersede, the final
> Generation-2 result of MCC 0.983** (Option C: 800 attack runs over 8 types +
> 468 normal runs at L=12s, `isolation_forest_optionc.joblib`, threshold_n = 7 —
> see `stage1_confusion_matrix.md`). Retained as the experimental record of the
> pre-Option-C evaluation; do not cite these figures as the system's results.

# Methodology 1: Run-Level Detection — Tiered Pipeline

A run is flagged 'attack' if any alert fires anywhere within it.
Pipeline: RuleBasedDetector (R01-R05) + MLDetector (60s window, N=10).

## Setup

- Attack runs: 700 (7 types × 100 runs)
- Normal slices: 700 (per-run duration matched)
- ML model: isolation_forest_strict.joblib (contamination=0.001)
- Runtime: 13974s attack + 17587s normal = 31561s total

## Per-Attack-Type Confusion Matrix and Metrics

| Attack type | TP | FN | FP | TN | Precision | Recall | F1 | MCC | Accuracy |
|---|---|---|---|---|---|---|---|---|---|
| credential_dump | 100 | 0 | 6 | 94 | 0.943 | 1.000 | 0.971 | 0.942 | 0.970 |
| kill_chain | 100 | 0 | 6 | 94 | 0.943 | 1.000 | 0.971 | 0.942 | 0.970 |
| mass_delete | 100 | 0 | 2 | 98 | 0.980 | 1.000 | 0.990 | 0.980 | 0.990 |
| nmap_recon | 100 | 0 | 3 | 97 | 0.971 | 1.000 | 0.985 | 0.970 | 0.985 |
| reverse_shell | 100 | 0 | 2 | 98 | 0.980 | 1.000 | 0.990 | 0.980 | 0.990 |
| sensitive_enum | 100 | 0 | 2 | 98 | 0.980 | 1.000 | 0.990 | 0.980 | 0.990 |
| ssh_bruteforce | 100 | 0 | 6 | 94 | 0.943 | 1.000 | 0.971 | 0.942 | 0.970 |
| **OVERALL** | **700** | **0** | **27** | **673** | **0.963** | **1.000** | **0.981** | **0.962** | **0.981** |

## Per-Detector Contribution (Attack Runs)

| Attack type | Rule only | ML only | Both | Neither |
|---|---|---|---|---|
| credential_dump | 0 | 0 | 100 | 0 |
| kill_chain | 0 | 0 | 100 | 0 |
| mass_delete | 2 | 0 | 98 | 0 |
| nmap_recon | 98 | 0 | 2 | 0 |
| reverse_shell | 8 | 0 | 92 | 0 |
| sensitive_enum | 4 | 0 | 96 | 0 |
| ssh_bruteforce | 1 | 0 | 99 | 0 |

## Per-Detector False Positives (Normal Slices)

| Attack type (matched) | Rule FP | ML FP | Either FP |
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
- MCC = 0 indicates a degenerate confusion matrix term (e.g., zero predicted positives or all-correct or all-wrong); not a meaningful score.
- R03 confound: R03 fires on SSH session establishment, not attack-specific enumeration. See `rules/results/r03_methodology_finding.md`. This inflates rule-side TPs across all attack types via path-based detection of standard SSH session-setup file reads.
