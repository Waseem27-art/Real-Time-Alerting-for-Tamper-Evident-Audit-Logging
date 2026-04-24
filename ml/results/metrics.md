# Isolation Forest — Evaluation Report

## Training
- **Algorithm**: Isolation Forest (unsupervised)
- **Training data**: 35,600 normal-baseline batches (label=0)
- **Test data**: All batches (normal + attack)
- **Contamination parameter**: 0.01
- **Total evaluation time**: 13.2s

## Overall Metrics

| Metric | Value |
|---|---|
| Precision | 0.9935 |
| Recall    | 0.0538 |
| F1-score  | 0.1021 |
| ROC-AUC   | 0.3220 |

## Confusion Matrix

|               | Predicted Normal | Predicted Attack |
|---------------|------------------|------------------|
| **Actual Normal** | 44,049 (TN) | 452 (FP) |
| **Actual Attack** | 1,207,183 (FN) | 68,633 (TP) |

- **True Negatives**  : 44,049
- **False Positives** : 452
- **False Negatives** : 1,207,183
- **True Positives**  : 68,633

## False Positive Rate on Normal Baseline

| Metric | Value |
|---|---|
| Total normal batches | 44,501 |
| Correctly classified normal | 44,049 |
| False positives | 452 |
| FP rate | 1.02% |

## Detection Rate Per Attack Type

| Attack Type | Total Batches | Detected | Missed | Detection Rate |
|---|---|---|---|---|
| mass_delete | 108,904 | 8,442 | 100,462 | 7.75% |
| credential_dump | 270,017 | 13,626 | 256,391 | 5.05% |
| ssh_bruteforce | 280,634 | 12,775 | 267,859 | 4.55% |
| sensitive_enum | 101,188 | 6,259 | 94,929 | 6.19% |
| reverse_shell | 119,740 | 6,893 | 112,847 | 5.76% |
| nmap_recon | 105,995 | 4,307 | 101,688 | 4.06% |
| kill_chain | 289,338 | 16,331 | 273,007 | 5.64% |


## Interpretation

**Recall (True Positive Rate)**: Of all attack batches, what fraction did we detect?
**Precision**: Of all batches flagged as attack, what fraction actually were?
**FP rate on normal**: How many false alarms would fire during normal operation?

Note: Each attack "run" contains ~1000 batches. Only a small fraction of batches
in an attack log contain the actual malicious syscalls — the rest are background
activity. So even a 10% batch-level detection rate can mean 100% of attacks are
caught at the run level. See `compare_rule_vs_ml.py` for run-level analysis.

## Comparison to Rule-Based Detection

The rule-based detector (v3) achieves 0 FP on the 27,549-batch desktop baseline.
Isolation Forest evaluation above reports FP rate on a combined 44,501 normal
batches (both standard Nitro and Nitro-R baselines).

See `compare_rule_vs_ml.py` for a direct side-by-side comparison.
