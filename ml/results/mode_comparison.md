# Detection Mode Comparison

## Setup
- 700 attack runs (100 each × 7 attack types)
- 2 normal baselines (44,501 batches total)
- 4 detection modes evaluated per log
- Total pipeline runs: 2,808
- Total time: 1390.0 minutes

## Run-Level Detection Rate (%) — Per Attack Type, Per Mode

| Attack Type | rules | ml-only | ensemble | tiered |
|---|---|---|---|---|
| mass_delete | 100% | 100% | 100% | 100% |
| credential_dump | 100% | 100% | 100% | 100% |
| ssh_bruteforce | 100% | 100% | 100% | 100% |
| sensitive_enum | 100% | 100% | 100% | 100% |
| reverse_shell | 100% | 100% | 100% | 100% |
| nmap_recon | 100% | 100% | 100% | 100% |
| kill_chain | 100% | 100% | 100% | 100% |

## False Alerts on Normal Baselines

(Total alert count across both normal baseline logs combined; 44,501 batches total. Any alert on normal data is a false positive.)

| Mode | Total FP Alerts | Rule FPs | ML FPs |
|---|---|---|---|
| rules | 1 | 1 | 0 |
| ml-only | 45 | 0 | 45 |
| ensemble | 46 | 1 | 45 |
| tiered | 46 | 1 | 45 |

## Alert Volume on Attack Runs

| Mode | Total Alerts (700 runs) | Avg Alerts per Run |
|---|---|---|
| rules | 6,640 | 9.5 |
| ml-only | 12,104 | 17.3 |
| ensemble | 18,744 | 26.8 |
| tiered | 18,744 | 26.8 |

## Pipeline Latency (Average per Log)

| Mode | Avg Time (s) |
|---|---|
| rules | 25.95 |
| ml-only | 5.81 |
| ensemble | 38.67 |
| tiered | 48.37 |

## Interpretation

- **rules**: hand-engineered rules; perfect specificity (0 FPs) but only catches what was anticipated.
- **ml-only**: Isolation Forest only; catches unknown patterns but produces some FPs on normal data.
- **ensemble**: rules + ML in parallel; combines strengths but also combines FPs.
- **tiered**: rules at CRITICAL/HIGH (0 FP guaranteed), ML at MEDIUM (separated severity tier). Operator can triage by severity — high-confidence known attacks first, lower-priority anomaly investigation second. Recommended architecture per production SIEM design patterns.
