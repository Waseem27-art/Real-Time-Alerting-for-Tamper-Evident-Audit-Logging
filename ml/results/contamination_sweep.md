# Contamination Parameter Sweep — Isolation Forest

## Test Setup
- Training samples: 35,600 normal batches
- Total evaluation samples: 1,320,317 batches
- Attack runs: 700 (100 each across 7 types)
- Normal batches: 44,501

## Run-Level Detection Rate (%) by Contamination

| Attack Type | c=0.01 | c=0.001 | c=0.0001 |
|---|---|---|---|
| mass_delete | 100% | 100% | 99% |
| credential_dump | 100% | 100% | 100% |
| ssh_bruteforce | 100% | 100% | 100% |
| sensitive_enum | 100% | 100% | 99% |
| reverse_shell | 100% | 100% | 99% |
| nmap_recon | 100% | 100% | 50% |
| kill_chain | 100% | 100% | 100% |

## False Positive Rate on Normal Baseline

| Contamination | FP count | Normal total | FP rate |
|---|---|---|---|
| 0.01 | 452 | 44,501 | 1.02% |
| 0.001 | 45 | 44,501 | 0.10% |
| 0.0001 | 6 | 44,501 | 0.01% |

## Average Flagged Batches per Detected Attack Run

| Attack Type | c=0.01 | c=0.001 | c=0.0001 |
|---|---|---|---|
| mass_delete | 84.4 | 15.4 | 2.9 |
| credential_dump | 136.3 | 23.8 | 3.9 |
| ssh_bruteforce | 127.8 | 23.2 | 3.0 |
| sensitive_enum | 62.6 | 13.2 | 2.7 |
| reverse_shell | 68.9 | 12.8 | 2.4 |
| nmap_recon | 43.1 | 5.9 | 0.8 |
| kill_chain | 163.3 | 26.7 | 3.6 |

## Interpretation
- **Lower contamination** = stricter threshold = fewer FPs but possibly missed attacks.
- **Higher contamination** = looser threshold = better recall but more FP noise.
- The 'avg flagged per detected run' shows how many anomalous batches are produced per attack — useful for windowed-alerting design.
