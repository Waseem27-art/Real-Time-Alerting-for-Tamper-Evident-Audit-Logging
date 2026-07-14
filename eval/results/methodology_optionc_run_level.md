# Methodology Option C: Run-Level Rule-Based Detection (L = 12s)

A run is flagged 'attack' if any rule alert fires anywhere within it.  
Detector: RuleBasedDetector (R01-R05).  
Manifest: `optionc_manifest.csv` (1268 runs, 800 attack, 468 normal)

## Per-attack-type confusion matrix

| Type | n | TP | FN | FP | TN | Precision | Recall | Specificity | F1 | MCC | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| credential_dump | 100 | 100 | 0 | 0 | 468 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| kill_chain | 100 | 100 | 0 | 0 | 468 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| mass_delete | 100 | 100 | 0 | 0 | 468 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| r04_mass_chmod | 100 | 100 | 0 | 0 | 468 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| r05_ptrace | 100 | 97 | 3 | 0 | 468 | 1.000 | 0.970 | 1.000 | 0.985 | 0.982 | 0.995 |
| reverse_shell | 100 | 98 | 2 | 0 | 468 | 1.000 | 0.980 | 1.000 | 0.990 | 0.988 | 0.996 |
| sensitive_enum | 100 | 100 | 0 | 0 | 468 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| ssh_bruteforce | 100 | 100 | 0 | 0 | 468 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| **OVERALL** | **800** | **795** | **5** | **0** | **468** | **1.000** | **0.994** | **1.000** | **0.997** | **0.992** | **0.996** |

## Rule firing breakdown

| Rule | Total runs | Attack runs | Normal runs |
|---|---:|---:|---:|
| R01_MASS_DELETION | 110 | 110 | 0 |
| R02_CREDENTIAL_ACCESS | 43 | 43 | 0 |
| R03_SENSITIVE_ENUMERATION | 795 | 795 | 0 |
| R04_MASS_CHMOD | 48 | 48 | 0 |
| R05_PTRACE_DETECTED | 93 | 93 | 0 |

## Notes

- FP and TN are computed against the full set of 468 normal runs and are shared across all attack-type sub-tables.
- For each attack-type sub-table, TP + FN sums to that type's run count (typically 100).
- Primary metric: MCC (Yao & Shepperd 2021).
- **Specificity** = TN / (TN + FP) is the rate at which normal runs are correctly classified as normal. Reported per Dr. Le's request.
