> **⚠️ SUPERSEDED — historical comparison only.**
> This report reflects the initial 72-feature (24 base × {sum,max,mean}),
> same-session classifier comparison. The 72-feature model scored higher on
> same-session held-out data (0.944) but COLLAPSED on freshly-captured attacks
> (cross-session), because per-batch mean features drift with Nitro's batching.
> **The final locked configuration is the 24-feature SUM-ONLY Random Forest at
> τ = 0.40 (accuracy 0.900, macro-F1 0.899).** The "0.944 (best)" figure below is
> the same-session number that does not generalize; it is retained for the
> historical drift comparison and must NOT be cited as the system's result.

# Stage 2: Attack Type Classification (run-level)

Supervised multi-class classification of attack runs into their type. This is the second stage of the two-stage pipeline: Stage 1 (Isolation Forest) decides anomaly vs normal; Stage 2 (this) identifies the attack type of a flagged run.

- Dataset: 800 attack runs, 72 run-level features (sum + max + mean of 24 base per-batch features).
- Classes (8): credential_dump, kill_chain, mass_delete, r04_mass_chmod, r05_ptrace, reverse_shell, sensitive_enum, ssh_bruteforce.
- Split: 80/20 stratified by type, random_state=42.

## Model comparison

| Model | CV acc (train) | Held-out acc | Macro-P | Macro-R | Macro-F1 |
|---|---:|---:|---:|---:|---:|
| svm_rbf | 0.880 ± 0.021 | 0.894 | 0.906 | 0.894 | 0.894 |
| random_forest **(best)** | 0.948 ± 0.015 | 0.944 | 0.946 | 0.944 | 0.945 |
| logistic | 0.905 ± 0.026 | 0.881 | 0.885 | 0.881 | 0.880 |

## Per-model detail

### svm_rbf
- 5-fold CV accuracy (train): 0.880 ± 0.021
- Held-out accuracy: **0.894**  |  Macro-F1: **0.894**  |  Macro-P: 0.907  |  Macro-R: 0.894

**Confusion matrix (rows = true type, columns = predicted):**

| true \ pred | credential_dump | kill_chain | mass_delete | r04_mass_chmod | r05_ptrace | reverse_shell | sensitive_enum | ssh_bruteforce |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| credential_dump | 19 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| kill_chain | 0 | 19 | 0 | 1 | 0 | 0 | 0 | 0 |
| mass_delete | 0 | 0 | 20 | 0 | 0 | 0 | 0 | 0 |
| r04_mass_chmod | 0 | 0 | 0 | 19 | 0 | 1 | 0 | 0 |
| r05_ptrace | 0 | 0 | 0 | 1 | 14 | 2 | 3 | 0 |
| reverse_shell | 0 | 0 | 0 | 2 | 0 | 13 | 5 | 0 |
| sensitive_enum | 0 | 0 | 0 | 0 | 0 | 1 | 19 | 0 |
| ssh_bruteforce | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 20 |

### random_forest
- 5-fold CV accuracy (train): 0.948 ± 0.014
- Held-out accuracy: **0.944**  |  Macro-F1: **0.945**  |  Macro-P: 0.946  |  Macro-R: 0.944

**Confusion matrix (rows = true type, columns = predicted):**

| true \ pred | credential_dump | kill_chain | mass_delete | r04_mass_chmod | r05_ptrace | reverse_shell | sensitive_enum | ssh_bruteforce |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| credential_dump | 20 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| kill_chain | 0 | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| mass_delete | 0 | 0 | 20 | 0 | 0 | 0 | 0 | 0 |
| r04_mass_chmod | 0 | 0 | 0 | 20 | 0 | 0 | 0 | 0 |
| r05_ptrace | 0 | 0 | 0 | 0 | 18 | 2 | 0 | 0 |
| reverse_shell | 0 | 0 | 0 | 0 | 0 | 16 | 4 | 0 |
| sensitive_enum | 0 | 0 | 0 | 0 | 0 | 3 | 17 | 0 |
| ssh_bruteforce | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 20 |

### logistic
- 5-fold CV accuracy (train): 0.905 ± 0.026
- Held-out accuracy: **0.881**  |  Macro-F1: **0.880**  |  Macro-P: 0.885  |  Macro-R: 0.881

**Confusion matrix (rows = true type, columns = predicted):**

| true \ pred | credential_dump | kill_chain | mass_delete | r04_mass_chmod | r05_ptrace | reverse_shell | sensitive_enum | ssh_bruteforce |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| credential_dump | 19 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| kill_chain | 0 | 19 | 0 | 1 | 0 | 0 | 0 | 0 |
| mass_delete | 0 | 0 | 19 | 1 | 0 | 0 | 0 | 0 |
| r04_mass_chmod | 0 | 0 | 0 | 19 | 0 | 1 | 0 | 0 |
| r05_ptrace | 0 | 0 | 0 | 1 | 16 | 2 | 1 | 0 |
| reverse_shell | 0 | 0 | 0 | 2 | 2 | 12 | 4 | 0 |
| sensitive_enum | 0 | 1 | 0 | 1 | 0 | 1 | 17 | 0 |
| ssh_bruteforce | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 20 |

## Notes

- The confusion matrix here is the **legitimate per-attack-type table**: rows are true types, columns are predicted types, off-diagonal cells are genuine type confusions. This is distinct from the Stage 1 anomaly detector's per-type sub-tables, which measured per-class anomaly recall (not classification).
- Next step: add the UNKNOWN rejection mechanism (predict_proba confidence threshold) so novel attack types can be abstained on rather than forced into one of the 8 known classes.
