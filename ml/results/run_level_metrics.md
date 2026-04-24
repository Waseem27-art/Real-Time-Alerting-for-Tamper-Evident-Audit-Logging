# Run-Level Evaluation — Isolation Forest

## Methodology

A **run** is considered detected if at least one batch in the run
is flagged as anomalous by the model. This matches operational
reality: alerting only needs to fire once per attack.

## Detection Rate Per Attack Type (Run-Level)

| Attack Type | Total Runs | Detected | Missed | Detection Rate |
|---|---|---|---|---|
| mass_delete | 100 | 100 | 0 | 100.0% |
| credential_dump | 100 | 100 | 0 | 100.0% |
| ssh_bruteforce | 100 | 100 | 0 | 100.0% |
| sensitive_enum | 100 | 100 | 0 | 100.0% |
| reverse_shell | 100 | 100 | 0 | 100.0% |
| nmap_recon | 100 | 100 | 0 | 100.0% |
| kill_chain | 100 | 100 | 0 | 100.0% |

## Interpretation

- **Batch-level recall was low (~5%)** because only a small
  fraction of batches in each attack log contain the actual
  malicious syscalls. The rest is background activity.
- **Run-level detection is the operationally meaningful metric**:
  we only need to fire one alert per attack.

