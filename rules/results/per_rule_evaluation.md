# Per-Rule Individual Evaluation

## Methodology

Each rule (R01-R05) is evaluated in isolation across all 700 attack runs
and 4 normal datasets. For each (rule, log) pair a fresh detector is
instantiated with only that rule enabled; the log is parsed once and the
rule's alerts counted. A run is considered detected by a rule when that
rule fires at least one alert anywhere in the run.

Rules have no confounding factor between them — they look at independent
syscall patterns and maintain independent state — so isolation yields a
clean per-rule contribution measurement.

## Detection Matrix (Attack Runs)

Percentage of runs per attack type where the given rule fired at least once.

| Attack Type | R01 | R02 | R03 | R04 | R05 |
|---|---|---|---|---|---|
| mass_delete | 87.0% | 0.0% | 100.0% | 0.0% | 0.0% |
| credential_dump | 0.0% | 100.0% | 100.0% | 0.0% | 0.0% |
| ssh_bruteforce | 1.0% | 100.0% | 100.0% | 0.0% | 0.0% |
| sensitive_enum | 1.0% | 0.0% | 100.0% | 0.0% | 0.0% |
| reverse_shell | 0.0% | 0.0% | 100.0% | 0.0% | 0.0% |
| nmap_recon | 0.0% | 0.0% | 100.0% | 0.0% | 0.0% |
| kill_chain | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% |

## Total Alerts Across All Attack Runs

Sum of alerts each rule produced over the 700 attack runs.
Higher numbers indicate the rule fires multiple times per run on average.

| Attack Type | R01 | R02 | R03 | R04 | R05 |
|---|---|---|---|---|---|
| mass_delete | 87 | 0 | 100 | 0 | 0 |
| credential_dump | 0 | 861 | 100 | 0 | 0 |
| ssh_bruteforce | 1 | 891 | 100 | 0 | 0 |
| sensitive_enum | 1 | 0 | 100 | 0 | 0 |
| reverse_shell | 0 | 0 | 100 | 0 | 0 |
| nmap_recon | 0 | 0 | 100 | 0 | 0 |
| kill_chain | 100 | 1190 | 100 | 0 | 0 |

## False Positives (Normal Datasets)

Number of alerts each rule produced on each normal dataset.
Zero or near-zero is the desired outcome.

| Normal Dataset | R01 | R02 | R03 | R04 | R05 |
|---|---|---|---|---|---|
| normal_dataset_15min | 0 | 0 | 0 | 0 | 0 |
| normal_dataset_busy_30min | 0 | 0 | 0 | 0 | 0 |
| normal_dataset_fresh_30min | 0 | 1 | 0 | 0 | 0 |
| normal_dataset_nitro_r_15min | 0 | 0 | 0 | 0 | 0 |

## Interpretation

The detection matrix shows each rule's individual contribution. Rules
designed for a specific attack should fire predominantly on their target
attack type. Cross-firing (a rule firing on attacks it was not designed
for) is informative — it shows the rule is catching a behavioural pattern
that recurs across multiple attack scenarios.

False-positive counts on normal datasets indicate each rule's robustness.
A rule's value in the tiered architecture is the product of its detection
rate on relevant attacks and its FP rate on normal traffic.
