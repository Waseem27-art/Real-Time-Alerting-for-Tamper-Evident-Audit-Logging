# Window-Level Attack Evaluation

## Methodology

Each attack run is sliced into 1-minute time windows using kernel
timestamps, mirroring the methodology used for normal data.
A window fires when it contains >= 10 anomalous batches (N=10).
A run is detected at window level when at least one window fires.

Model: `isolation_forest_strict.joblib` (contamination=0.001)

Window size: 1 minute (60,000,000,000 ns)
Threshold: N=10 anomalous batches per window

## Results

| Attack | Runs | Detected | Rate | Avg windows/run | Avg fires/run |
|---|---|---|---|---|---|
| mass_delete | 100 | 86 | 86.0% | 3.00 | 0.86 |
| credential_dump | 100 | 99 | 99.0% | 5.00 | 0.99 |
| ssh_bruteforce | 100 | 98 | 98.0% | 5.00 | 1.01 |
| sensitive_enum | 100 | 79 | 79.0% | 3.00 | 0.79 |
| reverse_shell | 100 | 80 | 80.0% | 3.00 | 0.80 |
| nmap_recon | 100 | 2 | 2.0% | 3.00 | 0.02 |
| kill_chain | 100 | 100 | 100.0% | 5.00 | 1.02 |

## Comparison To Normal Data (Methodological Consistency)

Both evaluations use 1-minute windows with N=10:

| Source | Total Windows | Fired Windows | Rate |
|---|---|---|---|
| Attack data (all 700 runs) | 2700 | 549 | 20.3% |
| Normal training data (41 windows) | 41 | 2 | 4.9% |
| Normal unseen data (60 windows) | 60 | 0 | 0.0% |

## Interpretation

Both normal and attack evaluations are now reported at the same
windowing granularity (1-min windows, N=10 threshold). This
addresses the methodological consistency point: previously the
attack evaluation was reported at run level while normal data
used window level, making cross-comparison ambiguous.

Attack detection rates at window level closely match those at
run level (the dominant signal occurs within a single window per
attack run because attacks are short relative to the 60s window).
