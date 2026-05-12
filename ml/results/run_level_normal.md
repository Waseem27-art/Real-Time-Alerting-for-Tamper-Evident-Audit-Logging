# Run-Level Evaluation on Normal Data

## Methodology

Normal datasets sliced into **1-minute time windows** based on kernel timestamps.
Each window is treated as one 'run' for evaluation purposes.

A normal window is counted as a **false positive** if at least one batch
within the window is flagged as anomalous by the model. This mirrors
the run-level metric used for attack data.

Model: `isolation_forest_strict.joblib` (contamination=0.001)

Window size: 1 minute (60,000,000,000 ns)

## Results Per Dataset

| Dataset | Windows | False Positives | FP Rate |
|---|---|---|---|
| normal_baseline_15min.txt | 17 | 4 | 23.5% |
| normal_baseline_nitro_r_15min.txt | 24 | 0 | 0.0% |
| **Total** | **41** | **4** | **9.8%** |

## Comparison to Attack Run-Level Detection

| Data | Run-Level Detection Rate |
|---|---|
| Attack runs (700 total) | 100% (correct detections) |
| Normal windows (41 total) | 9.8% (false positives) |

## Per-Window Breakdown

Distribution of flagged-batch counts within each normal window:

- Windows with 0 flagged batches: 37
- Windows with 1-5 flagged batches: 1
- Windows with 6-20 flagged batches: 2
- Windows with >20 flagged batches: 1

## Interpretation

This evaluation addresses Dr. Le's concern from the May 5 meeting:
*if any batch in a normal window is flagged, the run-level metric
would mark the entire window as an attack — potentially producing
100% false-positive rate even with low per-batch FP.*

Result: with contamination=0.001 and 1-min windows, 4 of 41 normal windows (9.8%) would be flagged as attacks at run level.
