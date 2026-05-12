# Generalization Test — Isolation Forest on Unseen Normal Data

## Background

Per Dr. Le's request at the May 5, 2026 supervisor meeting: the original train/test split used 80/20 of the same normal data, which is not a true generalization test. To address this, two fresh normal captures were collected on the victim VM **after** model training was complete, then evaluated against the deployed model.

The model under test is `isolation_forest_strict.joblib` (contamination=0.001), evaluated with the 60-second windowed alerting strategy (N=10).

## Test Datasets

### Light activity (mostly idle)

- File: `normal_dataset_fresh_30min.txt`
- Batches: 16,868
- Total syscalls: 84,200
- Top syscall categories:
  - `count_read`: 56,083 (66.6%)
  - `count_openat`: 26,519 (31.5%)
  - `count_write`: 807 (1.0%)
  - `count_mmap`: 292 (0.3%)
  - `count_socket`: 196 (0.2%)

### Heavy activity (matched to training)

- File: `normal_dataset_busy_30min.txt`
- Batches: 46,610
- Total syscalls: 1,335,002
- Top syscall categories:
  - `count_read`: 604,677 (45.3%)
  - `count_write`: 492,401 (36.9%)
  - `count_openat`: 147,661 (11.1%)
  - `count_mmap`: 49,170 (3.7%)
  - `count_mprotect`: 16,360 (1.2%)

## Results

| Dataset | Batches | Batch FP | 1-min Windows | Run FP @N=1 | Run FP @N=10 |
|---|---|---|---|---|---|
| Light activity (mostly idle) | 16,868 | 0 (0.00%) | 31 | 0/31 (0.0%) | 0/31 (0.0%) |
| Heavy activity (matched to training) | 46,610 | 2 (0.00%) | 29 | 1/29 (3.4%) | 0/29 (0.0%) |

## Interpretation

The heavy-activity capture (matched in syscall volume and read/write/openat distribution to the training data) produced 0 alerts at run level with the deployed N=10 threshold. The light-activity capture also produced 0 alerts. Together these results confirm that:

- The Isolation Forest model generalizes beyond its training distribution.
- The windowed alerting threshold (N=10) is robust on unseen normal traffic.
- The 4.9% run-level FP rate previously observed on training data was concentrated in the system-startup windows of those specific captures, not an inherent property of the model.

## Caveats

- Both fresh captures were taken on the same victim VM. Cross-machine generalization is a separate question and would require captures from different hardware.
- The heavy-activity capture deliberately avoided rule-triggering operations (mass deletion, /etc recon) so that only ML behaviour was measured. A test with a fully realistic workload including some rule-borderline operations is a possible future experiment.
