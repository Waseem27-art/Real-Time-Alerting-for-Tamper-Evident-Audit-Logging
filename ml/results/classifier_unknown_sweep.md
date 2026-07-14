# Stage 2: UNKNOWN Rejection Threshold (tau) Tuning

The classifier abstains (labels a run **UNKNOWN**) when its top-class confidence falls below tau. This lets the two-stage pipeline reject novel attack types instead of forcing them into one of the 8 known classes.

Model: Random Forest (best of the three Stage-2 classifiers). Confidence = fraction of trees voting for the top class.

## Confidence distribution (known-type test set)

| Prediction group | n | mean conf | min conf |
|---|---:|---:|---:|
| Correct | 151 | 0.850 | 0.255 |
| Incorrect | 9 | 0.577 | 0.430 |

## tau sweep

| tau | retained | retention | acc among retained | errors→UNKNOWN | correct→UNKNOWN |
|---:|---:|---:|---:|---:|---:|
| 0.30 | 159 | 0.994 | 0.943 | 0/9 | 1 |
| 0.40 **(recommended)** | 158 | 0.988 | 0.943 | 0/9 | 2 |
| 0.50 | 149 | 0.931 | 0.946 | 1/9 | 10 |
| 0.60 | 134 | 0.838 | 0.978 | 6/9 | 20 |
| 0.70 | 121 | 0.756 | 0.992 | 8/9 | 31 |
| 0.80 | 110 | 0.688 | 1.000 | 9/9 | 41 |
| 0.90 | 86 | 0.537 | 1.000 | 9/9 | 65 |

## Recommendation

- **Starting tau = 0.40** — retains 98.8% of known-type runs with 0.943 accuracy among those retained.
- Trade-off at this tau: 0/9 model errors become UNKNOWN (safer failure), at the cost of 2 correct predictions lost to UNKNOWN.
- **tau is provisional**: it is set here on known types. Its real test is the novel-attack set (collected later), where a high UNKNOWN rate is the success criterion for out-of-distribution rejection.
