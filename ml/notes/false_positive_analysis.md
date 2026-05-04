# ML False Positive Analysis and Mitigation Strategies

## Date: April 24, 2026
## Status: Results in (c=0.001 found optimal); discussion at May 5 meeting

---

## The Issue

Initial ML detector configuration with `contamination=0.01` produces excessive
batch-level false positives on normal baseline data:

| Test | Normal Batches | ML Alerts | FP Rate |
|---|---|---|---|
| `normal_baseline_15min.txt` | 27,549 | 452 | 1.64% |

The slight excess over the configured 1% comes from the test data containing
the 80% used for training plus the 20% held out.

---

## Why This Happens

Isolation Forest's `contamination` parameter is **not a maximum** — it is a
**fixed quota**. Setting `contamination=0.01` literally instructs the model:

> "Set your decision threshold such that the top 1% most-anomalous-scoring
>  training samples are labelled as anomalies."

Therefore, when run on any normal-looking data afterwards, approximately 1%
of batches will be flagged simply due to natural feature-space variation —
even when no actual attack is occurring.

---

## Operational Impact

Even a 1% per-batch FP rate is operationally problematic:

- Nitro produces approximately 5 batches per second under typical load
- 1% × 5/s = 1 false alert every 20 seconds
- Over an 8-hour shift: ~1,440 false alerts per day

This level of alert noise would make the system unusable in production.

---

## Three Mitigation Strategies

### Strategy A — Lower the Contamination Parameter [IMPLEMENTED]

**What:** Reduce `contamination` from 0.01 to 0.001 (or 0.0001).

**Effect:** The decision threshold becomes stricter. Only batches with
extreme anomaly scores get flagged.

**Tradeoff:** Risk of missing subtle/early-stage attacks at very low values.

**Results from contamination sweep** (run-level detection rate):

| Attack Type | c=0.01 | c=0.001 | c=0.0001 |
|---|---|---|---|
| mass_delete | 100% | 100% | 99% |
| credential_dump | 100% | 100% | 100% |
| ssh_bruteforce | 100% | 100% | 100% |
| sensitive_enum | 100% | 100% | 99% |
| reverse_shell | 100% | 100% | 99% |
| nmap_recon | 100% | 100% | **50%** |
| kill_chain | 100% | 100% | 100% |

**FP rates:**

| Contamination | FP count | Normal total | FP rate |
|---|---|---|---|
| 0.01 | 452 | 44,501 | 1.02% |
| **0.001** | **45** | **44,501** | **0.10%** |
| 0.0001 | 6 | 44,501 | 0.01% |

**Conclusion:** `contamination=0.001` is the sweet spot. It maintains 100%
detection across all 7 attack types while reducing FP rate by 10x.
Going stricter (0.0001) breaks nmap_recon detection (drops to 50%) because
nmap produces short, well-formed network call bursts that don't generate
extreme anomaly scores.

---

### Strategy B — Anomaly Score Threshold (Custom) [DOCUMENTED, NOT IMPLEMENTED]

**What:** Instead of using the model's binary `predict()` output, use the
continuous `score_samples()` output and apply our own threshold:

```python
score = -model.score_samples(X)[0]   # higher = more anomalous
if score > custom_threshold:
    fire_alert()
```

**Effect:** Decouples detection sensitivity from training-time contamination.
Threshold can be empirically tuned without retraining the model.

**Implementation status:** Not yet implemented. Approximately 10 lines of code.

**Pro:** Tunable post-training. Allows graduated severity (e.g., score > 0.6
= MEDIUM, score > 0.8 = HIGH).
**Con:** Requires choosing a threshold value; benefits from per-attack-type
analysis.

---

### Strategy C — Windowed/Aggregated Alerting [DOCUMENTED, NOT IMPLEMENTED]

**What:** Do not alert on every single anomalous batch. Instead, track
anomalous batches in a sliding time window and only alert when N or more
anomalies occur within the window.

This mirrors the existing rule-based logic (e.g., R01 fires when 50+ unlinks
occur in a 2-second window).

```python
# Pseudocode
if anomalies_in_last_2s >= 5:
    fire_alert()
```

**Effect:** Filters out isolated statistical outliers. An attack typically
generates many anomalous batches in quick succession; a single weird batch
during normal operation does not.

**Implementation status:** Not yet implemented. Approximately 30 lines of code.

**Pro:** Architecturally consistent with rule-based detection. Robust to
natural feature-space noise.
**Con:** Adds two new hyperparameters (window size, anomaly count threshold).
Requires per-attack-type analysis to set correctly.

---

## Recommendation for Discussion

Strategy A (contamination=0.001) is implemented and provides a 10x FP reduction
with zero loss of detection capability. This may be sufficient for the thesis.

Strategies B and C remain as candidates for further FP reduction if needed,
or if the May 5 supervisor discussion prefers a different architectural
direction.

---

## Open Questions for Prof. Bianculli (May 5 meeting)

1. Is contamination=0.001 (0.1% FP rate, 100% detection) acceptable as the
   final ML configuration for the thesis?
2. Should we also implement Strategies B (score threshold) and C (windowed
   alerting) for completeness, or is Strategy A sufficient?
3. Should the final pipeline support all three strategies as configurable
   options (similar to the existing `--mode` flag for rules-vs-ML
   integration)?
