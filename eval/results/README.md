# eval/results — which results are FINAL

This directory contains **two generations** of evaluation, produced before and
after the Option C recollection. Only Generation 2 is cited by the thesis.

## Generation 2 — FINAL. Cite these.
Dataset: **Option C compressed runs**, L = 12s, ground-truth clock-anchored —
800 attack runs (**8 types** × 100) + 468 normal runs = 1268 runs.
Stage-1 model: `isolation_forest_optionc.joblib`, run-level **threshold_n = 7**.

- `stage1_confusion_matrix.md` — **the headline detection result: MCC 0.983**
  (TP 793, FN 7, FP 3, TN 465; precision 0.996, recall 0.991, specificity 0.994)
- `stage2_results_for_review.md` — Stage-2 attack-type classification: the locked
  24-feature sum-only Random Forest at τ = 0.40 (accuracy 0.900, macro-F1 0.899),
  plus the feature-representation comparison and the cross-session drift finding
- `methodology_optionc_run_level.md` — rule-based baseline at L=12s (MCC 0.992)
- `methodology_optionc_ml_run_level.md` — ML detection at L=12s, threshold sweep
- `methodology_optionc_ml_split.md` — 80/20 split check (MCC 0.971), confirming
  the detection result is not an artifact of evaluating on training data

## Generation 1 — SUPERSEDED, pre-Option-C. Do NOT cite.
Dataset: 700 attack runs (**7 types**, before r04_mass_chmod / r05_ptrace) + 700
duration-matched normal slices. Stage-1 model: `isolation_forest_strict.joblib`.
These differ from Generation 2 on **four axes at once** — dataset, attack-type
count, labeling scheme, and model — so none of their numbers is comparable to
MCC 0.983.

- `methodology_1_run_level.md` — run-level, MCC 0.962
- `methodology_2_window_level.md` — window-level, MCC 0.880 (N≥1) / 0.809 (N≥10)
- `methodology_2_chunk_level.md` — **WITHDRAWN as invalid.** The chunk-level
  methodology was rejected by Dr. Le on 8 June 2026: fixed 60s chunking labels an
  attack run's preamble/postamble chunks as "attack" when they contain no attack
  activity, and the report's own labels are "TEMPORARY (rule-derived)" — i.e.
  circular. Its MCC 0.917 is inflated by construction and measures nothing valid.
  Retained only as the record of a methodology that was tried and withdrawn — a
  withdrawal that itself motivated the Option C ground-truth recollection.

The Generation-1 scripts (`eval/methodology_1_run_level.py`,
`methodology_2_window_level.py`, `methodology_2_chunk_level.py`) load the strict
model explicitly, so they remain reproducible exactly as reported.
