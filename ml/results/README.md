# ml/results — which artifacts are FINAL

## Final (locked) configuration — cite these
- **Stage 1 (detection):** `isolation_forest_optionc.joblib` + `model_metadata_optionc.json`
  - contamination = 0.001, run-level threshold_n = 7
  - Detection: MCC 0.983 (0.971 on 80/20 split); confusion matrix in
    `../../eval/results/stage1_confusion_matrix.md` (TP 793, FN 7, FP 3, TN 465)
- **Stage 2 (classification):** `classifier_random_forest_sum.joblib` + `classifier_meta_sum.json`
  - 24 SUM-only run-level features, τ = 0.40
  - Accuracy 0.900, macro-F1 0.899 (held-out 20%)

## Superseded / experimental — retained for the record, DO NOT cite as results
- `classifier_random_forest.joblib`, `classifier_meta_all.json` (τ=0.5) — the
  72-feature (24×{sum,max,mean}) model; scores 0.944 same-session but collapses
  cross-session (the drift finding). See `classifier_report.md` header note.
- `classifier_random_forest_max_mean.joblib`, `_sum_max.joblib`, `classifier_svm_rbf.joblib`,
  `classifier_logistic.joblib` — alternative feature-combination / model experiments.
- `isolation_forest.joblib`, `isolation_forest_strict.joblib`,
  `isolation_forest_optionc_split.joblib` — earlier / split-variant Stage-1 models,
  superseded by `isolation_forest_optionc.joblib`.
- `classifier_unknown_sweep.{md,csv}`, `feature_importance.{csv,md}` — computed on
  the 72-feature model; early-phase supporting analysis.

## Note on `isolation_forest_strict.joblib`
Although superseded as the production Stage-1 model, the strict model is still
loaded explicitly by the earlier evaluation scripts whose committed reports were
produced with it (`eval/methodology_1_run_level.py`,
`eval/methodology_2_window_level.py`, `eval/methodology_2_chunk_level.py`,
`pipeline.py`). Those scripts pass it by name so their results stay reproducible;
a no-argument `MLDetector()` loads the production optionc model instead.
