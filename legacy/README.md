# legacy/ — early-phase artifacts

This directory holds artifacts from the **early rule-based phase** of the
project, kept for the experimental record and for reproducibility of the results
reported from that phase. They are **not** part of the final two-stage system and
their numbers must not be cited as final results.

## early_rule_phase/
- `compute_dist_score.py` — distinguishability analysis (Khan et al. 2024,
  distScore = 1 - shared/union). Run from the repo root so its relative `parser`
  import and `logs/...` paths resolve:
  `python3 legacy/early_rule_phase/compute_dist_score.py`
  Its thresholds reflect the rules as they were then — in particular R03 was an
  "excessive execve burst" rule, later redesigned into sensitive-path
  enumeration (see `rules/rule_detector.py::_r03_sensitive_enumeration`).
- `dist_score_analysis.txt` — output of the above.
- `nitro_r_comparison.md` — early Nitro-R log-reduction comparison. The final
  reduction figures reported in the thesis are 87.91% (stress) and 49.76%
  (real-world); the figure in this file is the early-phase measurement.

## What stayed put deliberately
- `rules/r03_origin_analysis.py` and `rules/r03_path_distribution.py` remain
  under `rules/` because `rules/results/r03_methodology_finding.md` cites them
  by that path as the investigation record.
- Superseded models remain in `ml/results/` (they are loaded by path elsewhere);
  see `ml/results/README.md` for which artifacts are final vs superseded.
