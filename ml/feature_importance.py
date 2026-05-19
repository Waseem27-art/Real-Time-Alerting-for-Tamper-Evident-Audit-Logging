"""
feature_importance.py
Permutation importance analysis for the trained Isolation Forest.

For each of the 24 features, randomly shuffles that feature's values and
measures the drop in F1 score on the attack class. Larger drop = more
important feature.

Output:
  ml/results/feature_importance.md
  ml/results/feature_importance.csv
"""

import os
import sys
import time
import numpy as np
import pandas as pd
import joblib
from sklearn.inspection import permutation_importance
from sklearn.metrics import f1_score

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, 'results')

NUMERIC_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone',
    'count_read', 'count_write', 'count_openat', 'count_kill',
    'count_ptrace', 'count_mmap', 'count_mprotect', 'count_connect',
    'count_socket', 'count_rename', 'count_setuid', 'count_setgid',
    'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]


def attack_f1_score(estimator, X, y):
    """F1 on the attack class. Isolation Forest predict() returns -1 for
    outlier (anomaly), +1 for inlier (normal). We map -1 -> 1 (attack)."""
    pred = (estimator.predict(X) == -1).astype(int)
    return f1_score(y, pred, zero_division=0)


def main():
    print("=" * 70)
    print("PERMUTATION FEATURE IMPORTANCE — ISOLATION FOREST")
    print("=" * 70)

    print("\nLoading model and dataset...")
    model = joblib.load(os.path.join(RESULTS_DIR, 'isolation_forest_strict.joblib'))
    data = np.load(os.path.join(RESULTS_DIR, 'dataset.npz'), allow_pickle=True)
    X = data['X']

    # Derive y from attack_type so we don't depend on whether 'y' is in the .npz
    attack_type = data['attack_type']
    y = (attack_type != 'normal').astype(int)

    print(f"  Model: isolation_forest_strict.joblib")
    print(f"  Dataset: {X.shape[0]:,} batches, {X.shape[1]} features")
    print(f"  Normal: {(y == 0).sum():,}, Attack: {(y == 1).sum():,}")

    # Baseline
    print("\nComputing baseline F1...")
    t0 = time.time()
    baseline = attack_f1_score(model, X, y)
    print(f"  Baseline F1 (attack class): {baseline:.4f}  ({time.time()-t0:.1f}s)")

    # Permutation importance — parallelized across features × repeats
    print("\nComputing permutation importance (10 repeats × 24 features)...")
    print("  Parallel across cores. Expect a few minutes.")
    t0 = time.time()
    result = permutation_importance(
        model, X, y,
        scoring=attack_f1_score,
        n_repeats=10,
        random_state=42,
        n_jobs=-1,
    )
    print(f"  Done in {time.time() - t0:.0f}s")

    # Build sorted dataframe
    rows = [{
        'feature': NUMERIC_FEATURES[i],
        'importance_mean': float(result.importances_mean[i]),
        'importance_std':  float(result.importances_std[i]),
    } for i in range(len(NUMERIC_FEATURES))]
    df = pd.DataFrame(rows).sort_values('importance_mean', ascending=False)

    # Console output
    print()
    print("=" * 70)
    print("FEATURE IMPORTANCE (sorted by mean drop in F1 when permuted)")
    print("=" * 70)
    print(f"{'Rank':>4s}  {'Feature':<25s}  {'Mean':>10s}  {'Std':>10s}")
    print("-" * 60)
    for rank, (_, row) in enumerate(df.iterrows(), 1):
        print(f"{rank:>4d}  {row['feature']:<25s}  "
              f"{row['importance_mean']:>10.5f}  {row['importance_std']:>10.5f}")

    # CSV
    csv_path = os.path.join(RESULTS_DIR, 'feature_importance.csv')
    df.to_csv(csv_path, index=False)
    print(f"\nCSV:    {csv_path}")

    # Markdown
    md = "# Permutation Feature Importance — Isolation Forest\n\n"
    md += "## Methodology\n\n"
    md += ("Permutation importance measures each feature's contribution to "
           "the model's attack detection. For each feature in turn, its "
           "values across all samples are randomly shuffled and the F1 "
           "score on the attack class is recomputed. A larger drop in F1 "
           "indicates a more important feature.\n\n")
    md += "Configuration:\n"
    md += "- Model: `isolation_forest_strict.joblib` (contamination=0.001)\n"
    md += f"- Dataset: {X.shape[0]:,} labelled batches "
    md += f"({(y == 0).sum():,} normal, {(y == 1).sum():,} attack)\n"
    md += "- Repeats per feature: 10\n"
    md += "- Random seed: 42\n\n"
    md += f"Baseline F1 (attack class, full dataset): **{baseline:.4f}**\n\n"

    md += "## Results (ranked by importance)\n\n"
    md += "| Rank | Feature | Importance (mean drop in F1) | Std |\n"
    md += "|---|---|---|---|\n"
    for rank, (_, row) in enumerate(df.iterrows(), 1):
        md += (f"| {rank} | `{row['feature']}` | "
               f"{row['importance_mean']:.5f} | "
               f"{row['importance_std']:.5f} |\n")

    md += "\n## Interpretation\n\n"
    md += ("Features with a high mean importance and small standard "
           "deviation are robust drivers of the model's anomaly "
           "decisions. Features with importance close to zero are either "
           "redundant with other features (the model gets the same "
           "information elsewhere) or are not used by the model at all.\n")

    md_path = os.path.join(RESULTS_DIR, 'feature_importance.md')
    with open(md_path, 'w') as f:
        f.write(md)
    print(f"Report: {md_path}")


if __name__ == '__main__':
    main()
