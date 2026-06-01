"""
feature_drop_verification.py
Verifies the permutation importance finding by actually dropping low-importance
features, retraining the model, and checking that performance is unchanged.

Permutation importance shows
what features the model uses; dropping features verifies that the model
genuinely doesn't rely on them.

Three drop sets are tested:
  - control            : all 24 features (no drop)
  - drop_sensitive     : drop just sensitive_path_access (architectural test)
  - drop_low_importance: drop the 9 features with permutation importance < 0.001
                         (model-simplification test)

For each set:
  1. Slice the feature vectors to keep only selected features
  2. Train a fresh Isolation Forest on normal-only data (contamination=0.001)
  3. Evaluate on the full labelled dataset
  4. Report batch-level F1 and per-attack-type run-level detection rates
"""

import os
import sys
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, 'results')

ALL_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone',
    'count_read', 'count_write', 'count_openat', 'count_kill',
    'count_ptrace', 'count_mmap', 'count_mprotect', 'count_connect',
    'count_socket', 'count_rename', 'count_setuid', 'count_setgid',
    'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]

# Features with permutation importance < 0.001 (from feature_importance.md)
LOW_IMPORTANCE_FEATURES = [
    'sensitive_path_access',   # 0.00054 — architectural overlap with R02/R03
    'count_setgid',            # 0.00054
    'count_chmod',             # 0.00050
    'count_mprotect',          # 0.00018
    'log_path_access',         # 0.00007
    'count_read',              # 0.00003
    'count_ptrace',            # 0.00000
    'count_setuid',            # 0.00000
    'count_rename',            # 0.00000
]

DROP_SETS = {
    'control':           [],
    'drop_sensitive':     ['sensitive_path_access'],
    'drop_low_importance': LOW_IMPORTANCE_FEATURES,
}

CONTAMINATION = 0.001
RANDOM_STATE  = 42

ATTACK_TYPES = ['mass_delete', 'credential_dump', 'ssh_bruteforce',
                'sensitive_enum', 'reverse_shell', 'nmap_recon', 'kill_chain']


def evaluate_model(model, X, y, attack_type, run_id):
    """Return batch-level F1 + per-attack run-level detection at N=1 and N=10."""
    pred = (model.predict(X) == -1).astype(int)
    batch_f1 = f1_score(y, pred, zero_division=0)

    # Per-run anomaly counts
    df = pd.DataFrame({
        'run_id': run_id,
        'attack_type': attack_type,
        'pred': pred,
    })
    attacks = df[df['attack_type'] != 'normal']
    per_run = (attacks.groupby(['run_id', 'attack_type'])['pred']
               .sum().reset_index().rename(columns={'pred': 'flagged'}))

    # Detection rates at two thresholds
    rates_n1  = {}
    rates_n10 = {}
    for atype in ATTACK_TYPES:
        sub = per_run[per_run['attack_type'] == atype]
        if len(sub) == 0:
            continue
        rates_n1[atype]  = (sub['flagged'] >= 1).sum()  / len(sub) * 100
        rates_n10[atype] = (sub['flagged'] >= 10).sum() / len(sub) * 100

    return batch_f1, rates_n1, rates_n10


def main():
    print("=" * 70)
    print("FEATURE DROP VERIFICATION")
    print("=" * 70)

    print("\nLoading dataset...")
    data = np.load(os.path.join(RESULTS_DIR, 'dataset.npz'), allow_pickle=True)
    X = data['X']
    attack_type = data['attack_type']
    run_id = data['run_id']
    y = (attack_type != 'normal').astype(int)

    print(f"  Total:  {len(X):,} batches, {X.shape[1]} features")
    print(f"  Normal: {(y == 0).sum():,}, Attack: {(y == 1).sum():,}")

    all_results = []

    for set_name, features_to_drop in DROP_SETS.items():
        print()
        print(f"--- {set_name} ---")
        print(f"  Dropping: {features_to_drop if features_to_drop else '(nothing — control)'}")

        # Slice features
        keep_idx = [i for i, f in enumerate(ALL_FEATURES) if f not in features_to_drop]
        X_sub = X[:, keep_idx]
        print(f"  Features kept: {len(keep_idx)} of {len(ALL_FEATURES)}")

        # Train fresh model on normal only
        X_train = X_sub[y == 0]
        print(f"  Training Isolation Forest on {len(X_train):,} normal batches...")
        t0 = time.time()
        model = IsolationForest(
            contamination=CONTAMINATION,
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )
        model.fit(X_train)
        print(f"    trained in {time.time()-t0:.1f}s")

        # Evaluate
        print("  Evaluating on full dataset...")
        batch_f1, rates_n1, rates_n10 = evaluate_model(
            model, X_sub, y, attack_type, run_id)

        print(f"    Batch-level F1 (attack class): {batch_f1:.4f}")
        print(f"    Run-level detection @N=1 :", end='')
        for atype in ATTACK_TYPES:
            print(f"  {atype[:8]:>9s}={rates_n1.get(atype, 0):>5.1f}%", end='')
        print()
        print(f"    Run-level detection @N=10:", end='')
        for atype in ATTACK_TYPES:
            print(f"  {atype[:8]:>9s}={rates_n10.get(atype, 0):>5.1f}%", end='')
        print()

        result = {
            'set': set_name,
            'n_features': len(keep_idx),
            'batch_f1': round(batch_f1, 4),
        }
        for atype in ATTACK_TYPES:
            result[f'n1_{atype}']  = round(rates_n1.get(atype, 0), 1)
            result[f'n10_{atype}'] = round(rates_n10.get(atype, 0), 1)
        all_results.append(result)

    # Output summary
    df = pd.DataFrame(all_results)
    print()
    print("=" * 70)
    print("SUMMARY")
    print("=" * 70)
    print()
    print("Run-level detection (N=10) per attack type:")
    print()
    cols = ['set', 'n_features', 'batch_f1'] + [f'n10_{a}' for a in ATTACK_TYPES]
    print(df[cols].to_string(index=False))

    csv_path = os.path.join(RESULTS_DIR, 'feature_drop_verification.csv')
    df.to_csv(csv_path, index=False)
    print(f"\nCSV: {csv_path}")

    # Markdown report
    md = "# Feature Drop Verification\n\n"
    md += "## Methodology\n\n"
    md += ("Permutation\n"
           "importance shows what features the model relies on; dropping\n"
           "those features verifies that the model genuinely does not need\n"
           "them. Three drop sets are tested:\n\n")
    md += "- **control**: all 24 features (no drop).\n"
    md += "- **drop_sensitive**: drop only `sensitive_path_access`. "
    md += "This is the architecturally significant test — the hand-crafted "
    md += "feature that drives R02 and R03 and ranked 16th in permutation "
    md += "importance.\n"
    md += "- **drop_low_importance**: drop all 9 features with permutation "
    md += "importance < 0.001 — a model-simplification test.\n\n"
    md += ("For each set, a fresh Isolation Forest is trained on the normal\n"
           "data only (contamination=0.001, random_state=42) and evaluated\n"
           "on the full labelled dataset.\n\n")

    md += "## Results\n\n"
    md += "### Run-level detection per attack type (N=10 threshold)\n\n"
    md += "| Set | # Features | "
    md += " | ".join(ATTACK_TYPES) + " |\n"
    md += "|---|" + "|".join(['---'] * (len(ATTACK_TYPES) + 1)) + "|\n"
    for r in all_results:
        md += f"| {r['set']} | {r['n_features']} | "
        md += " | ".join(f"{r[f'n10_{a}']:.1f}%" for a in ATTACK_TYPES)
        md += " |\n"

    md += "\n### Batch-level F1 (control comparison)\n\n"
    md += "| Set | Batch-level F1 |\n|---|---|\n"
    for r in all_results:
        md += f"| {r['set']} | {r['batch_f1']:.4f} |\n"

    md += "\n## Interpretation\n\n"
    md += ("If the **drop_sensitive** set produces detection rates "
           "indistinguishable from **control**, the ML model genuinely "
           "does not use `sensitive_path_access` — confirming that rules "
           "(which rely heavily on this feature) and ML (which ignores it) "
           "operate on disjoint signal patterns. This is direct empirical "
           "support for the tiered architecture claim.\n\n")
    md += ("If the **drop_low_importance** set also produces equivalent "
           "detection, the model can be simplified to ~15 features without "
           "loss — useful for the future-work section.\n")

    md_path = os.path.join(RESULTS_DIR, 'feature_drop_verification.md')
    with open(md_path, 'w') as f:
        f.write(md)
    print(f"Report: {md_path}")


if __name__ == '__main__':
    main()
