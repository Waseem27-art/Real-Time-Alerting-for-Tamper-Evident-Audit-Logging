"""
run_level_evaluation.py
Evaluates Isolation Forest at the RUN level, not batch level.

A run is detected if AT LEAST ONE batch in the run is flagged as anomaly.
This matches operational reality — the detector needs to fire the alarm,
not flag every batch.

Also computes time-to-detection (which batch number first triggered).
"""

import os
import sys
import time
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

HERE = os.path.dirname(os.path.abspath(__file__))
DATASET = os.path.join(HERE, 'results', 'dataset.npz')
REPORT = os.path.join(HERE, 'results', 'run_level_metrics.md')


def main():
    print("Loading dataset...")
    data = np.load(DATASET, allow_pickle=True)
    X = data['X']
    y = data['y']
    attack_type = data['attack_type']
    run_id = data['run_id']

    # Train on 80% of normal
    normal_mask = (y == 0)
    X_normal = X[normal_mask]
    X_train, _ = train_test_split(X_normal, test_size=0.2, random_state=42)

    print(f"Training on {len(X_train):,} normal batches...")
    model = IsolationForest(
        n_estimators=100,
        contamination=0.01,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train)

    print(f"Predicting on {len(X):,} batches...")
    y_pred_batch = (model.predict(X) == -1).astype(int)  # 1 = anomaly

    # ── Aggregate to run level ───────────────────────────────────
    print("\nAggregating to run level...")
    df = pd.DataFrame({
        'run_id': run_id,
        'attack_type': attack_type,
        'label': y,
        'pred': y_pred_batch,
    })

    # For each run: was any batch flagged? (run-level detection)
    run_summary = df.groupby(['run_id', 'attack_type']).agg(
        total_batches=('pred', 'size'),
        flagged_batches=('pred', 'sum'),
        label=('label', 'first'),
    ).reset_index()

    run_summary['detected'] = (run_summary['flagged_batches'] > 0).astype(int)
    run_summary['flag_rate'] = (
        run_summary['flagged_batches'] / run_summary['total_batches']
    )

    # ── Per attack type ──────────────────────────────────────────
    print("\n" + "=" * 70)
    print("RUN-LEVEL DETECTION RESULTS")
    print("=" * 70)
    print(f"{'Attack Type':20s} {'Runs':>6s} {'Detected':>10s} "
          f"{'Missed':>8s} {'Rate':>8s} {'Avg Flags':>11s}")
    print("-" * 70)

    results = {}
    for atype in sorted(run_summary['attack_type'].unique()):
        subset = run_summary[run_summary['attack_type'] == atype]
        runs = len(subset)
        detected = subset['detected'].sum()
        missed = runs - detected
        rate = detected / runs * 100 if runs else 0
        avg_flags = subset['flagged_batches'].mean()
        results[atype] = {
            'runs': runs, 'detected': int(detected),
            'missed': int(missed), 'rate': rate,
            'avg_flags': avg_flags,
        }
        print(f"{atype:20s} {runs:>6d} {int(detected):>10d} "
              f"{int(missed):>8d} {rate:>7.2f}% {avg_flags:>11.1f}")

    # ── Normal baselines: false positive runs ────────────────────
    # Since we don't have "run_id" for normal (it's just the file),
    # we already saw it in the summary above.

    # ── Save detailed per-run results ────────────────────────────
    csv_path = os.path.join(HERE, 'results', 'per_run_results.csv')
    run_summary.to_csv(csv_path, index=False)
    print(f"\nPer-run results saved: {csv_path}")

    # ── Time to detection (within attack runs) ───────────────────
    print("\n" + "=" * 70)
    print("TIME-TO-DETECTION (batch number of first flag within detected run)")
    print("=" * 70)

    ttd_records = []
    for (rid, atype), group in df.groupby(['run_id', 'attack_type']):
        if atype == 'normal':
            continue
        flagged = np.where(group['pred'].values == 1)[0]
        if len(flagged) > 0:
            ttd_records.append({
                'run_id': rid,
                'attack_type': atype,
                'first_flag_batch': int(flagged[0]),
                'total_batches': len(group),
            })

    ttd_df = pd.DataFrame(ttd_records)
    if len(ttd_df) > 0:
        print(f"\n{'Attack Type':20s} {'Median TTD':>12s} {'Mean TTD':>12s} "
              f"{'Max TTD':>10s}")
        print("-" * 60)
        for atype in sorted(ttd_df['attack_type'].unique()):
            subset = ttd_df[ttd_df['attack_type'] == atype]
            print(f"{atype:20s} {subset['first_flag_batch'].median():>12.0f} "
                  f"{subset['first_flag_batch'].mean():>12.0f} "
                  f"{subset['first_flag_batch'].max():>10.0f}")

    # ── Write markdown report ────────────────────────────────────
    md = "# Run-Level Evaluation — Isolation Forest\n\n"
    md += "## Methodology\n\n"
    md += "A **run** is considered detected if at least one batch in the run\n"
    md += "is flagged as anomalous by the model. This matches operational\n"
    md += "reality: alerting only needs to fire once per attack.\n\n"
    md += "## Detection Rate Per Attack Type (Run-Level)\n\n"
    md += "| Attack Type | Total Runs | Detected | Missed | Detection Rate |\n"
    md += "|---|---|---|---|---|\n"
    for atype in ['mass_delete', 'credential_dump', 'ssh_bruteforce',
                  'sensitive_enum', 'reverse_shell', 'nmap_recon', 'kill_chain']:
        r = results.get(atype, {})
        if r:
            md += (f"| {atype} | {r['runs']} | {r['detected']} | "
                   f"{r['missed']} | {r['rate']:.1f}% |\n")

    md += "\n## Interpretation\n\n"
    md += "- **Batch-level recall was low (~5%)** because only a small\n"
    md += "  fraction of batches in each attack log contain the actual\n"
    md += "  malicious syscalls. The rest is background activity.\n"
    md += "- **Run-level detection is the operationally meaningful metric**:\n"
    md += "  we only need to fire one alert per attack.\n\n"

    with open(REPORT, 'w') as f:
        f.write(md)
    print(f"\nMarkdown report: {REPORT}")


if __name__ == '__main__':
    main()
