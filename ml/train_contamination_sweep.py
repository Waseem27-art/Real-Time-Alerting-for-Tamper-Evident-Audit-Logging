"""
train_contamination_sweep.py
Trains Isolation Forest at multiple contamination values and compares
detection rate vs FP rate. Outputs a comparison report.

Usage: python3 ml/train_contamination_sweep.py
"""

import os
import sys
import time
import json
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

HERE = os.path.dirname(os.path.abspath(__file__))
DATASET = os.path.join(HERE, 'results', 'dataset.npz')
OUTPUT_DIR = os.path.join(HERE, 'results')
REPORT = os.path.join(OUTPUT_DIR, 'contamination_sweep.md')

CONTAMINATION_VALUES = [0.01, 0.001, 0.0001]


def evaluate_run_level(model, X, y, attack_type, run_id):
    """Aggregate predictions to run level and return per-type results."""
    y_pred = (model.predict(X) == -1).astype(int)

    df = pd.DataFrame({
        'run_id': run_id,
        'attack_type': attack_type,
        'label': y,
        'pred': y_pred,
    })

    run_summary = df.groupby(['run_id', 'attack_type']).agg(
        total_batches=('pred', 'size'),
        flagged_batches=('pred', 'sum'),
        label=('label', 'first'),
    ).reset_index()

    run_summary['detected'] = (run_summary['flagged_batches'] > 0).astype(int)

    results = {}
    for atype in sorted(run_summary['attack_type'].unique()):
        subset = run_summary[run_summary['attack_type'] == atype]
        runs = len(subset)
        detected = int(subset['detected'].sum())
        results[atype] = {
            'runs': runs,
            'detected': detected,
            'rate': detected / runs * 100 if runs else 0,
            'avg_flagged_batches': float(subset['flagged_batches'].mean()),
        }

    # Also compute batch-level FP rate on normal data
    normal_mask = (y == 0)
    fp = int(y_pred[normal_mask].sum())
    total_normal = int(normal_mask.sum())
    fp_rate = fp / total_normal * 100 if total_normal else 0

    return results, fp, total_normal, fp_rate


def main():
    print("Loading dataset...")
    data = np.load(DATASET, allow_pickle=True)
    X = data['X']
    y = data['y']
    attack_type = data['attack_type']
    run_id = data['run_id']

    X_normal = X[y == 0]
    X_train, _ = train_test_split(X_normal, test_size=0.2, random_state=42)
    print(f"Training set: {len(X_train):,} normal batches\n")

    all_results = {}

    for c in CONTAMINATION_VALUES:
        print("=" * 60)
        print(f"CONTAMINATION = {c}")
        print("=" * 60)

        model = IsolationForest(
            n_estimators=100,
            contamination=c,
            random_state=42,
            n_jobs=-1,
        )
        t0 = time.time()
        model.fit(X_train)
        train_time = time.time() - t0

        t0 = time.time()
        results, fp, total_normal, fp_rate = evaluate_run_level(
            model, X, y, attack_type, run_id)
        eval_time = time.time() - t0

        print(f"Train: {train_time:.2f}s  Eval: {eval_time:.2f}s\n")

        # Per-type print
        print(f"{'Attack Type':20s} {'Runs':>6s} {'Detected':>10s} {'Rate':>8s}")
        print("-" * 50)
        for atype in ['mass_delete', 'credential_dump', 'ssh_bruteforce',
                      'sensitive_enum', 'reverse_shell', 'nmap_recon',
                      'kill_chain']:
            r = results.get(atype, {})
            if r:
                print(f"{atype:20s} {r['runs']:>6d} {r['detected']:>10d} "
                      f"{r['rate']:>7.1f}%")
        print()
        print(f"FP on normal: {fp:,} / {total_normal:,} = {fp_rate:.2f}%")
        print()

        all_results[c] = {
            'per_attack': results,
            'fp_count': fp,
            'normal_total': total_normal,
            'fp_rate': fp_rate,
            'train_time': train_time,
        }

        # Save the contamination=0.001 model for use in the pipeline
        if c == 0.001:
            model_path = os.path.join(OUTPUT_DIR, 'isolation_forest_strict.joblib')
            joblib.dump(model, model_path)
            print(f"Saved strict model to: {model_path}\n")

    # ── Markdown report ──────────────────────────────────────────
    md = "# Contamination Parameter Sweep — Isolation Forest\n\n"
    md += "## Test Setup\n"
    md += f"- Training samples: {len(X_train):,} normal batches\n"
    md += f"- Total evaluation samples: {len(X):,} batches\n"
    md += f"- Attack runs: 700 (100 each across 7 types)\n"
    md += f"- Normal batches: {(y==0).sum():,}\n\n"

    md += "## Run-Level Detection Rate (%) by Contamination\n\n"
    md += "| Attack Type | c=0.01 | c=0.001 | c=0.0001 |\n"
    md += "|---|---|---|---|\n"
    for atype in ['mass_delete', 'credential_dump', 'ssh_bruteforce',
                  'sensitive_enum', 'reverse_shell', 'nmap_recon',
                  'kill_chain']:
        row = f"| {atype} |"
        for c in CONTAMINATION_VALUES:
            r = all_results[c]['per_attack'].get(atype, {})
            row += f" {r.get('rate', 0):.0f}% |"
        md += row + "\n"

    md += "\n## False Positive Rate on Normal Baseline\n\n"
    md += "| Contamination | FP count | Normal total | FP rate |\n"
    md += "|---|---|---|---|\n"
    for c in CONTAMINATION_VALUES:
        r = all_results[c]
        md += (f"| {c} | {r['fp_count']:,} | {r['normal_total']:,} | "
               f"{r['fp_rate']:.2f}% |\n")

    md += "\n## Average Flagged Batches per Detected Attack Run\n\n"
    md += "| Attack Type | c=0.01 | c=0.001 | c=0.0001 |\n"
    md += "|---|---|---|---|\n"
    for atype in ['mass_delete', 'credential_dump', 'ssh_bruteforce',
                  'sensitive_enum', 'reverse_shell', 'nmap_recon',
                  'kill_chain']:
        row = f"| {atype} |"
        for c in CONTAMINATION_VALUES:
            r = all_results[c]['per_attack'].get(atype, {})
            row += f" {r.get('avg_flagged_batches', 0):.1f} |"
        md += row + "\n"

    md += "\n## Interpretation\n"
    md += "- **Lower contamination** = stricter threshold = fewer FPs but possibly missed attacks.\n"
    md += "- **Higher contamination** = looser threshold = better recall but more FP noise.\n"
    md += "- The 'avg flagged per detected run' shows how many anomalous batches are produced per attack — useful for windowed-alerting design.\n"

    with open(REPORT, 'w') as f:
        f.write(md)
    print(f"\nReport written to: {REPORT}")

    # Also save raw JSON
    json_path = os.path.join(OUTPUT_DIR, 'contamination_sweep.json')
    with open(json_path, 'w') as f:
        json.dump(all_results, f, indent=2, default=str)
    print(f"Raw data: {json_path}")


if __name__ == '__main__':
    main()
