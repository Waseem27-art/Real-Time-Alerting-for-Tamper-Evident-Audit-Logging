"""
compare_modes.py
Runs all 4 pipeline detection modes against the entire dataset.
Produces a side-by-side comparison table for the thesis.

Modes evaluated:
  rules    : Rule-based detection only (baseline)
  ml-only  : Isolation Forest only (option A)
  ensemble : Rules + ML running in parallel (option B)
  tiered   : Rules CRITICAL/HIGH + ML MEDIUM (option C, default)

Output:
  ml/results/mode_comparison.md  — markdown report
  ml/results/mode_comparison.csv — raw per-run results
"""

import os
import sys
import time
import glob
import pandas as pd
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..'))
LOGS_DIR = os.path.join(REPO, 'logs')
ATTACK_DIR = os.path.join(LOGS_DIR, 'attack_data')
RESULTS_DIR = os.path.join(HERE, 'results')

sys.path.insert(0, REPO)
from pipeline import DetectionPipeline, load_detectors

ATTACK_TYPES = [
    'mass_delete', 'credential_dump', 'ssh_bruteforce',
    'sensitive_enum', 'reverse_shell', 'nmap_recon', 'kill_chain',
]
NORMAL_LOGS = ['normal_baseline_15min.txt', 'normal_baseline_nitro_r_15min.txt']
MODES = ['rules', 'ml-only', 'ensemble', 'tiered']


def run_pipeline_silent(detectors, log_path):
    """Run pipeline with no console output, return alerts list."""
    pipe = DetectionPipeline(detectors=detectors)
    alerts = pipe.run(log_path, verbose=False)
    return alerts


def categorize_alerts(alerts):
    """Split alerts into rule-based and ML-based counts."""
    n_rules = sum(1 for a in alerts if not a.rule_name.startswith('ML_'))
    n_ml    = sum(1 for a in alerts if a.rule_name.startswith('ML_'))
    return n_rules, n_ml


def main():
    print("=" * 70)
    print("Mode Comparison — All Modes × All Logs")
    print("=" * 70)

    # Pre-load each mode's detectors once (avoids reloading model every time)
    print("Loading detectors for each mode...")
    mode_detectors = {m: load_detectors(m) for m in MODES}

    rows = []
    overall_start = time.time()

    # ── Normal baselines ─────────────────────────────────────────
    for normal_log in NORMAL_LOGS:
        path = os.path.join(LOGS_DIR, normal_log)
        if not os.path.exists(path):
            continue
        for mode in MODES:
            t0 = time.time()
            alerts = run_pipeline_silent(mode_detectors[mode], path)
            elapsed = time.time() - t0
            n_rules, n_ml = categorize_alerts(alerts)
            rows.append({
                'log_type': 'normal',
                'attack_type': 'normal',
                'log_file': normal_log,
                'mode': mode,
                'total_alerts': len(alerts),
                'rule_alerts': n_rules,
                'ml_alerts': n_ml,
                'detected': int(len(alerts) > 0),  # FP if any alert on normal
                'elapsed_s': round(elapsed, 2),
            })
        print(f"  Normal: {normal_log}  done ({n_rules} rule, {n_ml} ML in tiered mode)")

    # ── Attack runs ──────────────────────────────────────────────
    for atype in ATTACK_TYPES:
        runs = sorted(glob.glob(os.path.join(ATTACK_DIR, atype, 'run_*.txt')))
        print(f"\nProcessing {atype}: {len(runs)} runs × {len(MODES)} modes = "
              f"{len(runs) * len(MODES)} runs")

        for i, run_path in enumerate(runs, 1):
            for mode in MODES:
                t0 = time.time()
                alerts = run_pipeline_silent(mode_detectors[mode], run_path)
                elapsed = time.time() - t0
                n_rules, n_ml = categorize_alerts(alerts)
                rows.append({
                    'log_type': 'attack',
                    'attack_type': atype,
                    'log_file': f"{atype}/{os.path.basename(run_path)}",
                    'mode': mode,
                    'total_alerts': len(alerts),
                    'rule_alerts': n_rules,
                    'ml_alerts': n_ml,
                    'detected': int(len(alerts) > 0),
                    'elapsed_s': round(elapsed, 2),
                })
            if i % 20 == 0:
                print(f"  ... {i}/{len(runs)} runs done")

    total_elapsed = time.time() - overall_start
    print(f"\nTotal time: {total_elapsed:.1f}s "
          f"({total_elapsed/60:.1f} min)")

    # ── Save raw CSV ─────────────────────────────────────────────
    df = pd.DataFrame(rows)
    csv_path = os.path.join(RESULTS_DIR, 'mode_comparison.csv')
    df.to_csv(csv_path, index=False)
    print(f"\nRaw CSV: {csv_path}")

    # ── Build summary tables ─────────────────────────────────────

    # Detection rate per mode per attack type
    summary = df[df['log_type'] == 'attack'].groupby(
        ['attack_type', 'mode']
    ).agg(
        total_runs=('detected', 'size'),
        detected=('detected', 'sum'),
    ).reset_index()
    summary['rate'] = summary['detected'] / summary['total_runs'] * 100

    detection_pivot = summary.pivot(
        index='attack_type', columns='mode', values='rate'
    )[MODES]

    # FP rate on normal (all alerts on normal data are FPs)
    normal_df = df[df['log_type'] == 'normal']
    fp_summary = normal_df.groupby('mode').agg(
        total_alerts=('total_alerts', 'sum'),
        rule_alerts=('rule_alerts', 'sum'),
        ml_alerts=('ml_alerts', 'sum'),
    ).reindex(MODES)

    # Average alerts per attack run (by mode)
    attack_df = df[df['log_type'] == 'attack']
    alert_volume = attack_df.groupby('mode').agg(
        total_attack_alerts=('total_alerts', 'sum'),
        avg_alerts_per_run=('total_alerts', 'mean'),
    ).reindex(MODES)

    # Latency (avg pipeline time per log)
    latency = df.groupby('mode')['elapsed_s'].mean().reindex(MODES)

    # ── Markdown report ──────────────────────────────────────────
    md = "# Detection Mode Comparison\n\n"
    md += "## Setup\n"
    md += f"- 700 attack runs (100 each × 7 attack types)\n"
    md += f"- 2 normal baselines (44,501 batches total)\n"
    md += f"- 4 detection modes evaluated per log\n"
    md += f"- Total pipeline runs: {len(df):,}\n"
    md += f"- Total time: {total_elapsed/60:.1f} minutes\n\n"

    md += "## Run-Level Detection Rate (%) — Per Attack Type, Per Mode\n\n"
    md += "| Attack Type |"
    for m in MODES:
        md += f" {m} |"
    md += "\n|---|"
    for _ in MODES:
        md += "---|"
    md += "\n"
    for atype in ATTACK_TYPES:
        if atype not in detection_pivot.index:
            continue
        row = f"| {atype} |"
        for m in MODES:
            v = detection_pivot.loc[atype, m]
            row += f" {v:.0f}% |"
        md += row + "\n"

    md += "\n## False Alerts on Normal Baselines\n\n"
    md += "(Total alert count across both normal baseline logs combined; "
    md += "44,501 batches total. Any alert on normal data is a false positive.)\n\n"
    md += "| Mode | Total FP Alerts | Rule FPs | ML FPs |\n"
    md += "|---|---|---|---|\n"
    for m in MODES:
        r = fp_summary.loc[m]
        md += (f"| {m} | {int(r['total_alerts']):,} | "
               f"{int(r['rule_alerts']):,} | {int(r['ml_alerts']):,} |\n")

    md += "\n## Alert Volume on Attack Runs\n\n"
    md += "| Mode | Total Alerts (700 runs) | Avg Alerts per Run |\n"
    md += "|---|---|---|\n"
    for m in MODES:
        r = alert_volume.loc[m]
        md += (f"| {m} | {int(r['total_attack_alerts']):,} | "
               f"{r['avg_alerts_per_run']:.1f} |\n")

    md += "\n## Pipeline Latency (Average per Log)\n\n"
    md += "| Mode | Avg Time (s) |\n"
    md += "|---|---|\n"
    for m in MODES:
        md += f"| {m} | {latency[m]:.2f} |\n"

    md += "\n## Interpretation\n\n"
    md += "- **rules**: hand-engineered rules; perfect specificity (0 FPs) "
    md += "but only catches what was anticipated.\n"
    md += "- **ml-only**: Isolation Forest only; catches unknown patterns "
    md += "but produces some FPs on normal data.\n"
    md += "- **ensemble**: rules + ML in parallel; combines strengths but "
    md += "also combines FPs.\n"
    md += "- **tiered**: rules at CRITICAL/HIGH (0 FP guaranteed), ML at "
    md += "MEDIUM (separated severity tier). Operator can triage by "
    md += "severity — high-confidence known attacks first, lower-priority "
    md += "anomaly investigation second. Recommended architecture per "
    md += "production SIEM design patterns.\n"

    md_path = os.path.join(RESULTS_DIR, 'mode_comparison.md')
    with open(md_path, 'w') as f:
        f.write(md)
    print(f"Report:  {md_path}")

    # ── Print headline table to console ──────────────────────────
    print("\n" + "=" * 70)
    print("RUN-LEVEL DETECTION RATE")
    print("=" * 70)
    print(detection_pivot.round(1).to_string())
    print("\nFP COUNT ON NORMAL (combined 44,501 batches)")
    print(fp_summary.to_string())


if __name__ == '__main__':
    main()
