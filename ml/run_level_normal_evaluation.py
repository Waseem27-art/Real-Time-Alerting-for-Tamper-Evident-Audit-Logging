"""
run_level_normal_evaluation.py
Run-level evaluation on NORMAL data (per Dr. Le's request, May 5 meeting).

Slices normal datasets into 1-minute time windows based on kernel timestamps.
Each window is treated as one "run" — same evaluation logic as attack runs.

A normal run is a FALSE POSITIVE if any batch within the window is flagged
as anomalous by the model. This mirrors the attack-side run-level metric.

Output: ml/results/run_level_normal.md
"""

import os
import sys
import time
import numpy as np
import pandas as pd
import joblib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..'))
LOGS_DIR = os.path.join(REPO, 'logs')
RESULTS_DIR = os.path.join(HERE, 'results')
MODEL_PATH = os.path.join(RESULTS_DIR, 'isolation_forest_strict.joblib')

sys.path.insert(0, os.path.join(REPO, 'parser'))
from log_parser import parse_log
from feature_extractor import extract_features

NUMERIC_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone',
    'count_read', 'count_write', 'count_openat', 'count_kill',
    'count_ptrace', 'count_mmap', 'count_mprotect', 'count_connect',
    'count_socket', 'count_rename', 'count_setuid', 'count_setgid',
    'unique_syscall_types',
    'sensitive_path_access', 'log_path_access',
]

NORMAL_DATASETS = [
    'normal_baseline_15min.txt',
    'normal_baseline_nitro_r_15min.txt',
]

# 1-minute windows expressed in kernel timestamp nanoseconds
WINDOW_NS = 60 * 1_000_000_000


def batch_to_vector(batch):
    feats = extract_features(batch)
    return [int(feats[f]) for f in NUMERIC_FEATURES], feats['kernel_ts']


def slice_into_windows(batches_with_ts, window_ns):
    """
    Slice batches into time windows.
    Returns list of (window_id, [batch_indices], start_ts, end_ts).
    Batches with kernel_ts == 0 (init batches) are placed in window 0.
    """
    # Find first non-zero timestamp to anchor windowing
    first_ts = None
    for _, ts in batches_with_ts:
        if ts > 0:
            first_ts = ts
            break
    if first_ts is None:
        return [(0, list(range(len(batches_with_ts))), 0, 0)]

    windows = {}
    for idx, (_, ts) in enumerate(batches_with_ts):
        if ts == 0:
            wid = 0
        else:
            wid = (ts - first_ts) // window_ns + 1
        windows.setdefault(wid, []).append(idx)

    return [
        (wid, indices,
         min(batches_with_ts[i][1] for i in indices if batches_with_ts[i][1] > 0)
            if any(batches_with_ts[i][1] > 0 for i in indices) else 0,
         max(batches_with_ts[i][1] for i in indices))
        for wid, indices in sorted(windows.items())
    ]


def main():
    print("=" * 70)
    print("Run-Level Normal Evaluation (1-min windows)")
    print("=" * 70)

    print(f"Loading model: {MODEL_PATH}")
    model = joblib.load(model_path := MODEL_PATH)

    all_window_results = []

    for dataset in NORMAL_DATASETS:
        path = os.path.join(LOGS_DIR, dataset)
        if not os.path.exists(path):
            print(f"  SKIP: {path} not found")
            continue

        print(f"\nParsing {dataset}...")
        batches = parse_log(path)
        print(f"  {len(batches)} batches")

        # Extract features + timestamps
        batches_with_ts = [batch_to_vector(b) for b in batches]

        # Slice into 1-minute windows
        windows = slice_into_windows(batches_with_ts, WINDOW_NS)
        print(f"  Sliced into {len(windows)} 1-minute windows")

        # Predict on all batches at once (fast)
        X = np.array([v for v, _ in batches_with_ts], dtype=np.int64)
        y_pred = (model.predict(X) == -1).astype(int)

        # Aggregate by window
        for wid, indices, start_ts, end_ts in windows:
            window_preds = y_pred[indices]
            n_batches = len(indices)
            n_flagged = int(window_preds.sum())
            detected = int(n_flagged > 0)

            all_window_results.append({
                'dataset': dataset,
                'window_id': int(wid),
                'batches_in_window': n_batches,
                'flagged_batches': n_flagged,
                'flag_rate': round(n_flagged / n_batches * 100, 2) if n_batches else 0,
                'detected_as_attack': detected,
            })

    # ── Build summary ────────────────────────────────────────────
    df = pd.DataFrame(all_window_results)

    print("\n" + "=" * 70)
    print("RESULTS BY DATASET")
    print("=" * 70)
    print(f"{'Dataset':40s} {'Windows':>10s} {'False Positive':>18s} {'FP Rate':>10s}")
    print("-" * 80)

    summary_by_dataset = {}
    for dataset in NORMAL_DATASETS:
        subset = df[df['dataset'] == dataset]
        if len(subset) == 0:
            continue
        total = len(subset)
        fps = int(subset['detected_as_attack'].sum())
        fp_rate = fps / total * 100 if total else 0
        summary_by_dataset[dataset] = {
            'windows': total,
            'fps': fps,
            'fp_rate': fp_rate,
        }
        print(f"{dataset:40s} {total:>10d} {fps:>18d} {fp_rate:>9.1f}%")

    # Overall
    total_windows = len(df)
    total_fps = int(df['detected_as_attack'].sum())
    overall_fp_rate = total_fps / total_windows * 100 if total_windows else 0

    print("-" * 80)
    print(f"{'TOTAL':40s} {total_windows:>10d} {total_fps:>18d} {overall_fp_rate:>9.1f}%")

    # ── Save CSV ─────────────────────────────────────────────────
    csv_path = os.path.join(RESULTS_DIR, 'run_level_normal.csv')
    df.to_csv(csv_path, index=False)
    print(f"\nPer-window CSV: {csv_path}")

    # ── Write markdown report ────────────────────────────────────
    md = "# Run-Level Evaluation on Normal Data\n\n"
    md += "## Methodology\n\n"
    md += "Normal datasets sliced into **1-minute time windows** based on kernel timestamps.\n"
    md += "Each window is treated as one 'run' for evaluation purposes.\n\n"
    md += "A normal window is counted as a **false positive** if at least one batch\n"
    md += "within the window is flagged as anomalous by the model. This mirrors\n"
    md += "the run-level metric used for attack data.\n\n"
    md += f"Model: `isolation_forest_strict.joblib` (contamination=0.001)\n\n"
    md += f"Window size: 1 minute ({WINDOW_NS:,} ns)\n\n"

    md += "## Results Per Dataset\n\n"
    md += "| Dataset | Windows | False Positives | FP Rate |\n"
    md += "|---|---|---|---|\n"
    for dataset, stats in summary_by_dataset.items():
        md += (f"| {dataset} | {stats['windows']} | {stats['fps']} | "
               f"{stats['fp_rate']:.1f}% |\n")
    md += (f"| **Total** | **{total_windows}** | **{total_fps}** | "
           f"**{overall_fp_rate:.1f}%** |\n\n")

    md += "## Comparison to Attack Run-Level Detection\n\n"
    md += "| Data | Run-Level Detection Rate |\n"
    md += "|---|---|\n"
    md += "| Attack runs (700 total) | 100% (correct detections) |\n"
    md += (f"| Normal windows ({total_windows} total) | {overall_fp_rate:.1f}% "
           f"(false positives) |\n\n")

    md += "## Per-Window Breakdown\n\n"
    md += "Distribution of flagged-batch counts within each normal window:\n\n"
    md += f"- Windows with 0 flagged batches: {(df['flagged_batches'] == 0).sum()}\n"
    md += f"- Windows with 1-5 flagged batches: {((df['flagged_batches'] > 0) & (df['flagged_batches'] <= 5)).sum()}\n"
    md += f"- Windows with 6-20 flagged batches: {((df['flagged_batches'] > 5) & (df['flagged_batches'] <= 20)).sum()}\n"
    md += f"- Windows with >20 flagged batches: {(df['flagged_batches'] > 20).sum()}\n\n"

    md += "## Interpretation\n\n"
    md += "This evaluation addresses Dr. Le's concern from the May 5 meeting:\n"
    md += "*if any batch in a normal window is flagged, the run-level metric\n"
    md += "would mark the entire window as an attack — potentially producing\n"
    md += "100% false-positive rate even with low per-batch FP.*\n\n"
    md += (f"Result: with contamination=0.001 and 1-min windows, "
           f"{total_fps} of {total_windows} normal windows ({overall_fp_rate:.1f}%) "
           f"would be flagged as attacks at run level.\n")

    md_path = os.path.join(RESULTS_DIR, 'run_level_normal.md')
    with open(md_path, 'w') as f:
        f.write(md)
    print(f"Report: {md_path}")


if __name__ == '__main__':
    main()
