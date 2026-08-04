#!/usr/bin/env python3
"""
methodology_2_chunk_level.py

Methodology 2 (corrected per June 5 meeting with Dr. Le):

For each (attack_run, normal_slice) pair from prepare_unified_eval.py:
  1. Take the attack run (full duration) and the matched normal slice
     (already cut to same duration as the run by prepare_unified_eval).
  2. Split BOTH into discrete (non-overlapping) 60s chunks.
     Tails shorter than 60s are kept as sub-60s chunks.
  3. Run the tiered pipeline (RuleBasedDetector + MLDetector) on the entire
     run/slice continuously (detector state preserved across chunks).
  4. Each chunk classified as "attack" or "normal" based on whether any
     alert fires within it.
  5. Confusion matrix at chunk level. Run-level rollup also reported.

TEMPORARY labeling (rule-derived, to be replaced after labeling decision):
  - All chunks of attack runs labeled "attack"
  - All chunks of normal slices labeled "normal"
  
  Dr. Le has flagged this as a methodology concern; per-chunk labels will be
  derived from attack script timestamps (or manual inspection of 3-5 runs per
  attack type) once Option A vs B is decided.

Primary metric: MCC (Yao & Shepperd 2021). F1/precision/recall/accuracy
reported for completeness.

Outputs:
  eval/results/methodology_2_chunk_level.csv  (per-chunk + per-run rollup)
  eval/results/methodology_2_chunk_level.md   (metrics report)
"""

import os
import sys
import time
import math
from pathlib import Path
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
EVAL_RESULTS = REPO_ROOT / 'eval' / 'results'
NORMAL_DIR = REPO_ROOT / 'logs'

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))
sys.path.insert(0, str(REPO_ROOT / 'rules'))
sys.path.insert(0, str(REPO_ROOT / 'ml' / 'detector'))

from log_parser import parse_log
from feature_extractor import extract_features
from rule_detector import RuleBasedDetector
from ml_detector import MLDetector, STRICT_MODEL_PATH, LEGACY_META_PATH

CHUNK_DURATION_NS = 60 * 1_000_000_000  # 60 seconds


# --------------------- chunking ---------------------

def chunk_batches(batches, chunk_duration_ns=CHUNK_DURATION_NS):
    """
    Split batches into discrete non-overlapping chunks of chunk_duration_ns.
    Anchored on the first batch's kernel_ts. Tail kept as sub-60s chunk.
    Returns list of lists of batches.
    """
    if not batches:
        return []

    anchor_ts = next((b.kernel_ts for b in batches if b.kernel_ts > 0),
                     batches[0].kernel_ts)

    chunks = []
    current_chunk = []
    current_chunk_end = anchor_ts + chunk_duration_ns

    for batch in batches:
        ts = batch.kernel_ts if batch.kernel_ts > 0 else anchor_ts
        if ts < current_chunk_end:
            current_chunk.append(batch)
        else:
            if current_chunk:
                chunks.append(current_chunk)
            current_chunk = [batch]
            current_chunk_end = ts + chunk_duration_ns

    if current_chunk:
        chunks.append(current_chunk)

    return chunks


# --------------------- evaluation ---------------------

def evaluate_pair(kind, attack_type, run_id, batches, rule_det, ml_det):
    """
    Evaluate a single attack run or normal slice at chunk granularity.
    Detector state preserved across chunks within the same run/slice.
    Returns: list of per-chunk dict records + run-level rollup dict.
    """
    rule_det.reset()
    ml_det.reset()

    chunks = chunk_batches(batches)
    chunk_records = []

    for chunk_idx, chunk in enumerate(chunks):
        rule_alerts_in_chunk = 0
        ml_anom_in_chunk = 0

        for batch in chunk:
            features = extract_features(batch)
            r_alerts = rule_det.detect(features, batch)
            if r_alerts:
                rule_alerts_in_chunk += len(r_alerts)
            if ml_det.is_batch_anomalous(features):
                ml_anom_in_chunk += 1

        chunk_duration_s = 0.0
        if len(chunk) > 1:
            chunk_duration_s = (chunk[-1].kernel_ts - chunk[0].kernel_ts) / 1e9

        rule_fired = rule_alerts_in_chunk > 0
        ml_fired = ml_anom_in_chunk > 0
        combined_fired = rule_fired or ml_fired

        chunk_records.append({
            'kind': kind,
            'attack_type': attack_type,
            'run_id': run_id,
            'chunk_index': chunk_idx,
            'chunk_batch_count': len(chunk),
            'chunk_duration_s': round(chunk_duration_s, 3),
            'rule_alerts': rule_alerts_in_chunk,
            'ml_anom_batches': ml_anom_in_chunk,
            'rule_fired': int(rule_fired),
            'ml_fired': int(ml_fired),
            'combined_fired': int(combined_fired),
        })

    run_combined_fired = any(r['combined_fired'] for r in chunk_records)
    run_rule_fired = any(r['rule_fired'] for r in chunk_records)
    run_ml_fired = any(r['ml_fired'] for r in chunk_records)

    run_rollup = {
        'kind': kind,
        'attack_type': attack_type,
        'run_id': run_id,
        'chunk_count': len(chunks),
        'run_rule_fired': int(run_rule_fired),
        'run_ml_fired': int(run_ml_fired),
        'run_combined_fired': int(run_combined_fired),
    }

    return chunk_records, run_rollup


# --------------------- metrics ---------------------

def compute_metrics(tp, fn, fp, tn):
    total = tp + fn + fp + tn
    p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
    acc = (tp + tn) / total if total > 0 else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = ((tp * tn - fp * fn) / denom) if denom > 0 else 0.0
    return {'TP': tp, 'FN': fn, 'FP': fp, 'TN': tn,
            'P': p, 'R': r, 'F1': f1, 'MCC': mcc, 'Acc': acc}


def per_type_table(records, label_col='label_attack', fired_col='combined_fired'):
    """Build per-attack-type confusion matrix."""
    df = pd.DataFrame(records)
    by_type = {}
    for attack_type, sub in df.groupby('attack_type'):
        tp = int(((sub[label_col] == 1) & (sub[fired_col] == 1)).sum())
        fn = int(((sub[label_col] == 1) & (sub[fired_col] == 0)).sum())
        fp = int(((sub[label_col] == 0) & (sub[fired_col] == 1)).sum())
        tn = int(((sub[label_col] == 0) & (sub[fired_col] == 0)).sum())
        by_type[attack_type] = compute_metrics(tp, fn, fp, tn)
    # Overall
    tp = int(((df[label_col] == 1) & (df[fired_col] == 1)).sum())
    fn = int(((df[label_col] == 1) & (df[fired_col] == 0)).sum())
    fp = int(((df[label_col] == 0) & (df[fired_col] == 1)).sum())
    tn = int(((df[label_col] == 0) & (df[fired_col] == 0)).sum())
    by_type['OVERALL'] = compute_metrics(tp, fn, fp, tn)
    return by_type


def fmt_metric_row(name, m):
    return (f"| {name} | {m['TP']} | {m['FN']} | {m['FP']} | {m['TN']} | "
            f"{m['P']:.3f} | {m['R']:.3f} | {m['F1']:.3f} | {m['MCC']:.3f} | "
            f"{m['Acc']:.3f} |")


# --------------------- main ---------------------

def main():
    print("=" * 72)
    print("METHODOLOGY 2 (corrected): CHUNK-LEVEL DETECTION")
    print("Chunk duration: 60s discrete (non-overlapping). Tail kept as sub-60s.")
    print("=" * 72)

    # Load manifests
    attack_mf = pd.read_csv(EVAL_RESULTS / 'attack_runs_manifest.csv')
    normal_mf = pd.read_csv(EVAL_RESULTS / 'normal_slices_manifest.csv')
    print(f"Loaded {len(attack_mf)} attack runs and {len(normal_mf)} normal slices")

    # Detectors
    print("Initialising detectors...")
    rule_det = RuleBasedDetector()
    # Pinned explicitly: this script's committed results were produced with the
    # strict model. Kept explicit so it stays reproducible regardless of the
    # module-level default.
    ml_det = MLDetector(model_path=STRICT_MODEL_PATH,
                        meta_path=LEGACY_META_PATH, severity='MEDIUM')
    print(f"  Rules: {type(rule_det).__name__}")
    print(f"  ML:    {type(ml_det).__name__}")

    all_chunks = []
    all_runs = []

    # Attack runs
    print(f"\nEvaluating {len(attack_mf)} attack runs...")
    t0 = time.time()
    for i, row in attack_mf.iterrows():
        batches = parse_log(row['file_path'])
        chunks, rollup = evaluate_pair(
            'attack', row['attack_type'], row['run_id'],
            batches, rule_det, ml_det
        )
        for c in chunks:
            c['label_attack'] = 1  # TEMPORARY labeling
        rollup['label_attack'] = 1
        all_chunks.extend(chunks)
        all_runs.append(rollup)
        if (i + 1) % 50 == 0:
            elapsed = time.time() - t0
            rate = (i + 1) / elapsed
            eta = (len(attack_mf) - i - 1) / rate if rate > 0 else 0
            print(f"  attack {i+1}/{len(attack_mf)} "
                  f"({rate:.1f} runs/s, ETA {eta:.0f}s)")
    print(f"  Attack runs: {time.time() - t0:.1f}s")

    # Normal slices — parse normal logs once, then slice
    print(f"\nEvaluating {len(normal_mf)} normal slices...")
    print("Parsing normal logs (cached for reuse)...")
    normal_cache = {}
    for source_file in normal_mf['source_file'].unique():
        t_p = time.time()
        normal_cache[source_file] = parse_log(source_file)
        print(f"  {source_file} ... {time.time() - t_p:.1f}s "
              f"({len(normal_cache[source_file])} batches)")

    t0 = time.time()
    for i, row in normal_mf.iterrows():
        source_batches = normal_cache[row['source_file']]
        start_idx = int(row['start_batch_idx'])
        end_idx = int(row['end_batch_idx'])
        slice_batches = source_batches[start_idx:end_idx + 1]

        chunks, rollup = evaluate_pair(
            'normal', row['attack_type'], row['pair_id'],
            slice_batches, rule_det, ml_det
        )
        for c in chunks:
            c['label_attack'] = 0  # TEMPORARY labeling
        rollup['label_attack'] = 0
        all_chunks.extend(chunks)
        all_runs.append(rollup)
        if (i + 1) % 100 == 0:
            elapsed = time.time() - t0
            rate = (i + 1) / elapsed
            eta = (len(normal_mf) - i - 1) / rate if rate > 0 else 0
            print(f"  normal {i+1}/{len(normal_mf)} "
                  f"({rate:.2f} slices/s, ETA {eta:.0f}s)")
    print(f"  Normal slices: {time.time() - t0:.1f}s")

    # Save CSVs
    chunks_df = pd.DataFrame(all_chunks)
    runs_df = pd.DataFrame(all_runs)
    chunks_csv = EVAL_RESULTS / 'methodology_2_chunk_level_chunks.csv'
    runs_csv = EVAL_RESULTS / 'methodology_2_chunk_level_runs.csv'
    chunks_df.to_csv(chunks_csv, index=False)
    runs_df.to_csv(runs_csv, index=False)

    # Metrics
    chunk_metrics = per_type_table(all_chunks, 'label_attack', 'combined_fired')
    run_metrics = per_type_table(all_runs, 'label_attack', 'run_combined_fired')

    # Console summary
    print("\n" + "=" * 72)
    print("CHUNK-LEVEL RESULTS")
    print("=" * 72)
    print(f"Total chunks: {len(chunks_df)} "
          f"(attack: {(chunks_df['label_attack']==1).sum()}, "
          f"normal: {(chunks_df['label_attack']==0).sum()})")
    print(f"{'Attack type':<20} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4} "
          f"{'P':>7} {'R':>7} {'F1':>7} {'MCC':>8} {'Acc':>7}")
    for atype, m in chunk_metrics.items():
        sep = ('-' * 78) if atype == 'OVERALL' else None
        if sep:
            print(sep)
        print(f"{atype:<20} {m['TP']:>4} {m['FN']:>4} {m['FP']:>4} {m['TN']:>4} "
              f"{m['P']:>7.3f} {m['R']:>7.3f} {m['F1']:>7.3f} "
              f"{m['MCC']:>8.3f} {m['Acc']:>7.3f}")

    print("\n" + "=" * 72)
    print("RUN-LEVEL ROLLUP (a run is 'attack' if any chunk fired)")
    print("=" * 72)
    for atype, m in run_metrics.items():
        sep = ('-' * 78) if atype == 'OVERALL' else None
        if sep:
            print(sep)
        print(f"{atype:<20} {m['TP']:>4} {m['FN']:>4} {m['FP']:>4} {m['TN']:>4} "
              f"{m['P']:>7.3f} {m['R']:>7.3f} {m['F1']:>7.3f} "
              f"{m['MCC']:>8.3f} {m['Acc']:>7.3f}")

    # Markdown report
    md = []
    md.append("# Methodology 2 (corrected): Chunk-Level Detection\n")
    md.append("Each run/slice is split into discrete non-overlapping 60s chunks. "
              "Tails shorter than 60s are kept as sub-60s chunks. "
              "Each chunk is classified independently; run-level rollup is "
              "'attack if any chunk fired'.\n")
    md.append("## Setup")
    md.append(f"- Attack runs: {len(attack_mf)}")
    md.append(f"- Normal slices: {len(normal_mf)}")
    md.append(f"- Total chunks: {len(chunks_df)} "
              f"({(chunks_df['label_attack']==1).sum()} attack, "
              f"{(chunks_df['label_attack']==0).sum()} normal)")
    md.append("- Chunk duration: 60s discrete (non-overlapping), tail < 60s kept")
    md.append("- Labels: TEMPORARY (rule-derived) — pending Dr. Le's labeling decision\n")

    md.append("## Chunk-Level Results\n")
    md.append("| Attack type | TP | FN | FP | TN | P | R | F1 | MCC | Acc |")
    md.append("|---|---|---|---|---|---|---|---|---|---|")
    for atype, m in chunk_metrics.items():
        bold = '**' if atype == 'OVERALL' else ''
        md.append(f"| {bold}{atype}{bold} | {bold}{m['TP']}{bold} | "
                  f"{bold}{m['FN']}{bold} | {bold}{m['FP']}{bold} | "
                  f"{bold}{m['TN']}{bold} | {bold}{m['P']:.3f}{bold} | "
                  f"{bold}{m['R']:.3f}{bold} | {bold}{m['F1']:.3f}{bold} | "
                  f"{bold}{m['MCC']:.3f}{bold} | {bold}{m['Acc']:.3f}{bold} |")

    md.append("\n## Run-Level Rollup\n")
    md.append("| Attack type | TP | FN | FP | TN | P | R | F1 | MCC | Acc |")
    md.append("|---|---|---|---|---|---|---|---|---|---|")
    for atype, m in run_metrics.items():
        bold = '**' if atype == 'OVERALL' else ''
        md.append(f"| {bold}{atype}{bold} | {bold}{m['TP']}{bold} | "
                  f"{bold}{m['FN']}{bold} | {bold}{m['FP']}{bold} | "
                  f"{bold}{m['TN']}{bold} | {bold}{m['P']:.3f}{bold} | "
                  f"{bold}{m['R']:.3f}{bold} | {bold}{m['F1']:.3f}{bold} | "
                  f"{bold}{m['MCC']:.3f}{bold} | {bold}{m['Acc']:.3f}{bold} |")

    md.append("\n## Notes")
    md.append("- Primary metric: MCC (Yao & Shepperd 2021).")
    md.append("- Labels are TEMPORARY: all chunks of attack runs marked 'attack', "
              "all chunks of normal slices marked 'normal'. This will be "
              "replaced once labeling approach is decided (Option A: per-type "
              "manual inspection of 3-5 representative runs, or Option B: "
              "derived from attack script timestamps).")
    md.append("- Per-chunk discrimination within attack runs (preamble = normal, "
              "burst = attack) requires the proper labels; current chunk-level "
              "FNs are partly an artifact of mislabeled normal preamble/postamble "
              "chunks within attack runs.")
    md.append("- Detector state is preserved across chunks within a run "
              "(continuous detection); chunks discretize only the evaluation "
              "axis, not the detector internals.")
    md.append("- ML signal counted at per-batch level (raw isolation forest "
              "predictions), unit-comparable to per-batch rule alerts.")

    md_path = EVAL_RESULTS / 'methodology_2_chunk_level.md'
    md_path.write_text('\n'.join(md) + '\n')

    print(f"\n✓ Per-chunk CSV:  {chunks_csv}")
    print(f"✓ Per-run CSV:    {runs_csv}")
    print(f"✓ Markdown:       {md_path}")


if __name__ == '__main__':
    main()
