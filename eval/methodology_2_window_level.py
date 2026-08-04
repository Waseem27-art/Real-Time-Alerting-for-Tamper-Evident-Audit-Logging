#!/usr/bin/env python3
"""
Methodology 2: Window-Level Detection — Tiered Pipeline
Per Dr. Le's May 22 unified framework.

Evaluated at TWO thresholds:
  - N >= 1  : any anomalous batch in a 60s window fires (sanity check;
              should reproduce M1 run-level results exactly)
  - N >= 10 : Dr. Le's specified threshold

A run is flagged 'attack' if any 60s sliding window contains >= N
anomalous batches (batches that fired at least one alert).

Inputs:  eval/results/attack_runs_manifest.csv
         eval/results/normal_slices_manifest.csv
Outputs: eval/results/methodology_2_window_level.csv
         eval/results/methodology_2_window_level.md
"""

import csv
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from parser.log_parser import parse_log
from parser.feature_extractor import extract_features
from rules.rule_detector import RuleBasedDetector
from ml.detector.ml_detector import MLDetector, STRICT_MODEL_PATH, LEGACY_META_PATH

WINDOW_NS  = 60 * 1_000_000_000   # 60 seconds
THRESHOLDS = [1, 10]              # evaluated at both

RESULTS_DIR     = PROJECT_ROOT / 'eval' / 'results'
ATTACK_MANIFEST = RESULTS_DIR / 'attack_runs_manifest.csv'
NORMAL_MANIFEST = RESULTS_DIR / 'normal_slices_manifest.csv'
OUT_CSV         = RESULTS_DIR / 'methodology_2_window_level.csv'
OUT_MD          = RESULTS_DIR / 'methodology_2_window_level.md'


def load_manifest(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def mcc(tp, fn, fp, tn):
    num = tp * tn - fp * fn
    denom_sq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    return num / (denom_sq ** 0.5) if denom_sq > 0 else 0.0


def f1_score(tp, fn, fp):
    if tp + fp == 0 or tp + fn == 0:
        return 0.0
    p = tp / (tp + fp)
    r = tp / (tp + fn)
    return 2 * p * r / (p + r) if (p + r) else 0.0


def window_max(timestamps, window_ns=WINDOW_NS):
    """Peak count over any 60s sliding window. Threshold applied later."""
    ts = sorted(t for t in timestamps if t and t > 0)
    if not ts:
        return 0
    max_count = 0
    left = 0
    for right in range(len(ts)):
        while ts[right] - ts[left] > window_ns:
            left += 1
        count = right - left + 1
        if count > max_count:
            max_count = count
    return max_count


def run_pipeline(batches, rule_det, ml_det):
    rule_ts, ml_ts = [], []
    rule_total = ml_total = 0
    for batch in batches:
        features = extract_features(batch)
        r_alerts = rule_det.detect(features, batch)
        if r_alerts:
            rule_ts.append(batch.kernel_ts)
            rule_total += len(r_alerts)
        # ML: count RAW anomalous batches, not windowed alerts.
        # MLDetector internally uses 60s/N=10 to collapse 10 anomalous batches
        # into ONE alert (good for operator UX). At the eval layer we want
        # per-batch comparability with rules, so we bypass the windowing and
        # query the raw isolation forest signal directly.
        m_anom = ml_det.is_batch_anomalous(features)
        if m_anom:
            ml_ts.append(batch.kernel_ts)
            ml_total += 1
    return rule_ts, ml_ts, rule_total, ml_total


def evaluate_pair(batches, rule_det, ml_det):
    rule_det.reset()
    ml_det.reset()
    rule_ts, ml_ts, rule_total, ml_total = run_pipeline(batches, rule_det, ml_det)
    combined_ts = sorted(set(rule_ts) | set(ml_ts))

    rule_max = window_max(rule_ts)
    ml_max   = window_max(ml_ts)
    comb_max = window_max(combined_ts)

    result = {
        'rule_alerts':          rule_total,
        'ml_alerts':            ml_total,
        'rule_anom_batches':    len(rule_ts),
        'ml_anom_batches':      len(ml_ts),
        'rule_max_window':      rule_max,
        'ml_max_window':        ml_max,
        'combined_max_window':  comb_max,
    }
    for n in THRESHOLDS:
        result[f'rule_window_fired_n{n}']     = int(rule_max >= n)
        result[f'ml_window_fired_n{n}']       = int(ml_max >= n)
        result[f'combined_window_fired_n{n}'] = int(comb_max >= n)
    return result


def aggregate_and_emit(per_run, threshold, attack_types, header):
    """Print + return markdown lines for one threshold's confusion matrix and contribution tables."""
    md_lines = []
    md_lines.append("")
    md_lines.append(f"## Threshold N >= {threshold}")
    md_lines.append("")
    md_lines.append("### Per-Attack-Type Confusion Matrix and Metrics")
    md_lines.append("")
    md_lines.append("| Attack type | TP | FN | FP | TN | Precision | Recall | F1 | MCC | Accuracy |")
    md_lines.append("|---|---|---|---|---|---|---|---|---|---|")

    print()
    print("-" * len(header))
    print(f"--- N >= {threshold} ---")
    print(header)
    print("-" * len(header))

    totals = {'tp': 0, 'fn': 0, 'fp': 0, 'tn': 0}
    contrib_rows = []
    detfp_rows = []
    fire_key = f'combined_window_fired_n{threshold}'
    rule_key = f'rule_window_fired_n{threshold}'
    ml_key   = f'ml_window_fired_n{threshold}'

    for at in attack_types:
        atk = [r for r in per_run if r['kind'] == 'attack' and r['attack_type'] == at]
        nrm = [r for r in per_run if r['kind'] == 'normal' and r['attack_type'] == at]

        tp = sum(r[fire_key] for r in atk)
        fn = len(atk) - tp
        fp = sum(r[fire_key] for r in nrm)
        tn = len(nrm) - fp

        p = tp / (tp + fp) if tp + fp else 0.0
        r_ = tp / (tp + fn) if tp + fn else 0.0
        f = f1_score(tp, fn, fp)
        m = mcc(tp, fn, fp, tn)
        acc = (tp + tn) / (tp + fn + fp + tn) if (tp + fn + fp + tn) else 0.0

        print(f"{at:<18} {tp:>4} {fn:>4} {fp:>4} {tn:>4}  {p:>6.3f}  {r_:>6.3f}  {f:>6.3f}  {m:>7.3f}  {acc:>6.3f}")
        md_lines.append(f"| {at} | {tp} | {fn} | {fp} | {tn} | {p:.3f} | {r_:.3f} | {f:.3f} | {m:.3f} | {acc:.3f} |")

        rule_only     = sum(1 for r in atk if r[rule_key] and not r[ml_key])
        ml_only       = sum(1 for r in atk if r[ml_key]   and not r[rule_key])
        both          = sum(1 for r in atk if r[rule_key] and r[ml_key])
        neither_alone = sum(1 for r in atk if not r[rule_key] and not r[ml_key])
        contrib_rows.append((at, rule_only, ml_only, both, neither_alone))

        rule_fp     = sum(r[rule_key] for r in nrm)
        ml_fp       = sum(r[ml_key]   for r in nrm)
        comb_fp     = sum(r[fire_key] for r in nrm)
        detfp_rows.append((at, rule_fp, ml_fp, comb_fp))

        totals['tp'] += tp; totals['fn'] += fn; totals['fp'] += fp; totals['tn'] += tn

    op  = totals['tp'] / (totals['tp'] + totals['fp']) if totals['tp'] + totals['fp'] else 0.0
    or_ = totals['tp'] / (totals['tp'] + totals['fn']) if totals['tp'] + totals['fn'] else 0.0
    of  = f1_score(totals['tp'], totals['fn'], totals['fp'])
    om  = mcc(totals['tp'], totals['fn'], totals['fp'], totals['tn'])
    n_total = sum(totals.values())
    oacc = (totals['tp'] + totals['tn']) / n_total if n_total else 0.0

    print("-" * len(header))
    print(f"{'OVERALL':<18} {totals['tp']:>4} {totals['fn']:>4} {totals['fp']:>4} {totals['tn']:>4}  "
          f"{op:>6.3f}  {or_:>6.3f}  {of:>6.3f}  {om:>7.3f}  {oacc:>6.3f}")

    md_lines.append(f"| **OVERALL** | **{totals['tp']}** | **{totals['fn']}** | **{totals['fp']}** | **{totals['tn']}** | "
                    f"**{op:.3f}** | **{or_:.3f}** | **{of:.3f}** | **{om:.3f}** | **{oacc:.3f}** |")

    md_lines.append("")
    md_lines.append("### Per-Detector Contribution (Attack Runs)")
    md_lines.append("")
    md_lines.append("| Attack type | Rule only | ML only | Both | Neither alone |")
    md_lines.append("|---|---|---|---|---|")
    for at, ro, mo, bo, na in contrib_rows:
        md_lines.append(f"| {at} | {ro} | {mo} | {bo} | {na} |")

    md_lines.append("")
    md_lines.append("### Per-Detector False Positives (Normal Slices)")
    md_lines.append("")
    md_lines.append("| Attack type (matched) | Rule FP | ML FP | Combined FP |")
    md_lines.append("|---|---|---|---|")
    for at, rfp, mfp, efp in detfp_rows:
        md_lines.append(f"| {at} | {rfp} | {mfp} | {efp} |")

    return md_lines


def main():
    print("=" * 72)
    print("METHODOLOGY 2: WINDOW-LEVEL DETECTION — Tiered Pipeline")
    print(f"Window: {WINDOW_NS // 1_000_000_000}s sliding · Thresholds: {THRESHOLDS}")
    print("=" * 72)

    attack_rows = load_manifest(ATTACK_MANIFEST)
    normal_rows = load_manifest(NORMAL_MANIFEST)
    print(f"Loaded {len(attack_rows)} attack runs and {len(normal_rows)} normal slices")

    print("Initialising detectors...")
    rule_det = RuleBasedDetector()
    # Pinned explicitly: this script's committed results were produced with the
    # strict model. Kept explicit so it stays reproducible regardless of the
    # module-level default.
    ml_det   = MLDetector(model_path=STRICT_MODEL_PATH,
                          meta_path=LEGACY_META_PATH, severity='MEDIUM')
    print(f"  Rules: {type(rule_det).__name__}")
    print(f"  ML:    {type(ml_det).__name__}")

    per_run = []

    # ---------- ATTACK RUNS ----------
    print(f"Evaluating {len(attack_rows)} attack runs...")
    t_start = time.time()
    for i, row in enumerate(attack_rows, 1):
        if i % 50 == 0:
            elapsed = time.time() - t_start
            rate = i / elapsed if elapsed > 0 else 0
            eta  = (len(attack_rows) - i) / rate if rate > 0 else 0
            print(f"  attack {i}/{len(attack_rows)} ({rate:.1f} runs/s, ETA {eta:.0f}s)")
        batches = parse_log(row['file_path'])
        result = evaluate_pair(batches, rule_det, ml_det)  
        result.update({
            'kind': 'attack',
            'attack_type': row['attack_type'],
            'run_id': row['run_id'],
            'log_path': row['file_path'],
        })
        per_run.append(result)
    attack_time = time.time() - t_start
    print(f"  Attack runs: {attack_time:.1f}s")

    # ---------- NORMAL SLICES (cached parse) ----------
    print(f"Evaluating {len(normal_rows)} normal slices...")
    print("Parsing normal logs (cached for reuse)...")
    parsed = {}
    for lp in sorted({r['source_file'] for r in normal_rows}):
        t0 = time.time()
        parsed[lp] = parse_log(lp)
        print(f"  {lp} ... {time.time()-t0:.1f}s ({len(parsed[lp])} batches)")

    t_start = time.time()
    for i, row in enumerate(normal_rows, 1):
        if i % 100 == 0:
            elapsed = time.time() - t_start
            rate = i / elapsed if elapsed > 0 else 0
            eta  = (len(normal_rows) - i) / rate if rate > 0 else 0
            print(f"  normal {i}/{len(normal_rows)} ({rate:.2f} slices/s, ETA {eta:.0f}s)")
        all_batches = parsed[row['source_file']]
        start_idx = int(row['start_batch_idx'])
        end_idx   = int(row['end_batch_idx'])
        batches  = all_batches[start_idx:end_idx + 1]   # inclusive end
        result = evaluate_pair(batches, rule_det, ml_det)
        result.update({
            'kind': 'normal',
            'attack_type': row['attack_type'],
            'run_id': row['pair_id'],
            'log_path': row['source_file'],
        })
        per_run.append(result)
    normal_time = time.time() - t_start
    print(f"  Normal slices: {normal_time:.1f}s")

    # ---------- PER-RUN CSV ----------
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    base_fields = ['kind', 'attack_type', 'run_id', 'log_path',
                   'rule_alerts', 'ml_alerts',
                   'rule_anom_batches', 'ml_anom_batches',
                   'rule_max_window', 'ml_max_window', 'combined_max_window']
    fire_fields = []
    for n in THRESHOLDS:
        fire_fields.extend([f'rule_window_fired_n{n}',
                            f'ml_window_fired_n{n}',
                            f'combined_window_fired_n{n}'])
    fieldnames = base_fields + fire_fields

    with open(OUT_CSV, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(per_run)

    # ---------- AGGREGATE & PRINT ----------
    attack_types = sorted({r['attack_type'] for r in per_run if r['kind'] == 'attack'})

    print()
    print("=" * 72)
    print("RESULTS (M2: 60s sliding window)")
    print("=" * 72)
    header = (f"{'Attack type':<18} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4}  "
              f"{'P':>6}  {'R':>6}  {'F1':>6}  {'MCC':>7}  {'Acc':>6}")

    md = []
    md.append("# Methodology 2: Window-Level Detection — Tiered Pipeline")
    md.append("")
    md.append("A run is flagged 'attack' if any 60s sliding window contains >= N anomalous batches.")
    md.append("Pipeline: RuleBasedDetector (R01–R05) + MLDetector.")
    md.append("")
    md.append("## Setup")
    md.append(f"- Attack runs: {len(attack_rows)} (7 types × 100 runs)")
    md.append(f"- Normal slices: {len(normal_rows)} (per-run duration matched)")
    md.append(f"- Window: 60s sliding, anchored on each anomalous-batch kernel_ts")
    md.append(f"- Thresholds evaluated: {THRESHOLDS}")
    md.append(f"  - N >= 1 reproduces M1 run-level (sanity check)")
    md.append(f"  - N >= 10 is Dr. Le's specified threshold")
    md.append(f"- ML model: isolation_forest_strict.joblib (contamination=0.001)")
    md.append(f"- Runtime: {attack_time:.0f}s attack + {normal_time:.0f}s normal "
              f"= {attack_time + normal_time:.0f}s total")

    for threshold in THRESHOLDS:
        md.extend(aggregate_and_emit(per_run, threshold, attack_types, header))

    md.append("")
    md.append("## Notes")
    md.append("- Primary metric: MCC (Yao & Shepperd 2021, arXiv:2103.10201) — robust to class balance.")
    md.append("- F1 reported for comparability with prior literature.")
    md.append("- Window: 60s sliding over kernel_ts; fires if >= N anomalous batches.")
    md.append("- A batch counts at most once per detector per window (multi-alert batches deduped).")
    md.append("- 'Combined': a batch counts once if either detector fired on it (set union).")
    md.append("- Run-level decision = `combined_window_fired_n{N}`.")
    md.append("- 'Both' (contribution table) = rule_window_fired AND ml_window_fired (each crossed threshold independently).")
    md.append("- N>=1 should reproduce M1 confusion matrix exactly — any deviation indicates a bug.")
    md.append("- N>=10 is Dr. Le's spec; threshold gap reveals which attacks have sparse vs dense anomaly bursts.")
    md.append("- R03 confound (see `rules/results/r03_methodology_finding.md`) — SSH host-key cluster fires 3 rule alerts within milliseconds. With N>=1 it always fires; with N>=10 it depends on whether the broader run contains enough other anomalous batches to clear threshold.")

    with open(OUT_MD, 'w') as f:
        f.write("\n".join(md) + "\n")

    print()
    print(f"✓ Per-run CSV:     {OUT_CSV}")
    print(f"✓ Markdown report: {OUT_MD}")
    print(f"Total time: {attack_time + normal_time:.1f}s")


if __name__ == '__main__':
    main()
