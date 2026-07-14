#!/usr/bin/env python3
"""
ood_evaluate.py

Out-of-distribution (novel attack) evaluation for the two-stage pipeline.

These attacks are NOT in the 8 training types, so there is no "correct" class.
We measure the two things that actually matter for OOD:

  Stage 1 (detection): does the Isolation Forest flag the novel attack as
           anomalous? (Does detection generalise to attacks it never trained on?)

  Stage 2 (classification): for the flagged runs, does the classifier return
           UNKNOWN (correct — it should abstain on a novel attack), or does it
           force-fit one of the 8 known types (and if so, which, at what
           confidence)? This directly shows the tau limitation.

For each novel attack type, reports:
  - Stage 1 detection rate (flagged anomalous / total)
  - Stage 2 outcome distribution: UNKNOWN vs each known-type mislabel
  - mean confidence, and how many mislabels sat above vs below tau

Usage:
  python3 eval/ood_evaluate.py --ood-root eval/ood_data \
      --types cpu_compute priv_esc_enum log_tamper cron_persist
"""

import os, sys, json, argparse
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import joblib

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO)); sys.path.insert(0, str(REPO / 'parser'))
sys.path.insert(0, str(REPO / 'ml' / 'detector'))
from log_parser import parse_log
from feature_extractor import extract_features
from ml_detector import MLDetector

RES = REPO / 'ml' / 'results'
IF_MODEL = str(RES / 'isolation_forest_optionc.joblib')
IF_META  = str(RES / 'model_metadata_optionc.json')
CLF_MODEL = str(RES / 'classifier_random_forest_sum.joblib')
CLF_META  = str(RES / 'classifier_meta_sum.json')
THRESHOLD_N = 7

BASE_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone', 'count_read',
    'count_write', 'count_openat', 'count_kill', 'count_ptrace', 'count_mmap',
    'count_mprotect', 'count_connect', 'count_socket', 'count_rename', 'count_setuid',
    'count_setgid', 'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]


def sum_vector(batches, cols=None):
    # Returns the 24 per-run SUM features in training order. The sum model was
    # trained on exactly these 24 values, so no column sub-selection is needed
    # (cols is accepted for signature compatibility but ignored).
    sums = np.zeros(len(BASE_FEATURES), dtype=np.float64)
    for b in batches:
        f = extract_features(b)
        for i, k in enumerate(BASE_FEATURES):
            sums[i] += float(int(f[k]))
    return sums.reshape(1, -1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ood-root', default='eval/ood_data')
    ap.add_argument('--types', nargs='+', required=True)
    ap.add_argument('--tau', type=float, default=None)
    args = ap.parse_args()

    if_det = MLDetector(model_path=IF_MODEL, meta_path=IF_META, severity='HIGH')
    clf = joblib.load(CLF_MODEL)
    meta = json.load(open(CLF_META))
    cols = meta['columns']
    classes = list(clf.classes_)
    tau = args.tau if args.tau is not None else float(meta.get('tau', 0.40))

    print(f"OOD evaluation — two-stage pipeline on novel attacks")
    print(f"Stage 1: {os.path.basename(IF_MODEL)} (threshold_n={THRESHOLD_N})")
    print(f"Stage 2: {os.path.basename(CLF_MODEL)} (sum features, tau={tau})")
    print(f"Known classes: {', '.join(classes)}\n")

    summary_rows = []
    for atype in args.types:
        folder = REPO / args.ood_root / atype
        runs = sorted(folder.glob('run_*.txt'))
        if not runs:
            print(f"[{atype}] no runs found in {folder}")
            continue

        detected = 0
        outcomes = Counter()          # 'UNKNOWN' or a known class name
        confidences = []
        mislabel_above_tau = 0
        mislabel_below_tau = 0

        for rp in runs:
            batches = list(parse_log(str(rp)))
            # Stage 1: count anomalous batches
            if_det.reset()
            anom = sum(1 for b in batches if if_det.is_batch_anomalous(extract_features(b)))
            is_attack = anom >= THRESHOLD_N
            if not is_attack:
                outcomes['(not detected)'] += 1
                continue
            detected += 1
            # Stage 2: classify
            X = sum_vector(batches, cols)
            proba = clf.predict_proba(X)[0]
            ti = int(np.argmax(proba))
            conf = float(proba[ti])
            confidences.append(conf)
            if conf >= tau:
                outcomes[classes[ti]] += 1      # forced into a known type
                mislabel_above_tau += 1
            else:
                outcomes['UNKNOWN'] += 1
                mislabel_below_tau += 1

        n = len(runs)
        det_rate = detected / n if n else 0
        unknown_n = outcomes.get('UNKNOWN', 0)
        unknown_rate = unknown_n / detected if detected else 0
        mean_conf = np.mean(confidences) if confidences else 0.0

        print(f"{'='*66}")
        print(f"[{atype}]  {n} runs")
        print(f"  Stage 1 detection : {detected}/{n} flagged anomalous ({det_rate*100:.0f}%)")
        print(f"  Stage 2 on detected runs:")
        print(f"    UNKNOWN (correct abstain) : {unknown_n}/{detected} ({unknown_rate*100:.0f}%)")
        # show the mislabels
        mislabels = {k: v for k, v in outcomes.items()
                     if k not in ('UNKNOWN', '(not detected)')}
        if mislabels:
            print(f"    Forced into known types   :")
            for k, v in sorted(mislabels.items(), key=lambda kv: -kv[1]):
                print(f"        {k:<18} {v}")
        print(f"  Mean top-class confidence : {mean_conf:.3f}")
        print(f"  (mislabels above tau={tau}: {mislabel_above_tau}, "
              f"below tau -> UNKNOWN: {mislabel_below_tau})")

        summary_rows.append({
            'type': atype, 'n': n, 'detected': detected,
            'detection_rate': round(det_rate, 3),
            'unknown': unknown_n, 'unknown_rate_of_detected': round(unknown_rate, 3),
            'mean_confidence': round(mean_conf, 3),
            'top_mislabel': (max(mislabels, key=mislabels.get) if mislabels else None),
        })

    # compact summary table
    print(f"\n{'='*66}")
    print(f"SUMMARY")
    print(f"{'type':<16} {'n':>3} {'detect%':>8} {'UNKNOWN%':>9} {'meanConf':>9} {'top mislabel':<16}")
    print('-'*66)
    for r in summary_rows:
        print(f"{r['type']:<16} {r['n']:>3} {r['detection_rate']*100:>7.0f}% "
              f"{r['unknown_rate_of_detected']*100:>8.0f}% {r['mean_confidence']:>9.3f} "
              f"{str(r['top_mislabel'] or '-'):<16}")

    # save JSON
    out = REPO / 'eval' / 'results' / 'ood_results.json'
    json.dump(summary_rows, open(out, 'w'), indent=2)
    print(f"\nSaved: {out}")


if __name__ == '__main__':
    main()
