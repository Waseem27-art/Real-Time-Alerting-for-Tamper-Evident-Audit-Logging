#!/usr/bin/env python3
"""
two_stage_pipeline.py

End-to-end two-stage detection on captured runs:
  Stage 1 (Isolation Forest): is this run an attack?  (anomaly gate)
  Stage 2 (Random Forest)   : if attack, which type?  (or UNKNOWN below tau)

--subset selects a capture-invariant feature representation, loading
classifier_random_forest_<subset>.joblib + classifier_meta_<subset>.json
(tau is read from that metadata).

The locked default is --subset sum: the 24 capture-invariant sum features
(tau=0.40). Choices are sum / sum_max / all / max_mean; because argparse
defaults to 'sum' and does not accept None, the legacy 72-feature branch in
load_stage2() (classifier_random_forest.joblib, tau=0.5) is not reachable from
the CLI and is retained only for reference.

Usage:
  python3 eval/two_stage_pipeline.py --dir eval/fresh_verify/mass_delete/ --true-type mass_delete
  python3 eval/two_stage_pipeline.py --dir eval/fresh_verify/mass_delete/ --true-type mass_delete --subset sum
  python3 eval/two_stage_pipeline.py --run  eval/fresh_verify/mass_delete/run_001.txt --true-type mass_delete --subset sum
"""

import os, sys, json, argparse
from pathlib import Path
import numpy as np, joblib

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / 'parser'))
sys.path.insert(0, str(REPO_ROOT / 'ml' / 'detector'))

from log_parser import parse_log
from feature_extractor import extract_features
from ml_detector import MLDetector

# Stage 1 (production IF)
IF_MODEL = REPO_ROOT / 'ml' / 'results' / 'isolation_forest_optionc.joblib'
IF_META  = REPO_ROOT / 'ml' / 'results' / 'model_metadata_optionc.json'
THRESHOLD_N = 7

RES = REPO_ROOT / 'ml' / 'results'

BASE_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone', 'count_read',
    'count_write', 'count_openat', 'count_kill', 'count_ptrace', 'count_mmap',
    'count_mprotect', 'count_connect', 'count_socket', 'count_rename', 'count_setuid',
    'count_setgid', 'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]


def aggregate_full(batches):
    """72-dim vector: sum,max,mean interleaved per base feature (matches training)."""
    per_batch = [[float(int(extract_features(b)[f])) for f in BASE_FEATURES] for b in batches]
    M = np.array(per_batch, dtype=np.float64)
    if M.shape[0] == 0:
        return np.zeros(len(BASE_FEATURES) * 3)
    sums, maxs, means = M.sum(0), M.max(0), M.mean(0)
    vec = np.empty(len(BASE_FEATURES) * 3)
    for i in range(len(BASE_FEATURES)):
        vec[3*i], vec[3*i+1], vec[3*i+2] = sums[i], maxs[i], means[i]
    return vec


def load_stage2(subset):
    """Return (model, columns, tau). columns=None means use all 72."""
    # LEGACY / UNREACHABLE from the CLI. argparse defaults --subset to 'sum' and
    # does not accept None, so this branch never executes in normal use. It loads
    # the superseded 72-feature model (τ=0.5) and is retained only for reference.
    # The production path is the 'sum' branch below: 24 sum features, τ from
    # classifier_meta_sum.json (0.40).
    if subset is None:
        model = joblib.load(RES / 'classifier_random_forest.joblib')
        return model, None, 0.5
    model = joblib.load(RES / f'classifier_random_forest_{subset}.joblib')
    meta = json.load(open(RES / f'classifier_meta_{subset}.json'))
    return model, meta['columns'], meta.get('tau', 0.5)


def run_pipeline(log_path, if_detector, clf, cols, tau):
    batches = list(parse_log(str(log_path)))
    if_detector.reset()
    anom = sum(1 for b in batches if if_detector.is_batch_anomalous(extract_features(b)))
    is_attack = anom >= THRESHOLD_N

    r = {'run': Path(log_path).name, 'n_batches': len(batches), 'anom': anom,
         'stage1': 'ATTACK' if is_attack else 'normal',
         'top': None, 'conf': None, 'final': None}
    if is_attack:
        vec = aggregate_full(batches)
        X = (vec if cols is None else vec[cols]).reshape(1, -1)
        proba = clf.predict_proba(X)[0]
        classes = list(clf.classes_)
        ti = int(np.argmax(proba))
        r['top'] = classes[ti]
        r['conf'] = float(proba[ti])
        r['final'] = classes[ti] if r['conf'] >= tau else 'UNKNOWN'
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run')
    ap.add_argument('--dir')
    ap.add_argument('--true-type', default=None)
    ap.add_argument('--subset', default='sum', choices=['sum', 'sum_max', 'all', 'max_mean'])
    ap.add_argument('--tau', type=float, default=None, help='override tau')
    args = ap.parse_args()
    if not args.run and not args.dir:
        ap.error('provide --run or --dir')

    print(f"Stage 1 (IF): {IF_MODEL.name}  [threshold_n={THRESHOLD_N}]")
    if_detector = MLDetector(model_path=str(IF_MODEL), meta_path=str(IF_META), severity='HIGH')
    clf, cols, tau = load_stage2(args.subset)
    if args.tau is not None:
        tau = args.tau
    sub_label = args.subset or 'all(72, original)'
    print(f"Stage 2 (RF): subset={sub_label}  n_features={len(cols) if cols else 72}  tau={tau}")
    print(f"  classes: {', '.join(clf.classes_)}\n")

    files = [Path(args.run)] if args.run else sorted(Path(args.dir).glob('*.txt'))

    print(f"{'run':<20} {'anom':>5} {'stage1':>7}  {'top_pred':<16} {'conf':>6}  {'final':<16} {'✓/✗'}")
    print('-' * 84)
    top_correct = final_correct = n_attack = 0
    for f in files:
        r = run_pipeline(f, if_detector, clf, cols, tau)
        mark = ''
        if args.true_type and r['stage1'] == 'ATTACK':
            n_attack += 1
            top_correct += int(r['top'] == args.true_type)
            final_correct += int(r['final'] == args.true_type)
            mark = '✓' if r['final'] == args.true_type else '✗'
        elif args.true_type and r['stage1'] == 'normal':
            mark = '✗ (missed)'
        conf = f"{r['conf']:.3f}" if r['conf'] is not None else '  -  '
        print(f"{r['run']:<20} {r['anom']:>5} {r['stage1']:>7}  "
              f"{str(r['top'] or '-'):<16} {conf:>6}  {str(r['final'] or '-'):<16} {mark}")

    if args.true_type and n_attack:
        print(f"\nTop-class correct (ignoring tau): {top_correct}/{n_attack}"
              f"   |   Final correct (with tau={tau}): {final_correct}/{n_attack}")

    if args.run and files:
        r = run_pipeline(files[0], if_detector, clf, cols, tau)
        if r['top']:
            vec = aggregate_full(list(parse_log(str(files[0]))))
            X = (vec if cols is None else vec[cols]).reshape(1, -1)
            proba = clf.predict_proba(X)[0]
            print("\nFull confidence breakdown:")
            for c, p in sorted(zip(clf.classes_, proba), key=lambda kv: -kv[1]):
                print(f"  {c:<18} {p:.3f}  {'█' * int(p*40)}")


if __name__ == '__main__':
    main()
