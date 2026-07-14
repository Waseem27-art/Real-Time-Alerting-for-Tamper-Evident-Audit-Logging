#!/usr/bin/env python3
"""
calibrate_tau_fresh.py

Calibrate the UNKNOWN threshold tau for a given Stage-2 subset, using FRESH
known-type captures as the calibration set.

Logic: the fresh runs are known types (mass_delete, ssh_bruteforce, ...), so
their top-class prediction SHOULD be accepted, not rejected. This sweeps tau and
reports, across all fresh runs pooled:
  - top-class accuracy (does the RF predict the right type, ignoring tau)
  - how many correct predictions survive each tau (retained-correct)
  - how many correct predictions get wrongly rejected to UNKNOWN (lost-correct)
  - the confidence distribution split by correct vs incorrect top-class

The right tau keeps correct predictions while still leaving room to reject
genuinely novel attacks later (OOD). This gives a data-driven tau instead of
the placeholder 0.5.

Usage:
  python3 eval/calibrate_tau_fresh.py --subset sum_max \
      --fresh-root eval/fresh_verify \
      --types mass_delete ssh_bruteforce reverse_shell
"""

import os, sys, json, argparse
from pathlib import Path
import numpy as np, joblib

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO)); sys.path.insert(0, str(REPO / 'parser'))
sys.path.insert(0, str(REPO / 'ml' / 'detector'))
from log_parser import parse_log
from feature_extractor import extract_features

RES = REPO / 'ml' / 'results'
BASE_FEATURES = [
    'size','total_syscalls','unique_pids','unique_paths','unique_fds',
    'count_unlink','count_execve','count_chmod','count_clone','count_read',
    'count_write','count_openat','count_kill','count_ptrace','count_mmap',
    'count_mprotect','count_connect','count_socket','count_rename','count_setuid',
    'count_setgid','unique_syscall_types','sensitive_path_access','log_path_access',
]
TAU_GRID = [0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50, 0.55, 0.60]


def aggregate_full(batches):
    per = [[float(int(extract_features(b)[f])) for f in BASE_FEATURES] for b in batches]
    M = np.array(per, dtype=np.float64)
    if M.shape[0] == 0:
        return np.zeros(len(BASE_FEATURES)*3)
    s, mx, mn = M.sum(0), M.max(0), M.mean(0)
    v = np.empty(len(BASE_FEATURES)*3)
    for i in range(len(BASE_FEATURES)):
        v[3*i], v[3*i+1], v[3*i+2] = s[i], mx[i], mn[i]
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--subset', required=True, choices=['sum','sum_max','all','max_mean'])
    ap.add_argument('--fresh-root', default='eval/fresh_verify')
    ap.add_argument('--types', nargs='+', required=True)
    args = ap.parse_args()

    if args.subset == 'all':
        clf = joblib.load(RES / 'classifier_random_forest.joblib'); cols = None
    else:
        clf = joblib.load(RES / f'classifier_random_forest_{args.subset}.joblib')
        cols = json.load(open(RES / f'classifier_meta_{args.subset}.json'))['columns']
    classes = list(clf.classes_)
    print(f"Subset={args.subset}  n_features={len(cols) if cols else 72}\n")

    # Collect (true_type, top_pred, top_conf, is_correct) for every fresh run
    recs = []
    for t in args.types:
        folder = REPO / args.fresh_root / t
        for p in sorted(folder.glob('run_*.txt')):
            vec = aggregate_full(list(parse_log(str(p))))
            X = (vec if cols is None else vec[cols]).reshape(1, -1)
            proba = clf.predict_proba(X)[0]
            ti = int(np.argmax(proba))
            recs.append((t, classes[ti], float(proba[ti]), classes[ti] == t))

    conf = np.array([r[2] for r in recs])
    correct = np.array([r[3] for r in recs])
    n = len(recs)
    print(f"Fresh runs pooled: {n}   top-class accuracy: {correct.sum()}/{n} = {correct.mean():.2f}\n")

    # Confidence split
    print("=== Confidence by correctness (top-class) ===")
    if correct.sum():
        c = conf[correct]
        print(f"  correct   (n={correct.sum():2d}): mean={c.mean():.3f} min={c.min():.3f} max={c.max():.3f}")
    if (~correct).sum():
        w = conf[~correct]
        print(f"  incorrect (n={(~correct).sum():2d}): mean={w.mean():.3f} min={w.min():.3f} max={w.max():.3f}")
    print()

    # tau sweep
    print("=== tau sweep on fresh known-type runs ===")
    print(f"{'tau':>5} {'retained':>9} {'ret-correct':>12} {'lost-correct':>13} {'kept-wrong':>11}")
    print('-'*54)
    for tau in TAU_GRID:
        keep = conf >= tau
        ret_correct = int((keep & correct).sum())   # correct preds that pass tau (good)
        lost_correct = int((~keep & correct).sum())  # correct preds rejected to UNKNOWN (bad)
        kept_wrong = int((keep & ~correct).sum())    # wrong preds that pass tau (bad, but these are the confusion-cluster ones)
        print(f"{tau:>5.2f} {int(keep.sum()):>9d} {ret_correct:>12d} {lost_correct:>13d} {kept_wrong:>11d}")

    print("\nRead: pick the highest tau that keeps 'lost-correct' near 0.")
    print("That retains known types now, while still rejecting low-confidence novel")
    print("attacks later. reverse_shell errors (confusion cluster) will show as either")
    print("lost-correct or kept-wrong depending on tau — that's the known limitation,")
    print("not a tau failure.")


if __name__ == '__main__':
    main()
