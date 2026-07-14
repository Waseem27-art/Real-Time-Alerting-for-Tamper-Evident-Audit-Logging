#!/usr/bin/env python3
"""
build_fresh_verify.py

Compress FRESH attack captures for pipeline verification, using the EXACT
same logic as build_optionc_runs.py (imported, not reimplemented), but:
  - reads from a separate fresh-capture tree (no touching logs/attack_data)
  - writes to a separate output tree (no touching optionc_data/ or the manifest)

So the 800-run training set and the shared manifest are never modified.

Layout expected (same as logs/attack_data/):
  <FRESH_IN>/<type>/run_NNN.txt
  <FRESH_IN>/<type>/run_NNN_ground_truth.jsonl

Usage:
  python3 eval/build_fresh_verify.py \
      --in  ~/nitro_detector/logs/fresh_verify_raw \
      --out ~/nitro_detector/eval/fresh_verify
"""

import os
import sys
import glob
import argparse
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# Reuse the real compression logic — identical L_NS, padding, anchor conversion.
from build_optionc_runs import build_compressed_attack_run, ATTACK_TYPES


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--in', dest='in_dir', required=True,
                    help='fresh raw-capture tree: <in>/<type>/run_NNN.txt + _ground_truth.jsonl')
    ap.add_argument('--out', dest='out_dir', required=True,
                    help='output tree for compressed fresh runs (isolated from optionc_data)')
    ap.add_argument('--types', nargs='*', default=None,
                    help='subset of attack types to process (default: any type dir found)')
    args = ap.parse_args()

    in_root = os.path.expanduser(args.in_dir)
    out_root = os.path.expanduser(args.out_dir)
    os.makedirs(out_root, exist_ok=True)

    # Which types to look for: explicit subset, else any known type with a dir present.
    if args.types:
        types = args.types
    else:
        types = [t for t in ATTACK_TYPES if os.path.isdir(os.path.join(in_root, t))]
        # also allow novel/unknown type dirs not in ATTACK_TYPES (for OOD later)
        for d in sorted(os.listdir(in_root)):
            full = os.path.join(in_root, d)
            if os.path.isdir(full) and d not in types:
                types.append(d)

    if not types:
        print(f"No type subdirectories found under {in_root}")
        print(f"Expected: {in_root}/<type>/run_NNN.txt")
        return

    print(f"Fresh input : {in_root}")
    print(f"Output tree : {out_root}")
    print(f"Types       : {', '.join(types)}\n")

    grand_ok, grand_fail = 0, 0
    for atype in types:
        type_dir = os.path.join(in_root, atype)
        if not os.path.isdir(type_dir):
            print(f"  SKIP {atype}: not found ({type_dir})")
            continue
        out_dir = os.path.join(out_root, atype)
        os.makedirs(out_dir, exist_ok=True)

        log_files = sorted(glob.glob(os.path.join(type_dir, 'run_*.txt')))
        log_files = [f for f in log_files if not f.endswith('_ground_truth.jsonl')]

        ok, fail = 0, 0
        for log_path in log_files:
            run_id = Path(log_path).stem
            gt_path = log_path.replace('.txt', '_ground_truth.jsonl')
            compressed, info = build_compressed_attack_run(log_path, gt_path)
            if compressed is None:
                print(f"  FAIL {atype}/{run_id}: {info}")
                fail += 1
                continue
            out_path = os.path.join(out_dir, f'{run_id}.txt')
            with open(out_path, 'w') as f:
                f.write(compressed)
            print(f"  OK   {atype}/{run_id}  "
                  f"(attack {info['attack_duration_s']:.2f}s, "
                  f"window {info['window_duration_s']:.2f}s, "
                  f"{info['batch_count']} batches)")
            ok += 1
        print(f"  → {atype}: {ok} ok, {fail} fail\n")
        grand_ok += ok
        grand_fail += fail

    print(f"=== Done: {grand_ok} compressed, {grand_fail} failed ===")
    print(f"Compressed runs in: {out_root}/<type>/")
    print(f"\nNext: run the two-stage pipeline on them, e.g.")
    for atype in types:
        print(f"  python3 eval/two_stage_pipeline.py --dir {out_root}/{atype}/ --true-type {atype}")


if __name__ == '__main__':
    main()
