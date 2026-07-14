"""
prepare_unified_eval.py

Prepares the unified evaluation dataset per Dr. Le's approved methodology
(supervisor email, 28 May): each attack run is matched 1-to-1 with a normal
slice of the same duration. The 7 attack types are how we group runs for
reporting; the unit of evaluation is the individual matched (attack, normal)
pair.

Process:
  1. For every attack log under logs/attack_data/<type>/run_*.txt, extract
     the run's duration (kernel_ts of last valid batch minus first).
  2. Parse all 4 normal logs once into batches.
  3. For each attack run, randomly pick a normal log that can fit the target
     duration, randomly pick a start position with enough remaining time, and
     walk forward to the end-batch whose timestamp matches the target. Record
     the slice as (source_file, start_batch_idx, end_batch_idx).
  4. Write two CSV manifests.

Outputs (under eval/results/):
  attack_runs_manifest.csv     : 700 attack runs with duration, file_path
  normal_slices_manifest.csv   : 700 normal slices, each paired 1-to-1 with
                                 an attack run by run_id, sharing duration

Both manifests are consumed by the downstream evaluation scripts (Chunks B
and C) so neither has to redo parsing or sampling.
"""

import os
import re
import sys
import glob
import time
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))            # /…/eval
ROOT = os.path.dirname(HERE)                                  # /…/nitro_detector
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'parser'))

from log_parser import parse_log

ATTACK_DIR = os.path.join(ROOT, 'logs', 'attack_data')
NORMAL_FILES = [
    os.path.join(ROOT, 'logs', 'normal_dataset_15min.txt'),
    os.path.join(ROOT, 'logs', 'normal_dataset_nitro_r_15min.txt'),
    os.path.join(ROOT, 'logs', 'normal_dataset_fresh_30min.txt'),
    os.path.join(ROOT, 'logs', 'normal_dataset_busy_30min.txt'),
]
ATTACK_TYPES = [
    'mass_delete', 'credential_dump', 'ssh_bruteforce',
    'sensitive_enum', 'reverse_shell', 'nmap_recon', 'kill_chain',
]
RESULTS_DIR = os.path.join(HERE, 'results')
RANDOM_SEED = 42


# ── Fast attack-run duration extraction (no full parse needed) ───────────────

_TS_PATTERN = re.compile(r'LOG_MESSAGE\s+kernel_ts_time:\s*(\d+),')


def quick_duration_and_count(filepath):
    """
    Extract just the kernel_ts values from a Nitro log to compute duration.
    Avoids the cost of full syscall parsing — we only need duration here.

    Returns: (duration_ns, total_batch_count, valid_ts_count)
    """
    with open(filepath, 'r', errors='replace') as f:
        content = f.read()
    ts_values = [int(m.group(1)) for m in _TS_PATTERN.finditer(content)]
    valid_ts = [t for t in ts_values if t > 0]
    if len(valid_ts) < 2:
        return 0, len(ts_values), len(valid_ts)
    return max(valid_ts) - min(valid_ts), len(ts_values), len(valid_ts)


# ── Normal slice extraction ──────────────────────────────────────────────────

def file_duration_ns(batches):
    """Total duration of a parsed log, in nanoseconds."""
    valid = [b.kernel_ts for b in batches if b.kernel_ts > 0]
    if len(valid) < 2:
        return 0
    return max(valid) - min(valid)


def find_slice(batches, target_ns, rng, max_attempts=20, tolerance_ns=1_000_000_000):
    """
    Find a random start position in `batches` such that the slice covers
    approximately `target_ns` nanoseconds.

    Retries up to `max_attempts` times to find a start whose actual slice
    duration is within `tolerance_ns` of `target_ns`. Normal logs have idle
    gaps that produce too-short slices when a random start lands just before
    such a gap; retrying with a different start avoids this. If no attempt
    finds a slice within tolerance, the closest attempt is returned (with
    its error reflected in duration_error_s in the manifest).

    Returns (start_idx, end_idx, actual_ns) or None if the file is too
    short to accommodate the target duration at all.
    """
    valid = [(i, b.kernel_ts) for i, b in enumerate(batches) if b.kernel_ts > 0]
    if len(valid) < 2:
        return None

    file_end_ts = valid[-1][1]
    candidates = [i for i, ts in valid if ts + target_ns <= file_end_ts]
    if not candidates:
        return None

    best_result = None
    best_error = float('inf')

    for _ in range(max_attempts):
        start_idx = int(rng.choice(candidates))
        start_ts = batches[start_idx].kernel_ts
        target_end_ts = start_ts + target_ns

        end_idx = start_idx
        for j in range(start_idx, len(batches)):
            b = batches[j]
            if b.kernel_ts > 0 and b.kernel_ts > target_end_ts:
                break
            end_idx = j

        actual_end_ts = batches[end_idx].kernel_ts
        if actual_end_ts == 0:
            for j in range(end_idx, start_idx - 1, -1):
                if batches[j].kernel_ts > 0:
                    actual_end_ts = batches[j].kernel_ts
                    break

        actual_ns = actual_end_ts - start_ts
        error_ns = abs(actual_ns - target_ns)

        if error_ns <= tolerance_ns:
            return (start_idx, end_idx, actual_ns)

        if error_ns < best_error:
            best_error = error_ns
            best_result = (start_idx, end_idx, actual_ns)

    return best_result


# ── Preflight sanity checks ──────────────────────────────────────────────────

def preflight():
    issues = []
    if not os.path.isdir(ATTACK_DIR):
        issues.append(f"Attack dir not found: {ATTACK_DIR}")
    for atype in ATTACK_TYPES:
        d = os.path.join(ATTACK_DIR, atype)
        if not os.path.isdir(d):
            issues.append(f"Attack type dir not found: {d}")
    for nf in NORMAL_FILES:
        if not os.path.exists(nf):
            issues.append(f"Normal log not found: {nf}")
    if issues:
        print("Preflight failed:")
        for i in issues:
            print(f"  - {i}")
        sys.exit(1)


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    preflight()

    print("=" * 70)
    print("UNIFIED EVALUATION — DATA PREPARATION")
    print("=" * 70)
    print(f"  Attack dir:    {ATTACK_DIR}")
    print(f"  Normal files:  {len(NORMAL_FILES)}")
    print(f"  Output dir:    {RESULTS_DIR}")
    print(f"  Random seed:   {RANDOM_SEED}")
    print()

    # ── Step 1: Measure attack durations (fast pass, no full parse) ─────────
    print("Step 1: Measuring attack run durations (quick scan)...")
    attack_records = []
    t_total = time.time()
    for atype in ATTACK_TYPES:
        files = sorted(glob.glob(os.path.join(ATTACK_DIR, atype, 'run_*.txt')))
        if not files:
            print(f"  [WARN] {atype}: no run_*.txt found")
            continue
        print(f"  {atype:18s} {len(files):>3d} runs ...", end=' ', flush=True)
        t0 = time.time()
        for f in files:
            duration_ns, batch_count, valid_count = quick_duration_and_count(f)
            attack_records.append({
                'run_id': f"{atype}/{os.path.basename(f).replace('.txt', '')}",
                'attack_type': atype,
                'file_path': f,
                'duration_s': round(duration_ns / 1e9, 3),
                'duration_ns': duration_ns,
                'batch_count': batch_count,
                'valid_ts_count': valid_count,
            })
        print(f"done in {time.time()-t0:.1f}s")
    print(f"  Step 1 total: {time.time()-t_total:.1f}s, {len(attack_records)} runs measured")

    if not attack_records:
        print("No attack runs found — aborting.")
        sys.exit(1)

    df_attack = pd.DataFrame(attack_records)

    # Per-attack-type duration statistics
    print("\n  Duration statistics per attack type (seconds):")
    stats = df_attack.groupby('attack_type')['duration_s'].describe()[
        ['count', 'mean', 'min', 'max', 'std']
    ]
    print(stats.round(2).to_string())

    # ── Step 2: Parse all 4 normal logs once ────────────────────────────────
    print("\nStep 2: Parsing normal logs (full parse — needed for slicing)...")
    normal_data = {}
    for nf in NORMAL_FILES:
        print(f"  {os.path.basename(nf)} ...", end=' ', flush=True)
        t0 = time.time()
        batches = parse_log(nf)
        normal_data[nf] = batches
        dur_s = file_duration_ns(batches) / 1e9
        print(f"done in {time.time()-t0:.1f}s  ({len(batches)} batches, {dur_s:.0f}s span)")

    # ── Step 3: Build the normal-slice manifest (1-to-1 with attack runs) ──
    print("\nStep 3: Sampling matched-duration normal slices...")
    rng = np.random.default_rng(RANDOM_SEED)

    normal_durations = {nf: file_duration_ns(b) for nf, b in normal_data.items()}

    normal_records = []
    skipped = []
    for attack_rec in attack_records:
        target_ns = attack_rec['duration_ns']
        target_s = attack_rec['duration_s']

        if target_ns == 0:
            skipped.append((attack_rec['run_id'], 'zero duration'))
            continue

        # Normal files that can fit this target duration
        candidate_files = [nf for nf, d in normal_durations.items() if d >= target_ns]
        if not candidate_files:
            skipped.append((attack_rec['run_id'], f'no normal file long enough (need {target_s}s)'))
            continue

        chosen_file = candidate_files[int(rng.integers(len(candidate_files)))]
        result = find_slice(normal_data[chosen_file], target_ns, rng)
        if result is None:
            skipped.append((attack_rec['run_id'], 'find_slice returned None'))
            continue

        start_idx, end_idx, actual_ns = result
        actual_s = actual_ns / 1e9
        normal_records.append({
            'pair_id': attack_rec['run_id'],
            'attack_type': attack_rec['attack_type'],
            'source_file': chosen_file,
            'start_batch_idx': start_idx,
            'end_batch_idx': end_idx,
            'target_duration_s': target_s,
            'actual_duration_s': round(actual_s, 3),
            'duration_error_s': round(abs(actual_s - target_s), 3),
        })

    df_normal = pd.DataFrame(normal_records)
    print(f"  Matched {len(df_normal)} normal slices to attack runs")
    if skipped:
        print(f"  Skipped {len(skipped)} attack runs:")
        for run_id, reason in skipped[:5]:
            print(f"    - {run_id}: {reason}")
        if len(skipped) > 5:
            print(f"    ... ({len(skipped)-5} more)")

    # ── Step 4: Save manifests + summary ────────────────────────────────────
    attack_csv = os.path.join(RESULTS_DIR, 'attack_runs_manifest.csv')
    normal_csv = os.path.join(RESULTS_DIR, 'normal_slices_manifest.csv')
    df_attack.to_csv(attack_csv, index=False)
    df_normal.to_csv(normal_csv, index=False)

    print("\n" + "=" * 70)
    print("MANIFESTS WRITTEN")
    print("=" * 70)
    print(f"  attack_runs_manifest.csv   : {len(df_attack)} rows -> {attack_csv}")
    print(f"  normal_slices_manifest.csv : {len(df_normal)} rows -> {normal_csv}")

    if len(df_normal) > 0:
        print(f"\n  Duration-match error (s):")
        print(f"    max:    {df_normal['duration_error_s'].max():.3f}")
        print(f"    mean:   {df_normal['duration_error_s'].mean():.3f}")
        print(f"    median: {df_normal['duration_error_s'].median():.3f}")

        large_err = df_normal[df_normal['duration_error_s'] > 1.0]
        if len(large_err) > 0:
            print(f"  [WARN] {len(large_err)} pairs have duration error > 1s "
                  f"(coarse-batch boundary effect; acceptable but worth noting)")

        # Normal file usage breakdown
        usage = df_normal['source_file'].apply(os.path.basename).value_counts()
        print(f"\n  Normal-file usage (how often each file was sampled):")
        for fname, n in usage.items():
            print(f"    {fname:40s} {n} slices")

    print(f"\nTotal time: {time.time()-t_total:.1f}s")


if __name__ == '__main__':
    main()
