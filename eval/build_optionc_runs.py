"""
build_optionc_runs.py — Option C compressed-run builder.

For each attack log:
  1. Read run_<N>_ground_truth.jsonl to get clock_anchor and attack_start/end wall_ts
  2. Grep the eBPF log for the anchor marker path; extract its kernel_ts
  3. Convert wall_ts → kernel_ts via the anchor
  4. Extract batches in [attack_start - 2s, attack_end + 2s]
  5. Pad symmetrically with surrounding batches to L=12s
  6. Write compressed run to optionc_data/<type>/run_<N>.txt

For each normal log:
  Split into non-overlapping 12s windows, write each as a normal run.

Outputs:
  eval/optionc_data/<type>/run_<N>.txt          (compressed attack runs)
  eval/optionc_data/normal/run_<source>_<idx>.txt  (matched normal runs)
  eval/results/optionc_manifest.csv             (manifest for evaluation)
"""

import os
import re
import sys
import json
import glob
import csv
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# Configurable input dirs (override via env vars when running on Kali side)
ATTACK_DATA_DIR = os.environ.get('ATTACK_DATA_DIR', os.path.join(ROOT, 'logs', 'attack_data'))
NORMAL_LOGS = [
    os.path.join(ROOT, 'logs', 'normal_dataset_15min.txt'),
    os.path.join(ROOT, 'logs', 'normal_dataset_nitro_r_15min.txt'),
    os.path.join(ROOT, 'logs', 'normal_dataset_fresh_30min.txt'),
    os.path.join(ROOT, 'logs', 'normal_dataset_busy_30min.txt'),
]
OUTPUT_DIR = os.path.join(HERE, 'optionc_data')
MANIFEST = os.path.join(HERE, 'results', 'optionc_manifest.csv')

# Option C parameters
L_NS = 12_000_000_000          # 12 seconds in nanoseconds (Option C window length)
PADDING_NS = 2_000_000_000     # 2 seconds attack envelope on each side

ATTACK_TYPES = [
    'credential_dump', 'mass_delete', 'sensitive_enum',
    'reverse_shell', 'ssh_bruteforce', 'kill_chain',
    'r04_mass_chmod', 'r05_ptrace',
]
# Normal runs excluded from the manifest due to known contamination during collection.
# Document the cause for each entry.
EXCLUDED_NORMAL_RUNS = {
    # /etc/shadow read at batch 16845/16868 — accidental manual sudo cat during
    # data collection, fires R02 on the full-length scan. R02 doesn't fire at
    # L=12s (grace period), but exclude from ML training data.
    'run_normal_dataset_fresh_30min_105.txt',
}
# Regex: capture each LOG_MESSAGE header with its kernel_ts
BATCH_HEADER_RE = re.compile(
    r'(LOG_MESSAGE kernel_ts_time:\s*(\d+)[^\n]*\n)'
)


def find_batch_positions(log_text):
    """Return list of (kernel_ts, byte_offset) for each LOG_MESSAGE in the file."""
    positions = []
    for m in BATCH_HEADER_RE.finditer(log_text):
        kts = int(m.group(2))
        positions.append((kts, m.start()))
    return positions


def find_anchor_kernel_ts(log_text, marker_path, positions):
    """
    Find the kernel_ts of the batch that contains marker_path.
    Returns kernel_ts in ns, or None if marker not found.
    """
    idx = log_text.find(marker_path)
    if idx == -1:
        return None
    # Find the batch whose start position is the largest <= idx
    anchor_kts = None
    for kts, pos in positions:
        if pos <= idx:
            anchor_kts = kts
        else:
            break
    return anchor_kts


def extract_window(log_text, positions, start_kts, end_kts):
    """Extract raw log text containing all batches with kernel_ts in [start_kts, end_kts]."""
    # Filter positions in range
    in_range = [(kts, pos) for kts, pos in positions if start_kts <= kts <= end_kts]
    if not in_range:
        return ''
    first_pos = in_range[0][1]
    # Find the byte offset right before the NEXT batch after the last in-range
    last_in_range_kts = in_range[-1][0]
    next_pos = len(log_text)
    for kts, pos in positions:
        if kts > end_kts:
            next_pos = pos
            break
    return log_text[first_pos:next_pos]


def build_compressed_attack_run(log_path, gt_path):
    """
    Build one compressed run from an attack log + GT file.
    Returns (compressed_text, info_dict) or (None, error_msg).
    """
    if not os.path.exists(gt_path):
        return None, f"missing GT file: {gt_path}"

    # Parse GT
    anchor_wall_ts = None
    anchor_marker = None
    attack_start_wall_ts = None
    attack_end_wall_ts = None

    with open(gt_path) as f:
        for line in f:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get('event') == 'clock_anchor':
                anchor_wall_ts = rec['wall_ts']
                anchor_marker = rec['marker_path']
            elif rec.get('event') == 'attack_start':
                attack_start_wall_ts = rec['wall_ts']
            elif rec.get('event') == 'attack_end':
                attack_end_wall_ts = rec['wall_ts']

    if None in (anchor_wall_ts, anchor_marker, attack_start_wall_ts, attack_end_wall_ts):
        return None, f"incomplete GT: anchor={anchor_wall_ts is not None}, marker={anchor_marker is not None}, start={attack_start_wall_ts is not None}, end={attack_end_wall_ts is not None}"

    # Read log
    with open(log_path) as f:
        log_text = f.read()

    positions = find_batch_positions(log_text)
    if not positions:
        return None, "no LOG_MESSAGE batches found"

    # Find anchor kernel_ts
    anchor_kts = find_anchor_kernel_ts(log_text, anchor_marker, positions)
    if anchor_kts is None or anchor_kts == 0:
        # Fallback: use first non-zero kernel_ts and align to attack_start_wall_ts
        # This is less accurate (depends on Nitro startup timing) but usable.
        non_zero = [kts for kts, _ in positions if kts > 0]
        if not non_zero:
            return None, "no valid kernel_ts in log"
        anchor_kts = non_zero[0]
        # Best-effort: assume the first valid batch is roughly at anchor_wall_ts
        # (small bias, absorbed by the 2s padding)

    # Convert wall_ts to kernel_ts
    def wall_to_kernel(wall_ts):
        delta_s = wall_ts - anchor_wall_ts
        return anchor_kts + int(delta_s * 1e9)

    attack_start_kts = wall_to_kernel(attack_start_wall_ts)
    attack_end_kts = wall_to_kernel(attack_end_wall_ts)

    # Initial window: [start - 2s, end + 2s]
    win_start = attack_start_kts - PADDING_NS
    win_end = attack_end_kts + PADDING_NS

    # Pad to L=12s symmetrically if shorter
    current_duration = win_end - win_start
    if current_duration < L_NS:
        deficit = L_NS - current_duration
        pad_left = deficit // 2
        pad_right = deficit - pad_left
        win_start -= pad_left
        win_end += pad_right

    # Clamp to available log range
    available_min = min(kts for kts, _ in positions if kts > 0)
    available_max = max(kts for kts, _ in positions)
    if win_start < available_min:
        # Shift window right
        shift = available_min - win_start
        win_start += shift
        win_end += shift
    if win_end > available_max:
        # Shift window left
        shift = win_end - available_max
        win_start = max(available_min, win_start - shift)
        win_end = available_max

    compressed = extract_window(log_text, positions, win_start, win_end)

    info = {
        'anchor_kts': anchor_kts,
        'anchor_wall_ts': anchor_wall_ts,
        'attack_start_kts': attack_start_kts,
        'attack_end_kts': attack_end_kts,
        'window_start_kts': win_start,
        'window_end_kts': win_end,
        'window_duration_s': (win_end - win_start) / 1e9,
        'attack_duration_s': (attack_end_kts - attack_start_kts) / 1e9,
        'batch_count': len([k for k, _ in positions if win_start <= k <= win_end]),
    }
    return compressed, info


def split_normal_log(log_path):
    """Split a normal log into non-overlapping L_NS windows."""
    with open(log_path) as f:
        log_text = f.read()
    positions = find_batch_positions(log_text)
    if not positions:
        return []
    non_zero = [(kts, pos) for kts, pos in positions if kts > 0]
    if not non_zero:
        return []
    start_kts = non_zero[0][0]
    end_kts = non_zero[-1][0]

    windows = []
    cur = start_kts
    while cur + L_NS <= end_kts:
        win_text = extract_window(log_text, positions, cur, cur + L_NS - 1)
        batch_count = len([k for k, _ in positions if cur <= k <= cur + L_NS - 1])
        if batch_count > 0:
            windows.append({
                'text': win_text,
                'start_kts': cur,
                'end_kts': cur + L_NS - 1,
                'batch_count': batch_count,
            })
        cur += L_NS
    return windows


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    manifest_rows = []

    # ── Report collected types that Option C deliberately excludes ──
    # ATTACK_TYPES drives the loop below, so any type present in the raw dataset
    # but absent from that list is silently never visited. Surface it instead:
    # nmap_recon is excluded by design (network recon emits only ~6 syscalls over
    # ~6s — too little activity to characterise in the aggregate-feature
    # representation over an L=12s window; a documented structural limitation of
    # syscall-only detection). Reporting only — nothing here is added to the
    # manifest, so the built dataset is unchanged.
    if os.path.isdir(ATTACK_DATA_DIR):
        on_disk = {d for d in os.listdir(ATTACK_DATA_DIR)
                   if os.path.isdir(os.path.join(ATTACK_DATA_DIR, d))}
        excluded = sorted(on_disk - set(ATTACK_TYPES))
        for atype in excluded:
            print(f"  NOTE: skipping {atype} (collected, but not in the Option C type set)")

    # ── Process attack runs ─────────────────────────────────────
    print("\n=== Building compressed attack runs ===")
    for atype in ATTACK_TYPES:
        type_dir = os.path.join(ATTACK_DATA_DIR, atype)
        if not os.path.isdir(type_dir):
            print(f"  SKIP {atype}: dir not found ({type_dir})")
            continue
        out_dir = os.path.join(OUTPUT_DIR, atype)
        os.makedirs(out_dir, exist_ok=True)

        log_files = sorted(glob.glob(os.path.join(type_dir, 'run_*.txt')))
        log_files = [f for f in log_files if not f.endswith('_ground_truth.jsonl')]
        ok = 0
        fail = 0
        for log_path in log_files:
            run_id = Path(log_path).stem  # run_42
            gt_path = log_path.replace('.txt', '_ground_truth.jsonl')
            compressed, info = build_compressed_attack_run(log_path, gt_path)
            if compressed is None:
                print(f"  FAIL {atype}/{run_id}: {info}")
                fail += 1
                continue
            out_path = os.path.join(out_dir, f'{run_id}.txt')
            with open(out_path, 'w') as f:
                f.write(compressed)
            manifest_rows.append({
                'run_id': f'{atype}/{run_id}',
                'label': 'attack',
                'attack_type': atype,
                'file_path': out_path,
                'attack_duration_s': f"{info['attack_duration_s']:.3f}",
                'window_duration_s': f"{info['window_duration_s']:.3f}",
                'batch_count': info['batch_count'],
            })
            ok += 1
        print(f"  {atype}: {ok} ok, {fail} fail")

    # ── Split normal logs ───────────────────────────────────────
    print("\n=== Splitting normal logs into 12s runs ===")
    normal_out = os.path.join(OUTPUT_DIR, 'normal')
    os.makedirs(normal_out, exist_ok=True)
    for npath in NORMAL_LOGS:
        if not os.path.exists(npath):
            print(f"  SKIP {npath}: not found")
            continue
        src_name = Path(npath).stem
        windows = split_normal_log(npath)
        written = 0
        for idx, w in enumerate(windows):
            output_filename = f'run_{src_name}_{idx}.txt'
            if output_filename in EXCLUDED_NORMAL_RUNS:
                print(f"  SKIP (excluded): {output_filename}")
                continue

            out_path = os.path.join(normal_out, output_filename)
            with open(out_path, 'w') as f:
                f.write(w['text'])
            manifest_rows.append({
                'run_id': f'normal/{src_name}_{idx}',
                'label': 'normal',
                'attack_type': '',
                'file_path': out_path,
                'attack_duration_s': '',
                'window_duration_s': f"{(w['end_kts'] - w['start_kts']) / 1e9:.3f}",
                'batch_count': w['batch_count'],
            })
            written += 1
        print(f"  {src_name}: {written}/{len(windows)} normal runs written")
    # ── Write manifest ──────────────────────────────────────────
    with open(MANIFEST, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=[
            'run_id', 'label', 'attack_type', 'file_path',
            'attack_duration_s', 'window_duration_s', 'batch_count',
        ])
        writer.writeheader()
        writer.writerows(manifest_rows)

    n_attack = sum(1 for r in manifest_rows if r['label'] == 'attack')
    n_normal = sum(1 for r in manifest_rows if r['label'] == 'normal')
    print(f"\nManifest written to {MANIFEST}")
    print(f"  Attack runs: {n_attack}")
    print(f"  Normal runs: {n_normal}")
    print(f"  Total:       {len(manifest_rows)}")


if __name__ == '__main__':
    main()
