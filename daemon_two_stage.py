#!/usr/bin/env python3
"""
daemon_two_stage.py

Live two-stage detection daemon.

  Stage 1 (Isolation Forest): per batch, is this batch anomalous? A rolling
           WINDOW-second buffer counts anomalous batches; at THRESHOLD_N it
           declares an attack. (Detection is instantaneous — this is the alert.)

  Stage 2 (Random Forest, sum features): classifies the ATTACK TYPE. Crucially,
           it does NOT classify at the trigger instant. When Stage 1 fires, it
           marks "attack in progress" and keeps ingesting; it classifies only
           once it has accumulated a full run's worth of batches (SETTLE_BATCHES)
           OR the anomalous activity quiets down. This makes the summed feature
           vector match the offline training representation (sum over a whole
           run), instead of summing over a half-full window at the trigger moment.

Why the delay matters:
  The classifier was trained on the sum of features over a COMPLETE ~12s run
  (~250 batches). If it classifies the instant Stage 1 trips, the window is only
  ~half full (~125 batches), so the sums are half-size and the type is wrong.
  Detecting immediately but classifying after the window fills fixes this.

Does NOT modify daemon.py. Separate entry point.

Usage:
  # replay smoke test (no Nitro): fresh file, then append ONE run once
  : > /tmp/smoke_live.txt
  python3 daemon_two_stage.py /tmp/smoke_live.txt --alerts-out /tmp/smoke_alerts.jsonl
  #   (other terminal) cat eval/fresh_verify/mass_delete/run_001.txt >> /tmp/smoke_live.txt

  # live: start Nitro writing /tmp/nitro_live.txt, then run this on it.
"""

import sys, os, re, time, json, signal, argparse
from collections import deque
from datetime import datetime

import numpy as np
import joblib

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'parser'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'ml', 'detector'))

from log_parser import _parse_single_batch
from feature_extractor import extract_features
from ml_detector import MLDetector

REPO = os.path.dirname(os.path.abspath(__file__))

IF_MODEL = os.path.join(REPO, 'ml', 'results', 'isolation_forest_optionc.joblib')
IF_META  = os.path.join(REPO, 'ml', 'results', 'model_metadata_optionc.json')
CLF_MODEL = os.path.join(REPO, 'ml', 'results', 'classifier_random_forest_sum.joblib')
CLF_META  = os.path.join(REPO, 'ml', 'results', 'classifier_meta_sum.json')

BASE_FEATURES = [
    'size', 'total_syscalls', 'unique_pids', 'unique_paths', 'unique_fds',
    'count_unlink', 'count_execve', 'count_chmod', 'count_clone', 'count_read',
    'count_write', 'count_openat', 'count_kill', 'count_ptrace', 'count_mmap',
    'count_mprotect', 'count_connect', 'count_socket', 'count_rename', 'count_setuid',
    'count_setgid', 'unique_syscall_types', 'sensitive_path_access', 'log_path_access',
]

POLL_INTERVAL = 0.1
READ_CHUNK    = 131072
RED, YEL, GRN, CYN, RESET = '\033[91m', '\033[93m', '\033[92m', '\033[96m', '\033[0m'


def batch_ts_seconds(batch):
    v = getattr(batch, 'kernel_ts', None)
    if v is not None:
        try:
            return float(v) / 1e9
        except (TypeError, ValueError):
            pass
    return time.time()


def sum_vector(batches_feats):
    """Sum each of the 24 base features over the given list of feature dicts."""
    sums = np.zeros(len(BASE_FEATURES), dtype=np.float64)
    for feats in batches_feats:
        for i, k in enumerate(BASE_FEATURES):
            sums[i] += float(int(feats[k]))
    return sums.reshape(1, -1)


def classify(batches_feats, clf, classes, tau):
    X = sum_vector(batches_feats)
    proba = clf.predict_proba(X)[0]
    ti = int(np.argmax(proba))
    conf = float(proba[ti])
    label = classes[ti] if conf >= tau else 'UNKNOWN'
    top3 = sorted(zip(classes, proba), key=lambda kv: -kv[1])[:3]
    return label, classes[ti], conf, top3, proba


def emit(episode, label, top_type, conf, top3, proba, n_summed, anom_at_trigger,
         window_s, threshold_n, tau, classes, jsonl_fh):
    color = RED if label != 'UNKNOWN' else YEL
    wall = datetime.now().strftime('%H:%M:%S')
    print(f"\n{color}[ATTACK DETECTED #{episode}] {label}{RESET}")
    print(f"  Wall time : {wall}")
    print(f"  Stage 1   : {anom_at_trigger} anomalous batches in {window_s:.0f}s "
          f"(threshold {threshold_n})  ->  ATTACK")
    print(f"  Stage 2   : {top_type}  (confidence {conf:.3f}, tau {tau})"
          f"{'' if label != 'UNKNOWN' else '  -> below tau, reported UNKNOWN'}")
    print(f"  Top-3     : " + ", ".join(f"{t}={p:.3f}" for t, p in top3))
    print(f"  Classified over {n_summed} batches (full attack window)")
    if jsonl_fh:
        rec = {
            'wall_ts': time.time(), 'episode': episode,
            'stage1_anomalous_batches_at_trigger': int(anom_at_trigger),
            'stage1_threshold': threshold_n, 'stage1_window_s': window_s,
            'stage2_label': label, 'stage2_top_type': top_type,
            'stage2_confidence': round(conf, 4), 'stage2_tau': tau,
            'stage2_batches_summed': int(n_summed),
            'stage2_proba': {classes[i]: round(float(proba[i]), 4) for i in range(len(classes))},
        }
        jsonl_fh.write(json.dumps(rec) + '\n')
        jsonl_fh.flush()


def main():
    ap = argparse.ArgumentParser(description='Two-stage live detection daemon for Nitro audit logs')
    ap.add_argument('logfile')
    ap.add_argument('--alerts-out', default=None)
    ap.add_argument('--window', type=float, default=12.0,
                    help='Rolling window seconds for Stage 1 detection (default 12 = L)')
    ap.add_argument('--threshold-n', type=int, default=7,
                    help='Anomalous batches in window to trigger Stage 1 (default 7)')
    ap.add_argument('--settle-batches', type=int, default=220,
                    help='After Stage 1 fires, keep ingesting until this many batches have '
                         'accumulated in the attack window before classifying (default 220 '
                         '~ a full L=12s run). Classify early if activity quiets.')
    ap.add_argument('--quiet-batches', type=int, default=30,
                    help='If this many consecutive NON-anomalous batches arrive after a trigger, '
                         'classify now (attack considered finished). Default 30.')
    ap.add_argument('--tau', type=float, default=None)
    ap.add_argument('--rearm-n', type=int, default=3)
    args = ap.parse_args()

    if_detector = MLDetector(model_path=IF_MODEL, meta_path=IF_META, severity='HIGH')
    clf = joblib.load(CLF_MODEL)
    meta = json.load(open(CLF_META))
    classes = list(clf.classes_)
    tau = args.tau if args.tau is not None else float(meta.get('tau', 0.40))

    print(f"{GRN}[Two-Stage Daemon]{RESET}")
    print(f"  Stage 1 (IF) : {os.path.basename(IF_MODEL)}")
    print(f"  Stage 2 (RF) : {os.path.basename(CLF_MODEL)}  (sum features, {len(BASE_FEATURES)} dims)")
    print(f"  Window       : {args.window:.1f}s   Stage-1 threshold: {args.threshold_n} anomalous batches")
    print(f"  Classify when: window has {args.settle_batches} batches, OR "
          f"{args.quiet_batches} consecutive quiet batches after trigger")
    print(f"  tau (UNKNOWN): {tau}")
    print(f"  Classes      : {', '.join(classes)}")
    print(f"  Watching     : {args.logfile}")
    if args.alerts_out:
        print(f"  Alerts JSONL : {args.alerts_out}")
    print(f"  Waiting for Nitro output... (Ctrl+C to stop)\n")

    jsonl_fh = open(args.alerts_out, 'a') if args.alerts_out else None

    window = deque()       # (ts, feats) — rolling window for Stage 1 detection
    anom_flags = deque()   # parallel bools

    # Stage-2 accumulation state
    in_attack = False
    attack_feats = []      # features accumulated since Stage 1 fired
    quiet_run = 0          # consecutive non-anomalous batches since trigger
    trigger_anom = 0       # anomalous count at the moment Stage 1 fired

    armed = True
    batch_index = 0
    buffer = ""
    episode = 0

    def handle_sigint(*_):
        print(f"\n[Two-Stage Daemon] Shutting down.")
        if jsonl_fh:
            jsonl_fh.close()
        sys.exit(0)
    signal.signal(signal.SIGINT, handle_sigint)

    while not os.path.exists(args.logfile):
        print(f"[Two-Stage Daemon] Waiting for {args.logfile} ...")
        time.sleep(0.5)

    def finish_episode():
        nonlocal in_attack, attack_feats, quiet_run, episode
        episode += 1
        label, top_type, conf, top3, proba = classify(attack_feats, clf, classes, tau)
        emit(episode, label, top_type, conf, top3, proba,
             len(attack_feats), trigger_anom, args.window, args.threshold_n,
             tau, classes, jsonl_fh)
        in_attack = False
        attack_feats = []
        quiet_run = 0

    f = open(args.logfile, 'r', errors='replace')
    f.seek(0, 2)
    last_pos = f.tell()
    tamper_events = 0
    while True:
        # --- LOG TAMPER DETECTION (truncation / deletion of the audit log) ---
        try:
            current_size = os.path.getsize(args.logfile)
        except OSError:
            tamper_events += 1
            wall = datetime.now().strftime('%H:%M:%S')
            print(f"\n{RED}{'='*60}{RESET}")
            print(f"{RED}[!! LOG TAMPER DETECTED #{tamper_events} — FILE DELETED]{RESET}")
            print(f"  Wall time : {wall}")
            print(f"  The Nitro audit log '{args.logfile}' was DELETED while")
            print(f"  the daemon was monitoring it. This is a tamper event.")
            print(f"{RED}{'='*60}{RESET}")
            if jsonl_fh:
                jsonl_fh.write(json.dumps({
                    'wall_ts': time.time(), 'event': 'LOG_TAMPER_DELETED',
                    'logfile': args.logfile,
                }) + '\n'); jsonl_fh.flush()
            while not os.path.exists(args.logfile):
                time.sleep(0.2)
            try:
                f.close()
            except Exception:
                pass
            f = open(args.logfile, 'r', errors='replace')
            f.seek(0, 2)
            last_pos = f.tell()
            continue

        if current_size < last_pos:
            tamper_events += 1
            wall = datetime.now().strftime('%H:%M:%S')
            print(f"\n{RED}{'='*60}{RESET}")
            print(f"{RED}[!! LOG TAMPER DETECTED #{tamper_events} — TRUNCATION]{RESET}")
            print(f"  Wall time    : {wall}")
            print(f"  Last read at : byte {last_pos}")
            print(f"  Current size : byte {current_size}  (shrank by {last_pos - current_size})")
            print(f"  The Nitro audit log was TRUNCATED while the daemon was")
            print(f"  monitoring it. An append-only log cannot shrink — this")
            print(f"  indicates deliberate tampering to erase captured activity.")
            print(f"{RED}{'='*60}{RESET}")
            if jsonl_fh:
                jsonl_fh.write(json.dumps({
                    'wall_ts': time.time(), 'event': 'LOG_TAMPER_TRUNCATION',
                    'logfile': args.logfile, 'last_read_pos': last_pos,
                    'new_size': current_size, 'bytes_lost': last_pos - current_size,
                }) + '\n'); jsonl_fh.flush()
            f.seek(current_size)
            last_pos = current_size

        chunk = f.read(READ_CHUNK)
        if not chunk:
            f.seek(f.tell())
            time.sleep(POLL_INTERVAL)
            continue
        last_pos = f.tell()

        buffer += chunk
        parts = re.split(r'(?=LOG_MESSAGE)', buffer)
        complete, buffer = parts[:-1], parts[-1]

        for raw in complete:
            raw = raw.strip()
            if not raw:
                continue
            batch = _parse_single_batch(raw, batch_index)
            if batch is None:
                continue
            batch_index += 1

            feats = extract_features(batch)
            ts = batch_ts_seconds(batch)
            is_anom = bool(if_detector.is_batch_anomalous(feats))

            window.append((ts, feats))
            anom_flags.append(is_anom)
            while window and ts - window[0][0] > args.window:
                window.popleft()
                anom_flags.popleft()
            anom_count = sum(anom_flags)

            # ---- Stage 1 trigger (rising edge) ----
            if armed and not in_attack and anom_count >= args.threshold_n:
                in_attack = True
                armed = False
                trigger_anom = anom_count
                # seed Stage-2 accumulation with everything currently in the window
                attack_feats = [fe for (_, fe) in window]
                quiet_run = 0
                print(f"{CYN}[Stage 1] attack detected (>= {args.threshold_n} anomalous "
                      f"in {args.window:.0f}s). Accumulating full window before naming type...{RESET}")

            # ---- Stage 2 accumulation (after trigger) ----
            elif in_attack:
                attack_feats.append(feats)
                quiet_run = 0 if is_anom else quiet_run + 1
                # classify when we have a full run's worth, or activity quiets
                if len(attack_feats) >= args.settle_batches or quiet_run >= args.quiet_batches:
                    finish_episode()

            # ---- re-arm once the window quiets ----
            elif not armed and not in_attack and anom_count < args.rearm_n:
                armed = True


if __name__ == '__main__':
    main()
