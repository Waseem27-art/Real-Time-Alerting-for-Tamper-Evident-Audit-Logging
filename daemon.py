"""
daemon.py
Real-time alerting daemon for Nitro audit logs.

Tails the live Nitro output file and runs the detection pipeline as new
batches arrive. Alerts are emitted to stdout (pretty, with colors) and
to a JSONL file (machine-readable for post-experiment analysis).

Usage:
    sudo python3 Nitro.py ... --output-file /tmp/nitro_live.txt &
    python3 daemon.py /tmp/nitro_live.txt --mode tiered \\
        --alerts-out /tmp/alerts.jsonl

Detection mode:
    Default is 'tiered' (rules CRITICAL/HIGH + ML MEDIUM), matching the
    architecture recommended at the April 24 supervisor meeting.

Latency budget:
    Nitro SGAP   = 200ms (flush interval when idle)
    Daemon poll  = 100ms
    Worst case end-to-end: ~300ms from syscall to alert
"""

import sys
import os
import re
import time
import json
import signal
import argparse
from datetime import datetime
from dataclasses import asdict

# Add our modules to path
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'parser'))

from log_parser import _parse_single_batch
from feature_extractor import extract_features
from pipeline import Alert, load_detectors


POLL_INTERVAL = 0.1       # 100ms — fast enough to keep up with Nitro's 200ms sgap
READ_CHUNK    = 131072    # 128KB per read

SEVERITY_COLORS = {
    'CRITICAL': '\033[91m',  # red
    'HIGH':     '\033[93m',  # yellow
    'MEDIUM':   '\033[94m',  # blue
    'LOW':      '\033[96m',  # cyan
}
RESET = '\033[0m'


def print_alert_pretty(alert: Alert):
    """Print a formatted alert to stdout with colors."""
    color = SEVERITY_COLORS.get(alert.severity, '')
    ts_sec = alert.kernel_ts / 1e9
    wall = datetime.now().strftime('%H:%M:%S.%f')[:12]
    print(f"\n{color}[{alert.severity}] {alert.rule_name}{RESET}")
    print(f"  Wall time   : {wall}")
    print(f"  Kernel ts   : {ts_sec:.3f}s since boot")
    print(f"  Batch index : {alert.batch_index}")
    print(f"  Description : {alert.description}")
    print(f"  Evidence    : {alert.evidence}")


def write_alert_jsonl(alert: Alert, fh):
    """Append one alert as a JSON line to the output file."""
    record = {
        'wall_ts':     time.time(),
        'kernel_ts':   alert.kernel_ts,
        'severity':    alert.severity,
        'rule_name':   alert.rule_name,
        'batch_index': alert.batch_index,
        'description': alert.description,
        'evidence':    alert.evidence,
    }
    fh.write(json.dumps(record) + '\n')
    fh.flush()  # critical: ensure each alert is on disk immediately


def tail_and_detect(log_filepath, mode, alerts_out):
    """
    Tail a live Nitro log file and run the configured detectors on each
    complete batch. Stream alerts to stdout and (optionally) to a JSONL file.
    """
    detectors = load_detectors(mode)
    print(f"[Daemon] Mode: {mode}")
    print(f"[Daemon] Detectors: {[d.name for d in detectors]}")
    print(f"[Daemon] Watching: {log_filepath}")
    print(f"[Daemon] Poll interval: {POLL_INTERVAL*1000:.0f}ms")
    if alerts_out:
        print(f"[Daemon] Alerts JSONL: {alerts_out}")
    print(f"[Daemon] Waiting for Nitro output... (Ctrl+C to stop)\n")

    batch_index = 0
    buffer = ""
    alert_count = 0

    jsonl_fh = open(alerts_out, 'a') if alerts_out else None

    # Open log file and seek to end so we don't replay historical data
    with open(log_filepath, 'r', errors='replace') as f:
        f.seek(0, 2)

        while True:
            chunk = f.read(READ_CHUNK)

            if chunk:
                buffer += chunk

                # Split on LOG_MESSAGE boundaries.
                # All parts except the last are complete batches; the last
                # may be a partial batch still being written.
                parts = re.split(r'(?=LOG_MESSAGE)', buffer)
                complete_parts = parts[:-1]
                buffer = parts[-1]

                for raw in complete_parts:
                    raw = raw.strip()
                    if not raw:
                        continue

                    batch = _parse_single_batch(raw, batch_index)
                    if batch is None:
                        continue
                    batch_index += 1
                    if batch_index % 100 == 0:
                    features = extract_features(batch)

                    for detector in detectors:
                        new_alerts = detector.detect(features, batch)
                        for alert in new_alerts:
                            alert_count += 1
                            print_alert_pretty(alert)
                            if jsonl_fh:
                                write_alert_jsonl(alert, jsonl_fh)

            else:
                # Reset Python text-mode EOF cache so next read sees appended data
                f.seek(f.tell())
                time.sleep(POLL_INTERVAL)


def main():
    ap = argparse.ArgumentParser(description='NitroWatch real-time daemon')
    ap.add_argument('logfile', help='Live Nitro output file to tail')
    ap.add_argument('--mode',
                    choices=['tiered', 'ensemble', 'ml-only', 'rules'],
                    default='tiered',
                    help='Detection mode (default: tiered)')
    ap.add_argument('--alerts-out',
                    default=None,
                    help='Path to append alerts as JSONL (e.g. /tmp/alerts.jsonl). '
                         'Highly recommended for post-experiment analysis.')
    args = ap.parse_args()

    if not os.path.exists(args.logfile):
        print(f"[Daemon] Waiting for {args.logfile} to be created...")
        while not os.path.exists(args.logfile):
            time.sleep(0.5)
        print(f"[Daemon] File found. Starting watch.")

    def handle_sigint(*_):
        print(f"\n[Daemon] Shutting down.")
        sys.exit(0)
    signal.signal(signal.SIGINT, handle_sigint)

    tail_and_detect(args.logfile, args.mode, args.alerts_out)


if __name__ == '__main__':
    main()
