"""
daemon.py
Real-time alerting daemon for Nitro audit logs.

Tails the live Nitro output file and runs the detection pipeline
as new batches arrive. Alerts are printed immediately.

Usage:
    sudo python3 Nitro.py ... --output-file /tmp/nitro_live.txt &
    python3 daemon.py /tmp/nitro_live.txt

Architecture:
    Nitro (kernel) → /tmp/nitro_live.txt → daemon.py → alerts

Detection latency:
    Nitro SGAP = 200ms (flush interval when idle)
    Daemon poll = 100ms
    Worst case end-to-end: ~300ms from syscall to alert
"""

import sys
import os
import time
import re
import signal
from collections import deque
from datetime import datetime

# Add our modules to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'parser'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'rules'))

from log_parser import _parse_single_batch
from feature_extractor import extract_features
from pipeline import DetectionPipeline, Alert
from rule_detector import RuleBasedDetector


POLL_INTERVAL = 0.1       # seconds between file checks (100ms)
SEVERITY_COLORS = {
    'CRITICAL': '\033[91m',  # red
    'HIGH':     '\033[93m',  # yellow
    'MEDIUM':   '\033[94m',  # blue
    'LOW':      '\033[96m',  # cyan
}
RESET = '\033[0m'


def print_alert(alert: Alert):
    """Print a formatted alert to stdout."""
    color = SEVERITY_COLORS.get(alert.severity, '')
    ts_sec = alert.kernel_ts / 1e9
    wall = datetime.now().strftime('%H:%M:%S.%f')[:12]
    print(f"\n{color}[{alert.severity}] {alert.rule_name}{RESET}")
    print(f"  Wall time   : {wall}")
    print(f"  Kernel ts   : {ts_sec:.3f}s since boot")
    print(f"  Batch index : {alert.batch_index}")
    print(f"  Description : {alert.description}")
    print(f"  Evidence    : {alert.evidence}")


def tail_and_detect(log_filepath: str):
    """
    Tail a live Nitro log file and run detection on each new complete batch.

    Strategy:
    - Read new content into a buffer
    - Split on LOG_MESSAGE boundaries
    - Process all complete batches (all but the last fragment, which may be incomplete)
    - Keep the last fragment for the next poll cycle
    """
    detector = RuleBasedDetector()
    batch_index = 0
    buffer = ""
    alert_count = 0

    print(f"[Daemon] Starting. Watching: {log_filepath}")
    print(f"[Daemon] Poll interval: {POLL_INTERVAL*1000:.0f}ms")
    print(f"[Daemon] Waiting for Nitro output...\n")

    # Open file and seek to end (don't process historical data)
    with open(log_filepath, 'r', errors='replace') as f:
        f.seek(0, 2)  # seek to end of file

        while True:
            chunk = f.read(131072)  # 128KB chunks

            if chunk:
                buffer += chunk

                # Split on LOG_MESSAGE boundaries
                # All parts except the last are complete batches
                parts = re.split(r'(?=LOG_MESSAGE)', buffer)

                # Process all complete batches (everything but the last fragment)
                complete_parts = parts[:-1]
                buffer = parts[-1]  # keep last (possibly incomplete) for next cycle

                for raw in complete_parts:
                    raw = raw.strip()
                    if not raw:
                        continue

                    batch = _parse_single_batch(raw, batch_index)
                    if batch is None:
                        continue

                    batch_index += 1
                    features = extract_features(batch)
                    alerts = detector.detect(features, batch)

                    for alert in alerts:
                        alert_count += 1
                        print_alert(alert)

            else:
                time.sleep(POLL_INTERVAL)


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 daemon.py <nitro_output_file>")
        print("Example: python3 daemon.py /tmp/nitro_live.txt")
        sys.exit(1)

    log_filepath = sys.argv[1]

    # Wait for file to exist (Nitro may not have started yet)
    if not os.path.exists(log_filepath):
        print(f"[Daemon] Waiting for {log_filepath} to be created...")
        while not os.path.exists(log_filepath):
            time.sleep(0.5)
        print(f"[Daemon] File found. Starting watch.")

    # Graceful shutdown on Ctrl+C
    def handle_sigint(*_):
        print(f"\n[Daemon] Shutting down.")
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_sigint)

    tail_and_detect(log_filepath)


if __name__ == '__main__':
    main()
