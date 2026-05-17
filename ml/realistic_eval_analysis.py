"""
realistic_eval_analysis.py
Post-experiment analysis for the realistic mixed-traffic evaluation.

Inputs:
    alerts.jsonl       (from daemon.py, on Nitro VM)
    ground_truth.jsonl (from run_attack.sh on Kali, SCP'd over)

Computes:
    - Did the daemon detect each attack? (alert within attack window + grace)
    - Time to detect (first alert after attack_start)
    - False alerts before any attack and after attack_end + grace
"""

import json
import sys
import os
import argparse
from datetime import datetime


GRACE_AFTER_ATTACK_SEC = 30   # alerts within 30s of attack_end still count as TP


def load_jsonl(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--alerts',       default='/tmp/alerts.jsonl')
    ap.add_argument('--ground-truth', default='/tmp/ground_truth.jsonl')
    args = ap.parse_args()

    alerts = load_jsonl(args.alerts)
    gt     = load_jsonl(args.ground_truth)

    print("=" * 70)
    print("REALISTIC EVALUATION — POST-EXPERIMENT ANALYSIS")
    print("=" * 70)
    print(f"Alerts file:       {args.alerts}  ({len(alerts)} alerts)")
    print(f"Ground truth file: {args.ground_truth}  ({len(gt)} events)")
    print()

    # Pair up start/end events per attack
    attacks = []
    open_attacks = {}
    for ev in gt:
        if ev['event'] == 'attack_start':
            open_attacks[ev['type']] = ev
        elif ev['event'] == 'attack_end':
            start = open_attacks.pop(ev['type'], None)
            if start:
                attacks.append({
                    'type': ev['type'],
                    'start': start['wall_ts'],
                    'end':   ev['wall_ts'],
                    'duration_sec': ev['wall_ts'] - start['wall_ts'],
                })

    if not attacks:
        print("No completed attack episodes found in ground truth.")
        return

    print(f"Found {len(attacks)} completed attack episode(s):")
    print()

    # Per-attack analysis
    for a in attacks:
        print("-" * 70)
        print(f"Attack: {a['type']}")
        print(f"  Window: {datetime.fromtimestamp(a['start']).strftime('%H:%M:%S')} "
              f"→ {datetime.fromtimestamp(a['end']).strftime('%H:%M:%S')}  "
              f"({a['duration_sec']:.1f}s)")

        # Find alerts within [start, end + grace]
        grace_end = a['end'] + GRACE_AFTER_ATTACK_SEC
        in_window = [al for al in alerts if a['start'] <= al['wall_ts'] <= grace_end]

        if in_window:
            in_window.sort(key=lambda x: x['wall_ts'])
            first = in_window[0]
            ttd = first['wall_ts'] - a['start']
            print(f"  ✓ DETECTED")
            print(f"  First alert: {datetime.fromtimestamp(first['wall_ts']).strftime('%H:%M:%S.%f')[:12]}")
            print(f"  Time to detect: {ttd:.2f}s")
            print(f"  Total alerts during/after attack ({len(in_window)}):")
            for al in in_window:
                print(f"    [{al['severity']}] {al['rule_name']} at "
                      f"+{al['wall_ts'] - a['start']:.2f}s — {al['description'][:60]}")
        else:
            print(f"  ✗ MISSED — no alert in attack window + {GRACE_AFTER_ATTACK_SEC}s grace")
        print()

    # False alert analysis — alerts NOT within any attack window
    print("-" * 70)
    print("FALSE ALERTS (alerts outside any attack window + grace)")
    print("-" * 70)
    false_alerts = []
    for al in alerts:
        in_any_attack = False
        for a in attacks:
            if a['start'] <= al['wall_ts'] <= a['end'] + GRACE_AFTER_ATTACK_SEC:
                in_any_attack = True
                break
        if not in_any_attack:
            false_alerts.append(al)

    if false_alerts:
        print(f"Count: {len(false_alerts)}")
        for al in false_alerts:
            ts = datetime.fromtimestamp(al['wall_ts']).strftime('%H:%M:%S.%f')[:12]
            print(f"  {ts}  [{al['severity']}] {al['rule_name']} — {al['description'][:60]}")
    else:
        print("None.")

    print()
    print("=" * 70)
    print("SUMMARY")
    print("=" * 70)
    detected = sum(1 for a in attacks
                  if any(a['start'] <= al['wall_ts'] <= a['end'] + GRACE_AFTER_ATTACK_SEC
                         for al in alerts))
    print(f"Attacks detected: {detected}/{len(attacks)}")
    print(f"False alerts:     {len(false_alerts)}")


if __name__ == '__main__':
    main()
