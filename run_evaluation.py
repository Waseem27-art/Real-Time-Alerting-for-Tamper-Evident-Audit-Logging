"""
run_evaluation.py
Runs the pipeline on all available log files and prints a comparison summary.
This is what you show supervisors at the next meeting.

Usage:
    cd ~/nitro_detector
    python3 run_evaluation.py
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'parser'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'rules'))

from pipeline import DetectionPipeline
from rule_detector import RuleBasedDetector


def run_all(log_files: dict):
    """
    log_files: dict of {label: filepath}
    e.g. {'Normal': 'logs/normal_baseline.log', 'Mass Delete': 'logs/attack_mass_delete.log'}
    """
    results = {}

    for label, filepath in log_files.items():
        if not os.path.exists(filepath):
            print(f"  [SKIP] {label}: file not found at {filepath}")
            continue

        print(f"\n{'='*60}")
        print(f"Running: {label}")
        print(f"{'='*60}")

        # Fresh detector per run — state must not leak between log files
        pipeline = DetectionPipeline(detectors=[RuleBasedDetector()])
        alerts = pipeline.run(filepath, verbose=True)

        results[label] = {
            'alerts' : alerts,
            'count'  : len(alerts),
            'by_sev' : {
                'CRITICAL': sum(1 for a in alerts if a.severity == 'CRITICAL'),
                'HIGH':     sum(1 for a in alerts if a.severity == 'HIGH'),
                'MEDIUM':   sum(1 for a in alerts if a.severity == 'MEDIUM'),
                'LOW':      sum(1 for a in alerts if a.severity == 'LOW'),
            },
            'rules_fired': sorted(set(a.rule_name for a in alerts)),
        }

    # Summary table
    print(f"\n{'='*70}")
    print("EVALUATION SUMMARY")
    print(f"{'='*70}")
    print(f"{'Log File':<25} {'Total':>6} {'CRIT':>6} {'HIGH':>6} "
          f"{'MED':>6} {'LOW':>6}  Rules Fired")
    print("-" * 70)

    for label, r in results.items():
        rules = ', '.join(r['rules_fired']) if r['rules_fired'] else 'none'
        b = r['by_sev']
        print(f"{label:<25} {r['count']:>6} {b['CRITICAL']:>6} {b['HIGH']:>6} "
              f"{b['MEDIUM']:>6} {b['LOW']:>6}  {rules}")
    print()

    # Verdict
    normal_key = next((k for k in results if 'normal' in k.lower() or 'baseline' in k.lower()), None)
    if normal_key:
        normal_count = results[normal_key]['count']
        attack_results = {k: v for k, v in results.items() if k != normal_key}
        print(f"Normal baseline alerts: {normal_count}")
        for label, r in attack_results.items():
            detection = "✓ DETECTED" if r['count'] > normal_count else "✗ NOT DETECTED"
            print(f"  {label}: {r['count']} alerts — {detection}")
    print()

    return results


if __name__ == '__main__':
    # Edit these paths to match your actual log files on the VM
    log_files = {
        'Normal Baseline'  : 'logs/normal_baseline.log',
        'execessive burst and credential access' : 'logs/live_attack.txt',
        'Mass Deletion'     : 'logs/attack_mass_delete3.txt',
        'Normal Baseline Nitro-R' :  'logs/normal_baseline_nitro_r.log'
        # Add content-level attack logs as you generate them:
        # 'Mass Deletion'  : 'logs/attack_mass_delete.log',
        # 'Credential Dump': 'logs/attack_shadow_read.log',
    }

    run_all(log_files)
