"""
r03_origin_analysis.py

Diagnostic: does R03 fire because of attack behaviour, or because of the
orchestration SSH login that precedes the attack?

For a random sample of runs per attack type, runs R03 alone and records:
  - position of R03's first fire within the run (early = login, late = attack)
  - sample_paths from each alert's evidence
  - whether R03 fires more than once (a 2nd fire is post-cooldown and almost
    certainly attack-driven, since it requires NEW recon paths)
"""

import os
import sys
import glob
import random
import statistics
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'parser'))
sys.path.insert(0, HERE)

from log_parser import parse_log
from feature_extractor import extract_features
from rule_detector import RuleBasedDetector

ATTACK_DIR = os.path.join(ROOT, 'logs', 'attack_data')
ATTACK_TYPES = ['mass_delete', 'credential_dump', 'ssh_bruteforce',
                'sensitive_enum', 'reverse_shell', 'nmap_recon', 'kill_chain']

SAMPLE_SIZE = 10
random.seed(42)


def analyze_one(log_path):
    """Returns (total_batches, list_of_alerts_with_metadata) for one log."""
    batches = parse_log(log_path)
    det = RuleBasedDetector(enabled_rules=['R03'])
    alerts = []
    for b in batches:
        features = extract_features(b)
        for a in det.detect(features, b):
            alerts.append({
                'batch_index': a.batch_index,
                'position_pct': (a.batch_index / len(batches) * 100) if batches else 0,
                'paths': a.evidence.get('sample_paths', []),
            })
    return len(batches), alerts


def main():
    print("=" * 78)
    print("R03 ORIGIN ANALYSIS")
    print(f"  {SAMPLE_SIZE} random runs per attack type (seed=42)")
    print(f"  Question: does R03 fire on the SSH login or on attack behaviour?")
    print("=" * 78)

    for atype in ATTACK_TYPES:
        files = sorted(glob.glob(os.path.join(ATTACK_DIR, atype, 'run_*.txt')))
        if not files:
            print(f"\n{atype}: no files found, skipping")
            continue

        sample = random.sample(files, min(SAMPLE_SIZE, len(files)))

        runs_with_any_fire = 0
        runs_with_2plus_fires = 0
        first_fire_positions = []
        all_paths = Counter()

        for f in sample:
            try:
                total_batches, alerts = analyze_one(f)
            except Exception as e:
                print(f"  [error] {os.path.basename(f)}: {e}")
                continue

            if alerts:
                runs_with_any_fire += 1
                first_fire_positions.append(alerts[0]['position_pct'])
                for p in alerts[0]['paths']:
                    all_paths[p] += 1
                if len(alerts) >= 2:
                    runs_with_2plus_fires += 1

        print(f"\n{atype} (sample of {len(sample)} runs):")
        print(f"  Runs with R03 firing:           {runs_with_any_fire}/{len(sample)}")
        print(f"  Runs with 2+ R03 alerts:        {runs_with_2plus_fires}/{len(sample)}  "
              f"(post-cooldown, attack-driven)")
        if first_fire_positions:
            print(f"  First-fire position in run:")
            print(f"    median: {statistics.median(first_fire_positions):>6.1f}%")
            print(f"    min:    {min(first_fire_positions):>6.1f}%")
            print(f"    max:    {max(first_fire_positions):>6.1f}%")
            print(f"  Top 5 paths in first-fire evidence:")
            for path, n in all_paths.most_common(5):
                print(f"    {n:>3d}x  {path}")

    print()
    print("Interpretation guide:")
    print("  first-fire median  <5%   → SSH login (fires immediately on startup)")
    print("  first-fire median  >30%  → attack behaviour")
    print("  many runs with 2+ alerts → R03 catches BOTH login AND attack")


if __name__ == '__main__':
    main()
