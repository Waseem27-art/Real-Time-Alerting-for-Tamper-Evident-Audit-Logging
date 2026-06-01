"""
per_rule_evaluation.py
Evaluates each rule (R01-R05) individually across all 700 attack runs and the
4 normal datasets. For each (rule, run) pair, a fresh detector is created with
only that rule enabled; the alerts produced are counted.

Rules have no confounding factor between them — they look at independent syscall
patterns and maintain independent state — so this isolation yields a clean
per-rule contribution measurement.

A run is "detected" by a rule if that rule fires >= 1 alert anywhere in the run.
On normal datasets, each alert is counted as a false positive.

Optimisation: each log is parsed only once; the cached batches are then fed to
every rule's detector in turn. This avoids 700 × 5 = 3,500 redundant parses.

Outputs (written to rules/results/):
  - per_rule_evaluation_attack.csv : per (attack_type, rule) detection counts
  - per_rule_evaluation_normal.csv : per (normal_dataset, rule) FP counts
  - per_rule_evaluation.md         : human-readable matrix + interpretation
"""

import os
import sys
import glob
import time
import pandas as pd

# ── Path setup ─────────────────────────────────────────────────────────────────
HERE = os.path.dirname(os.path.abspath(__file__))           # /…/rules
ROOT = os.path.dirname(HERE)                                # /…/nitro_detector
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'parser'))
sys.path.insert(0, HERE)

from log_parser import parse_log
from feature_extractor import extract_features
from rule_detector import RuleBasedDetector

# ── Configuration ──────────────────────────────────────────────────────────────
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
RULES = ['R01', 'R02', 'R03', 'R04', 'R05']

RESULTS_DIR = os.path.join(HERE, 'results')


# ── Helpers ────────────────────────────────────────────────────────────────────

def evaluate_log_per_rule(log_path):
    """
    Parse the log once, then evaluate each rule in isolation.

    Returns dict mapping rule_id -> alert count, or None if the log could not
    be parsed.
    """
    try:
        batches = parse_log(log_path)
    except Exception as e:
        print(f"      [error] {os.path.basename(log_path)}: {e}", file=sys.stderr)
        return None

    if not batches:
        return {rule: 0 for rule in RULES}

    # Extract features once and reuse across rules
    features_list = [extract_features(b) for b in batches]

    counts = {}
    for rule in RULES:
        detector = RuleBasedDetector(enabled_rules=[rule])
        n_alerts = 0
        for batch, features in zip(batches, features_list):
            n_alerts += len(detector.detect(features, batch))
        counts[rule] = n_alerts

    return counts


# ── Sanity checks before running anything ─────────────────────────────────────

def preflight():
    issues = []

    if not os.path.isdir(ATTACK_DIR):
        issues.append(f"Attack data directory missing: {ATTACK_DIR}")

    for atype in ATTACK_TYPES:
        d = os.path.join(ATTACK_DIR, atype)
        if not os.path.isdir(d):
            issues.append(f"Attack type directory missing: {d}")

    for nf in NORMAL_FILES:
        if not os.path.exists(nf):
            issues.append(f"Normal dataset missing: {nf}")

    if issues:
        print("Preflight failed:")
        for i in issues:
            print(f"  - {i}")
        sys.exit(1)


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)

    print("=" * 70)
    print("PER-RULE INDIVIDUAL EVALUATION")
    print("=" * 70)
    print(f"  Attack dir:    {ATTACK_DIR}")
    print(f"  Normal files:  {len(NORMAL_FILES)}")
    print(f"  Rules:         {', '.join(RULES)}")
    print(f"  Results dir:   {RESULTS_DIR}")
    print()

    preflight()

    # ── Attack evaluation ────────────────────────────────────────────────────
    print("Attack data:")
    attack_records = []
    t_total = time.time()

    for atype in ATTACK_TYPES:
        atype_dir = os.path.join(ATTACK_DIR, atype)
        files = sorted(glob.glob(os.path.join(atype_dir, 'run_*.txt')))

        if not files:
            print(f"  {atype:18s}: no run_*.txt files found — skipping")
            continue

        print(f"  {atype:18s}: {len(files)} runs ...", end=' ', flush=True)
        t0 = time.time()

        n_runs_ok    = 0
        n_runs_fail  = 0
        rule_fired   = {r: 0 for r in RULES}   # # runs where the rule fired
        rule_total_n = {r: 0 for r in RULES}   # total alerts summed across runs

        for run_file in files:
            res = evaluate_log_per_rule(run_file)
            if res is None:
                n_runs_fail += 1
                continue
            n_runs_ok += 1
            for r in RULES:
                rule_total_n[r] += res[r]
                if res[r] > 0:
                    rule_fired[r] += 1

        elapsed = time.time() - t0
        suffix = f" ({n_runs_fail} failed)" if n_runs_fail else ""
        print(f"done in {elapsed:.1f}s{suffix}")

        for r in RULES:
            rate = (rule_fired[r] / n_runs_ok * 100) if n_runs_ok else 0.0
            attack_records.append({
                'attack_type'   : atype,
                'rule'          : r,
                'n_runs'        : n_runs_ok,
                'n_runs_fired'  : rule_fired[r],
                'detection_pct' : round(rate, 1),
                'total_alerts'  : rule_total_n[r],
            })

    print(f"\nAttack evaluation total: {time.time() - t_total:.1f}s")

    # ── Normal evaluation ────────────────────────────────────────────────────
    print("\nNormal data (false-positive counts):")
    normal_records = []

    for normal_file in NORMAL_FILES:
        name = os.path.basename(normal_file).replace('.txt', '')
        print(f"  {name} ...", end=' ', flush=True)
        t0 = time.time()
        res = evaluate_log_per_rule(normal_file)
        elapsed = time.time() - t0

        if res is None:
            print(f"FAILED ({elapsed:.1f}s)")
            for r in RULES:
                normal_records.append({
                    'normal_dataset': name, 'rule': r, 'n_false_alerts': None
                })
            continue

        print(f"done in {elapsed:.1f}s")
        for r in RULES:
            normal_records.append({
                'normal_dataset': name, 'rule': r, 'n_false_alerts': res[r]
            })
            print(f"    {r}: {res[r]} alerts")

    # ── Save CSVs ───────────────────────────────────────────────────────────
    attack_df = pd.DataFrame(attack_records)
    normal_df = pd.DataFrame(normal_records)

    attack_csv = os.path.join(RESULTS_DIR, 'per_rule_evaluation_attack.csv')
    normal_csv = os.path.join(RESULTS_DIR, 'per_rule_evaluation_normal.csv')
    attack_df.to_csv(attack_csv, index=False)
    normal_df.to_csv(normal_csv, index=False)

    # ── Build matrices for printing + markdown ──────────────────────────────
    det_matrix = (attack_df.pivot(index='attack_type',
                                  columns='rule',
                                  values='detection_pct')
                            .reindex(index=ATTACK_TYPES, columns=RULES)
                            .fillna(0))
    tot_matrix = (attack_df.pivot(index='attack_type',
                                  columns='rule',
                                  values='total_alerts')
                            .reindex(index=ATTACK_TYPES, columns=RULES)
                            .fillna(0))
    fp_matrix  = (normal_df.pivot(index='normal_dataset',
                                  columns='rule',
                                  values='n_false_alerts')
                            .reindex(columns=RULES))

    print("\n" + "=" * 70)
    print("DETECTION MATRIX (% of runs where the rule fired alone)")
    print("=" * 70)
    print(det_matrix.to_string())

    print("\n" + "=" * 70)
    print("FALSE POSITIVES ON NORMAL DATASETS (alert counts)")
    print("=" * 70)
    print(fp_matrix.to_string())

    # ── Markdown report ─────────────────────────────────────────────────────
    md = "# Per-Rule Individual Evaluation\n\n"

    md += "## Methodology\n\n"
    md += ("Each rule (R01-R05) is evaluated in isolation across all 700 attack runs\n"
           "and 4 normal datasets. For each (rule, log) pair a fresh detector is\n"
           "instantiated with only that rule enabled; the log is parsed once and the\n"
           "rule's alerts counted. A run is considered detected by a rule when that\n"
           "rule fires at least one alert anywhere in the run.\n\n"
           "Rules have no confounding factor between them — they look at independent\n"
           "syscall patterns and maintain independent state — so isolation yields a\n"
           "clean per-rule contribution measurement.\n\n")

    md += "## Detection Matrix (Attack Runs)\n\n"
    md += "Percentage of runs per attack type where the given rule fired at least once.\n\n"
    md += "| Attack Type | " + " | ".join(RULES) + " |\n"
    md += "|---|" + "|".join(['---'] * len(RULES)) + "|\n"
    for atype in ATTACK_TYPES:
        md += f"| {atype} | "
        md += " | ".join(f"{det_matrix.loc[atype, r]:.1f}%" for r in RULES)
        md += " |\n"

    md += "\n## Total Alerts Across All Attack Runs\n\n"
    md += "Sum of alerts each rule produced over the 700 attack runs.\n"
    md += "Higher numbers indicate the rule fires multiple times per run on average.\n\n"
    md += "| Attack Type | " + " | ".join(RULES) + " |\n"
    md += "|---|" + "|".join(['---'] * len(RULES)) + "|\n"
    for atype in ATTACK_TYPES:
        md += f"| {atype} | "
        md += " | ".join(f"{int(tot_matrix.loc[atype, r])}" for r in RULES)
        md += " |\n"

    md += "\n## False Positives (Normal Datasets)\n\n"
    md += "Number of alerts each rule produced on each normal dataset.\n"
    md += "Zero or near-zero is the desired outcome.\n\n"
    md += "| Normal Dataset | " + " | ".join(RULES) + " |\n"
    md += "|---|" + "|".join(['---'] * len(RULES)) + "|\n"
    for ds in fp_matrix.index:
        md += f"| {ds} | "
        row_vals = []
        for r in RULES:
            v = fp_matrix.loc[ds, r]
            row_vals.append("—" if pd.isna(v) else str(int(v)))
        md += " | ".join(row_vals) + " |\n"

    md += "\n## Interpretation\n\n"
    md += ("The detection matrix shows each rule's individual contribution. Rules\n"
           "designed for a specific attack should fire predominantly on their target\n"
           "attack type. Cross-firing (a rule firing on attacks it was not designed\n"
           "for) is informative — it shows the rule is catching a behavioural pattern\n"
           "that recurs across multiple attack scenarios.\n\n"
           "False-positive counts on normal datasets indicate each rule's robustness.\n"
           "A rule's value in the tiered architecture is the product of its detection\n"
           "rate on relevant attacks and its FP rate on normal traffic.\n")

    md_path = os.path.join(RESULTS_DIR, 'per_rule_evaluation.md')
    with open(md_path, 'w') as f:
        f.write(md)

    print(f"\nAttack CSV : {attack_csv}")
    print(f"Normal CSV : {normal_csv}")
    print(f"Report     : {md_path}")
    print(f"\nTotal time : {time.time() - t_total:.1f}s")


if __name__ == '__main__':
    main()
