"""
compute_dist_score.py
Computes standard and threshold-binarised distinguishability scores.
Based on Khan et al. 2024: distScore = 1 - shared/union

Usage:
    python3 compute_dist_score.py
"""

# NOTE: legacy early-phase script. Run from the repo root so the relative
# 'parser' import and 'logs/...' paths resolve: python3 legacy/early_rule_phase/compute_dist_score.py
import sys
sys.path.insert(0, 'parser')
from log_parser import parse_log as parse_log_file
from feature_extractor import extract_features

# Detection thresholds AS USED IN THE RULE-BASED DISTINGUISHABILITY ANALYSIS.
# NOTE: this analysis was run during the early rule phase. At that time R03 was
# an "excessive execve burst" rule (count_execve > 5). R03 was subsequently
# redesigned into sensitive-path enumeration (>5 recon /etc/ paths per batch,
# see rule_detector.py::_r03_sensitive_enumeration). These thresholds therefore
# reflect the rule definitions in force when the distinguishability scores were
# computed, and are retained for reproducibility of that analysis — they are NOT
# the current rule triggers.

THRESHOLDS = {
    'count_unlink':          15,   # R01 (mass deletion) — unchanged, still current
    'count_execve':           5,   # R03 AT THE TIME (execve burst; later redesigned)
    'count_chmod':           10,   # R04 (mass chmod)
    'sensitive_path_access':  0,   # R02 (credential access) — any access counts
    'count_ptrace':           0,   # R05 (ptrace) — any ptrace counts
}

def get_binary_features(log_path):
    """Features ever non-zero in this log (standard distScore)."""
    batches = parse_log_file(log_path)
    nonzero = set()
    for b in batches:
        f = extract_features(b)
        for k, v in f.items():
            if v and v != 0:
                nonzero.add(k)
    return nonzero

def get_threshold_features(log_path):
    """Features that ever exceed their detection threshold in this log."""
    batches = parse_log_file(log_path)
    exceeded = set()
    for b in batches:
        f = extract_features(b)
        for feat, thresh in THRESHOLDS.items():
            if feat in f and f[feat] > thresh:
                exceeded.add(feat)
    return exceeded

def compute_score(normal_path, attack_path, method='binary'):
    if method == 'binary':
        normal_feats = get_binary_features(normal_path)
        attack_feats = get_binary_features(attack_path)
    else:
        normal_feats = get_threshold_features(normal_path)
        attack_feats = get_threshold_features(attack_path)

    shared      = normal_feats & attack_feats
    union       = normal_feats | attack_feats
    only_attack = attack_feats - normal_feats
    only_normal = normal_feats - attack_feats
    score       = 1.0 - len(shared) / len(union) if union else 0.0

    print(f"    distScore = 1 - {len(shared)}/{len(union)} = {score:.4f}")
    print(f"    Normal features  : {len(normal_feats)}")
    print(f"    Attack features  : {len(attack_feats)}")
    if only_attack:
        print(f"    Attack-exclusive : {sorted(only_attack)}")
    else:
        print(f"    Attack-exclusive : none — signal is in counts, not presence")
    return score

# ── Main ──────────────────────────────────────────────────────────────────────

NORMAL = 'logs/normal_dataset.log'

ATTACKS = [
    ('Credential + Execve Burst', 'logs/live_attack.txt'),
    ('Mass Deletion',             'logs/attack_mass_delete3.txt'),
]

print("=" * 65)
print("DISTINGUISHABILITY SCORE ANALYSIS")
print("Based on Khan et al. 2024: distScore = 1 - shared/union")
print("=" * 65)

results = {}
for name, attack_path in ATTACKS:
    print(f"\n{'─'*65}")
    print(f"  Scenario: {name}")
    print(f"{'─'*65}")

    print(f"\n  [1] Standard (feature presence/absence):")
    s1 = compute_score(NORMAL, attack_path, 'binary')

    print(f"\n  [2] Threshold-binarised (features exceeding detection threshold):")
    s2 = compute_score(NORMAL, attack_path, 'threshold')

    results[name] = (s1, s2)

print(f"\n{'='*65}")
print("SUMMARY TABLE")
print(f"{'='*65}")
print(f"{'Scenario':<35} {'Standard':>10} {'Threshold':>12}")
print(f"{'─'*65}")
for name, (s1, s2) in results.items():
    print(f"  {name:<33} {s1:>10.4f} {s2:>12.4f}")

print(f"\nInterpretation:")
print(f"  Standard score is low because most syscall feature TYPES")
print(f"  appear in both logs — the attack signal is in the COUNT")
print(f"  (e.g. count_execve=233 vs 5), not in new syscall types.")
print(f"  Threshold-binarised score better reflects actual separability")
print(f"  by asking: does this feature EXCEED its detection threshold?")
print(f"  A score of 1.0 means no threshold-exceeding feature in the")
print(f"  attack log ever appears in the normal dataset — perfect signal.")
