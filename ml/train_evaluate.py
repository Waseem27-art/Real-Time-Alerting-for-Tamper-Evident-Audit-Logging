"""
train_evaluate.py
Trains an Isolation Forest on normal-only data, evaluates on all data.

Approach: Unsupervised anomaly detection (per co-supervisor guidance).
  1. Train on normal_baseline batches ONLY (no attack labels used)
  2. Predict on entire dataset
  3. Compare predictions to ground-truth labels
  4. Compute precision, recall, F1, and per-attack-type breakdown

Output: ml/results/metrics.md
"""

import os
import sys
import time
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, classification_report,
)
from sklearn.model_selection import train_test_split

HERE = os.path.dirname(os.path.abspath(__file__))
DATASET = os.path.join(HERE, 'results', 'dataset.npz')
METRICS_FILE = os.path.join(HERE, 'results', 'metrics.md')


def load_dataset():
    print(f"Loading {DATASET}...")
    data = np.load(DATASET, allow_pickle=True)
    X = data['X']
    y = data['y']
    attack_type = data['attack_type']
    run_id = data['run_id']
    feature_names = data['feature_names']
    print(f"  X shape: {X.shape}")
    print(f"  Normal : {(y==0).sum():,}  Attack: {(y==1).sum():,}")
    return X, y, attack_type, run_id, feature_names


def train_isolation_forest(X_normal, contamination=0.01, random_state=42):
    """
    Train IF on normal-only data.
    contamination = expected fraction of anomalies in TRAINING set.
    Since we train on normal only, set it low (1%).
    """
    print(f"\nTraining Isolation Forest on {len(X_normal):,} normal batches...")
    print(f"  contamination = {contamination}")
    t0 = time.time()

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,  # use all CPUs
    )
    model.fit(X_normal)
    print(f"  Training took {time.time()-t0:.1f}s")
    return model


def evaluate(model, X, y, attack_type, feature_names):
    """Predict on all data, compute metrics, print per-type breakdown."""
    print(f"\nPredicting on {len(X):,} batches...")
    t0 = time.time()
    # IF returns -1 for anomaly (attack), +1 for normal
    # Convert to: 1 = attack, 0 = normal (matches our labels)
    predictions = model.predict(X)
    y_pred = np.where(predictions == -1, 1, 0)

    # Anomaly scores (more negative = more anomalous)
    scores = -model.score_samples(X)
    print(f"  Prediction took {time.time()-t0:.1f}s")

    # ── Overall metrics ──────────────────────────────────────────
    cm = confusion_matrix(y, y_pred)
    tn, fp, fn, tp = cm.ravel()
    precision = precision_score(y, y_pred, zero_division=0)
    recall    = recall_score(y, y_pred, zero_division=0)
    f1        = f1_score(y, y_pred, zero_division=0)
    try:
        auc = roc_auc_score(y, scores)
    except Exception:
        auc = float('nan')

    # ── Per-attack-type breakdown ────────────────────────────────
    per_type = {}
    for atype in np.unique(attack_type):
        mask = (attack_type == atype)
        type_y = y[mask]
        type_pred = y_pred[mask]
        if atype == 'normal':
            # For normal, "correct" = predicted as 0
            correct = (type_pred == 0).sum()
            total   = len(type_pred)
            per_type[atype] = {
                'total': total,
                'correctly_normal': correct,
                'false_positives': total - correct,
                'fp_rate': (total - correct) / total if total else 0,
            }
        else:
            # For attacks, "correct" = predicted as 1
            correct = (type_pred == 1).sum()
            total   = len(type_pred)
            per_type[atype] = {
                'total': total,
                'detected': correct,
                'missed': total - correct,
                'detection_rate': correct / total if total else 0,
            }

    return {
        'confusion_matrix': cm,
        'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp),
        'precision': precision,
        'recall': recall,
        'f1': f1,
        'auc': auc,
        'per_type': per_type,
    }


def write_report(metrics, X_train_size, contamination, elapsed):
    """Generate a markdown report."""
    pt = metrics['per_type']

    md = f"""# Isolation Forest — Evaluation Report

## Training
- **Algorithm**: Isolation Forest (unsupervised)
- **Training data**: {X_train_size:,} normal-baseline batches (label=0)
- **Test data**: All batches (normal + attack)
- **Contamination parameter**: {contamination}
- **Total evaluation time**: {elapsed:.1f}s

## Overall Metrics

| Metric | Value |
|---|---|
| Precision | {metrics['precision']:.4f} |
| Recall    | {metrics['recall']:.4f} |
| F1-score  | {metrics['f1']:.4f} |
| ROC-AUC   | {metrics['auc']:.4f} |

## Confusion Matrix

|               | Predicted Normal | Predicted Attack |
|---------------|------------------|------------------|
| **Actual Normal** | {metrics['tn']:,} (TN) | {metrics['fp']:,} (FP) |
| **Actual Attack** | {metrics['fn']:,} (FN) | {metrics['tp']:,} (TP) |

- **True Negatives**  : {metrics['tn']:,}
- **False Positives** : {metrics['fp']:,}
- **False Negatives** : {metrics['fn']:,}
- **True Positives**  : {metrics['tp']:,}

## False Positive Rate on Normal Baseline

"""
    normal_stats = pt.get('normal', {})
    if normal_stats:
        fp_rate = normal_stats['fp_rate']
        md += f"""| Metric | Value |
|---|---|
| Total normal batches | {normal_stats['total']:,} |
| Correctly classified normal | {normal_stats['correctly_normal']:,} |
| False positives | {normal_stats['false_positives']:,} |
| FP rate | {fp_rate*100:.2f}% |

"""

    md += "## Detection Rate Per Attack Type\n\n"
    md += "| Attack Type | Total Batches | Detected | Missed | Detection Rate |\n"
    md += "|---|---|---|---|---|\n"
    for atype in ['mass_delete', 'credential_dump', 'ssh_bruteforce',
                  'sensitive_enum', 'reverse_shell', 'nmap_recon', 'kill_chain']:
        s = pt.get(atype, {})
        if s:
            md += (f"| {atype} | {s['total']:,} | "
                   f"{s['detected']:,} | {s['missed']:,} | "
                   f"{s['detection_rate']*100:.2f}% |\n")

    md += """

## Interpretation

**Recall (True Positive Rate)**: Of all attack batches, what fraction did we detect?
**Precision**: Of all batches flagged as attack, what fraction actually were?
**FP rate on normal**: How many false alarms would fire during normal operation?

Note: Each attack "run" contains ~1000 batches. Only a small fraction of batches
in an attack log contain the actual malicious syscalls — the rest are background
activity. So even a 10% batch-level detection rate can mean 100% of attacks are
caught at the run level. See `compare_rule_vs_ml.py` for run-level analysis.

## Comparison to Rule-Based Detection

The rule-based detector (v3) achieves 0 FP on the 27,549-batch desktop baseline.
Isolation Forest evaluation above reports FP rate on a combined 44,501 normal
batches (both standard Nitro and Nitro-R baselines).

See `compare_rule_vs_ml.py` for a direct side-by-side comparison.
"""

    with open(METRICS_FILE, 'w') as f:
        f.write(md)
    print(f"\nReport written to: {METRICS_FILE}")


def main():
    start = time.time()

    # ── Load ─────────────────────────────────────────────────────
    X, y, attack_type, run_id, feature_names = load_dataset()

    # ── Split: train only on normal ──────────────────────────────
    normal_mask = (y == 0)
    X_normal = X[normal_mask]

    # Hold out 20% of normal for "clean test" FP measurement
    X_normal_train, X_normal_test = train_test_split(
        X_normal, test_size=0.2, random_state=42)

    print(f"\nNormal train size: {len(X_normal_train):,}")
    print(f"Normal test size : {len(X_normal_test):,}")

    # ── Train ────────────────────────────────────────────────────
    CONTAMINATION = 0.01  # expect ~1% false positives on normal
    model = train_isolation_forest(X_normal_train, contamination=CONTAMINATION)

    # ── Evaluate on entire dataset ───────────────────────────────
    metrics = evaluate(model, X, y, attack_type, feature_names)

    # ── Print key results to console ─────────────────────────────
    print("\n" + "=" * 60)
    print("EVALUATION RESULTS")
    print("=" * 60)
    print(f"Precision : {metrics['precision']:.4f}")
    print(f"Recall    : {metrics['recall']:.4f}")
    print(f"F1-score  : {metrics['f1']:.4f}")
    print(f"ROC-AUC   : {metrics['auc']:.4f}")
    print(f"")
    print(f"Confusion Matrix:")
    print(f"              Pred Normal  Pred Attack")
    print(f"Act Normal    {metrics['tn']:>11,}  {metrics['fp']:>11,}")
    print(f"Act Attack    {metrics['fn']:>11,}  {metrics['tp']:>11,}")

    print(f"\nPer Attack Type (detection rate):")
    for atype, s in metrics['per_type'].items():
        if atype == 'normal':
            print(f"  {atype:18s}: {s['fp_rate']*100:>6.2f}% FP rate "
                  f"({s['false_positives']:,} / {s['total']:,})")
        else:
            print(f"  {atype:18s}: {s['detection_rate']*100:>6.2f}% detected "
                  f"({s['detected']:,} / {s['total']:,})")

    # ── Write report ─────────────────────────────────────────────
    elapsed = time.time() - start
    write_report(metrics, len(X_normal_train), CONTAMINATION, elapsed)


if __name__ == '__main__':
    main()
