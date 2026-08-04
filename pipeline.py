"""
pipeline.py
The main detection pipeline.

parse_log(file) → extract_features(batches) → detector(features) → alert(result)

Detection modes:
  --mode tiered    Rules → CRITICAL/HIGH, ML → MEDIUM (option C, default)
  --mode ensemble  Rules + ML in parallel, both at original severity (option B)
  --mode ml-only   ML only, at HIGH (option A)
  --mode rules     Rules only, original behaviour (baseline reference)

Detection modes let the rule-based and ML detectors be combined in different
ways (tiered / ensemble / ml-only / rules) for empirical comparison.
"""

import sys
import os
import time
import argparse
from dataclasses import dataclass
from typing import List, Dict, Any

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'parser'))

from log_parser import parse_log, Batch
from feature_extractor import extract_features


# ── Alert data structure ───────────────────────────────────────────────────────

@dataclass
class Alert:
    rule_name:   str
    severity:    str          # CRITICAL / HIGH / MEDIUM / LOW
    batch_index: int
    kernel_ts:   int
    description: str
    evidence:    dict         # what triggered this alert


# ── Detector interface ─────────────────────────────────────────────────────────

class Detector:
    """
    Base class for all detectors.
    Subclass this and implement detect().
    """
    name = "BaseDetector"

    def detect(self, features: Dict[str, Any], batch: Batch) -> List[Alert]:
        """
        Given features for one batch, return a list of alerts (may be empty).
        """
        raise NotImplementedError


class DummyDetector(Detector):
    """
    Placeholder detector — always returns no alerts.
    Used to verify the pipeline works before real detectors are added.
    """
    name = "DummyDetector"

    def detect(self, features, batch):
        return []


# ── Pipeline ───────────────────────────────────────────────────────────────────

class DetectionPipeline:
    """
    Reads a Nitro log, runs all registered detectors, collects alerts.
    """

    def __init__(self, detectors: List[Detector] = None):
        self.detectors = detectors or [DummyDetector()]
        self.alerts: List[Alert] = []

    def run(self, log_filepath: str, verbose: bool = True) -> List[Alert]:
        """
        Full pipeline run on a log file.
        Returns list of all alerts raised.
        """
        if verbose:
            print(f"\n[Pipeline] Reading: {log_filepath}")
            print(f"[Pipeline] Detectors: {[d.name for d in self.detectors]}")

        t0 = time.time()

        # Step 1: Parse
        batches = parse_log(log_filepath)
        if verbose:
            print(f"[Pipeline] Parsed {len(batches)} batches")

        # Step 2: Feature extraction + detection per batch
        self.alerts = []
        for batch in batches:
            features = extract_features(batch)

            # Step 3: Run every detector on this batch's features
            for detector in self.detectors:
                new_alerts = detector.detect(features, batch)
                self.alerts.extend(new_alerts)

        elapsed = time.time() - t0

        # Step 4: Report
        if verbose:
            self._print_summary(log_filepath, elapsed)

        return self.alerts

    def _print_summary(self, filepath: str, elapsed: float):
        print(f"[Pipeline] Finished in {elapsed:.2f}s")
        print(f"[Pipeline] Total alerts: {len(self.alerts)}")

        # Per-detector breakdown
        by_detector = {}
        for a in self.alerts:
            # Group by source: ML alerts start with 'ML_', rules with 'R0'
            source = 'ML' if a.rule_name.startswith('ML_') else 'Rules'
            by_detector[source] = by_detector.get(source, 0) + 1
        if by_detector:
            print(f"[Pipeline] Breakdown: {by_detector}")

        if not self.alerts:
            print("[Pipeline] No alerts raised — log appears clean.\n")
            return

        print()

        # Sort: CRITICAL first, then by severity, then by source (Rules before ML)
        sev_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_alerts = sorted(
            self.alerts,
            key=lambda a: (sev_order.get(a.severity, 9),
                          0 if not a.rule_name.startswith('ML_') else 1,
                          a.batch_index)
        )

        # Limit ML alerts shown to top 10 (by score) to avoid spam
        ml_alerts = [a for a in sorted_alerts if a.rule_name.startswith('ML_')]
        rule_alerts = [a for a in sorted_alerts if not a.rule_name.startswith('ML_')]

        # Show all rule alerts
        for a in rule_alerts:
            self._print_alert(a)

        # Show top-N most anomalous ML alerts
        if ml_alerts:
            ml_alerts_sorted = sorted(
                ml_alerts,
                key=lambda x: x.evidence.get('max_anomaly_score', 0),
                reverse=True
            )
            shown = 10
            print(f"  [ML] Top {min(shown, len(ml_alerts_sorted))} most anomalous batches "
                  f"(of {len(ml_alerts_sorted)} total ML alerts):")
            for a in ml_alerts_sorted[:shown]:
                self._print_alert(a)

    def _print_alert(self, a: Alert):
        print(f"  [{a.severity}] {a.rule_name}")
        print(f"    Batch {a.batch_index} | ts={a.kernel_ts}")
        print(f"    {a.description}")
        print(f"    Evidence: {a.evidence}")
        print()


# ── Detector loading ────────────────────────────────────────────────────────

def load_detectors(mode: str) -> List[Detector]:
    """
    Build the detector list based on the integration mode.

    Modes:
      tiered   : Rules (CRITICAL/HIGH) + ML (MEDIUM)   — option C, default
      ensemble : Rules (original) + ML (HIGH)          — option B
      ml-only  : ML only (HIGH)                        — option A
      rules    : Rules only                            — baseline
    """
    detectors = []

    if mode in ('tiered', 'ensemble', 'rules'):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'rules'))
        from rule_detector import RuleBasedDetector
        detectors.append(RuleBasedDetector())

    if mode in ('tiered', 'ensemble', 'ml-only'):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'ml', 'detector'))
        from ml_detector import MLDetector, STRICT_MODEL_PATH, LEGACY_META_PATH

        # In tiered mode → MEDIUM (separates from rule alerts)
        # In ensemble/ml-only → HIGH (treated as primary signal)
        ml_severity = 'MEDIUM' if mode == 'tiered' else 'HIGH'
        # Pinned explicitly to the strict model, which is what this pipeline's
        # mode-comparison results were produced with. Kept explicit so behaviour
        # is independent of the module-level default.
        detectors.append(MLDetector(model_path=STRICT_MODEL_PATH,
                                    meta_path=LEGACY_META_PATH,
                                    severity=ml_severity))

    return detectors


# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description='Detection pipeline for Nitro audit logs')
    ap.add_argument('logfile', help='Nitro log file to analyse')
    ap.add_argument('--mode',
                    choices=['tiered', 'ensemble', 'ml-only', 'rules'],
                    default='tiered',
                    help='Detection mode (default: tiered)')
    ap.add_argument('--quiet', action='store_true',
                    help='Suppress alert details, print summary only')
    args = ap.parse_args()

    detectors = load_detectors(args.mode)
    pipeline = DetectionPipeline(detectors=detectors)
    alerts = pipeline.run(args.logfile, verbose=not args.quiet)
    print(f"\nSummary: {len(alerts)} alerts from {args.logfile} (mode={args.mode})")


if __name__ == '__main__':
    main()
