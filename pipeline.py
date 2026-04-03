"""
pipeline.py
The main detection pipeline.

parse_log(file) → extract_features(batches) → detector(features) → alert(result)

The detector is pluggable — you can swap in rules, ML models, or anything else
by implementing the Detector interface.
"""

import sys
import os
import time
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
        if not self.alerts:
            print("[Pipeline] No alerts raised — log appears clean.\n")
            return

        print()
        sev_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_alerts = sorted(self.alerts, key=lambda a: sev_order.get(a.severity, 9))

        for a in sorted_alerts:
            print(f"  [{a.severity}] {a.rule_name}")
            print(f"    Batch {a.batch_index} | ts={a.kernel_ts}")
            print(f"    {a.description}")
            print(f"    Evidence: {a.evidence}")
            print()


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python3 pipeline.py <logfile>")
        sys.exit(1)

    sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'rules'))
    from rule_detector import RuleBasedDetector

    pipeline = DetectionPipeline(detectors=[RuleBasedDetector()])
    alerts = pipeline.run(sys.argv[1])
    print(f"\nSummary: {len(alerts)} alerts from {sys.argv[1]}")
