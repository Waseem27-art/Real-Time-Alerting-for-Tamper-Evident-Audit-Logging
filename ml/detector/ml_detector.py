"""
ml_detector.py
Isolation Forest-based anomaly detector implementing the Detector interface.

Two-stage detection:
  1. Per-batch: model flags suspicious batches (binary anomaly prediction).
  2. Windowed alert correlation: emit one Alert per 60s window where
     >= N anomalous batches occur. Mirrors the rule-based detector's
     windowed design (e.g. R01 unlink burst in a 2-second window).

Two distinct thresholds exist in this project — do not confuse them:
  * This class (live daemon, windowed alert correlation): DEFAULT_THRESHOLD_N = 10
    anomalous batches within a 60s window collapse into ONE alert. This is an
    operator-facing alerting default, not the detection metric.
  * Run-level detection (eval/two_stage_pipeline.py): THRESHOLD_N = 7. A run is
    classified as an attack when it contains >= 7 anomalous batches. THIS is the
    threshold behind all reported detection results (MCC 0.983, the Stage-1
    confusion matrix). The thesis cites 7.

Alert correlation rationale:
  Without correlation, a single attack producing 25 anomalous batches
  in one minute would emit 25 distinct alerts, drowning the operator
  in noise. With correlation, those 25 anomalies are collapsed into
  one alert that reports "25 anomalies in 60s, threshold=10". 

Batches with kernel_ts == 0 are placed in implicit window 0 (treated as
the very start of the log). Some Nitro variants emit kernel_ts == 0 for
batches captured before the kernel clock starts being reported; rather
than drop these silently, we anchor them to the earliest window so any
anomalies they contain are still counted toward alerting.

Usage in pipeline:
    from ml.detector.ml_detector import MLDetector
    pipeline = DetectionPipeline(detectors=[RuleBasedDetector(), MLDetector()])
"""

import os
import sys
import json
import joblib
import numpy as np
from collections import deque
from typing import List, Dict, Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..'))
from pipeline import Alert, Detector


# Production Stage-1 model: a no-arg MLDetector() loads this.
DEFAULT_MODEL_PATH = os.path.join(HERE, '..', 'results', 'isolation_forest_optionc.joblib')
DEFAULT_META_PATH  = os.path.join(HERE, '..', 'results', 'model_metadata_optionc.json')
# Legacy models, retained: callers whose committed results were produced with
# them pass these explicitly (see eval/methodology_*.py, pipeline.py).
STRICT_MODEL_PATH  = os.path.join(HERE, '..', 'results', 'isolation_forest_strict.joblib')
LEGACY_MODEL_PATH  = os.path.join(HERE, '..', 'results', 'isolation_forest.joblib')
LEGACY_META_PATH   = os.path.join(HERE, '..', 'results', 'model_metadata.json')

DEFAULT_WINDOW_NS    = 60 * 1_000_000_000
DEFAULT_THRESHOLD_N  = 10


class MLDetector(Detector):
    """
    Isolation Forest anomaly detector with windowed alert correlation.

    Per-batch step:
      - Run model.predict() on every batch.
      - Mark batch as anomaly or normal.

    Window-level correlation:
      - Maintain a sliding window of anomalous batches (window_ns long).
      - When window count reaches threshold_n, emit ONE Alert summarising
        the window.
      - Subsequent anomalies in the same window do not re-fire (alert
        correlation). New window keys start firing again.

    ts == 0 handling:
      - Batches with kernel_ts == 0 are placed in implicit window 0.
      - The first non-zero ts seen becomes the anchor for subsequent windows.

    Severity:
      - 'MEDIUM' for tiered mode (rule alerts above, ML below)
      - 'HIGH'   for ensemble or ml-only mode
    """

    name = "ML_AnomalyDetector"

    def __init__(self,
                 model_path: str = DEFAULT_MODEL_PATH,
                 meta_path:  str = DEFAULT_META_PATH,
                 severity:   str = 'MEDIUM',
                 window_ns:  int = DEFAULT_WINDOW_NS,
                 threshold_n: int = DEFAULT_THRESHOLD_N):
        if not os.path.exists(model_path):
            raise FileNotFoundError(
                f"Model not found at {model_path}. "
                f"Run: python3 ml/train_contamination_sweep.py")

        self.model = joblib.load(model_path)

        with open(meta_path, 'r') as f:
            self.meta = json.load(f)

        self.feature_names = self.meta['feature_names']
        self.severity = severity
        self.model_path = model_path

        self.window_ns   = window_ns
        self.threshold_n = threshold_n
        self._anomaly_window: deque = deque()
        self._correlated_windows: set = set()
        # FIFO eviction order for the correlated_windows set (long-running daemon
        # safety — prevents unbounded memory growth). 1000 = ~16 hours of distinct
        # 60s windows at one alert per window.
        # TODO: verify the 1000 cap is appropriate in practice (revisit after the
        # realistic mixed-traffic evaluation).
        self._correlated_windows_order: deque = deque()
        self._max_correlated_windows: int = 1000
        self._first_real_ts: int = 0  # anchor for ts==0 batches

    def _features_to_vector(self, features: Dict[str, Any]) -> np.ndarray:
        vec = [int(features[f]) for f in self.feature_names]
        return np.array(vec, dtype=np.int64).reshape(1, -1)

    def _effective_ts(self, ts: int) -> int:
        """Treat ts==0 as 'before the start of real time' anchored at 0."""
        if ts == 0:
            return 0
        if self._first_real_ts == 0:
            self._first_real_ts = ts
        return ts

    def _prune_window(self, current_ts: int):
        """Drop anomalies older than window_ns from the front of the deque."""
        if current_ts == 0:
            return  # cannot prune meaningfully without a real anchor
        while self._anomaly_window and \
              (current_ts - self._anomaly_window[0][0]) > self.window_ns:
            self._anomaly_window.popleft()

    def _window_key(self, ts: int) -> int:
        """Stable identifier for the window that ts belongs to."""
        if ts == 0:
            return 0   # implicit window 0
        return ts // self.window_ns

    def is_batch_anomalous(self, features: Dict[str, Any]) -> bool:
        """
        Per-batch anomaly check — bypasses windowing/correlation/state.

        Returns True iff the underlying isolation forest classifies the
        batch as anomalous, independent of detector state, sliding windows,
        or correlation deduplication.

        Used by evaluation code (methodology_2_window_level) to count raw
        anomalous batches at the eval layer, making ML and rule signals
        unit-comparable: both become per-batch booleans, so an eval-layer
        "N batches in 60s" threshold has the same meaning for each detector.

        Note: Does NOT mutate any state. The detector's deque and
        correlated_windows are untouched. Safe to call independently of detect().
        """
        X = self._features_to_vector(features)
        prediction = self.model.predict(X)[0]
        return bool(prediction == -1)

    def detect(self, features: Dict[str, Any], batch) -> List[Alert]:
        X = self._features_to_vector(features)
        raw_ts = features['kernel_ts']
        ts = self._effective_ts(raw_ts)
        batch_idx = features['batch_index']

        prediction = self.model.predict(X)[0]
        is_anomaly = (prediction == -1)

        if not is_anomaly:
            self._prune_window(ts)
            return []

        score = float(-self.model.score_samples(X)[0])

        self._anomaly_window.append((ts, batch_idx, score))
        self._prune_window(ts)

        if len(self._anomaly_window) < self.threshold_n:
            return []

        key = self._window_key(ts)
        
        if key in self._correlated_windows:
            return []
        # Bounded add — evict oldest if at capacity
        if len(self._correlated_windows) >= self._max_correlated_windows:
            old_key = self._correlated_windows_order.popleft()
            self._correlated_windows.discard(old_key)
        self._correlated_windows.add(key)
        self._correlated_windows_order.append(key)
        anomaly_count = len(self._anomaly_window)
        window_scores = [a[2] for a in self._anomaly_window]
        window_batch_indices = [a[1] for a in self._anomaly_window]
        max_score = max(window_scores)
        avg_score = sum(window_scores) / len(window_scores)

        return [Alert(
            rule_name='ML_ISOLATION_FOREST',
            severity=self.severity,
            batch_index=batch_idx,
            kernel_ts=raw_ts,
            description=(f"Anomalous activity window: {anomaly_count} anomalies "
                        f"in {self.window_ns / 1e9:.0f}s "
                        f"(threshold={self.threshold_n}, "
                        f"correlated to 1 alert)"),
            evidence={
                'anomalies_in_window': anomaly_count,
                'window_size_seconds': self.window_ns / 1e9,
                'threshold': self.threshold_n,
                'max_anomaly_score': round(max_score, 4),
                'avg_anomaly_score': round(avg_score, 4),
                'first_batch_idx': window_batch_indices[0],
                'last_batch_idx': window_batch_indices[-1],
                'unique_pids': features['unique_pids'],
                'sensitive_path_access': features['sensitive_path_access'],
                'log_path_access': features['log_path_access'],
            },
        )]

    def reset(self):
        """Reset windowing state — call between independent logs in batch evaluation."""
        self._anomaly_window.clear()
        self._correlated_windows.clear()
        self._correlated_windows_order.clear()
        self._first_real_ts = 0
