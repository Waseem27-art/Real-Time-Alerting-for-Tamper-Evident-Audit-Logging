"""
ml_detector.py
Isolation Forest-based anomaly detector implementing the Detector interface.

Loads a pre-trained model and predicts on a per-batch basis.
Emits MEDIUM severity alerts (in tiered mode) for anomalous batches.

Usage in pipeline:
    from ml.detector.ml_detector import MLDetector
    pipeline = DetectionPipeline(detectors=[RuleBasedDetector(), MLDetector()])
"""

import os
import sys
import json
import joblib
import numpy as np
from typing import List, Dict, Any

# Make pipeline.Alert importable
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..'))
from pipeline import Alert, Detector


DEFAULT_MODEL_PATH = os.path.join(HERE, '..', 'results', 'isolation_forest.joblib')
STRICT_MODEL_PATH  = os.path.join(HERE, '..', 'results', 'isolation_forest_strict.joblib')
DEFAULT_META_PATH  = os.path.join(HERE, '..', 'results', 'model_metadata.json')


class MLDetector(Detector):
    """
    Isolation Forest anomaly detector.

    Severity policy:
      - 'tiered'    : emit MEDIUM (default — for tier C architecture)
      - 'ensemble'  : emit HIGH   (for tier B architecture)
      - 'ml-only'   : emit HIGH   (for tier A architecture)

    Alerts include the anomaly score so the user can rank/filter.
    """

    name = "ML_AnomalyDetector"

    def __init__(self,
                 model_path: str = STRICT_MODEL_PATH,  # use strict by default now
                 meta_path:  str = DEFAULT_META_PATH,
                 severity:   str = 'MEDIUM'):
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

    def _features_to_vector(self, features: Dict[str, Any]) -> np.ndarray:
        """Extract numeric feature vector in the same order used at training."""
        vec = [int(features[f]) for f in self.feature_names]
        return np.array(vec, dtype=np.int64).reshape(1, -1)

    def detect(self, features: Dict[str, Any], batch) -> List[Alert]:
        """
        Predict on a single batch.
        Returns one alert if the model flags this batch as anomalous.
        """
        X = self._features_to_vector(features)

        # IF returns -1 for anomaly, +1 for normal
        prediction = self.model.predict(X)[0]
        if prediction != -1:
            return []

        # Compute anomaly score (more negative = more anomalous)
        score = float(-self.model.score_samples(X)[0])

        # Identify top contributing features for explainability
        # (highest-value count features in this batch)
        count_features = {
            k: features[k] for k in self.feature_names
            if k.startswith('count_') and features[k] > 0
        }
        top_counts = sorted(count_features.items(),
                            key=lambda x: x[1], reverse=True)[:5]

        return [Alert(
            rule_name='ML_ISOLATION_FOREST',
            severity=self.severity,
            batch_index=features['batch_index'],
            kernel_ts=features['kernel_ts'],
            description=(f"Anomalous batch detected by Isolation Forest "
                        f"(score={score:.3f}, threshold-based)"),
            evidence={
                'anomaly_score': round(score, 4),
                'unique_pids': features['unique_pids'],
                'unique_paths': features['unique_paths'],
                'total_syscalls': features['total_syscalls'],
                'top_syscall_counts': dict(top_counts),
                'sensitive_path_access': features['sensitive_path_access'],
                'log_path_access': features['log_path_access'],
            },
        )]
