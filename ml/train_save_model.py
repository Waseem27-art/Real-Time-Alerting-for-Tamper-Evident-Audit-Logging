"""
train_save_model.py
Trains the Isolation Forest and saves it to disk for use by ml_detector.py.

This is a one-time training step. The saved model is then loaded by the
pipeline at detection time without retraining.
"""

import os
import sys
import time
import numpy as np
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

HERE = os.path.dirname(os.path.abspath(__file__))
DATASET = os.path.join(HERE, 'results', 'dataset.npz')
MODEL_PATH = os.path.join(HERE, 'results', 'isolation_forest.joblib')
META_PATH = os.path.join(HERE, 'results', 'model_metadata.json')


def main():
    print("Loading dataset...")
    data = np.load(DATASET, allow_pickle=True)
    X = data['X']
    y = data['y']
    feature_names = list(data['feature_names'])

    # Train on 80% of normal
    X_normal = X[y == 0]
    X_train, _ = train_test_split(X_normal, test_size=0.2, random_state=42)

    print(f"Training Isolation Forest on {len(X_train):,} normal batches...")
    t0 = time.time()
    model = IsolationForest(
        n_estimators=100,
        contamination=0.01,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train)
    train_time = time.time() - t0
    print(f"  Done in {train_time:.2f}s")

    # Save model
    joblib.dump(model, MODEL_PATH)
    print(f"Model saved: {MODEL_PATH}")
    print(f"Size: {os.path.getsize(MODEL_PATH) / 1024:.1f} KB")

    # Save metadata for ml_detector to use
    import json
    meta = {
        'feature_names': feature_names,
        'contamination': 0.01,
        'n_estimators': 100,
        'training_samples': len(X_train),
        'random_state': 42,
        'training_time_seconds': train_time,
    }
    with open(META_PATH, 'w') as f:
        json.dump(meta, f, indent=2)
    print(f"Metadata saved: {META_PATH}")


if __name__ == '__main__':
    main()
