"""Unit tests for CIC-IDS2017 ML detector, leakage checks, and live flow scoring."""

from pathlib import Path

import numpy as np
import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from netsentinel.detection.ml import (
    FEATURE_NAMES,
    MLDetector,
    check_feature_label_correlations,
)
from netsentinel.flow import FlowTracker
from netsentinel.parsers import parse_packet


def test_correlation_leakage_guard_raises_above_095() -> None:
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, size=500)
    X = rng.normal(size=(500, len(FEATURE_NAMES)))
    # Inject a leaky feature with >0.95 correlation to y
    X[:, 0] = y.astype(float) * 100.0 + rng.normal(0, 0.1, size=500)
    with pytest.raises(ValueError, match="Potential label leakage"):
        check_feature_label_correlations(X, y, threshold=0.95)


def test_trained_cicids2017_metrics_and_live_scoring() -> None:
    artifacts_dir = Path(__file__).resolve().parents[1] / "ml_artifacts"
    ml = MLDetector(artifacts_dir=artifacts_dir)

    assert "CIC-IDS2017" in ml.metrics["dataset"]
    assert "Temporal day-based split" in ml.metrics["split_strategy"]
    rf = ml.metrics["random_forest"]
    assert 0.70 <= rf["macro_f1"] < 0.99
    assert rf["false_positive_rate"] < 0.05

    # Verify no feature in the trained dataset has >0.95 correlation with the label
    for feat, corr in ml.metrics["feature_label_correlations"].items():
        assert abs(corr) <= 0.95, f"Feature {feat} correlation {corr} exceeds 0.95"

    # Score a live SYN flood flow
    tracker = FlowTracker()
    flow = None
    for i in range(120):
        raw = bytes(
            Ether()
            / IP(src="172.28.0.10", dst="172.28.0.20")
            / TCP(sport=30000 + (i % 5), dport=80, flags="S")
        )
        pkt = parse_packet(raw, timestamp=1000.0 + i * 0.002)
        flow = tracker.update(pkt)

    assert flow is not None
    res = ml.score_flow(flow)
    assert "label" in res
    assert "rf_confidence" in res
    assert "iso_anomaly" in res
