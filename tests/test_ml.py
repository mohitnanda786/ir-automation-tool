"""Unit tests for Phase 4: ML-based anomaly detection.

Uses pure synthetic data (no SQLite, no file I/O) so tests run fast and
deterministically. All randomness is seeded.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd
import pytest

from detection.ml_engine import (
    FEATURE_NAMES,
    BeaconingDetector,
    DBSCANClusterer,
    FeatureExtractor,
    IsolationForestDetector,
    MIN_TRAINING_SAMPLES,
    severity_from_score,
)

RNG = np.random.default_rng(42)


# =====================================================================
#  Helpers
# =====================================================================


def _make_feature_df(n_normal: int = 100, n_outliers: int = 5) -> pd.DataFrame:
    """Build a feature DataFrame with clearly separable outliers."""
    rng = np.random.default_rng(42)
    rows: list[dict] = []

    for i in range(n_normal):
        row: dict = {f"h{h:02d}": max(0.0, rng.normal(1.5, 0.5)) for h in range(24)}
        row.update(
            {
                "unique_ips": max(1.0, rng.normal(3.0, 0.8)),
                "unique_endpoints": max(1.0, rng.normal(5.0, 1.2)),
                "total_bytes": max(0.0, rng.normal(10_000, 2_500)),
                "fail_success_ratio": abs(rng.normal(0.05, 0.03)),
                "median_interval_seconds": abs(rng.normal(3600, 600)),
                "interval_variance_seconds": abs(rng.normal(2.5e6, 5e5)),
            }
        )
        rows.append(row)

    for _ in range(n_outliers):
        row = {f"h{h:02d}": 0.0 for h in range(24)}
        row["h03"] = 60.0
        row.update(
            {
                "unique_ips": 40.0,
                "unique_endpoints": 100.0,
                "total_bytes": 500_000.0,
                "fail_success_ratio": 15.0,
                "median_interval_seconds": 30.0,
                "interval_variance_seconds": 5.0,
            }
        )
        rows.append(row)

    df = pd.DataFrame(rows)
    return df[FEATURE_NAMES]


# =====================================================================
#  IsolationForest
# =====================================================================


def test_iforest_rejects_too_few_samples() -> None:
    df = _make_feature_df(n_normal=10, n_outliers=0)
    det = IsolationForestDetector()
    with pytest.raises(ValueError, match="MIN_TRAINING_SAMPLES"):
        det.train(df)


def test_iforest_flags_obvious_outliers_with_recall_80() -> None:
    """5 obvious outliers mixed with 100 normal rows should be flagged."""
    df = _make_feature_df(n_normal=100, n_outliers=5)
    det = IsolationForestDetector(contamination=0.05)
    det.train(df)
    _, is_anom = det.score(df)

    outlier_flags = is_anom[-5:]
    recall = outlier_flags.sum() / 5
    assert recall >= 0.8, f"expected recall >= 0.8 on obvious outliers, got {recall}"


def test_iforest_top_features_highlights_obvious_deviations() -> None:
    df = _make_feature_df(n_normal=100, n_outliers=5)
    det = IsolationForestDetector()
    det.train(df)
    top_per_row = det.top_features_per_row(df, k=3)
    expected_extreme = {
        "fail_success_ratio",
        "unique_ips",
        "unique_endpoints",
        "h03",
        "interval_variance_seconds",
    }
    for row_features in top_per_row[-5:]:
        names = {name for name, _ in row_features}
        assert names & expected_extreme, (
            f"outlier row did not surface any extreme feature, got {row_features}"
        )


def test_iforest_persists_and_reloads(tmp_path) -> None:
    df = _make_feature_df(n_normal=100, n_outliers=5)
    det = IsolationForestDetector()
    det.train(df)
    path = tmp_path / "iforest.joblib"
    det.save(path)

    reloaded = IsolationForestDetector.load(path)
    _, is_anom_a = det.score(df)
    _, is_anom_b = reloaded.score(df)
    assert np.array_equal(is_anom_a, is_anom_b)


# =====================================================================
#  DBSCAN
# =====================================================================


def test_dbscan_identifies_at_least_one_cluster() -> None:
    df = _make_feature_df(n_normal=100, n_outliers=5)
    clusterer = DBSCANClusterer(eps=0.7, min_samples=3)
    labels = clusterer.fit_predict(df)
    assert labels.shape[0] == len(df)
    assert (labels >= 0).any(), "expected at least one non-noise cluster"


# =====================================================================
#  Beaconing detector
# =====================================================================


def _firewall_row(ts: datetime, src: str, dst: str, eid: str) -> dict:
    return {
        "event_id": eid,
        "timestamp": ts,
        "source_type": "firewall",
        "source_ip": src,
        "destination_ip": dst,
        "username": None,
        "event_type": "connection_allowed",
        "severity": "low",
        "raw": "{}",
    }


def test_beaconing_detects_regular_60s_series() -> None:
    base = datetime(2026, 4, 1, 12, 0, 0, tzinfo=timezone.utc)
    rows = []
    for i in range(25):
        rows.append(
            _firewall_row(
                base + timedelta(seconds=60 * i),
                "10.10.10.10",
                "8.8.8.8",
                f"e{i}",
            )
        )
    for i in range(10):
        rows.append(
            _firewall_row(
                base + timedelta(seconds=37 * i + 5),
                "192.168.1.7",
                "1.1.1.1",
                f"noise{i}",
            )
        )
    df = pd.DataFrame(rows)

    det = BeaconingDetector(min_connections=20, cv_threshold=0.15)
    findings = det.detect(df)
    assert len(findings) == 1
    f = findings[0]
    assert f.src_ip == "10.10.10.10"
    assert f.dst_ip == "8.8.8.8"
    assert f.count == 25
    assert 55 <= f.median_interval_s <= 65
    assert f.cv < 0.05


def test_beaconing_ignores_jittery_traffic() -> None:
    """Connections with randomized intervals must NOT be flagged."""
    rng = np.random.default_rng(42)
    base = datetime(2026, 4, 1, 12, 0, 0, tzinfo=timezone.utc)
    rows = []
    elapsed = 0.0
    for i in range(30):
        elapsed += float(rng.uniform(5, 600))
        rows.append(
            _firewall_row(
                base + timedelta(seconds=elapsed),
                "10.0.0.50",
                "203.0.113.25",
                f"j{i}",
            )
        )
    df = pd.DataFrame(rows)
    det = BeaconingDetector(min_connections=20, cv_threshold=0.15)
    findings = det.detect(df)
    assert findings == []


# =====================================================================
#  FeatureExtractor
# =====================================================================


def _login_event(
    ts: datetime, user: str, src: str, event_type: str, eid: str
) -> dict:
    return {
        "event_id": eid,
        "timestamp": ts,
        "source_type": "linux_auth",
        "source_ip": src,
        "destination_ip": None,
        "username": user,
        "event_type": event_type,
        "severity": "medium",
        "raw": "{}",
    }


def test_feature_extractor_produces_expected_shape_and_columns() -> None:
    base = datetime(2026, 4, 1, 3, 0, 0, tzinfo=timezone.utc)
    rows = []
    for i in range(5):
        rows.append(
            _login_event(
                base + timedelta(minutes=i), "alice", "10.0.0.5", "login_failed", f"a{i}"
            )
        )
    rows.append(
        _login_event(
            base + timedelta(minutes=6), "alice", "10.0.0.5", "login_success", "a_ok"
        )
    )
    df = pd.DataFrame(rows)

    features = FeatureExtractor().build_user_day_features(df)
    assert list(features.columns) == FEATURE_NAMES
    assert len(features) == 1
    row = features.iloc[0]
    assert row["h03"] == 6
    assert row["fail_success_ratio"] == pytest.approx(5 / (1 + 1))
    assert row["unique_ips"] == 1


# =====================================================================
#  Severity helper
# =====================================================================


def test_severity_from_score_maps_to_percentiles() -> None:
    scores = np.linspace(0.0, 1.0, 101)
    assert severity_from_score(0.95, scores) == "critical"
    assert severity_from_score(0.75, scores) == "high"
    assert severity_from_score(0.30, scores) == "medium"
    assert severity_from_score(0.00, scores) == "medium"


def test_severity_handles_empty_population() -> None:
    assert severity_from_score(0.5, []) == "medium"
