"""Phase 4: ML-based anomaly detection.

Three cooperating detectors, all defensible in an interview:

* :class:`FeatureExtractor` - per-(user, date) behavioral features.
* :class:`IsolationForestDetector` - :class:`sklearn.ensemble.IsolationForest`
  with ``contamination=0.05`` and ``random_state=42``. Explainability is
  provided via a per-sample z-score ranking (see `top_features_per_row`),
  which is faster and more local than permutation importance while still
  giving us the "top 3 features that made this anomalous" story for each
  alert. A classical :func:`sklearn.inspection.permutation_importance`
  helper is also exposed for offline analysis.
* :class:`DBSCANClusterer` - :class:`sklearn.cluster.DBSCAN` on
  :class:`sklearn.preprocessing.StandardScaler`-normalized features, to
  group similar attack profiles together (noise label = -1 means outlier).
* :class:`BeaconingDetector` - stats/rule hybrid for C2-style regular
  inter-arrival patterns on firewall flows.

All models are persisted with joblib to the folder defined by
``config.ml.models_dir``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import joblib
import numpy as np
import pandas as pd
from loguru import logger
from sklearn.cluster import DBSCAN
from sklearn.ensemble import IsolationForest
from sklearn.inspection import permutation_importance
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parents[1]

HOUR_COLS: list[str] = [f"h{i:02d}" for i in range(24)]
BEHAVIORAL_COLS: list[str] = [
    "unique_ips",
    "unique_endpoints",
    "total_bytes",
    "fail_success_ratio",
    "median_interval_seconds",
    "interval_variance_seconds",
]
FEATURE_NAMES: list[str] = HOUR_COLS + BEHAVIORAL_COLS
MIN_TRAINING_SAMPLES = 50

# Event types that represent a "login attempt" (success or failure).
LOGIN_EVENTS = frozenset(
    {
        "login_success",
        "login_failed",
    }
)
FAIL_EVENTS = frozenset({"login_failed"})
SUCCESS_EVENTS = frozenset({"login_success"})


# ======================================================================
#  Feature extraction
# ======================================================================


class FeatureExtractor:
    """Builds the user-day feature matrix used by the anomaly models."""

    def build_user_day_features(self, events_df: pd.DataFrame) -> pd.DataFrame:
        """Aggregate raw events into one row per (username, date).

        Features
        --------
        h00..h23                    count of login events in each hour of day
        unique_ips                  distinct source IPs observed for this user
        unique_endpoints            distinct destination IPs + URL paths
        total_bytes                 0 unless a 'bytes' field is present
        fail_success_ratio          failed / (successful + 1)
        median_interval_seconds     median gap between this user's events
        interval_variance_seconds   variance of those gaps (low = beaconing-like)

        A DataFrame indexed by MultiIndex(username, date) is returned.
        The caller is responsible for selecting the column set it wants
        to feed into a model via ``FEATURE_NAMES``.
        """
        if events_df.empty:
            return pd.DataFrame(columns=FEATURE_NAMES)

        df = events_df.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        df["date"] = df["timestamp"].dt.date
        df["hour"] = df["timestamp"].dt.hour

        # Keep only rows that can be attributed to a user.
        df = df[df["username"].notna() & (df["username"] != "")]
        if df.empty:
            return pd.DataFrame(columns=FEATURE_NAMES)

        grouped = df.groupby(["username", "date"], sort=False)

        feature_rows: list[dict[str, Any]] = []
        for (user, date), group in grouped:
            row: dict[str, Any] = {"username": user, "date": date}

            login_mask = group["event_type"].isin(LOGIN_EVENTS)
            login_events = group[login_mask]
            hour_counts = (
                login_events["hour"].value_counts().reindex(range(24), fill_value=0)
            )
            for i in range(24):
                row[f"h{i:02d}"] = int(hour_counts.iloc[i])

            row["unique_ips"] = int(group["source_ip"].dropna().nunique())
            endpoints = pd.concat(
                [group["destination_ip"].dropna(), group["event_type"]]
            )
            row["unique_endpoints"] = int(endpoints.nunique())
            row["total_bytes"] = self._sum_bytes(group)

            failed = int(group["event_type"].isin(FAIL_EVENTS).sum())
            succeeded = int(group["event_type"].isin(SUCCESS_EVENTS).sum())
            row["fail_success_ratio"] = failed / (succeeded + 1)

            timestamps = group["timestamp"].sort_values()
            if len(timestamps) >= 2:
                intervals = timestamps.diff().dt.total_seconds().dropna()
                row["median_interval_seconds"] = float(intervals.median())
                row["interval_variance_seconds"] = float(intervals.var(ddof=0))
            else:
                row["median_interval_seconds"] = 0.0
                row["interval_variance_seconds"] = 0.0

            feature_rows.append(row)

        features = pd.DataFrame(feature_rows)
        if features.empty:
            return pd.DataFrame(columns=FEATURE_NAMES)
        features = features.set_index(["username", "date"])

        for col in FEATURE_NAMES:
            if col not in features.columns:
                features[col] = 0.0
        features = features[FEATURE_NAMES].astype(float).fillna(0.0)
        return features

    @staticmethod
    def _sum_bytes(group: pd.DataFrame) -> float:
        """Attempt to recover byte counts from the raw payload (firewall CSV)."""
        total = 0.0
        for raw in group["raw"].dropna():
            try:
                payload = json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue
            for key in ("bytes", "bytes_out", "bytes_total"):
                val = payload.get(key)
                if val is None:
                    continue
                try:
                    total += float(val)
                except (TypeError, ValueError):
                    continue
        return float(total)


# ======================================================================
#  Isolation Forest
# ======================================================================


@dataclass
class TrainingStats:
    """Per-feature median/std captured at train time for z-score explanations."""

    median: dict[str, float] = field(default_factory=dict)
    std: dict[str, float] = field(default_factory=dict)


class IsolationForestDetector:
    """Wrapper around sklearn's IsolationForest with saved training stats."""

    def __init__(
        self,
        *,
        contamination: float = 0.05,
        n_estimators: int = 200,
        random_state: int = 42,
    ) -> None:
        self.contamination = float(contamination)
        self.n_estimators = int(n_estimators)
        self.random_state = int(random_state)
        self.model: IsolationForest | None = None
        self.train_stats: TrainingStats = TrainingStats()
        self.feature_names: list[str] = list(FEATURE_NAMES)

    def train(self, X: pd.DataFrame) -> None:
        if len(X) < MIN_TRAINING_SAMPLES:
            raise ValueError(
                f"Refusing to train: {len(X)} samples < MIN_TRAINING_SAMPLES="
                f"{MIN_TRAINING_SAMPLES}. Generate more demo data."
            )
        self.feature_names = list(X.columns)
        self.model = IsolationForest(
            contamination=self.contamination,
            n_estimators=self.n_estimators,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self.model.fit(X.values)
        self.train_stats = TrainingStats(
            median={c: float(X[c].median()) for c in X.columns},
            std={c: float(X[c].std(ddof=0)) or 1.0 for c in X.columns},
        )
        logger.info(
            "[IF] trained on n={} samples, features={}, contamination={}",
            len(X),
            len(X.columns),
            self.contamination,
        )

    def score(self, X: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Return (anomaly_score, is_anomaly_mask).

        anomaly_score is ``-decision_function(X)`` so higher = more anomalous.
        is_anomaly is the model's binary verdict (``predict(X) == -1``).
        """
        if self.model is None:
            raise RuntimeError("IsolationForestDetector not trained yet")
        scores = -self.model.decision_function(X.values)
        is_anomaly = self.model.predict(X.values) == -1
        return scores, is_anomaly

    def top_features_per_row(
        self, X: pd.DataFrame, k: int = 3
    ) -> list[list[tuple[str, float]]]:
        """Return the k features that deviate most from their training median.

        Scales deviation by the training-time std so different-magnitude
        features are comparable. Output is a list (same length as X) of
        (feature_name, z_score) tuples, sorted by |z| descending.
        """
        medians = pd.Series(self.train_stats.median, dtype=float)
        stds = pd.Series(self.train_stats.std, dtype=float).replace(0, 1.0)
        z = (X - medians) / stds
        out: list[list[tuple[str, float]]] = []
        for _, row in z.iterrows():
            top = row.abs().sort_values(ascending=False).head(k).index.tolist()
            out.append([(name, float(row[name])) for name in top])
        return out

    def feature_importance(
        self, X: pd.DataFrame, n_repeats: int = 10, random_state: int = 42
    ) -> pd.Series:
        """Permutation importance across the whole dataset."""
        if self.model is None:
            raise RuntimeError("IsolationForestDetector not trained yet")
        result = permutation_importance(
            self.model,
            X.values,
            self.model.predict(X.values),
            n_repeats=n_repeats,
            random_state=random_state,
            n_jobs=-1,
        )
        return pd.Series(
            result.importances_mean, index=X.columns
        ).sort_values(ascending=False)

    def save(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "model": self.model,
                "feature_names": self.feature_names,
                "train_stats": {
                    "median": self.train_stats.median,
                    "std": self.train_stats.std,
                },
                "contamination": self.contamination,
            },
            path,
        )

    @classmethod
    def load(cls, path: Path) -> "IsolationForestDetector":
        blob = joblib.load(Path(path))
        inst = cls(contamination=blob.get("contamination", 0.05))
        inst.model = blob["model"]
        inst.feature_names = list(blob.get("feature_names", FEATURE_NAMES))
        inst.train_stats = TrainingStats(
            median=dict(blob["train_stats"]["median"]),
            std=dict(blob["train_stats"]["std"]),
        )
        return inst


# ======================================================================
#  DBSCAN clustering
# ======================================================================


class DBSCANClusterer:
    """DBSCAN on standard-scaled features to cluster similar attack profiles."""

    def __init__(self, *, eps: float = 0.5, min_samples: int = 3) -> None:
        self.eps = float(eps)
        self.min_samples = int(min_samples)
        self.scaler: StandardScaler | None = None
        self.labels_: np.ndarray | None = None

    def fit_predict(self, X: pd.DataFrame) -> np.ndarray:
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X.values)
        self.labels_ = DBSCAN(
            eps=self.eps, min_samples=self.min_samples
        ).fit_predict(X_scaled)
        logger.info(
            "[DBSCAN] clusters={} noise={}",
            int((self.labels_ >= 0).any() and self.labels_.max() + 1 or 0),
            int((self.labels_ == -1).sum()),
        )
        return self.labels_

    def save(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "scaler": self.scaler,
                "labels": self.labels_,
                "eps": self.eps,
                "min_samples": self.min_samples,
            },
            path,
        )


# ======================================================================
#  Beaconing detector
# ======================================================================


@dataclass
class BeaconingFinding:
    src_ip: str
    dst_ip: str
    count: int
    median_interval_s: float
    cv: float
    evidence_event_ids: list[str]


class BeaconingDetector:
    """Flag (src_ip, dst_ip) pairs with suspiciously regular inter-arrivals.

    A pair is flagged when:
      * count >= `min_connections`
      * coefficient_of_variation(intervals) < `cv_threshold`
      * median_interval in [min_interval_s, max_interval_s]

    CV is std/mean (low CV means near-constant spacing = C2 heartbeat).
    """

    def __init__(
        self,
        *,
        min_connections: int = 20,
        cv_threshold: float = 0.15,
        min_interval_s: float = 10.0,
        max_interval_s: float = 3600.0,
    ) -> None:
        self.min_connections = int(min_connections)
        self.cv_threshold = float(cv_threshold)
        self.min_interval_s = float(min_interval_s)
        self.max_interval_s = float(max_interval_s)

    def detect(self, events_df: pd.DataFrame) -> list[BeaconingFinding]:
        if events_df.empty:
            return []
        fw = events_df[events_df["source_type"] == "firewall"].copy()
        if fw.empty:
            return []
        fw = fw.dropna(subset=["source_ip", "destination_ip"])
        if fw.empty:
            return []
        fw["timestamp"] = pd.to_datetime(fw["timestamp"], utc=True)
        fw = fw.sort_values("timestamp")

        findings: list[BeaconingFinding] = []
        for (src, dst), group in fw.groupby(["source_ip", "destination_ip"]):
            if len(group) < self.min_connections:
                continue
            intervals = group["timestamp"].diff().dt.total_seconds().dropna()
            if len(intervals) < self.min_connections - 1:
                continue
            median = float(intervals.median())
            mean = float(intervals.mean())
            std = float(intervals.std(ddof=0))
            if mean <= 0:
                continue
            cv = std / mean
            if cv >= self.cv_threshold:
                continue
            if not (self.min_interval_s <= median <= self.max_interval_s):
                continue
            findings.append(
                BeaconingFinding(
                    src_ip=str(src),
                    dst_ip=str(dst),
                    count=int(len(group)),
                    median_interval_s=median,
                    cv=cv,
                    evidence_event_ids=list(group["event_id"].tolist()),
                )
            )
        logger.info("[BEACON] findings={}", len(findings))
        return findings


# ======================================================================
#  Helpers for --train-ml / --detect-ml
# ======================================================================


def collect_excluded_event_ids_from_alerts() -> set[str]:
    """Return event_ids already referenced by rule-based alerts' evidence.

    These rows are excluded from the ML TRAINING set (so the model learns
    what normal looks like rather than memorizing known attacks). They are
    NOT excluded at detection time - we want the ML to re-flag them if
    they are genuinely anomalous.
    """
    try:
        from detection.alert import fetch_alerts, init_alerts_db

        init_alerts_db()
        alerts = fetch_alerts()
    except Exception:  # pragma: no cover
        return set()
    out: set[str] = set()
    for a in alerts:
        for eid in a.evidence_event_ids or []:
            if isinstance(eid, str):
                out.add(eid)
    return out


def severity_from_score(score: float, scores_population: Iterable[float]) -> str:
    """Map an anomaly score to a severity using population percentiles."""
    pop = np.asarray(list(scores_population), dtype=float)
    if pop.size == 0:
        return "medium"
    p90 = float(np.percentile(pop, 90))
    p70 = float(np.percentile(pop, 70))
    if score >= p90:
        return "critical"
    if score >= p70:
        return "high"
    return "medium"
