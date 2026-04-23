"""Phase 4: ML runner."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from loguru import logger
from rich.console import Console
from rich.table import Table
from rich.text import Text
import pandas as pd

from detection.alert import Alert, fetch_alerts, init_alerts_db, insert_alerts
from detection.ml_engine import (
    BeaconingDetector,
    DBSCANClusterer,
    FeatureExtractor,
    IsolationForestDetector,
    MIN_TRAINING_SAMPLES,
    collect_excluded_event_ids_from_alerts,
    severity_from_score,
)
from ingestion.db import count_events, fetch_events_df

PROJECT_ROOT = Path(__file__).resolve().parents[1]

ML_IF_RULE_ID = "ML-IF-001"
ML_BEACON_RULE_ID = "ML-BEACON-001"


def ml_paths(config: dict[str, Any]) -> dict[str, Path]:
    base_rel = (config.get("ml", {}) or {}).get("models_dir", "models")
    base = Path(base_rel)
    if not base.is_absolute():
        base = PROJECT_ROOT / base
    base.mkdir(parents=True, exist_ok=True)
    return {
        "dir": base,
        "iforest": base / "isolation_forest.joblib",
        "dbscan": base / "dbscan.joblib",
        "scaler": base / "scaler.joblib",
        "meta": base / "train_meta.json",
    }


def ml_model_exists(config: dict[str, Any]) -> bool:
    """Cheap check so the pipeline skips --detect-ml when no model is trained."""
    try:
        paths = ml_paths(config)
        return paths["iforest"].exists()
    except Exception:
        return False


def run_train_ml(config: dict[str, Any]) -> int:
    """Train Isolation Forest + DBSCAN on the last 30 days of events, with evaluation output."""
    if count_events() == 0:
        logger.error("events.db is empty - run --ingest first.")
        return 1

    paths = ml_paths(config)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=30)

    excluded = collect_excluded_event_ids_from_alerts()
    logger.info(
        "[train-ml] loading events {} -> {} (excluding {} known-malicious)",
        start.isoformat(),
        end.isoformat(),
        len(excluded),
    )
    events_df_no_malicious = fetch_events_df(start=start, end=end, exclude_event_ids=excluded)
    events_df_all = fetch_events_df(start=start, end=end)
    if events_df_all.empty:
        logger.error("[train-ml] no events in the 30-day training window.")
        return 1

    extractor = FeatureExtractor()
    features_clean = extractor.build_user_day_features(events_df_no_malicious)
    features_all = extractor.build_user_day_features(events_df_all)
    
    logger.info(
        "[train-ml] built feature matrix: rows={}, features={}",
        len(features_clean),
        len(features_clean.columns),
    )

    if len(features_clean) < MIN_TRAINING_SAMPLES:
        logger.warning(
            "[train-ml] only {} user-day rows after exclusion; falling back to "
            "all events (contamination will absorb known-malicious).",
            len(features_clean),
        )
        features_to_train = features_all
        training_events = events_df_all
    else:
        features_to_train = features_clean
        training_events = events_df_no_malicious

    ml_cfg = config.get("ml", {}) or {}
    if_cfg = ml_cfg.get("isolation_forest", {}) or {}
    db_cfg = ml_cfg.get("dbscan", {}) or {}
    contamination = float(if_cfg.get("contamination", 0.05))

    iforest = IsolationForestDetector(
        contamination=contamination,
        n_estimators=int(if_cfg.get("n_estimators", 200)),
        random_state=int(if_cfg.get("random_state", 42)),
    )
    try:
        iforest.train(features_to_train)
    except ValueError as exc:
        logger.error("[train-ml] {}", exc)
        return 1
    iforest.save(paths["iforest"])

    dbscan = DBSCANClusterer(
        eps=float(db_cfg.get("eps", 0.5)),
        min_samples=int(db_cfg.get("min_samples", 3)),
    )
    dbscan.fit_predict(features_to_train)
    dbscan.save(paths["dbscan"])
    
    import joblib
    joblib.dump(dbscan.scaler, paths["scaler"])

    # Score on ALL data to evaluate against rule-based alerts
    scores, is_anom = iforest.score(features_all)
    
    # Ground truth mapping: row represents a true attack if it contains any 'excluded' event_id
    y_true_mask = pd.Series(index=features_all.index, data=False)
    for (user, date) in features_all.index:
        user_events = events_df_all[
            (events_df_all["username"] == user) &
            (events_df_all["timestamp"].dt.date == date)
        ]
        if any(eid in excluded for eid in user_events["event_id"]):
            y_true_mask[(user, date)] = True

    # Compute metrics
    tp = (y_true_mask & is_anom).sum()
    fp = (~y_true_mask & is_anom).sum()
    fn = (y_true_mask & ~is_anom).sum()
    
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    n_anom_train = int(is_anom.sum())

    meta = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "n_samples": int(len(features_to_train)),
        "n_features": int(len(features_to_train.columns)),
        "n_anomalies_train": n_anom_train,
        "feature_names": list(features_to_train.columns),
        "contamination": iforest.contamination,
        "training_row_count": int(len(training_events)),
        "excluded_event_ids": len(excluded),
        "evaluation": {
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
        }
    }
    paths["meta"].write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")

    summary = Table(title="ML Training & Evaluation Summary")
    summary.add_column("Metric", style="cyan")
    summary.add_column("Value", style="magenta")
    for k, v in [
        ("Samples (user-days)", meta["n_samples"]),
        ("Features", meta["n_features"]),
        ("Events Used", meta["training_row_count"]),
        ("Excluded (known malicious)", meta["excluded_event_ids"]),
        ("Contamination", meta["contamination"]),
        ("Precision (vs Rules)", f"{precision:.2%}"),
        ("Recall (vs Rules)", f"{recall:.2%}"),
        ("F1 Score (vs Rules)", f"{f1:.2%}"),
        ("Anomalies Flagged", meta["n_anomalies_train"]),
        ("Models Saved To", paths["dir"]),
    ]:
        summary.add_row(str(k), str(v))
    Console().print(summary)
    
    return 0


def _render_ml_comparison_table(
    rule_alerts: list[Alert], ml_alerts: list[Alert]
) -> Table:
    def _stats(alerts: list[Alert]) -> tuple[int, int, int]:
        ips = {a.source_ip for a in alerts if a.source_ip}
        users = {a.username for a in alerts if a.username}
        return len(alerts), len(ips), len(users)

    rule_ct, rule_ips, rule_users = _stats(rule_alerts)
    ml_ct, ml_ips, ml_users = _stats(ml_alerts)

    rule_ip_set = {a.source_ip for a in rule_alerts if a.source_ip}
    ml_ip_set = {a.source_ip for a in ml_alerts if a.source_ip}
    rule_user_set = {a.username for a in rule_alerts if a.username}
    ml_user_set = {a.username for a in ml_alerts if a.username}

    ovl_ips = len(rule_ip_set & ml_ip_set)
    ovl_users = len(rule_user_set & ml_user_set)

    rule_evidence = {
        eid for a in rule_alerts for eid in (a.evidence_event_ids or [])
    }
    ml_evidence = {eid for a in ml_alerts for eid in (a.evidence_event_ids or [])}
    ovl_alerts = len(rule_evidence & ml_evidence)

    table = Table(title="Rule-based vs ML-based detection")
    table.add_column("Source", style="cyan")
    table.add_column("Alerts", justify="right")
    table.add_column("Unique src_ips", justify="right")
    table.add_column("Unique users", justify="right")
    table.add_row("rule-based", str(rule_ct), str(rule_ips), str(rule_users))
    table.add_row("ml-based", str(ml_ct), str(ml_ips), str(ml_users))
    table.add_row(
        "overlap",
        Text(str(ovl_alerts), style="yellow"),
        Text(str(ovl_ips), style="yellow"),
        Text(str(ovl_users), style="yellow"),
    )
    return table


def run_detect_ml(config: dict[str, Any]) -> int:
    """Score the latest day of events + run beaconing detector; create Alerts."""
    if count_events() == 0:
        logger.error("events.db is empty - run --ingest first.")
        return 1

    paths = ml_paths(config)
    if not paths["iforest"].exists():
        logger.error(
            "[detect-ml] no trained model at {}. Run --train-ml first.",
            paths["iforest"],
        )
        return 1

    init_alerts_db()

    # Find the latest day of data
    all_df = fetch_events_df()
    if all_df.empty:
        logger.error("[detect-ml] events table is empty.")
        return 1
    latest_ts = all_df["timestamp"].max()
    day_start = (latest_ts - pd.Timedelta(days=1)).to_pydatetime()
    day_end = latest_ts.to_pydatetime() + timedelta(seconds=1)
    logger.info(
        "[detect-ml] scoring window: {} -> {}", day_start.isoformat(), day_end.isoformat()
    )
    scoring_df = fetch_events_df(start=day_start, end=day_end)

    iforest = IsolationForestDetector.load(paths["iforest"])
    extractor = FeatureExtractor()
    features = extractor.build_user_day_features(scoring_df)

    ml_alerts: list[Alert] = []

    if features.empty:
        logger.warning("[detect-ml] no user-day rows to score in latest day.")
    else:
        scores, is_anomaly = iforest.score(features)
        
        # Adaptive contamination warning check
        actual_anomaly_rate = float(is_anomaly.sum() / len(is_anomaly))
        expected_rate = iforest.contamination
        deviation_ratio = actual_anomaly_rate / expected_rate if expected_rate > 0 else 0
        
        if deviation_ratio > 2.0 or deviation_ratio < 0.5:
            logger.warning(
                "[detect-ml] Data distribution shift detected! "
                "Actual anomaly rate ({:.2%}) significantly deviates from the "
                "contamination assumption ({:.2%}). Consider retraining the model.",
                actual_anomaly_rate, expected_rate
            )

        anomaly_score_series = scores
        top_features = iforest.top_features_per_row(features, k=3)
        for (idx_label, _row), score, flag, top3 in zip(
            features.iterrows(),
            anomaly_score_series,
            is_anomaly,
            top_features,
        ):
            if not flag:
                continue
            username, date = idx_label
            user_events = scoring_df[
                (scoring_df["username"] == username)
                & (scoring_df["timestamp"].dt.date == date)
            ]
            if user_events.empty:
                continue
            src_ip = None
            ip_series = user_events["source_ip"].dropna()
            if not ip_series.empty:
                src_ip = str(ip_series.mode().iloc[0])
            evidence_ids = [str(eid) for eid in user_events["event_id"].tolist()]
            sev = severity_from_score(float(score), anomaly_score_series)
            top_str = ", ".join(f"{name} (z={z:+.2f})" for name, z in top3)
            description = (
                f"Isolation Forest flagged user={username} on {date} "
                f"(anomaly_score={float(score):.3f}). Top-3: {top_str}."
            )
            ml_alerts.append(
                Alert(
                    rule_id=ML_IF_RULE_ID,
                    rule_name="IsolationForestAnomaly",
                    severity=sev,
                    source_ip=src_ip,
                    username=str(username),
                    evidence_event_ids=evidence_ids,
                    description=description,
                )
            )

    # Beaconing detector runs on a wider window (last 30 days) to catch slow beacons.
    beacon_cfg = (config.get("ml", {}) or {}).get("beaconing", {}) or {}
    beacon = BeaconingDetector(
        min_connections=int(beacon_cfg.get("min_connections", 20)),
        cv_threshold=float(beacon_cfg.get("max_coefficient_of_variation", 0.15)),
        min_interval_s=float(beacon_cfg.get("min_median_interval_seconds", 10)),
        max_interval_s=float(beacon_cfg.get("max_median_interval_seconds", 3600)),
    )
    beacon_window_start = (latest_ts - pd.Timedelta(days=30)).to_pydatetime()
    beacon_df = fetch_events_df(start=beacon_window_start, end=day_end)
    findings = beacon.detect(beacon_df)
    for f in findings:
        description = (
            f"Beaconing: {f.src_ip} -> {f.dst_ip} n={f.count} "
            f"median={f.median_interval_s:.0f}s cv={f.cv:.3f}"
        )
        ml_alerts.append(
            Alert(
                rule_id=ML_BEACON_RULE_ID,
                rule_name="BeaconingDetected",
                severity="high",
                source_ip=f.src_ip,
                username=None,
                evidence_event_ids=f.evidence_event_ids,
                description=description,
            )
        )

    if ml_alerts:
        inserted, written = insert_alerts(ml_alerts)
        logger.info(
            "[detect-ml] produced {} ML alerts ({} newly stored)",
            inserted,
            written,
        )
    else:
        logger.warning("[detect-ml] no ML alerts produced.")

    all_alerts = fetch_alerts()
    rule_alerts = [
        a for a in all_alerts if not a.rule_id.startswith("ML-")
    ]
    ml_alerts_all = [a for a in all_alerts if a.rule_id.startswith("ML-")]
    Console().print(_render_ml_comparison_table(rule_alerts, ml_alerts_all))

    if ml_alerts:
        recent = Table(title="Most recent ML alerts")
        recent.add_column("Rule", style="cyan")
        recent.add_column("Sev", no_wrap=True)
        recent.add_column("User / Src IP", no_wrap=True)
        recent.add_column("Description")
        for a in ml_alerts[:10]:
            recent.add_row(
                a.rule_id,
                a.severity,
                f"{a.username or '-'} / {a.source_ip or '-'}",
                a.description[:140],
            )
        Console().print(recent)

    return 0
