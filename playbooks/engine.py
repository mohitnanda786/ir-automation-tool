"""YAML-driven playbook engine (Phase 6 SOAR).

A playbook YAML looks like::

    name: brute_force_response
    description: Respond to SSH / Windows brute-force alerts.
    trigger:
      rule_ids: [R1, R2, R4]           # OR-match against alert.rule_id
      attack_techniques: [T1110]       # OR-match against alert.attack_technique
      min_severity: medium             # floor on severity rank
    actions:
      - block_ip
      - notify_slack
      - create_ticket
      - snapshot_evidence

Matching semantics: an alert triggers a playbook iff **all provided trigger
clauses pass**. If a clause is absent, it is treated as "any". A playbook
that omits the entire ``trigger`` block falls back to ``min_severity``
from ``config.yaml:playbooks.min_severity_default`` to avoid a playbook
accidentally matching every single alert.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from loguru import logger

from detection.alert import Alert
from playbooks.actions import (
    ACTION_REGISTRY,
    ActionContext,
    ActionResult,
    PlaybookPaths,
    build_paths,
)
from playbooks.run_store import (
    RUN_STATUS_FAILED,
    RUN_STATUS_PARTIAL,
    RUN_STATUS_SKIPPED,
    RUN_STATUS_SUCCESS,
    PlaybookRun,
    insert_playbook_run,
    playbook_already_ran,
)

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _sev_rank(severity: str | None) -> int:
    return SEVERITY_RANK.get((severity or "").lower(), 0)


_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9_\-]+$")


@dataclass(slots=True)
class Playbook:
    """Parsed playbook definition."""

    name: str
    description: str
    trigger_rule_ids: list[str]
    trigger_attack_techniques: list[str]
    min_severity: str | None
    actions: list[str]
    source_path: Path = field(default_factory=Path)

    def matches(self, alert: Alert) -> bool:
        """Return True iff the alert satisfies every trigger clause."""
        if self.trigger_rule_ids and alert.rule_id not in self.trigger_rule_ids:
            return False
        if self.trigger_attack_techniques:
            if not alert.attack_technique:
                return False
            if alert.attack_technique not in self.trigger_attack_techniques:
                # Allow sub-technique match, e.g. trigger T1110 also catches T1110.001
                parent = alert.attack_technique.split(".")[0]
                if parent not in self.trigger_attack_techniques:
                    return False
        if self.min_severity and _sev_rank(alert.severity) < _sev_rank(self.min_severity):
            return False
        return True


def _parse_playbook(path: Path, *, default_min_severity: str = "medium") -> Playbook:
    """Parse a single YAML file into a Playbook object. Raises on schema errors."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top-level YAML must be a mapping")

    name = str(data.get("name") or path.stem)
    if not _SAFE_NAME_RE.match(name):
        raise ValueError(f"{path}: invalid playbook name '{name}'")

    description = str(data.get("description") or "")
    actions_raw = data.get("actions") or []
    if not isinstance(actions_raw, list) or not actions_raw:
        raise ValueError(f"{path}: 'actions' must be a non-empty list")
    actions = [str(a).strip() for a in actions_raw]
    unknown = [a for a in actions if a not in ACTION_REGISTRY]
    if unknown:
        raise ValueError(
            f"{path}: unknown actions {unknown}. "
            f"Available: {sorted(ACTION_REGISTRY)}"
        )

    trigger = data.get("trigger") or {}
    if not isinstance(trigger, dict):
        raise ValueError(f"{path}: 'trigger' must be a mapping")
    rule_ids = [str(x) for x in (trigger.get("rule_ids") or [])]
    techniques = [str(x).upper() for x in (trigger.get("attack_techniques") or [])]
    min_sev = trigger.get("min_severity")
    if min_sev and str(min_sev).lower() not in SEVERITY_RANK:
        raise ValueError(
            f"{path}: invalid min_severity '{min_sev}'. "
            f"Must be one of {sorted(SEVERITY_RANK)}"
        )
    min_severity = str(min_sev).lower() if min_sev else None

    # Safety net: a playbook with no trigger clauses would fire on everything.
    if not rule_ids and not techniques and not min_severity:
        min_severity = default_min_severity

    return Playbook(
        name=name,
        description=description,
        trigger_rule_ids=rule_ids,
        trigger_attack_techniques=techniques,
        min_severity=min_severity,
        actions=actions,
        source_path=path,
    )


def load_playbooks(
    playbooks_dir: Path, *, default_min_severity: str = "medium"
) -> list[Playbook]:
    """Parse every ``*.yaml`` file in ``playbooks_dir`` (non-recursive)."""
    if not playbooks_dir.exists():
        logger.warning("[playbooks] directory {} does not exist", playbooks_dir)
        return []

    playbooks: list[Playbook] = []
    for path in sorted(playbooks_dir.glob("*.yaml")):
        try:
            pb = _parse_playbook(path, default_min_severity=default_min_severity)
        except Exception as exc:
            logger.error("[playbooks] failed to parse {}: {}", path.name, exc)
            continue
        playbooks.append(pb)
        logger.debug(
            "[playbooks] loaded '{}' ({} actions, source={})",
            pb.name,
            len(pb.actions),
            path.name,
        )
    return playbooks


@dataclass(slots=True)
class PlaybookExecutionReport:
    """High-level summary of a single playbook run."""

    alert_id: str
    playbook_name: str
    status: str
    actions: list[ActionResult]
    skipped_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "playbook_name": self.playbook_name,
            "status": self.status,
            "skipped_reason": self.skipped_reason,
            "actions": [a.to_dict() for a in self.actions],
        }


class PlaybookEngine:
    """Load YAML playbooks and execute matching ones against alerts."""

    def __init__(
        self,
        config: dict[str, Any],
        project_root: Path,
        *,
        playbooks_override: list[Playbook] | None = None,
        paths_override: PlaybookPaths | None = None,
    ) -> None:
        self.config = config
        self.project_root = project_root
        pb_cfg = (config.get("playbooks", {}) or {})
        default_min_sev = str(pb_cfg.get("min_severity_default", "medium")).lower()
        playbooks_dir_rel = pb_cfg.get("playbooks_dir", "playbooks")
        playbooks_dir = (
            Path(playbooks_dir_rel)
            if Path(playbooks_dir_rel).is_absolute()
            else project_root / playbooks_dir_rel
        )
        self.paths = paths_override or build_paths(config, project_root)
        self.playbooks = (
            playbooks_override
            if playbooks_override is not None
            else load_playbooks(playbooks_dir, default_min_severity=default_min_sev)
        )

    def _dispatch(self, alert: Alert, action_name: str) -> ActionResult:
        cls = ACTION_REGISTRY.get(action_name)
        if cls is None:  # pragma: no cover - validated at load time
            return ActionResult(action_name, False, "unknown action")
        ctx = ActionContext(alert=alert, paths=self.paths, config=self.config)
        try:
            return cls().run(ctx)
        except Exception as exc:
            logger.exception(
                "[playbook-engine] action '{}' raised on alert {}: {}",
                action_name,
                alert.alert_id[:10],
                exc,
            )
            return ActionResult(action_name, False, f"exception: {exc}")

    def run_for_alert(
        self, alert: Alert, *, force: bool = False
    ) -> list[PlaybookExecutionReport]:
        """Run every matching playbook for one alert. Idempotent unless ``force``."""
        reports: list[PlaybookExecutionReport] = []
        for pb in self.playbooks:
            if not pb.matches(alert):
                continue

            if not force and playbook_already_ran(alert.alert_id, pb.name):
                reports.append(
                    PlaybookExecutionReport(
                        alert_id=alert.alert_id,
                        playbook_name=pb.name,
                        status=RUN_STATUS_SKIPPED,
                        actions=[],
                        skipped_reason="already_ran",
                    )
                )
                continue

            logger.info(
                "[playbook-engine] executing '{}' on alert={} rule={}",
                pb.name,
                alert.alert_id[:10],
                alert.rule_id,
            )
            results: list[ActionResult] = []
            for action_name in pb.actions:
                results.append(self._dispatch(alert, action_name))

            ok_count = sum(1 for r in results if r.ok)
            if ok_count == len(results):
                status = RUN_STATUS_SUCCESS
            elif ok_count == 0:
                status = RUN_STATUS_FAILED
            else:
                status = RUN_STATUS_PARTIAL

            insert_playbook_run(
                PlaybookRun(
                    alert_id=alert.alert_id,
                    playbook_name=pb.name,
                    status=status,
                    actions=[r.to_dict() for r in results],
                )
            )
            reports.append(
                PlaybookExecutionReport(
                    alert_id=alert.alert_id,
                    playbook_name=pb.name,
                    status=status,
                    actions=results,
                )
            )
        return reports

    def run_for_alerts(
        self, alerts: list[Alert], *, force: bool = False
    ) -> list[PlaybookExecutionReport]:
        """Run the full engine over a batch of alerts."""
        all_reports: list[PlaybookExecutionReport] = []
        for alert in alerts:
            all_reports.extend(self.run_for_alert(alert, force=force))
        return all_reports
