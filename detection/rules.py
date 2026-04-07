"""Rule-based detection engine (Phase 2).

Ten rules are implemented. All thresholds come from config.yaml -> detection.*
Nothing is hardcoded. Each rule:

  * is a subclass of Rule with class-level rule_id / rule_name / severity
  * receives a SQLAlchemy Session and the full config dict
  * returns a list[Alert]; the RuleEngine persists them

Because Alert.alert_id is a deterministic hash of (rule_id + sorted
evidence event_ids), re-running the engine on the same events does NOT
duplicate alerts.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import timedelta
from typing import Any, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from loguru import logger
from sqlalchemy import select
from sqlalchemy.orm import Session

from detection.alert import Alert, init_alerts_db, insert_alerts
from ingestion.db import EventORM, _ENGINE, init_db


# ======================================================================
#  Rule base class
# ======================================================================


class Rule:
    """Base class for detection rules."""

    rule_id: str = "R0"
    rule_name: str = "UnnamedRule"
    severity: str = "low"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        raise NotImplementedError

    # --------- helpers -------------------------------------------------

    def _log_trigger(self, **context: Any) -> None:
        kv = " ".join(f"{k}={v}" for k, v in context.items() if v is not None)
        logger.info("[{}-{}] triggered {}", self.rule_id, self.rule_name, kv)


# ======================================================================
#  Shared helpers
# ======================================================================


def _parse_raw(raw_str: str) -> Any:
    try:
        return json.loads(raw_str)
    except (json.JSONDecodeError, TypeError):
        return raw_str


def _fetch_events_by_type(
    session: Session, event_types: Sequence[str]
) -> list[EventORM]:
    stmt = (
        select(EventORM)
        .where(EventORM.event_type.in_(tuple(event_types)))
        .order_by(EventORM.timestamp)
    )
    return list(session.execute(stmt).scalars().all())


def _find_burst_windows(
    events: list[EventORM], threshold: int, window_seconds: int
) -> list[list[EventORM]]:
    """Find non-overlapping sliding windows where count >= threshold."""
    windows: list[list[EventORM]] = []
    n = len(events)
    i = 0
    j = 0
    while j < n:
        while (events[j].timestamp - events[i].timestamp).total_seconds() > window_seconds:
            i += 1
        if j - i + 1 >= threshold:
            k = j
            while (
                k + 1 < n
                and (events[k + 1].timestamp - events[i].timestamp).total_seconds()
                <= window_seconds
            ):
                k += 1
            windows.append(events[i : k + 1])
            i = k + 1
            j = k + 1
        else:
            j += 1
    return windows


# ======================================================================
#  R1 - SSH brute force
# ======================================================================


class SSHBruteForceRule(Rule):
    """>= N linux SSH failures from the same source IP within M minutes."""

    rule_id = "R1"
    rule_name = "SSHBruteForceRule"
    severity = "high"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        cfg = config["detection"]["brute_force"]
        threshold = int(cfg["min_failures"])
        window_s = int(cfg["window_minutes"]) * 60

        rows = _fetch_events_by_type(session, ("linux_ssh_failed",))
        by_ip: dict[str, list[EventORM]] = defaultdict(list)
        for e in rows:
            if e.source_ip:
                by_ip[e.source_ip].append(e)

        alerts: list[Alert] = []
        for ip, evts in by_ip.items():
            for window in _find_burst_windows(evts, threshold, window_s):
                evidence = [e.event_id for e in window]
                description = (
                    f"{len(window)} SSH login failures from {ip} within "
                    f"{cfg['window_minutes']} min "
                    f"({window[0].timestamp.isoformat()} - "
                    f"{window[-1].timestamp.isoformat()})"
                )
                self._log_trigger(ip=ip, failures=len(window))
                alerts.append(
                    Alert(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=self.severity,
                        source_ip=ip,
                        username=None,
                        evidence_event_ids=evidence,
                        description=description,
                    )
                )
        return alerts


# ======================================================================
#  R2 - Windows brute force
# ======================================================================


class WindowsBruteForceRule(Rule):
    """>= N windows logon failures (EventID 4625) for the same user in M minutes."""

    rule_id = "R2"
    rule_name = "WindowsBruteForceRule"
    severity = "high"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        cfg = config["detection"]["windows_brute_force"]
        threshold = int(cfg["min_failures"])
        window_s = int(cfg["window_minutes"]) * 60

        rows = _fetch_events_by_type(session, ("windows_logon_failed",))
        by_user: dict[str, list[EventORM]] = defaultdict(list)
        for e in rows:
            if e.username:
                by_user[e.username].append(e)

        alerts: list[Alert] = []
        for user, evts in by_user.items():
            for window in _find_burst_windows(evts, threshold, window_s):
                evidence = [e.event_id for e in window]
                src_ips = {e.source_ip for e in window if e.source_ip}
                description = (
                    f"{len(window)} Windows 4625 failures for user '{user}' "
                    f"within {cfg['window_minutes']} min from IPs {sorted(src_ips)}"
                )
                self._log_trigger(user=user, failures=len(window))
                alerts.append(
                    Alert(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=self.severity,
                        source_ip=next(iter(src_ips), None),
                        username=user,
                        evidence_event_ids=evidence,
                        description=description,
                    )
                )
        return alerts


# ======================================================================
#  R3 - Sudo abuse (non-admin running sudo)
# ======================================================================


class SudoAbuseRule(Rule):
    """sudo_command run by a username NOT in detection.admins."""

    rule_id = "R3"
    rule_name = "SudoAbuseRule"
    severity = "medium"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        admins = {str(a).lower() for a in config["detection"].get("admins", [])}

        rows = _fetch_events_by_type(session, ("linux_sudo_command",))
        alerts: list[Alert] = []
        for e in rows:
            user = (e.username or "").lower()
            if not user or user in admins:
                continue
            self._log_trigger(user=e.username, ip=e.source_ip)
            alerts.append(
                Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.severity,
                    source_ip=e.source_ip,
                    username=e.username,
                    evidence_event_ids=[e.event_id],
                    description=(
                        f"Non-admin user '{e.username}' executed sudo "
                        f"at {e.timestamp.isoformat()}"
                    ),
                )
            )
        return alerts


# ======================================================================
#  R4 - Credential stuffing
# ======================================================================


class CredStuffingRule(Rule):
    """Successful login from an IP with >= N failed logins in prior M min."""

    rule_id = "R4"
    rule_name = "CredStuffingRule"
    severity = "high"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        cfg = config["detection"]["cred_stuffing"]
        prior_threshold = int(cfg["prior_failures"])
        lookback_s = int(cfg["lookback_minutes"]) * 60

        successes = _fetch_events_by_type(
            session, ("linux_ssh_success", "windows_logon_success")
        )
        failures = _fetch_events_by_type(
            session, ("linux_ssh_failed", "windows_logon_failed")
        )

        fails_by_ip: dict[str, list[EventORM]] = defaultdict(list)
        for f in failures:
            if f.source_ip:
                fails_by_ip[f.source_ip].append(f)

        alerts: list[Alert] = []
        seen_fingerprints: set[tuple[str, str]] = set()

        for s in successes:
            if not s.source_ip:
                continue
            window_start = s.timestamp - timedelta(seconds=lookback_s)
            prior = [
                f for f in fails_by_ip.get(s.source_ip, [])
                if window_start <= f.timestamp < s.timestamp
            ]
            if len(prior) < prior_threshold:
                continue

            fp = (s.source_ip, s.username or "")
            if fp in seen_fingerprints:
                continue
            seen_fingerprints.add(fp)

            evidence = [s.event_id] + [f.event_id for f in prior]
            self._log_trigger(
                ip=s.source_ip, user=s.username, prior_failures=len(prior)
            )
            alerts.append(
                Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.severity,
                    source_ip=s.source_ip,
                    username=s.username,
                    evidence_event_ids=evidence,
                    description=(
                        f"Successful login by '{s.username}' from {s.source_ip} "
                        f"after {len(prior)} failed attempts in prior "
                        f"{cfg['lookback_minutes']} min"
                    ),
                )
            )
        return alerts


# ======================================================================
#  R5 - Off-hours admin login
# ======================================================================


class OffHoursAdminLoginRule(Rule):
    """Admin user successfully logged in during the configured off-hours window."""

    rule_id = "R5"
    rule_name = "OffHoursAdminLoginRule"
    severity = "medium"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        admins = {str(a).lower() for a in config["detection"].get("admins", [])}
        if not admins:
            return []

        off = config["detection"]["off_hours"]
        start_h = int(off["start_hour"])
        end_h = int(off["end_hour"])
        tz_name = str(config.get("general", {}).get("timezone", "UTC"))

        try:
            tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            logger.warning(
                "[{}-{}] unknown timezone '{}', falling back to UTC",
                self.rule_id,
                self.rule_name,
                tz_name,
            )
            tz = ZoneInfo("UTC")

        successes = _fetch_events_by_type(
            session, ("linux_ssh_success", "windows_logon_success")
        )

        alerts: list[Alert] = []
        for s in successes:
            user = (s.username or "").lower()
            if user not in admins:
                continue

            local_hour = s.timestamp.astimezone(tz).hour

            if start_h < end_h:
                is_off = start_h <= local_hour < end_h
            else:
                is_off = local_hour >= start_h or local_hour < end_h
            if not is_off:
                continue

            self._log_trigger(user=s.username, ip=s.source_ip, hour=local_hour)
            alerts.append(
                Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.severity,
                    source_ip=s.source_ip,
                    username=s.username,
                    evidence_event_ids=[s.event_id],
                    description=(
                        f"Admin '{s.username}' logged in at "
                        f"{s.timestamp.astimezone(tz).isoformat()} "
                        f"(off-hours window {start_h:02d}:00-{end_h:02d}:00 {tz_name})"
                    ),
                )
            )
        return alerts


# ======================================================================
#  R6 - Admin endpoint access from a new IP
# ======================================================================


class AdminEndpointNewIPRule(Rule):
    """Web request to /admin* from an IP not seen earlier in the event store."""

    rule_id = "R6"
    rule_name = "AdminEndpointNewIPRule"
    severity = "high"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        cfg = config["detection"]["admin_endpoint"]
        path_needle = str(cfg["path_contains"]).lower()
        lookback_days = int(cfg["new_ip_days"])
        lookback_s = lookback_days * 86400

        stmt = (
            select(EventORM)
            .where(EventORM.source_type == "web_access")
            .where(EventORM.source_ip.is_not(None))
            .order_by(EventORM.timestamp)
        )
        web_events = list(session.execute(stmt).scalars().all())

        first_seen: dict[str, Any] = {}
        for e in web_events:
            if e.source_ip and e.source_ip not in first_seen:
                first_seen[e.source_ip] = e.timestamp

        alerts: list[Alert] = []
        emitted: set[str] = set()

        for e in web_events:
            ip = e.source_ip
            if ip is None or ip in emitted:
                continue
            raw_str = (e.raw or "").lower()
            if path_needle not in raw_str:
                continue
            if first_seen.get(ip) != e.timestamp:
                continue

            lookback_start = e.timestamp - timedelta(seconds=lookback_s)
            priors = [
                ev for ev in web_events
                if ev.source_ip == ip
                and lookback_start <= ev.timestamp < e.timestamp
            ]
            if priors:
                continue

            emitted.add(ip)
            self._log_trigger(ip=ip, first_request_ts=e.timestamp.isoformat())
            alerts.append(
                Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.severity,
                    source_ip=ip,
                    username=e.username,
                    evidence_event_ids=[e.event_id],
                    description=(
                        f"New IP {ip} hit '{path_needle}' endpoint at "
                        f"{e.timestamp.isoformat()} "
                        f"(no prior activity in last {lookback_days} days)"
                    ),
                )
            )
        return alerts


# ======================================================================
#  R7 - Port scan
# ======================================================================


class PortScanRule(Rule):
    """>= N distinct destination ports from one source IP within M seconds."""

    rule_id = "R7"
    rule_name = "PortScanRule"
    severity = "medium"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        cfg = config["detection"]["port_scan"]
        distinct_threshold = int(cfg["distinct_ports"])
        window_s = int(cfg["window_seconds"])

        stmt = (
            select(EventORM)
            .where(EventORM.source_type == "firewall")
            .where(EventORM.source_ip.is_not(None))
            .order_by(EventORM.source_ip, EventORM.timestamp)
        )
        rows = list(session.execute(stmt).scalars().all())

        by_ip: dict[str, list[tuple[Any, Any, str]]] = defaultdict(list)
        for e in rows:
            raw = _parse_raw(e.raw)
            port = None
            if isinstance(raw, dict):
                port = raw.get("port") or raw.get("dst_port")
            if port is None:
                continue
            by_ip[e.source_ip].append((e.timestamp, str(port), e.event_id))

        alerts: list[Alert] = []
        for ip, entries in by_ip.items():
            entries.sort(key=lambda t: t[0])
            n = len(entries)
            i = 0
            port_counts: Counter[str] = Counter()
            distinct = 0
            triggered_until = -1

            for j in range(n):
                ts_j, port_j, _ = entries[j]
                port_counts[port_j] += 1
                if port_counts[port_j] == 1:
                    distinct += 1

                while (ts_j - entries[i][0]).total_seconds() > window_s:
                    _, port_i, _ = entries[i]
                    port_counts[port_i] -= 1
                    if port_counts[port_i] == 0:
                        distinct -= 1
                    i += 1

                if distinct >= distinct_threshold and j > triggered_until:
                    window_slice = entries[i : j + 1]
                    evidence = [eid for _, _, eid in window_slice]
                    ports_seen = sorted({p for _, p, _ in window_slice})
                    description = (
                        f"{distinct} distinct dst ports from {ip} within "
                        f"{window_s}s ({ts_j.isoformat()}); sample ports "
                        f"{ports_seen[:10]}"
                    )
                    self._log_trigger(
                        ip=ip, distinct_ports=distinct, window_seconds=window_s
                    )
                    alerts.append(
                        Alert(
                            rule_id=self.rule_id,
                            rule_name=self.rule_name,
                            severity=self.severity,
                            source_ip=ip,
                            username=None,
                            evidence_event_ids=evidence,
                            description=description,
                        )
                    )
                    triggered_until = j
                    i = j + 1
                    port_counts.clear()
                    distinct = 0
        return alerts


# ======================================================================
#  R8 - SQLi attempts (any flagged web event)
# ======================================================================


class SQLiAttemptRule(Rule):
    """One alert per source IP that has any web_sqli_attempt event."""

    rule_id = "R8"
    rule_name = "SQLiAttemptRule"
    severity = "high"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        rows = _fetch_events_by_type(session, ("web_sqli_attempt",))
        by_ip: dict[str, list[EventORM]] = defaultdict(list)
        for e in rows:
            if e.source_ip:
                by_ip[e.source_ip].append(e)

        alerts: list[Alert] = []
        for ip, evts in by_ip.items():
            evidence = [e.event_id for e in evts]
            description = (
                f"{len(evts)} SQL-injection attempt(s) from {ip} "
                f"({evts[0].timestamp.isoformat()} - "
                f"{evts[-1].timestamp.isoformat()})"
            )
            self._log_trigger(ip=ip, attempts=len(evts))
            alerts.append(
                Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.severity,
                    source_ip=ip,
                    username=None,
                    evidence_event_ids=evidence,
                    description=description,
                )
            )
        return alerts


# ======================================================================
#  R9 - Privilege escalation (whoami.exe then SeDebugPrivilege)
# ======================================================================


class PrivEscRule(Rule):
    """EventID 4672 within M min after 4688 of whoami.exe by the same user."""

    rule_id = "R9"
    rule_name = "PrivEscRule"
    severity = "high"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        follow_up_s = int(config["detection"]["priv_esc"]["follow_up_minutes"]) * 60

        proc_events = _fetch_events_by_type(session, ("windows_process_create",))
        priv_events = _fetch_events_by_type(session, ("windows_privilege_use",))

        priv_by_user: dict[str, list[EventORM]] = defaultdict(list)
        for p in priv_events:
            if p.username:
                priv_by_user[p.username].append(p)

        alerts: list[Alert] = []
        seen_fingerprints: set[tuple[str, str]] = set()

        for proc in proc_events:
            raw = _parse_raw(proc.raw)
            process_name = ""
            command_line = ""
            if isinstance(raw, dict):
                process_name = str(raw.get("ProcessName", "") or "").lower()
                command_line = str(raw.get("CommandLine", "") or "").lower()
            if "whoami" not in process_name and "whoami" not in command_line:
                continue
            if not proc.username:
                continue

            window_end = proc.timestamp + timedelta(seconds=follow_up_s)
            matches = [
                p for p in priv_by_user.get(proc.username, [])
                if proc.timestamp <= p.timestamp <= window_end
            ]
            if not matches:
                continue

            fp = (proc.username, proc.event_id)
            if fp in seen_fingerprints:
                continue
            seen_fingerprints.add(fp)

            evidence = [proc.event_id] + [m.event_id for m in matches]
            self._log_trigger(user=proc.username, ip=proc.source_ip)
            alerts.append(
                Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.severity,
                    source_ip=proc.source_ip,
                    username=proc.username,
                    evidence_event_ids=evidence,
                    description=(
                        f"User '{proc.username}' ran whoami then triggered "
                        f"EventID 4672 within "
                        f"{config['detection']['priv_esc']['follow_up_minutes']} min"
                    ),
                )
            )
        return alerts


# ======================================================================
#  R10 - Impossible travel (geo stub)
# ======================================================================


class ImpossibleTravelRule(Rule):
    """Same username logs in successfully from >=2 distinct IPs within M min."""

    rule_id = "R10"
    rule_name = "ImpossibleTravelRule"
    severity = "high"

    def run(self, session: Session, config: dict[str, Any]) -> list[Alert]:
        window_s = int(config["detection"]["impossible_travel"]["window_minutes"]) * 60

        rows = _fetch_events_by_type(
            session, ("linux_ssh_success", "windows_logon_success")
        )
        by_user: dict[str, list[EventORM]] = defaultdict(list)
        for e in rows:
            if e.username and e.source_ip:
                by_user[e.username].append(e)

        alerts: list[Alert] = []
        for user, evts in by_user.items():
            evts.sort(key=lambda x: x.timestamp)
            n = len(evts)
            pair_events: list[tuple[EventORM, EventORM]] = []
            for a_idx in range(n):
                a = evts[a_idx]
                for b_idx in range(a_idx + 1, n):
                    b = evts[b_idx]
                    if (b.timestamp - a.timestamp).total_seconds() > window_s:
                        break
                    if a.source_ip != b.source_ip:
                        pair_events.append((a, b))

            if not pair_events:
                continue

            evidence_ids: set[str] = set()
            distinct_ips: set[str] = set()
            for a, b in pair_events:
                evidence_ids.update([a.event_id, b.event_id])
                if a.source_ip:
                    distinct_ips.add(a.source_ip)
                if b.source_ip:
                    distinct_ips.add(b.source_ip)

            sample_pair = pair_events[0]
            self._log_trigger(
                user=user,
                distinct_ips=len(distinct_ips),
                violating_pairs=len(pair_events),
            )
            alerts.append(
                Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.severity,
                    source_ip=sample_pair[0].source_ip,
                    username=user,
                    evidence_event_ids=sorted(evidence_ids),
                    description=(
                        f"User '{user}' logged in from {len(distinct_ips)} distinct "
                        f"IPs within the {config['detection']['impossible_travel']['window_minutes']}-min window "
                        f"({len(pair_events)} violating pair(s); example: "
                        f"{sample_pair[0].source_ip} -> {sample_pair[1].source_ip} in "
                        f"{int((sample_pair[1].timestamp - sample_pair[0].timestamp).total_seconds())}s). "
                        f"Geo check is stub, upgraded in Phase 3."
                    ),
                )
            )
        return alerts


# ======================================================================
#  Rule engine
# ======================================================================


RULE_REGISTRY: list[type[Rule]] = [
    SSHBruteForceRule,
    WindowsBruteForceRule,
    SudoAbuseRule,
    CredStuffingRule,
    OffHoursAdminLoginRule,
    AdminEndpointNewIPRule,
    PortScanRule,
    SQLiAttemptRule,
    PrivEscRule,
    ImpossibleTravelRule,
]


class RuleEngine:
    """Runs the registered rules against events.db and persists alerts."""

    def __init__(
        self,
        config: dict[str, Any],
        rules: list[Rule] | None = None,
    ) -> None:
        self.config = config
        self.rules: list[Rule] = rules if rules is not None else [
            cls() for cls in RULE_REGISTRY
        ]

    def run_all(self) -> list[Alert]:
        """Execute all rules in order and persist the alerts."""
        init_db()
        init_alerts_db()

        all_alerts: list[Alert] = []
        with Session(_ENGINE) as session:
            for rule in self.rules:
                try:
                    produced = rule.run(session, self.config)
                except Exception as exc:
                    logger.exception(
                        "[{}-{}] rule FAILED: {}",
                        rule.rule_id,
                        rule.rule_name,
                        exc,
                    )
                    continue
                logger.info(
                    "[{}-{}] produced {} alert(s)",
                    rule.rule_id,
                    rule.rule_name,
                    len(produced),
                )
                all_alerts.extend(produced)

        attempted, newly_inserted = insert_alerts(all_alerts)
        duplicates = attempted - newly_inserted
        logger.info(
            "Detection done: attempted={} inserted={} duplicates_skipped={} (idempotent)",
            attempted,
            newly_inserted,
            duplicates,
        )
        return all_alerts
