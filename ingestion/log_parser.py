"""Source parsers that convert raw logs into normalized events."""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote
from xml.etree import ElementTree as ET

from loguru import logger

from ingestion.normaliser import NormalizedEvent, ensure_utc

WINDOWS_EVENT_TYPES: dict[int, tuple[str, str]] = {
    4624: ("windows_logon_success", "low"),
    4625: ("windows_logon_failed", "medium"),
    4672: ("windows_admin_login", "high"),
    4688: ("windows_process_creation", "low"),
}

LINUX_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<src_ip>\d+\.\d+\.\d+\.\d+)"
)
LINUX_ACCEPTED_RE = re.compile(
    r"Accepted password for (?P<username>\S+) from (?P<src_ip>\d+\.\d+\.\d+\.\d+)"
)
LINUX_SUDO_RE = re.compile(r"sudo:\s+(?P<username>[^:]+)\s*:\s+.*COMMAND=(?P<command>.+)")
LINUX_USERADD_RE = re.compile(r"useradd(?:\[\d+\])?:\s+new user:\s+name=(?P<username>[^,\s]+)")
SYSLOG_PREFIX_RE = re.compile(r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+(?P<msg>.*)$")

WEB_ACCESS_RE = re.compile(
    r"(?P<src_ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+(?P<user>\S+)\s+"
    r"\[(?P<stamp>[^\]]+)\]\s+\"(?P<request>[^\"]*)\"\s+"
    r"(?P<status>\d{3})\s+\S+(?:\s+\"[^\"]*\"\s+\"[^\"]*\")?"
)
SQLI_INDICATORS = (
    "union select",
    "' or 1=1",
    "'or 1=1",
    "../",
    "drop table",
    "'--",
    "%27%20or",
    "xp_cmdshell",
)


def _to_utc(ts_value: str) -> datetime:
    value = ts_value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(value)
    return ensure_utc(parsed)


def _truncate(val: str | None, max_len: int = 1024) -> str | None:
    if val is None:
        return None
    cleaned = str(val).strip()
    return cleaned[:max_len] if len(cleaned) > max_len else cleaned


def _parse_windows_xml_record(xml_record: str) -> NormalizedEvent | None:
    root = ET.fromstring(xml_record)
    event_id_text = root.findtext(".//{*}EventID")
    if not event_id_text:
        return None

    event_id = int(event_id_text)
    mapping = WINDOWS_EVENT_TYPES.get(event_id)
    if mapping is None:
        return None
    event_type, severity = mapping

    system_time = root.find(".//{*}TimeCreated")
    if system_time is not None and "SystemTime" in system_time.attrib:
        timestamp = _to_utc(system_time.attrib["SystemTime"])
    else:
        timestamp = datetime.now(timezone.utc)

    data: dict[str, str] = {}
    for element in root.findall(".//{*}EventData/{*}Data"):
        key = element.attrib.get("Name")
        if key:
            data[key] = (element.text or "").strip()

    source_ip = _truncate(data.get("IpAddress"))
    destination_ip = _truncate(data.get("WorkstationName"))
    username = _truncate(
        data.get("TargetUserName")
        or data.get("SubjectUserName")
        or data.get("AccountName")
    )

    return NormalizedEvent(
        timestamp=timestamp,
        source_type="windows_evtx",
        source_ip=source_ip,
        destination_ip=destination_ip,
        username=username,
        event_type=event_type,
        severity=severity,
        raw=_truncate(xml_record, 8192) or "",
    )


def parse_windows_evtx(path: str | Path) -> list[NormalizedEvent]:
    """Parse Windows EVTX and return selected security events."""
    parsed: list[NormalizedEvent] = []
    skipped = 0
    path_obj = Path(path)

    def parse_xml_fallback() -> None:
        nonlocal skipped
        try:
            text = path_obj.read_text(encoding="utf-8")
            chunks = re.findall(r"<Event>.*?</Event>", text, flags=re.DOTALL)
            for chunk in chunks:
                try:
                    event = _parse_windows_xml_record(chunk)
                    if event:
                        parsed.append(event)
                except Exception:
                    skipped += 1
                    logger.warning("Skipping malformed XML fallback record in {}", path_obj)
        except Exception as fallback_exc:
            logger.warning("Unable to parse {} with fallback: {}", path_obj, fallback_exc)

    try:
        from Evtx.Evtx import Evtx  # type: ignore[import-not-found]

        with Evtx(str(path_obj)) as evtx:
            for record in evtx.records():
                try:
                    event = _parse_windows_xml_record(record.xml())
                    if event:
                        parsed.append(event)
                except Exception:
                    skipped += 1
                    logger.warning("Skipping malformed EVTX record in {}", path_obj)
        if not parsed:
            logger.warning("No EVTX records parsed from {}. Trying XML fallback.", path_obj)
            parse_xml_fallback()
    except Exception as exc:
        logger.warning("EVTX parser failed for {}: {}. Trying XML fallback.", path_obj, exc)
        parse_xml_fallback()

    logger.info("Parsed {} Windows events from {} (skipped {}).", len(parsed), path_obj, skipped)
    return parsed


def parse_windows_jsonl(path: str | Path) -> list[NormalizedEvent]:
    """Parse a JSON-lines file of synthesized Windows events.

    Each line must decode to a JSON object with at minimum:
      EventID (int), TimeCreated (ISO-8601 string).
    Optional: SubjectUserName / TargetUserName, IpAddress, Computer,
    LogonType, ProcessName.

    The output matches the shape produced by parse_windows_evtx so that
    downstream rules and ML features are source-agnostic.
    """
    path_obj = Path(path)
    events: list[NormalizedEvent] = []
    skipped = 0

    for line_number, raw_line in enumerate(
        path_obj.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line:
            continue

        try:
            record: dict[str, Any] = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            logger.warning(
                "Skipping malformed JSONL line {} in {}", line_number, path_obj
            )
            continue

        try:
            event_id_int = int(record.get("EventID", 0))
        except (TypeError, ValueError):
            skipped += 1
            continue

        mapping = WINDOWS_EVENT_TYPES.get(event_id_int)
        if mapping is None:
            skipped += 1
            continue
        event_type, severity = mapping

        ts_value = record.get("TimeCreated")
        if not isinstance(ts_value, str):
            skipped += 1
            logger.warning(
                "Skipping JSONL record {} in {}: missing TimeCreated",
                line_number,
                path_obj,
            )
            continue

        try:
            timestamp = _to_utc(ts_value)
        except ValueError:
            skipped += 1
            logger.warning(
                "Skipping JSONL record {} in {}: bad TimeCreated '{}'",
                line_number,
                path_obj,
                ts_value,
            )
            continue

        username = _truncate(
            record.get("TargetUserName")
            or record.get("SubjectUserName")
            or record.get("AccountName")
        )
        source_ip = _truncate(record.get("IpAddress"))
        destination_ip = _truncate(record.get("Computer"))

        events.append(
            NormalizedEvent(
                timestamp=timestamp,
                source_type="windows_evtx",
                source_ip=source_ip,
                destination_ip=destination_ip,
                username=username,
                event_type=event_type,
                severity=severity,
                raw=record,
            )
        )

    logger.info(
        "Parsed {} Windows JSONL events from {} (skipped {}).",
        len(events),
        path_obj,
        skipped,
    )
    return events


def _parse_syslog_timestamp(stamp: str) -> datetime:
    now = datetime.now(timezone.utc)
    parsed = datetime.strptime(stamp, "%b %d %H:%M:%S")
    return parsed.replace(year=now.year, tzinfo=timezone.utc)


def parse_linux_auth(path: str | Path) -> list[NormalizedEvent]:
    """Parse Linux auth log for SSH, sudo, and user management events."""
    events: list[NormalizedEvent] = []
    skipped = 0
    path_obj = Path(path)

    for line_number, raw_line in enumerate(path_obj.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        prefix = SYSLOG_PREFIX_RE.match(line)
        if prefix is None:
            skipped += 1
            logger.warning("Skipping malformed auth line {} in {}", line_number, path_obj)
            continue

        try:
            timestamp = _parse_syslog_timestamp(prefix.group("stamp"))
            message = prefix.group("msg")
        except Exception:
            skipped += 1
            logger.warning("Skipping malformed timestamp in auth line {} ({})", line_number, path_obj)
            continue

        match = LINUX_FAILED_RE.search(message)
        if match:
            events.append(
                NormalizedEvent(
                    timestamp=timestamp,
                    source_type="linux_auth",
                    source_ip=_truncate(match.group("src_ip")),
                    destination_ip=None,
                    username=_truncate(match.group("username")),
                    event_type="linux_ssh_failed",
                    severity="medium",
                    raw=_truncate(raw_line, 8192) or "",
                )
            )
            continue

        match = LINUX_ACCEPTED_RE.search(message)
        if match:
            events.append(
                NormalizedEvent(
                    timestamp=timestamp,
                    source_type="linux_auth",
                    source_ip=_truncate(match.group("src_ip")),
                    destination_ip=None,
                    username=_truncate(match.group("username")),
                    event_type="linux_ssh_success",
                    severity="low",
                    raw=_truncate(raw_line, 8192) or "",
                )
            )
            continue

        match = LINUX_SUDO_RE.search(message)
        if match:
            command = _truncate(match.group("command"), 2048) or ""
            severity = "high" if "/etc/shadow" in command else "medium"
            events.append(
                NormalizedEvent(
                    timestamp=timestamp,
                    source_type="linux_auth",
                    source_ip=None,
                    destination_ip=None,
                    username=_truncate(match.group("username")),
                    event_type="linux_sudo_command",
                    severity=severity,
                    raw={"line": _truncate(raw_line, 8192), "command": command},
                )
            )
            continue

        match = LINUX_USERADD_RE.search(message)
        if match:
            events.append(
                NormalizedEvent(
                    timestamp=timestamp,
                    source_type="linux_auth",
                    source_ip=None,
                    destination_ip=None,
                    username=_truncate(match.group("username")),
                    event_type="linux_useradd",
                    severity="medium",
                    raw=_truncate(raw_line, 8192) or "",
                )
            )
            continue

        skipped += 1
        logger.warning("Skipping non-target auth line {} in {}", line_number, path_obj)

    logger.info("Parsed {} Linux auth events from {} (skipped {}).", len(events), path_obj, skipped)
    return events


def parse_firewall(path: str | Path) -> list[NormalizedEvent]:
    """Parse Palo Alto style firewall CSV events."""
    path_obj = Path(path)
    events: list[NormalizedEvent] = []
    skipped = 0

    with path_obj.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        for index, row in enumerate(reader, start=2):
            try:
                ts = _to_utc(str(row["timestamp"]))
                src_ip = _truncate(row.get("src_ip"))
                dst_ip = _truncate(row.get("dst_ip"))
                action = _truncate(row.get("action", "")).lower()
                port = _truncate(row.get("port"))
                proto = _truncate(row.get("protocol", "")).upper()
                if not src_ip or not dst_ip:
                    raise ValueError("missing IP values")
            except Exception:
                skipped += 1
                logger.warning("Skipping malformed firewall row {} in {}", index, path_obj)
                continue

            event_type = "firewall_allow" if action == "allow" else "firewall_deny"
            severity = "low" if action == "allow" else "medium"
            events.append(
                NormalizedEvent(
                    timestamp=ts,
                    source_type="firewall",
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    username=None,
                    event_type=event_type,
                    severity=severity,
                    raw=row | {"port": port, "protocol": proto},
                )
            )

    logger.info("Parsed {} firewall events from {} (skipped {}).", len(events), path_obj, skipped)
    return events


def _parse_access_timestamp(value: str) -> datetime:
    stamp = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    return stamp.astimezone(timezone.utc)


def parse_web_access(path: str | Path) -> list[NormalizedEvent]:
    """Parse web access logs and flag SQL injection attempts."""
    path_obj = Path(path)
    events: list[NormalizedEvent] = []
    skipped = 0

    for line_number, raw_line in enumerate(path_obj.read_text(encoding="utf-8").splitlines(), start=1):
        match = WEB_ACCESS_RE.match(raw_line.strip())
        if match is None:
            skipped += 1
            logger.warning("Skipping malformed access line {} in {}", line_number, path_obj)
            continue

        try:
            request = match.group("request")
            normalized_full_request = unquote(request).lower()
            is_sqli = any(
                indicator in normalized_full_request for indicator in SQLI_INDICATORS
            )
            event_type = "web_sqli_attempt" if is_sqli else "web_access"
            severity = "high" if is_sqli else "low"

            user = match.group("user")
            username = None if user == "-" else user
            timestamp = _parse_access_timestamp(match.group("stamp"))
        except Exception:
            skipped += 1
            logger.warning("Skipping malformed access payload line {} in {}", line_number, path_obj)
            continue

        events.append(
            NormalizedEvent(
                timestamp=timestamp,
                source_type="web_access",
                source_ip=_truncate(match.group("src_ip")),
                destination_ip=None,
                username=_truncate(username),
                event_type=event_type,
                severity=severity,
                raw=_truncate(raw_line, 8192) or "",
            )
        )

    logger.info("Parsed {} web access events from {} (skipped {}).", len(events), path_obj, skipped)
    return events
