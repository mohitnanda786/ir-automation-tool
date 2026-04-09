"""Map rule-engine / ML alert IDs to MITRE ATT&CK techniques.

The mapping is intentionally hard-coded in Python (rather than YAML) so
that a unit test can assert completeness: every rule_id used anywhere
in the codebase MUST have a technique here, and every technique MUST
resolve against the STIX index.
"""

from __future__ import annotations

from typing import Any

from loguru import logger

from attack_mapping.stix import get_technique
from detection.alert import Alert, fetch_alerts, update_alert_attack_technique

# ---------------------------------------------------------------------
#  The canonical rule_id -> technique_id map.
# ---------------------------------------------------------------------

RULE_TO_TECHNIQUE: dict[str, str] = {
    # Phase 2 - rule based
    "R1": "T1110",          # SSH brute force
    "R2": "T1110",          # Windows brute force (same parent technique)
    "R3": "T1548.003",      # Sudo abuse
    "R4": "T1110.004",      # Credential stuffing
    "R5": "T1078",          # Off-hours admin login
    "R6": "T1133",          # Admin endpoint, new IP
    "R7": "T1046",          # Port scan
    "R8": "T1190",          # SQLi attempt
    "R9": "T1068",          # Priv-esc after whoami
    "R10": "T1078",         # Impossible travel (same parent as R5)
    # Phase 4 - ML
    "ML-IF-001": "T1078",
    "ML-BEACON-001": "T1071.001",
}


def technique_for_rule(rule_id: str) -> str | None:
    """Return the MITRE technique ID for a given rule_id (or None)."""
    return RULE_TO_TECHNIQUE.get(rule_id)


def load_technique(tech_id: str) -> dict[str, Any] | None:
    """Return the full technique dict {id, name, tactic, description, url}."""
    return get_technique(tech_id)


def enrich_alert_with_attack(alert: Alert) -> str | None:
    """Set alert.attack_technique in-memory and persist it. Returns tech_id."""
    tech_id = technique_for_rule(alert.rule_id)
    if not tech_id:
        logger.warning(
            "[map-attack] no mapping for rule_id={} alert_id={}",
            alert.rule_id,
            alert.alert_id[:10],
        )
        return None
    alert.attack_technique = tech_id
    update_alert_attack_technique(alert.alert_id, tech_id)
    return tech_id


def enrich_all_alerts(*, only_missing: bool = False) -> dict[str, Any]:
    """Walk all alerts and populate attack_technique.

    If `only_missing` is True, rows that already have an attack_technique
    are skipped. Default (False) re-maps everything - useful if you've
    tuned the mapping.
    """
    alerts = fetch_alerts()
    updated = 0
    skipped_missing_mapping = 0
    by_technique: dict[str, int] = {}
    by_rule: dict[str, int] = {}

    for alert in alerts:
        if only_missing and alert.attack_technique:
            continue
        tech_id = enrich_alert_with_attack(alert)
        by_rule[alert.rule_id] = by_rule.get(alert.rule_id, 0) + 1
        if tech_id is None:
            skipped_missing_mapping += 1
            continue
        updated += 1
        by_technique[tech_id] = by_technique.get(tech_id, 0) + 1

    summary = {
        "alerts_total": len(alerts),
        "alerts_updated": updated,
        "skipped_missing_mapping": skipped_missing_mapping,
        "by_technique": by_technique,
        "by_rule": by_rule,
    }
    logger.info("[map-attack] {}", summary)
    return summary


def validate_mapping_completeness(known_rule_ids: list[str]) -> list[str]:
    """Return rule_ids that are in use but have no technique mapping."""
    missing = [r for r in known_rule_ids if r not in RULE_TO_TECHNIQUE]
    return missing
