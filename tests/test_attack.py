"""Unit tests for Phase 5: MITRE ATT&CK mapping & Navigator export.

All tests resolve techniques through the STIX loader, which transparently
falls back to the built-in stub when the bundle is not available. This
keeps CI deterministic and offline-safe.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from attack_mapping import stix
from attack_mapping.mapper import (
    RULE_TO_TECHNIQUE,
    load_technique,
    technique_for_rule,
    validate_mapping_completeness,
)
from attack_mapping.navigator_export import build_layer
from attack_mapping.stix import get_technique
from detection.alert import Alert


# =====================================================================
#  Mapping completeness
# =====================================================================


# The definitive list of rule_ids the code actually emits. If any piece
# of the product adds a new rule_id, add it here AND to RULE_TO_TECHNIQUE.
EXPECTED_RULE_IDS = [
    "R1",
    "R2",
    "R3",
    "R4",
    "R5",
    "R6",
    "R7",
    "R8",
    "R9",
    "R10",
    "ML-IF-001",
    "ML-BEACON-001",
]


def test_every_known_rule_id_has_a_mapping() -> None:
    """Guards against silent drift when someone renames a rule."""
    missing = validate_mapping_completeness(EXPECTED_RULE_IDS)
    assert missing == [], f"rule_ids without MITRE mapping: {missing}"


def test_mapping_uses_exactly_the_expected_keys() -> None:
    """Catches typos / accidental extra keys in RULE_TO_TECHNIQUE."""
    assert set(RULE_TO_TECHNIQUE) == set(EXPECTED_RULE_IDS), (
        f"unexpected drift in RULE_TO_TECHNIQUE keys: "
        f"extra={set(RULE_TO_TECHNIQUE) - set(EXPECTED_RULE_IDS)} "
        f"missing={set(EXPECTED_RULE_IDS) - set(RULE_TO_TECHNIQUE)}"
    )


def test_every_technique_id_resolves_in_stix_index() -> None:
    """Every mapped technique must exist in the STIX index (bundle or stub)."""
    for rule_id, tech_id in RULE_TO_TECHNIQUE.items():
        resolved = get_technique(tech_id)
        assert resolved is not None, (
            f"rule {rule_id} -> {tech_id} does not resolve in STIX index"
        )
        assert resolved.get("id") == tech_id
        assert resolved.get("name")
        assert resolved.get("url", "").startswith("https://attack.mitre.org/")


def test_broken_rule_id_fails_loudly() -> None:
    """Renaming/missing rule_ids must be caught (the plan's Check 5)."""
    missing = validate_mapping_completeness(["R1", "DOES_NOT_EXIST"])
    assert missing == ["DOES_NOT_EXIST"]


def test_technique_for_rule_happy_path() -> None:
    assert technique_for_rule("R1") == "T1110"
    assert technique_for_rule("ML-BEACON-001") == "T1071.001"
    assert technique_for_rule("R999-NOPE") is None


# =====================================================================
#  STIX loader
# =====================================================================


def test_stub_fallback_covers_all_mapped_techniques(monkeypatch) -> None:
    """If the bundle is unavailable, the stub still covers everything we map."""

    def _force_stub(*_a, **_kw):
        return None

    monkeypatch.setattr(stix, "ensure_bundle", _force_stub)
    stix.reset_cache_for_tests()
    try:
        for tech_id in set(RULE_TO_TECHNIQUE.values()):
            assert stix.get_technique(tech_id) is not None, (
                f"stub missing technique {tech_id}"
            )
        assert stix.index_source() == "stub"
    finally:
        stix.reset_cache_for_tests()


# =====================================================================
#  load_technique
# =====================================================================


def test_load_technique_returns_flat_dict() -> None:
    tech = load_technique("T1110")
    assert tech is not None
    for key in ("id", "name", "tactic", "description", "url"):
        assert key in tech, f"missing key {key} in technique dict"
    assert tech["id"] == "T1110"


def test_load_technique_unknown_id_returns_none() -> None:
    assert load_technique("T9999-fake") is None


# =====================================================================
#  Navigator layer
# =====================================================================


def _make_alert(rule_id: str, tech: str | None, **overrides: Any) -> Alert:
    base = dict(
        rule_id=rule_id,
        rule_name=f"{rule_id}-name",
        severity="high",
        source_ip="1.2.3.4",
        username="alice",
        evidence_event_ids=["e1", "e2"],
        description=f"alert from {rule_id}",
        attack_technique=tech,
    )
    base.update(overrides)
    return Alert(**base)


def test_layer_has_required_navigator_v45_keys() -> None:
    alerts = [
        _make_alert("R1", "T1110"),
        _make_alert("R1", "T1110"),
        _make_alert("R7", "T1046"),
        _make_alert("ML-BEACON-001", "T1071.001"),
    ]
    layer = build_layer(alerts_override=alerts)

    for key in (
        "name",
        "versions",
        "domain",
        "techniques",
        "gradient",
    ):
        assert key in layer, f"missing required Navigator key: {key}"
    assert layer["versions"]["layer"] == "4.5"
    assert layer["versions"]["navigator"] == "4.9.1"
    assert layer["domain"] == "enterprise-attack"


def test_layer_scores_aggregate_by_technique() -> None:
    alerts = [
        _make_alert("R1", "T1110"),
        _make_alert("R1", "T1110"),
        _make_alert("R1", "T1110"),
        _make_alert("R7", "T1046"),
    ]
    layer = build_layer(alerts_override=alerts)
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores == {"T1110": 3, "T1046": 1}
    # Gradient starts at 1 (not 0) so any detected technique is visibly coloured;
    # maxValue clamps to at least 3 so a single-alert matrix still has a readable ramp.
    assert layer["gradient"]["minValue"] == 1
    assert layer["gradient"]["maxValue"] == 3


def test_layer_falls_back_to_rule_map_when_alert_has_no_tech() -> None:
    """build_layer should still score an alert whose attack_technique is None
    by consulting RULE_TO_TECHNIQUE."""
    alerts = [_make_alert("R1", None)]  # attack_technique missing
    layer = build_layer(alerts_override=alerts)
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores == {"T1110": 1}


def test_layer_techniques_have_required_per_entry_keys() -> None:
    alerts = [_make_alert("R1", "T1110")]
    layer = build_layer(alerts_override=alerts)
    for t in layer["techniques"]:
        for key in ("techniqueID", "score", "color", "comment", "enabled"):
            assert key in t, f"missing per-technique key {key}"
        assert isinstance(t["score"], int) and t["score"] >= 0
        assert isinstance(t["enabled"], bool)


def test_layer_handles_no_alerts() -> None:
    layer = build_layer(alerts_override=[])
    assert layer["techniques"] == []
    # Empty matrix still renders a usable gradient (clamped floor of 3)
    assert layer["gradient"]["maxValue"] == 3
    assert layer["gradient"]["minValue"] == 1


def test_layer_is_valid_json_and_roundtrips(tmp_path: Path) -> None:
    alerts = [
        _make_alert("R1", "T1110"),
        _make_alert("R8", "T1190"),
    ]
    layer = build_layer(alerts_override=alerts)
    out = tmp_path / "attack_layer.json"
    out.write_text(json.dumps(layer, indent=2), encoding="utf-8")
    reloaded = json.loads(out.read_text(encoding="utf-8"))
    assert reloaded["domain"] == layer["domain"]
    assert len(reloaded["techniques"]) == len(layer["techniques"])
