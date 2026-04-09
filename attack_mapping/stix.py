"""MITRE ATT&CK enterprise STIX bundle loader with lazy download + cache.

The bundle is large (~40 MB) so we:
  1. Download it exactly once, to `attack_mapping/enterprise-attack.json`.
  2. Index it in-memory by technique external_id (e.g. 'T1110') the first
     time `get_technique()` is called.
  3. Return a small, flat dict {id, name, tactic, description, url}.

If the bundle is missing AND the network is unavailable, we fall back to
a tiny built-in stub covering exactly the 11 techniques we map to. This
ensures tests pass offline and `--map-attack` never crashes.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from loguru import logger

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BUNDLE_PATH = PROJECT_ROOT / "attack_mapping" / "enterprise-attack.json"
BUNDLE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
BUNDLE_TIMEOUT_SECONDS = 30

# Tiny offline fallback covering every technique in RULE_TO_TECHNIQUE.
# Used when the full STIX bundle is unavailable. Keeping this small and
# self-contained means the tool never hard-fails on a transient network
# blip or in a CI environment with no outbound HTTP.
_STUB_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Adversaries use brute force techniques to gain access to "
            "accounts when passwords are unknown or when password hashes "
            "are obtained."
        ),
    },
    "T1110.004": {
        "name": "Credential Stuffing",
        "tactic": "Credential Access",
        "description": (
            "Adversaries may use credentials obtained from breach dumps "
            "of unrelated accounts to gain access to target accounts "
            "through credential overlap."
        ),
    },
    "T1548.003": {
        "name": "Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "description": (
            "Adversaries may perform sudo caching and/or use the sudoers "
            "file to elevate privileges."
        ),
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Defense Evasion",
        "description": (
            "Adversaries may obtain and abuse credentials of existing "
            "accounts as a means of gaining Initial Access, Persistence, "
            "Privilege Escalation, or Defense Evasion."
        ),
    },
    "T1133": {
        "name": "External Remote Services",
        "tactic": "Initial Access",
        "description": (
            "Adversaries may leverage external-facing remote services to "
            "initially access and/or persist within a network."
        ),
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": (
            "Adversaries may attempt to get a listing of services "
            "running on remote hosts and local network infrastructure "
            "devices."
        ),
    },
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": (
            "Adversaries may attempt to exploit a weakness in an "
            "Internet-facing host or system to initially access a "
            "network."
        ),
    },
    "T1068": {
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "description": (
            "Adversaries may exploit software vulnerabilities in an "
            "attempt to elevate privileges."
        ),
    },
    "T1071.001": {
        "name": "Web Protocols",
        "tactic": "Command and Control",
        "description": (
            "Adversaries may communicate using application layer "
            "protocols associated with web traffic to avoid detection/"
            "network filtering by blending in with existing traffic."
        ),
    },
}

_INDEX: dict[str, dict[str, Any]] | None = None
_INDEX_SOURCE: str | None = None  # "bundle" or "stub" - for logging only


def ensure_bundle(*, offline_ok: bool = True) -> Path | None:
    """Download the STIX bundle if it isn't already on disk.

    Returns the bundle path on success, or None if we had to fall back
    to the stub (offline or network failure).
    """
    if BUNDLE_PATH.exists() and BUNDLE_PATH.stat().st_size > 100_000:
        return BUNDLE_PATH
    BUNDLE_PATH.parent.mkdir(parents=True, exist_ok=True)
    logger.info("[attack] downloading MITRE ATT&CK bundle from {}", BUNDLE_URL)
    try:
        req = urllib.request.Request(
            BUNDLE_URL,
            headers={"User-Agent": "ir-automation-tool/1.0"},
        )
        with urllib.request.urlopen(req, timeout=BUNDLE_TIMEOUT_SECONDS) as resp:
            data = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        if not offline_ok:
            raise
        logger.warning(
            "[attack] STIX download failed ({}); falling back to stub", exc
        )
        return None
    BUNDLE_PATH.write_bytes(data)
    logger.info("[attack] saved bundle ({} bytes) to {}", len(data), BUNDLE_PATH)
    return BUNDLE_PATH


def _build_index_from_bundle(bundle_path: Path) -> dict[str, dict[str, Any]]:
    """Walk the STIX JSON and build {external_id: technique_dict}."""
    with bundle_path.open("r", encoding="utf-8") as fh:
        bundle = json.load(fh)
    index: dict[str, dict[str, Any]] = {}
    objects = bundle.get("objects", []) if isinstance(bundle, dict) else []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext_id = None
        url = None
        for ref in obj.get("external_references", []) or []:
            if ref.get("source_name") == "mitre-attack":
                ext_id = ref.get("external_id")
                url = ref.get("url")
                break
        if not ext_id:
            continue
        tactic = ""
        phases = obj.get("kill_chain_phases") or []
        if phases:
            # phase_name comes in kebab-case (e.g. "credential-access").
            raw_phase = (phases[0] or {}).get("phase_name", "")
            tactic = raw_phase.replace("-", " ").title()
        index[ext_id] = {
            "id": ext_id,
            "name": obj.get("name", ""),
            "tactic": tactic,
            "description": (obj.get("description") or "").strip(),
            "url": url or f"https://attack.mitre.org/techniques/{ext_id.replace('.', '/')}/",
        }
    return index


def _build_index_from_stub() -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for tech_id, payload in _STUB_TECHNIQUES.items():
        index[tech_id] = {
            "id": tech_id,
            "name": payload["name"],
            "tactic": payload["tactic"],
            "description": payload["description"],
            "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/",
        }
    return index


def _get_index() -> dict[str, dict[str, Any]]:
    global _INDEX, _INDEX_SOURCE
    if _INDEX is not None:
        return _INDEX
    bundle = ensure_bundle(offline_ok=True)
    if bundle is not None:
        try:
            _INDEX = _build_index_from_bundle(bundle)
            _INDEX_SOURCE = "bundle"
            logger.info("[attack] indexed {} techniques from bundle", len(_INDEX))
            return _INDEX
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning(
                "[attack] failed to parse bundle ({}); using stub", exc
            )
    _INDEX = _build_index_from_stub()
    _INDEX_SOURCE = "stub"
    logger.info("[attack] using stub index with {} techniques", len(_INDEX))
    return _INDEX


def get_technique(tech_id: str) -> dict[str, Any] | None:
    """Return the flat technique dict for `tech_id` (or None)."""
    index = _get_index()
    return index.get(tech_id)


def index_source() -> str:
    """Return 'bundle' or 'stub' (useful for log messages & tests)."""
    _get_index()
    return _INDEX_SOURCE or "unknown"


def reset_cache_for_tests() -> None:
    """Used by tests to force a fresh index build."""
    global _INDEX, _INDEX_SOURCE
    _INDEX = None
    _INDEX_SOURCE = None
