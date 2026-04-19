"""Unit tests for Phase 3: threat-intelligence enrichment.

Uses the `responses` library to mock HTTP calls - NO real network traffic.
All providers operate against a per-test tmp_path cache directory so the
real `enrichment/cache/` is never touched.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import responses

from enrichment.threat_intel import (
    AbuseIPDBProvider,
    EnrichmentOrchestrator,
    ShodanProvider,
    VirusTotalProvider,
    _ip_is_public,
    _score_to_tier,
)


# ======================================================================
#  AbuseIPDB
# ======================================================================


@responses.activate
def test_abuseipdb_success_parses_fields(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={
            "data": {
                "abuseConfidenceScore": 100,
                "countryCode": "RU",
                "isp": "Bad ISP",
                "totalReports": 42,
                "usageType": "Data Center",
            }
        },
        status=200,
    )
    p = AbuseIPDBProvider(api_key="TEST", cache_dir=tmp_path, ttl_hours=24)
    result = p.lookup("1.2.3.4")
    assert result == {
        "abuse_confidence_score": 100,
        "country": "RU",
        "isp": "Bad ISP",
        "total_reports": 42,
        "usage_type": "Data Center",
    }
    assert (tmp_path / "abuseipdb" / "1.2.3.4.json").exists()


@responses.activate
def test_abuseipdb_rate_limited_returns_error(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        json={"errors": [{"detail": "Daily Rate Limit of 1000 Requests Reached"}]},
        status=429,
    )
    p = AbuseIPDBProvider(api_key="TEST", cache_dir=tmp_path)
    result = p.lookup("1.2.3.4")
    assert result == {"error": "rate_limited"}
    assert not (tmp_path / "abuseipdb" / "1.2.3.4.json").exists()


def test_abuseipdb_missing_key_is_soft_fail(tmp_path: Path) -> None:
    p = AbuseIPDBProvider(api_key="", cache_dir=tmp_path)
    assert not p.is_enabled()
    assert p.lookup("1.2.3.4") == {"error": "missing_api_key"}


# ======================================================================
#  VirusTotal
# ======================================================================


@responses.activate
def test_virustotal_success_parses_fields(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        "https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4",
        json={
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 14,
                        "suspicious": 3,
                        "harmless": 40,
                    },
                    "reputation": -60,
                }
            }
        },
        status=200,
    )
    p = VirusTotalProvider(api_key="TEST", cache_dir=tmp_path)
    result = p.lookup("1.2.3.4")
    assert result == {
        "malicious_count": 14,
        "suspicious_count": 3,
        "harmless_count": 40,
        "reputation": -60,
    }


@responses.activate
def test_virustotal_unauthorized(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        "https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4",
        json={"error": {"code": "WrongAuthentication"}},
        status=401,
    )
    p = VirusTotalProvider(api_key="bad", cache_dir=tmp_path)
    assert p.lookup("1.2.3.4") == {"error": "unauthorized"}


# ======================================================================
#  Cache layer
# ======================================================================


def test_cache_hit_avoids_http(tmp_path: Path) -> None:
    """A fresh cache file must be served WITHOUT any HTTP call."""
    provider_cache = tmp_path / "abuseipdb"
    provider_cache.mkdir(parents=True)
    (provider_cache / "1.2.3.4.json").write_text(
        json.dumps(
            {
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "provider": "abuseipdb",
                "ip": "1.2.3.4",
                "ttl_seconds": 86400,
                "data": {
                    "abuse_confidence_score": 77,
                    "country": "XX",
                    "isp": "Cached ISP",
                    "total_reports": 5,
                    "usage_type": None,
                },
            }
        ),
        encoding="utf-8",
    )

    p = AbuseIPDBProvider(api_key="TEST", cache_dir=tmp_path, ttl_hours=24)
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        result = p.lookup("1.2.3.4")
        assert len(rsps.calls) == 0
    assert result["abuse_confidence_score"] == 77
    assert result.get("_cache") is True


def test_cache_expired_triggers_http(tmp_path: Path) -> None:
    """An expired cache file must be ignored and a fresh call made."""
    provider_cache = tmp_path / "abuseipdb"
    provider_cache.mkdir(parents=True)
    stale_ts = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    (provider_cache / "1.2.3.4.json").write_text(
        json.dumps(
            {
                "fetched_at": stale_ts,
                "data": {"abuse_confidence_score": 1},
            }
        ),
        encoding="utf-8",
    )

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.GET,
            "https://api.abuseipdb.com/api/v2/check",
            json={
                "data": {
                    "abuseConfidenceScore": 90,
                    "countryCode": "US",
                    "isp": "Fresh",
                    "totalReports": 10,
                }
            },
            status=200,
        )
        p = AbuseIPDBProvider(api_key="TEST", cache_dir=tmp_path, ttl_hours=24)
        result = p.lookup("1.2.3.4")
        assert len(rsps.calls) == 1
        assert result["abuse_confidence_score"] == 90


# ======================================================================
#  Composite risk score
# ======================================================================


def test_composite_risk_score_maxes_at_100() -> None:
    orch = EnrichmentOrchestrator(
        config={"enrichment": {"abuseipdb_enabled": False,
                               "virustotal_enabled": False,
                               "shodan_enabled": False,
                               "misp_enabled": False,
                               "cache_dir": "cache"}},
        providers=[],
    )
    per_provider = {
        "abuseipdb": {"abuse_confidence_score": 100},
        "virustotal": {"malicious_count": 20},
        "shodan": {"open_ports": [22, 23, 80], "tags": ["tor"]},
        "misp": {"error": "disabled"},
    }
    score = orch._composite_risk_score(per_provider)
    # 100*0.4=40 + min(20,10)*4=40 + 30 (port 23) + 20 (tor) = 130 -> clamped to 100
    assert score == 100


def test_composite_risk_score_benign_inputs() -> None:
    orch = EnrichmentOrchestrator(
        config={"enrichment": {"abuseipdb_enabled": False,
                               "virustotal_enabled": False,
                               "shodan_enabled": False,
                               "misp_enabled": False,
                               "cache_dir": "cache"}},
        providers=[],
    )
    per_provider = {
        "abuseipdb": {"abuse_confidence_score": 0},
        "virustotal": {"malicious_count": 0},
        "shodan": {"open_ports": [443], "tags": []},
    }
    assert orch._composite_risk_score(per_provider) == 0


def test_composite_risk_score_ignores_errored_providers() -> None:
    orch = EnrichmentOrchestrator(
        config={"enrichment": {"abuseipdb_enabled": False,
                               "virustotal_enabled": False,
                               "shodan_enabled": False,
                               "misp_enabled": False,
                               "cache_dir": "cache"}},
        providers=[],
    )
    per_provider = {
        "abuseipdb": {"error": "rate_limited"},
        "virustotal": {"malicious_count": 5},
        "shodan": {"error": "unauthorized"},
    }
    # Only VT contributes: min(5,10)*4 = 20
    assert orch._composite_risk_score(per_provider) == 20


def test_score_tier_thresholds() -> None:
    assert _score_to_tier(0) == "benign"
    assert _score_to_tier(29) == "benign"
    assert _score_to_tier(30) == "suspicious"
    assert _score_to_tier(59) == "suspicious"
    assert _score_to_tier(60) == "malicious"
    assert _score_to_tier(79) == "malicious"
    assert _score_to_tier(80) == "critical"
    assert _score_to_tier(100) == "critical"


# ======================================================================
#  Private/invalid IP handling
# ======================================================================


@pytest.mark.parametrize(
    "ip,expected_public",
    [
        ("45.142.120.44", True),
        ("8.8.8.8", True),
        ("10.0.0.1", False),
        ("192.168.1.1", False),
        ("127.0.0.1", False),
        ("169.254.1.1", False),
        ("not-an-ip", False),
    ],
)
def test_is_public_ip(ip: str, expected_public: bool) -> None:
    assert _ip_is_public(ip) is expected_public


# ======================================================================
#  Shodan 404 -> empty-but-valid payload
# ======================================================================


@responses.activate
def test_shodan_404_returns_empty_payload_not_error(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/1.2.3.4",
        json={"error": "No information available for that IP."},
        status=404,
    )
    p = ShodanProvider(api_key="TEST", cache_dir=tmp_path)
    result = p.lookup("1.2.3.4")
    assert "error" not in result
    assert result["open_ports"] == []
    assert result["tags"] == []

# ======================================================================
#  Extra Coverage (Rate Limit, Network errors, Orchestrator)
# ======================================================================

def test_base_provider_quota_exhausted(tmp_path: Path) -> None:
    # Quota is isolated in tmp_path
    p = AbuseIPDBProvider(api_key="TEST", cache_dir=tmp_path)
    p.daily_limit = 1
    p._increment_quota() # Consume the limit entirely
    result = p.lookup("45.142.120.44")
    assert result == {"error": "quota_exhausted"}

@responses.activate
def test_base_provider_network_errors(tmp_path: Path) -> None:
    from requests.exceptions import Timeout, ConnectionError
    responses.add(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        body=Timeout("Connection timed out")
    )
    p = AbuseIPDBProvider(api_key="TEST", cache_dir=tmp_path)
    result = p.lookup("45.142.120.44")
    assert result == {"error": "timeout"}

    responses.replace(
        responses.GET,
        "https://api.abuseipdb.com/api/v2/check",
        body=ConnectionError("Failed to resolve")
    )
    result = p.lookup("45.142.120.45")
    assert result == {"error": "request_error:ConnectionError"}

from unittest.mock import patch

@responses.activate
def test_base_provider_rate_limit_backoff(tmp_path: Path) -> None:
    with patch("time.sleep", return_value=None) as mock_sleep:
        responses.add(
            responses.GET,
            "https://api.abuseipdb.com/api/v2/check",
            json={"error": "rate_limited"},
            status=429,
        )
        p = AbuseIPDBProvider(api_key="TEST", cache_dir=tmp_path)
        p.max_retries = 2
        result = p.lookup("45.142.120.44")
        assert result == {"error": "rate_limited"}
        assert mock_sleep.call_count == 1  # Retried once and failed again

@responses.activate
def test_shodan_success(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/45.142.120.44",
        json={"ports": [22, "80", "invalid"], "tags": ["vpn", "tor"], "os": "Linux"},
        status=200,
    )
    p = ShodanProvider(api_key="TEST", cache_dir=tmp_path)
    result = p.lookup("45.142.120.44")
    assert result["open_ports"] == [22, 80]
    assert result["tags"] == ["vpn", "tor"]
    assert result["os"] == "Linux"

@responses.activate
def test_shodan_unauthorized(tmp_path: Path) -> None:
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/45.142.120.44",
        json={"error": "Invalid API key"},
        status=401,
    )
    p = ShodanProvider(api_key="TEST", cache_dir=tmp_path)
    result = p.lookup("45.142.120.44")
    assert result == {"error": "unauthorized"}

from enrichment.threat_intel import MISPProvider
@responses.activate
def test_misp_success(tmp_path: Path) -> None:
    responses.add(
        responses.POST,
        "https://misp.local/attributes/restSearch/json",
        json={"response": {"Attribute": [{"category": "Network activity"}, {"category": "Payload delivery"}]}},
        status=200,
    )
    p = MISPProvider(api_key="TEST", base_url="https://misp.local", cache_dir=tmp_path, enabled=True)
    result = p.lookup("45.142.120.44")
    assert result["hit_count"] == 2
    assert result["categories"] == ["Network activity", "Payload delivery"]

@responses.activate
def test_misp_errors(tmp_path: Path) -> None:
    responses.add(responses.POST, "https://misp.local/attributes/restSearch/json", status=401)
    p = MISPProvider(api_key="TEST", base_url="https://misp.local", cache_dir=tmp_path, enabled=True)
    assert p.lookup("45.142.120.44") == {"error": "unauthorized"}

def test_orchestrator_build_providers(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ABUSEIPDB_KEY", "A")
    monkeypatch.setenv("VIRUSTOTAL_KEY", "V")
    monkeypatch.setenv("SHODAN_KEY", "S")
    monkeypatch.setenv("MISP_KEY", "M")
    monkeypatch.setenv("MISP_URL", "http://u")

    orch = EnrichmentOrchestrator(config={"enrichment": {"misp_enabled": True}})
    
    assert len(orch.providers) == 4
    for p in orch.providers:
        assert p.is_enabled()

@responses.activate
def test_orchestrator_enrich_alerts(tmp_path: Path) -> None:
    from detection.alert import Alert, init_alerts_db, insert_alerts
    
    with patch("enrichment.threat_intel.fetch_unenriched_alerts") as mock_fetch, \
         patch("enrichment.threat_intel.update_alert_enrichment", return_value=True):
        mock_fetch.return_value = [Alert(rule_id="R1", rule_name="Test", severity="low", source_ip="45.142.120.44", description="", username=None, evidence_event_ids=[])]

        # Add mock for abuseipdb (only enabled one)
        responses.add(
            responses.GET,
            "https://api.abuseipdb.com/api/v2/check",
            json={"data": {"abuseConfidenceScore": 100}},
            status=200,
        )

        orch = EnrichmentOrchestrator(
            config={"enrichment": {"abuseipdb_enabled": True, "virustotal_enabled": False, "shodan_enabled": False, "misp_enabled": False, "cache_dir": str(tmp_path)}},
            providers=[AbuseIPDBProvider(api_key="TEST", cache_dir=tmp_path)]
        )

        summary = orch.enrich_alerts()
        assert summary["alerts_updated"] == 1
        assert summary["ips_enriched"] == 1


