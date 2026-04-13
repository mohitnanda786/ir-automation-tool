"""Threat-intelligence enrichment for Phase 3.

Design
------
* One BaseProvider with cache + rate-limit handling + loguru timing logs.
* Four concrete providers: AbuseIPDB, VirusTotal, Shodan, MISP (optional).
* `EnrichmentOrchestrator` runs the providers in parallel over every unique
  source_ip in the unenriched alerts, merges their outputs, computes a
  composite risk score (0-100), and writes the result back to the alert row.
* Responses are cached to `enrichment/cache/<provider>/<ip>.json` for 24h
  (configurable). Cached results are returned without ANY HTTP call, which
  makes repeat runs fast and makes unit tests deterministic.
* Missing API keys never crash - the provider is simply skipped with a
  loguru warning.

Composite risk score formula (documented here + in
:py:meth:`EnrichmentOrchestrator._composite_risk_score`)::

    score = min(100, round(
        (abuseipdb.abuse_confidence_score          * 0.4)                     +
        (min(virustotal.malicious_count, 10)       * 4)                       +
        (30 if shodan.open_ports and 23 in shodan.open_ports else 0)          +
        (20 if any(tag in {"tor","vpn","compromised"} for tag in shodan.tags)
              else 0)
    ))
"""

from __future__ import annotations

import ipaddress
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from loguru import logger

from detection.alert import fetch_unenriched_alerts, update_alert_enrichment

PROJECT_ROOT = Path(__file__).resolve().parents[1]

MALICIOUS_SHODAN_TAGS = frozenset({"tor", "vpn", "compromised"})


# =====================================================================
#  Base provider
# =====================================================================


class BaseProvider:
    """Common behaviour for all threat-intel providers."""

    name: str = "base"
    default_enabled: bool = True
    daily_limit: int = 0  # 0 means unlimited

    def __init__(
        self,
        *,
        api_key: str | None,
        cache_dir: Path,
        timeout: int = 10,
        ttl_hours: int = 24,
        enabled: bool = True,
    ) -> None:
        self.api_key = api_key or ""
        self.cache_dir = Path(cache_dir) / self.name
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = int(timeout)
        self.ttl_seconds = int(ttl_hours) * 3600
        self._config_enabled = bool(enabled)
        self.quota_file = self.cache_dir / "_quota.json"
        self.max_retries = 3

    def _read_quota(self) -> int:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if self.quota_file.exists():
            try:
                data = json.loads(self.quota_file.read_text(encoding="utf-8"))
                if data.get("date") == today:
                    return int(data.get("count", 0))
            except Exception:
                pass
        return 0

    def _increment_quota(self) -> int:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        count = self._read_quota() + 1
        try:
            self.quota_file.write_text(json.dumps({"date": today, "count": count}))
        except OSError:
            pass
        return count

    def is_enabled(self) -> bool:
        """Provider is only usable if config says so AND api_key is present."""
        return bool(self._config_enabled and self.api_key)

    def disabled_reason(self) -> str:
        if not self._config_enabled:
            return "disabled_in_config"
        if not self.api_key:
            return "missing_api_key"
        return ""

    # ----- cache --------------------------------------------------------

    def _cache_path(self, ip: str) -> Path:
        return self.cache_dir / f"{ip}.json"

    def _read_cache(self, ip: str) -> dict[str, Any] | None:
        path = self._cache_path(ip)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
        fetched_at = payload.get("fetched_at")
        if not isinstance(fetched_at, str):
            return None
        try:
            ts = datetime.fromisoformat(fetched_at)
        except ValueError:
            return None
        age = (datetime.now(timezone.utc) - ts).total_seconds()
        if age > self.ttl_seconds:
            logger.debug(
                "[{}] cache expired for {} (age={:.0f}s > ttl={}s)",
                self.name,
                ip,
                age,
                self.ttl_seconds,
            )
            return None
        logger.info(
            "[{}] cache hit for {} (age={:.0f}s)", self.name, ip, age
        )
        return payload.get("data")

    def _write_cache(self, ip: str, data: dict[str, Any]) -> None:
        path = self._cache_path(ip)
        payload = {
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "provider": self.name,
            "ip": ip,
            "ttl_seconds": self.ttl_seconds,
            "data": data,
        }
        try:
            path.write_text(
                json.dumps(payload, indent=2, default=str), encoding="utf-8"
            )
        except OSError as exc:
            logger.warning("[{}] failed to write cache for {}: {}", self.name, ip, exc)

    # ----- public lookup -----------------------------------------------

    def lookup(self, ip: str) -> dict[str, Any]:
        """Return provider data for `ip`, using cache when fresh.

        Order of checks:
          1. Fresh cache entry -> serve it (works even if keys are missing).
          2. Provider disabled or missing key -> soft error.
          3. IP is not public -> skip (avoid wasting API quota on RFC1918).
          4. Hit the real API, cache the response.
        """
        cached = self._read_cache(ip)
        if cached is not None:
            cached = dict(cached)
            cached["_cache"] = True
            return cached

        if not self.is_enabled():
            return {"error": self.disabled_reason()}

        if not _ip_is_public(ip):
            return {"error": "private_or_invalid_ip"}

        if self.daily_limit > 0 and self._read_quota() >= self.daily_limit:
            logger.warning("[{}] Daily API quota ({}) exhausted", self.name, self.daily_limit)
            return {"error": "quota_exhausted"}

        start = time.perf_counter()
        data = {}
        for attempt in range(self.max_retries):
            try:
                data = self._fetch(ip)
                if data.get("error") == "rate_limited" and attempt < self.max_retries - 1:
                    sleep_time = (2 ** attempt) + 1.0
                    logger.warning("[{}] Rate limited. Backoff {}s (attempt {}/{})", self.name, sleep_time, attempt + 1, self.max_retries)
                    time.sleep(sleep_time)
                    continue
                self._increment_quota()
                break
            except requests.Timeout:
                logger.warning("[{}] timeout on {}", self.name, ip)
                data = {"error": "timeout"}
                break
            except requests.RequestException as exc:
                logger.warning("[{}] request failed for {}: {}", self.name, ip, exc)
                data = {"error": f"request_error:{type(exc).__name__}"}
                break
            except Exception as exc:
                logger.exception("[{}] unexpected error for {}: {}", self.name, ip, exc)
                data = {"error": f"unexpected:{type(exc).__name__}"}
                break

        duration_ms = (time.perf_counter() - start) * 1000
        logger.info(
            "[{}] API call for {} completed in {:.0f}ms", self.name, ip, duration_ms
        )

        if "error" not in data or data["error"] == "rate_limited":
            if "error" not in data:
                self._write_cache(ip, data)
        return data

    # ----- to be implemented by subclasses -----------------------------

    def _fetch(self, ip: str) -> dict[str, Any]:
        raise NotImplementedError


# =====================================================================
#  AbuseIPDB
# =====================================================================


class AbuseIPDBProvider(BaseProvider):
    """https://www.abuseipdb.com/api.html#check-endpoint"""

    name = "abuseipdb"
    URL = "https://api.abuseipdb.com/api/v2/check"
    daily_limit = 1000  # Free tier

    def _fetch(self, ip: str) -> dict[str, Any]:
        resp = requests.get(
            self.URL,
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": self.api_key, "Accept": "application/json"},
            timeout=self.timeout,
        )
        if resp.status_code == 429:
            logger.warning("[{}] rate limited on {}", self.name, ip)
            return {"error": "rate_limited"}
        if resp.status_code == 401:
            return {"error": "unauthorized"}
        if resp.status_code != 200:
            return {"error": f"http_{resp.status_code}"}

        try:
            payload = resp.json().get("data", {})
        except ValueError:
            return {"error": "invalid_json"}

        return {
            "abuse_confidence_score": int(payload.get("abuseConfidenceScore", 0) or 0),
            "country": payload.get("countryCode"),
            "isp": payload.get("isp"),
            "total_reports": int(payload.get("totalReports", 0) or 0),
            "usage_type": payload.get("usageType"),
        }


# =====================================================================
#  VirusTotal
# =====================================================================


class VirusTotalProvider(BaseProvider):
    """https://docs.virustotal.com/reference/ip-info"""

    name = "virustotal"
    URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    daily_limit = 500  # Standard free tier quota

    def _fetch(self, ip: str) -> dict[str, Any]:
        resp = requests.get(
            self.URL.format(ip=ip),
            headers={"x-apikey": self.api_key, "Accept": "application/json"},
            timeout=self.timeout,
        )
        if resp.status_code == 429:
            logger.warning("[{}] rate limited on {}", self.name, ip)
            return {"error": "rate_limited"}
        if resp.status_code == 401:
            return {"error": "unauthorized"}
        if resp.status_code != 200:
            return {"error": f"http_{resp.status_code}"}

        try:
            attrs = resp.json().get("data", {}).get("attributes", {})
        except ValueError:
            return {"error": "invalid_json"}

        stats = attrs.get("last_analysis_stats", {}) or {}
        return {
            "malicious_count": int(stats.get("malicious", 0) or 0),
            "suspicious_count": int(stats.get("suspicious", 0) or 0),
            "harmless_count": int(stats.get("harmless", 0) or 0),
            "reputation": int(attrs.get("reputation", 0) or 0),
        }


# =====================================================================
#  Shodan
# =====================================================================


class ShodanProvider(BaseProvider):
    """https://developer.shodan.io/api"""

    name = "shodan"
    URL = "https://api.shodan.io/shodan/host/{ip}"
    daily_limit = 100  # Conservative default for devs

    def _fetch(self, ip: str) -> dict[str, Any]:
        resp = requests.get(
            self.URL.format(ip=ip),
            params={"key": self.api_key},
            timeout=self.timeout,
        )
        if resp.status_code == 429:
            return {"error": "rate_limited"}
        if resp.status_code == 401:
            return {"error": "unauthorized"}
        if resp.status_code == 404:
            return {"open_ports": [], "hostnames": [], "os": None, "tags": []}
        if resp.status_code != 200:
            return {"error": f"http_{resp.status_code}"}

        try:
            data = resp.json()
        except ValueError:
            return {"error": "invalid_json"}

        return {
            "open_ports": sorted({int(p) for p in data.get("ports", []) if isinstance(p, (int, str)) and str(p).isdigit()}),
            "hostnames": list(data.get("hostnames", []) or []),
            "os": data.get("os"),
            "tags": list(data.get("tags", []) or []),
        }


# =====================================================================
#  MISP (optional)
# =====================================================================


class MISPProvider(BaseProvider):
    """Optional: queries a local MISP instance if MISP_URL + MISP_KEY are set."""

    name = "misp"
    default_enabled = False

    def __init__(
        self,
        *,
        base_url: str | None,
        api_key: str | None,
        cache_dir: Path,
        timeout: int = 10,
        ttl_hours: int = 24,
        enabled: bool = False,
    ) -> None:
        super().__init__(
            api_key=api_key,
            cache_dir=cache_dir,
            timeout=timeout,
            ttl_hours=ttl_hours,
            enabled=enabled,
        )
        self.base_url = (base_url or "").rstrip("/")

    def is_enabled(self) -> bool:
        return bool(self._config_enabled and self.api_key and self.base_url)

    def disabled_reason(self) -> str:
        if not self._config_enabled:
            return "disabled_in_config"
        if not self.base_url:
            return "missing_misp_url"
        if not self.api_key:
            return "missing_api_key"
        return ""

    def _fetch(self, ip: str) -> dict[str, Any]:
        url = f"{self.base_url}/attributes/restSearch/json"
        resp = requests.post(
            url,
            json={"value": ip, "type": "ip-dst", "limit": 50},
            headers={
                "Authorization": self.api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            timeout=self.timeout,
        )
        if resp.status_code == 429:
            return {"error": "rate_limited"}
        if resp.status_code in (401, 403):
            return {"error": "unauthorized"}
        if resp.status_code != 200:
            return {"error": f"http_{resp.status_code}"}

        try:
            attrs = resp.json().get("response", {}).get("Attribute", []) or []
        except ValueError:
            return {"error": "invalid_json"}

        return {
            "hit_count": len(attrs),
            "categories": sorted({a.get("category") for a in attrs if a.get("category")}),
        }


# =====================================================================
#  Orchestrator
# =====================================================================


def _ip_is_public(ip: str) -> bool:
    """Return True iff `ip` is a valid PUBLIC IPv4/IPv6 we should enrich."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


class EnrichmentOrchestrator:
    """Looks up every unique source_ip across all enabled providers in parallel."""

    def __init__(
        self,
        config: dict[str, Any],
        providers: list[BaseProvider] | None = None,
    ) -> None:
        self.config = config
        enr_cfg = config.get("enrichment", {}) or {}
        self.max_workers = int(enr_cfg.get("max_workers", 8))
        cache_dir_rel = enr_cfg.get("cache_dir", "enrichment/cache")
        cache_dir = Path(cache_dir_rel)
        if not cache_dir.is_absolute():
            cache_dir = PROJECT_ROOT / cache_dir
        cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir = cache_dir

        self.providers: list[BaseProvider] = (
            providers
            if providers is not None
            else self._build_providers(enr_cfg, cache_dir)
        )

    @staticmethod
    def _build_providers(
        enr_cfg: dict[str, Any], cache_dir: Path
    ) -> list[BaseProvider]:
        timeout = int(enr_cfg.get("request_timeout_seconds", 10))
        ttl = int(enr_cfg.get("cache_ttl_hours", 24))
        return [
            AbuseIPDBProvider(
                api_key=os.getenv("ABUSEIPDB_KEY") or os.getenv("ABUSEIPDB_API_KEY"),
                cache_dir=cache_dir,
                timeout=timeout,
                ttl_hours=ttl,
                enabled=bool(enr_cfg.get("abuseipdb_enabled", True)),
            ),
            VirusTotalProvider(
                api_key=os.getenv("VIRUSTOTAL_KEY") or os.getenv("VIRUSTOTAL_API_KEY"),
                cache_dir=cache_dir,
                timeout=timeout,
                ttl_hours=ttl,
                enabled=bool(enr_cfg.get("virustotal_enabled", True)),
            ),
            ShodanProvider(
                api_key=os.getenv("SHODAN_KEY") or os.getenv("SHODAN_API_KEY"),
                cache_dir=cache_dir,
                timeout=timeout,
                ttl_hours=ttl,
                enabled=bool(enr_cfg.get("shodan_enabled", True)),
            ),
            MISPProvider(
                base_url=os.getenv("MISP_URL"),
                api_key=os.getenv("MISP_KEY"),
                cache_dir=cache_dir,
                timeout=timeout,
                ttl_hours=ttl,
                enabled=bool(enr_cfg.get("misp_enabled", False)),
            ),
        ]

    @property
    def enabled_providers(self) -> list[BaseProvider]:
        return [p for p in self.providers if p.is_enabled()]

    # ------------------------------------------------------------------

    def enrich_ip(self, ip: str) -> dict[str, Any]:
        """Return the full enrichment payload for a single IP.

        Every provider's `lookup()` internally handles cache, missing keys,
        and non-public IPs, so this method is a straightforward fan-out.
        """
        per_provider: dict[str, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=max(1, min(len(self.providers), 4))) as pool:
            futures = {pool.submit(p.lookup, ip): p.name for p in self.providers}
            for fut in as_completed(futures):
                name = futures[fut]
                per_provider[name] = fut.result()

        return self._wrap_payload(ip, per_provider, public=_ip_is_public(ip))

    def enrich_alerts(self) -> dict[str, Any]:
        """Enrich all alerts where enrichment IS NULL. Returns a summary dict."""
        alerts = fetch_unenriched_alerts()
        if not alerts:
            logger.info("[orchestrator] no unenriched alerts, nothing to do")
            return {"alerts_total": 0, "ips_enriched": 0, "alerts_updated": 0}

        unique_ips = sorted({a.source_ip for a in alerts if a.source_ip})
        logger.info(
            "[orchestrator] enriching {} unique IP(s) across {} enabled provider(s)",
            len(unique_ips),
            len(self.enabled_providers),
        )

        ip_payloads: dict[str, dict[str, Any]] = {}
        if unique_ips:
            with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
                futures = {pool.submit(self.enrich_ip, ip): ip for ip in unique_ips}
                for fut in as_completed(futures):
                    ip = futures[fut]
                    ip_payloads[ip] = fut.result()

        updated = 0
        for alert in alerts:
            payload: dict[str, Any]
            if alert.source_ip and alert.source_ip in ip_payloads:
                payload = ip_payloads[alert.source_ip]
            else:
                payload = self._wrap_payload(
                    alert.source_ip or "",
                    {p.name: {"error": "no_source_ip"} for p in self.providers},
                    public=False,
                )
            if update_alert_enrichment(alert.alert_id, payload):
                updated += 1

        by_tier: dict[str, int] = {}
        for p in ip_payloads.values():
            tier = p.get("risk_tier", "unknown")
            by_tier[tier] = by_tier.get(tier, 0) + 1

        logger.info(
            "[orchestrator] done. alerts_updated={} ips={} tiers={}",
            updated,
            len(ip_payloads),
            by_tier,
        )

        return {
            "alerts_total": len(alerts),
            "ips_enriched": len(ip_payloads),
            "alerts_updated": updated,
            "by_tier": by_tier,
        }

    # ------------------------------------------------------------------

    def _wrap_payload(
        self,
        ip: str,
        per_provider: dict[str, dict[str, Any]],
        *,
        public: bool,
    ) -> dict[str, Any]:
        score = self._composite_risk_score(per_provider)
        return {
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "source_ip": ip,
            "public_ip": public,
            "providers": per_provider,
            "risk_score": score,
            "risk_tier": _score_to_tier(score),
        }

    @staticmethod
    def _composite_risk_score(per_provider: dict[str, dict[str, Any]]) -> int:
        """Compute the 0-100 composite risk score. See module docstring."""
        abuse = per_provider.get("abuseipdb") or {}
        vt = per_provider.get("virustotal") or {}
        shodan = per_provider.get("shodan") or {}

        abuse_score = int(abuse.get("abuse_confidence_score") or 0) if "error" not in abuse else 0
        vt_malicious = int(vt.get("malicious_count") or 0) if "error" not in vt else 0
        open_ports = shodan.get("open_ports") or [] if "error" not in shodan else []
        tags = set(shodan.get("tags") or []) if "error" not in shodan else set()

        score = (
            abuse_score * 0.4
            + min(vt_malicious, 10) * 4
            + (30 if 23 in open_ports else 0)
            + (20 if tags & MALICIOUS_SHODAN_TAGS else 0)
        )
        return max(0, min(100, round(score)))


def _score_to_tier(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "malicious"
    if score >= 30:
        return "suspicious"
    return "benign"
