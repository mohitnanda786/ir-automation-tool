# Architecture

This document explains how a raw log line becomes an automated SOAR action
in the IR Automation Tool.

## System view

```mermaid
flowchart LR
    subgraph LS["Log sources"]
        A1["Windows Event Log<br/>.evtx / .jsonl"]
        A2["Linux auth.log"]
        A3["Firewall CSV<br/>(Palo Alto / pfSense)"]
        A4["Web access log<br/>(Apache / Nginx)"]
    end

    subgraph ING["Ingestion (Phase 1)"]
        P1["log_parser.py<br/>4 parsers"]
        P2["normaliser.py<br/>NormalizedEvent<br/>SHA-256 event_id"]
    end

    DB[("SQLite<br/>events.db<br/>events / alerts /<br/>playbook_runs")]

    subgraph DET["Detection"]
        R["Rule engine<br/>(Phase 2)<br/>10 rules"]
        ML["ML engine<br/>(Phase 4)<br/>IsolationForest<br/>DBSCAN<br/>Beaconing"]
    end

    subgraph ENR["Enrichment (Phase 3)"]
        AB["AbuseIPDB"]
        VT["VirusTotal"]
        SH["Shodan"]
        MI["MISP"]
        RS["Composite risk score<br/>0-100"]
    end

    MAP["ATT&CK Mapping<br/>(Phase 5)<br/>rule_id &rarr; T-code"]
    NAV["Navigator layer<br/>docs/attack_layer.json"]

    subgraph SOAR["Playbook engine (Phase 6)"]
        PE["YAML playbooks<br/>brute_force / c2_beacon /<br/>priv_escalation"]
        A1o["block_ip<br/>blocklist.txt"]
        A2o["notify_slack<br/>webhook or JSONL"]
        A3o["create_ticket<br/>incidents.jsonl"]
        A4o["snapshot_evidence<br/>evidence/alert_id/"]
    end

    subgraph OUT["Visualisation & reporting"]
        ES[("Elasticsearch<br/>(Phase 7)")]
        KB["Kibana dashboard<br/>5 panels"]
        RPT["HTML / PDF report<br/>(Phase 8)"]
        STAT["CLI --status<br/>(Phase 9)"]
    end

    A1 & A2 & A3 & A4 --> P1 --> P2 --> DB
    DB --> R & ML --> DB
    DB --> ENR
    AB & VT & SH & MI --> RS --> DB
    DB --> MAP --> DB
    MAP --> NAV
    DB --> PE
    PE --> A1o & A2o & A3o & A4o
    PE --> DB
    DB --> ES --> KB
    DB --> RPT
    DB --> STAT
```

## Design principles

1. **Everything is idempotent.**
   - `event_id = sha256(source_type | timestamp | raw)` and `INSERT OR IGNORE`
     means re-ingesting the same file twice produces zero duplicates.
   - `alert_id` is hashed from (rule_id, evidence_event_ids) so a re-run of
     `--detect` against unchanged data produces no duplicate alerts.
   - `playbook_runs` has a `UNIQUE(alert_id, playbook_name)` constraint, so
     `--run-playbooks` skips work already done.
2. **Fail-soft, never fail-shut.**
   - All external I/O (threat-intel HTTP, Slack webhook, WeasyPrint PDF,
     Elasticsearch) is wrapped in try/except. A missing API key or a dead
     webhook degrades gracefully; the pipeline never aborts.
3. **Config-driven, never hard-coded.**
   - Every threshold (brute-force counts, beaconing windows, IF contamination,
     etc.) lives in `config.yaml`. Secrets live in `.env`. The code reads them
     via `os.getenv()` with safe defaults.
4. **One schema, many sources.**
   - Windows events, Linux syslog, firewall CSV, and web access logs all land
     as `NormalizedEvent` rows. Detection and ML operate on this single
     schema; adding a new source means adding one parser, not rewriting rules.
5. **Deterministic for tests, random for ML.**
   - `random_state=42` is used wherever scikit-learn allows it, so CI runs
     produce byte-identical artifacts. Caching hashes are deterministic too.

## End-to-end data flow

```mermaid
sequenceDiagram
    autonumber
    actor A as Analyst
    participant CLI as main.py
    participant DB as SQLite
    participant TI as Threat-intel providers
    participant MIT as MITRE ATT&CK
    participant SL as Slack / Ticket store
    participant ES as Elasticsearch

    A->>CLI: python main.py --pipeline sample_logs/
    CLI->>DB: 1. Parse and insert events
    CLI->>DB: 2. Run 10 rules, write alerts
    CLI->>TI: 3. Enrich top source_ips
    TI-->>CLI: risk_score, geo, ports
    CLI->>DB: Persist enrichment JSON
    CLI->>DB: 4. Score with IsolationForest (if trained)
    CLI->>MIT: 5. Load STIX bundle, map rule_id -> T-code
    CLI->>DB: Persist alert.attack_technique
    CLI->>CLI: Export Navigator layer JSON
    CLI->>SL: 6. For each alert: match YAML playbook
    SL-->>CLI: block_ip + notify_slack + create_ticket + snapshot
    CLI->>DB: Persist playbook_runs (UNIQUE alert,playbook)
    CLI->>ES: 7. Bulk-index events/alerts/runs (optional)
    CLI->>A: 8. HTML report + --status dashboard
```

## Folder map

| Folder | Phase | Purpose |
|---|---|---|
| `ingestion/` | 1 | `log_parser.py` (4 parsers) + `normaliser.py` (`NormalizedEvent`) + `db.py` (SQLAlchemy models) |
| `detection/` | 2, 4 | `rules.py` (10 rule classes + `RuleEngine`), `ml_engine.py` (IsolationForest + DBSCAN + beaconing), `alert.py` (`Alert` dataclass + ORM) |
| `enrichment/` | 3 | `threat_intel.py` (4 providers + orchestrator + cache + risk scoring) |
| `attack_mapping/` | 5 | `mapper.py` (`rule_id -> T-code`), `navigator_export.py` (layer JSON), `stix.py` (STIX bundle parser) |
| `playbooks/` | 6 | `engine.py` (YAML loader + trigger matcher), `actions.py` (4 actions), `run_store.py` (idempotency), 3 YAML playbooks |
| `elk/` | 7 | `docker-compose.yml`, `shipper.py` (bulk-index), `build_dashboard.py` (programmatic Kibana dashboard) |
| `reporting/` | 8 | `data.py` (aggregation), `report_gen.py` (Jinja2 + WeasyPrint), `templates/report.html.j2` |
| `scripts/` | 9 | `generate_demo_data.py`, `seed_enrichment_cache.py`, `verify_ingestion.py`, `show_enrichment.py` |
| `tests/` | all | 111 pytest cases, 75.4% coverage |
