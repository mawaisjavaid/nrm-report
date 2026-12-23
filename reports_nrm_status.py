#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Athena SOC - Blocked Attacks & Response Report (NRM status)
-----------------------------------------------------------
Key-metric cards on top, executive summary, a daily trend chart, then the detail of the
threats that were prevented (blocked). Drawn in the platform's report theme (dark by default;
REPORT_NRM_THEME=light for the light one), the same look as the Blocked Attacks report in the app.

Unlike the SIEM reports, this one reads the platform's own Postgres database
(the Athena Network Response Management app DB), where every block is
recorded:
  - firewall_ip_metadata   one row per blocked IP (who, why, source, severity, threat type)
  - block_enforcements     where each block is enforced (Network Firewall, WAF, Cloudflare, ...)
  - policy_audit_log       every block / unblock action the policy engine ran
Tables a client does not have (module not installed) are skipped, not fatal.

File activity on endpoints (files deleted / modified / added) comes from the Wazuh indexer: the File Integrity
Monitoring (syscheck) alerts in wazuh-alerts-*. It needs ES_HOST / ES_USERNAME / ES_PASSWORD (same names as the other
Athena reports). Without ES_PASSWORD that section is skipped and the rest of the report is unchanged.
Everything else (blocks, enforcement, hosts isolated, files quarantined) is read from Postgres.
The script only ever reads: the session is opened read-only.

One run reports ONE client (= one deployment / database). To report on several
clients, run it on each client's instance, or with a different .env per client.

Database access (first one that works is used, DB_MODE=auto):
  1. psycopg2 using POSTGRES_HOST / POSTGRES_PORT / POSTGRES_DB / POSTGRES_USER / POSTGRES_PASSWORD
     (use this inside the athena-cron / athena-backend container)
  2. `docker exec <NRM_DB_CONTAINER> psql ...` (use this on the host; default container athena-app-db)

Usage:
  python3 reports_nrm_status.py daily
  python3 reports_nrm_status.py weekly
  python3 reports_nrm_status.py monthly
  python3 reports_nrm_status.py custom 2026-12-01T00:00:00Z 2026-12-08T00:00:00Z

Test without email:
  REPORT_NRM_SEND_EMAIL=false REPORT_NRM_SAVE_OUTPUT=true python3 reports_nrm_status.py weekly
"""

import base64
import html
import json
import os
import re
import smtplib
import ssl
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional; plain environment variables still work
    def load_dotenv(*_args, **_kwargs):
        return False

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
load_dotenv(os.path.join(SCRIPT_DIR, ".env"))
load_dotenv()

# -----------------------------------------------------------------------------
# General configuration
# -----------------------------------------------------------------------------
ATHENA_NAME = os.getenv("ATHENA_NAME", "Athena SOC")
TENANT_NAME = os.getenv("TENANT_NAME", "test.athenasecuritygrp.com")  # the client this deployment belongs to: set TENANT_NAME in .env

REPORT_NRM_ENABLED = os.getenv("REPORT_NRM_ENABLED", "true").lower() == "true"
REPORT_NRM_SEND_EMAIL = os.getenv("REPORT_NRM_SEND_EMAIL", "true").lower() == "true"
REPORT_NRM_SAVE_OUTPUT = os.getenv("REPORT_NRM_SAVE_OUTPUT", "false").lower() == "true"
REPORT_OUTPUT_DIR = os.getenv("REPORT_OUTPUT_DIR", os.path.join(SCRIPT_DIR, "generated_reports"))
REPORT_VERSION = "NRM-2026.12.18-v1"
# Wazuh indexer (File Integrity Monitoring). Same variable names as the other Athena reports.
ES_HOST = os.getenv("ES_HOST", "https://localhost:9200").rstrip("/")
ES_USERNAME = os.getenv("ES_USERNAME", "admin")
ES_PASSWORD = os.getenv("ES_PASSWORD", "")
ES_VERIFY_SSL = os.getenv("ES_VERIFY_SSL", "false").lower() == "true"
ES_QUERY_TIMEOUT = int(os.getenv("ES_QUERY_TIMEOUT", "60"))
ES_INDEX_ALERTS = os.getenv("ES_INDEX_PATTERN_ALERTS", "wazuh-alerts-*")
NRM_FIM_ENABLED = os.getenv("NRM_FIM_ENABLED", "true").lower() == "true"
MAX_DETAIL_ROWS = max(1, int(os.getenv("NRM_MAX_DETAIL_ROWS", "10")))
DETAIL_FETCH_ROWS = max(MAX_DETAIL_ROWS, int(os.getenv("NRM_DETAIL_FETCH_ROWS", "200")))
NRM_FAILURE_HIGH_THRESHOLD = max(1, int(os.getenv("NRM_FAILURE_HIGH_THRESHOLD", "5")))

# -----------------------------------------------------------------------------
# SMTP
# -----------------------------------------------------------------------------
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.office365.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
SMTP_USE_SSL = os.getenv("SMTP_USE_SSL", "false").lower() == "true"
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", SMTP_USERNAME)
# Default recipient; override with SMTP_RECIPIENT (comma separated) in .env
SMTP_RECIPIENT = [v.strip() for v in os.getenv("SMTP_RECIPIENT", "mohammad@athenasoftwaregrp.com").split(",") if v.strip()]

# -----------------------------------------------------------------------------
# Postgres
# -----------------------------------------------------------------------------
DB_MODE = os.getenv("NRM_DB_MODE", "auto").lower()  # auto | psycopg2 | docker
PG_HOST = os.getenv("POSTGRES_HOST", "")
PG_PORT = os.getenv("POSTGRES_PORT", "5432")
PG_DB = os.getenv("POSTGRES_DB", "athena_db")
PG_USER = os.getenv("POSTGRES_USER", "athena_user")
PG_PASSWORD = os.getenv("POSTGRES_PASSWORD", "")
NRM_DB_CONTAINER = os.getenv("NRM_DB_CONTAINER", "athena-app-db")
DB_TIMEOUT = int(os.getenv("NRM_DB_TIMEOUT", "60"))

LOG_FILE = os.path.join(SCRIPT_DIR, "logs", "nrm_status_reporting.log")


def log(message):
    now = time.strftime("%a %b %d %H:%M:%S %Z %Y")
    line = f"{now}: {message}\n"
    print(line, end="")
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as handle:
            handle.write(line)
    except Exception:
        pass


class ReportConfigurationError(RuntimeError):
    pass


class ReportDataError(RuntimeError):
    pass


class MissingTable(ReportDataError):
    pass


# -----------------------------------------------------------------------------
# Small helpers
# -----------------------------------------------------------------------------
def lower(value):
    return str(value or "").strip().lower()


def as_int(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def parse_datetime(value):
    if not value:
        return None
    try:
        text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", str(value).replace("Z", "+00:00"))
        text = text.replace(" ", "T", 1) if re.match(r"^\d{4}-\d{2}-\d{2} \d", text) else text
        text = re.sub(r"\.(\d{1,6})\d*(?=[+-]\d{2}:\d{2}$|$)", lambda m: "." + m.group(1).ljust(6, "0"), text)
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return None


def format_timestamp(value):
    parsed = parse_datetime(value)
    if not parsed:
        return "N/A"
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def iso_z(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def sql_ts(value):
    """A UTC timestamp as a SQL literal. Built from a parsed datetime only, so it cannot carry injected text."""
    parsed = parse_datetime(value)
    if not parsed:
        raise ReportDataError(f"Invalid timestamp: {value}")
    return "'" + parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") + "'"


# -----------------------------------------------------------------------------
# Database access (read-only). Every query is wrapped so rows come back as JSON,
# which makes both access modes return identical Python types.
# -----------------------------------------------------------------------------
_db_mode_cache = {"mode": None, "conn": None}


def _wrap(sql):
    return f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql}) t"


def _raise_for_pg_error(text):
    if re.search(r"relation .* does not exist|undefined_table|42P01", text, re.I):
        raise MissingTable(text.strip()[:300])
    raise ReportDataError(f"Database query failed: {text.strip()[:500]}")


def _psycopg2_connect():
    import psycopg2
    conn = psycopg2.connect(host=PG_HOST, port=PG_PORT, dbname=PG_DB, user=PG_USER, password=PG_PASSWORD,
                            connect_timeout=10, options="-c default_transaction_read_only=on")
    conn.autocommit = True
    return conn


def _rows_psycopg2(sql):
    conn = _db_mode_cache["conn"]
    try:
        with conn.cursor() as cur:
            cur.execute(f"SET statement_timeout = {DB_TIMEOUT * 1000}")
            cur.execute(_wrap(sql))
            value = cur.fetchone()[0]
    except Exception as exc:
        code = getattr(exc, "pgcode", "")
        if code == "42P01":
            raise MissingTable(str(exc)[:300]) from exc
        _raise_for_pg_error(str(exc))
    return value if isinstance(value, list) else json.loads(value or "[]")


def _rows_docker(sql):
    env = dict(os.environ, PGPASSWORD=PG_PASSWORD, PGOPTIONS="-c default_transaction_read_only=on")
    cmd = ["docker", "exec", "-e", "PGPASSWORD", "-e", "PGOPTIONS", NRM_DB_CONTAINER,
           "psql", "-U", PG_USER, "-d", PG_DB, "-At", "-v", "ON_ERROR_STOP=1", "-c", _wrap(sql)]
    try:
        done = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=DB_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReportDataError(f"docker exec psql failed: {exc}") from exc
    if done.returncode != 0:
        _raise_for_pg_error(done.stderr or done.stdout)
    try:
        return json.loads(done.stdout.strip() or "[]")
    except ValueError as exc:
        raise ReportDataError("Database returned unreadable output") from exc


def _select_db_mode():
    errors = []
    if DB_MODE in ("auto", "psycopg2") and PG_HOST:
        try:
            _db_mode_cache["conn"] = _psycopg2_connect()
            _db_mode_cache["mode"] = "psycopg2"
            log(f"Database: psycopg2 -> {PG_HOST}:{PG_PORT}/{PG_DB} (read-only)")
            return
        except Exception as exc:
            errors.append(f"psycopg2: {exc}")
    if DB_MODE in ("auto", "docker"):
        try:
            _db_mode_cache["mode"] = "docker"
            _rows_docker("SELECT 1 AS ok")
            log(f"Database: docker exec {NRM_DB_CONTAINER} -> {PG_DB} (read-only)")
            return
        except ReportDataError as exc:
            errors.append(f"docker: {exc}")
    _db_mode_cache["mode"] = None
    raise ReportConfigurationError("Cannot reach the database. " + " | ".join(errors) +
                                   " | Set POSTGRES_* (and POSTGRES_HOST inside a container) or NRM_DB_CONTAINER.")


def db_rows(sql):
    if not _db_mode_cache["mode"]:
        _select_db_mode()
    return _rows_psycopg2(sql) if _db_mode_cache["mode"] == "psycopg2" else _rows_docker(sql)


_missing_tables = []


def db_rows_optional(sql, label):
    """Rows, or [] when the client's database does not have the table (module not installed)."""
    try:
        return db_rows(sql)
    except MissingTable as exc:
        if label not in _missing_tables:
            _missing_tables.append(label)
            log(f"Warning: {label} not available ({exc}); section skipped")
        return []


# -----------------------------------------------------------------------------
# Key metrics. One list drives the top cards, the period comparison and the trend.
# Each metric is a count over one or more sources: (label, table, time column, tz-aware?, where)
# -----------------------------------------------------------------------------
BLOCK_VERB = "verb ~ '^block_'"
POLICY_VERB = "verb ~ '^((un)?block_|isolate_|release_isolation_|quarantine_file_|restrict_execution_)'"
# Endpoint attacks thwarted by Athena (Defender, Sophos): files quarantined / blocked, execution restricted.
# Host isolation is read from host_isolation_log (it records both vendors), so it is not counted twice.
FILE_VERBS = "('quarantine_file_defender', 'restrict_execution_defender', 'block_file_sophos')"
FILE_ACTION = f"verb IN {FILE_VERBS} AND status = 'SUCCESS' AND NOT dry_run"
ISOLATE_ACTION = "action = 'ISOLATE'"

METRICS = [
    ("blocks_added", "Threats Blocked", "crit", "New IP blocks created (threats prevented)",
     [("firewall_ip_metadata", "firewall_ip_metadata", "added_at", False, "list_type = 'block'")]),
    ("high_blocked", "Critical / High Blocked", "high", "Threats blocked that came from critical or high severity alerts",
     [("firewall_ip_metadata", "firewall_ip_metadata", "added_at", False,
       "list_type = 'block' AND lower(alert_severity) IN ('critical', 'high')")]),
    ("policy_actions", "Automated Blocks", "info", "Blocks the policy engine applied on its own",
     [("policy_audit_log", "policy_audit_log", "occurred_at", True,
       "verb ~ '^block_' AND status = 'SUCCESS' AND NOT dry_run")]),
    ("endpoint_actions", "Endpoint Threats Stopped", "crit", "Endpoint attacks contained: hosts isolated and files quarantined or blocked",
     [("host_isolation_log", "host_isolation_log", "isolated_at", False, ISOLATE_ACTION),
      ("policy_audit_log", "policy_audit_log", "occurred_at", True, FILE_ACTION)]),
    ("hosts_isolated", "Hosts Isolated", "high", "Endpoints cut off from the network to contain a threat",
     [("host_isolation_log", "host_isolation_log", "isolated_at", False, ISOLATE_ACTION)]),
    ("files_stopped", "Files Quarantined / Blocked", "info", "Malicious files quarantined or blocked, or execution restricted, on endpoints",
     [("policy_audit_log", "policy_audit_log", "occurred_at", True, FILE_ACTION)]),
    ("blocks_removed", "Blocks Removed", "good", "Blocks lifted or expired",
     [("firewall_ip_metadata", "firewall_ip_metadata", "removed_at", False, "list_type = 'block'")]),
    ("enforcement_failures", "Enforcement Failures", "med", "Blocks that failed or only partly applied",
     [("block_enforcements", "block_enforcements", "updated_at", True, "status = 'failed'"),
      ("policy_audit_log", "policy_audit_log", "occurred_at", True,
       f"{POLICY_VERB} AND status IN ('FAILURE', 'PARTIAL') AND NOT dry_run")]),
]
METRIC_KEYS = [m[0] for m in METRICS]
# The trend chart shows these; the two endpoint breakdown tiles stay out of it to keep it readable.
TREND_SKIP = {"hosts_isolated", "files_stopped"}
TREND_METRICS = [m for m in METRICS if m[0] not in TREND_SKIP]


def window_sql(col, tz, time_from, time_to):
    cast = "timestamptz" if tz else "timestamp"
    suffix = "+00" if tz else ""
    a, b = sql_ts(time_from)[:-1] + suffix + "'", sql_ts(time_to)[:-1] + suffix + "'"
    return f"{col} >= {a}::{cast} AND {col} < {b}::{cast}"


def day_expr(col, tz):
    return f"to_char(({col} AT TIME ZONE 'UTC')::date, 'YYYY-MM-DD')" if tz else f"to_char({col}::date, 'YYYY-MM-DD')"


def query_metric_counts(time_from, time_to):
    out = {}
    for key, _label, _colour, _desc, sources in METRICS:
        total = 0
        for label, table, col, tz, where in sources:
            rows = db_rows_optional(
                f"SELECT count(*) AS n FROM {table} WHERE {where} AND {window_sql(col, tz, time_from, time_to)}", label)
            total += as_int(rows[0]["n"]) if rows else 0
        out[key] = total
    return out


def query_trend(start, end):
    days = []
    cursor = parse_datetime(start).astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    last = parse_datetime(end).astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    while cursor <= last:
        days.append(cursor.strftime("%Y-%m-%d"))
        cursor += timedelta(days=1)
    index = {day: i for i, day in enumerate(days)}
    series = {key: [0] * len(days) for key in METRIC_KEYS}
    for key, _label, _colour, _desc, sources in METRICS:
        for label, table, col, tz, where in sources:
            rows = db_rows_optional(
                f"SELECT {day_expr(col, tz)} AS day, count(*) AS n FROM {table} "
                f"WHERE {where} AND {window_sql(col, tz, start, end)} GROUP BY 1", label)
            for row in rows:
                i = index.get(str(row.get("day")))
                if i is not None:
                    series[key][i] += as_int(row.get("n"))
    return {"days": days, "series": series}


# -----------------------------------------------------------------------------
# Detail queries: the threats that were blocked
# -----------------------------------------------------------------------------
def blocks_window(time_from, time_to):
    return f"m.list_type = 'block' AND {window_sql('m.added_at', False, time_from, time_to)}"


def query_blocks(time_from, time_to):
    """The blocks created in the period, newest first, with where each one is enforced."""
    rows = db_rows(f"""
        SELECT m.ip_address, m.ip_cidr, m.added_at, m.added_by, m.reason, m.alert_source, m.alert_severity,
               m.threat_type, m.initiated_from, m.active, m.expires_at, m.removed_at,
               m.times_seen_in_alerts, m.last_seen_in_alert,
               COALESCE(m.aws_enforced, false) AS aws, COALESCE(m.waf_enforced, false) AS waf,
               COALESCE(m.cf_enforced, false) AS cf,
               (SELECT json_agg(json_build_object('kind', e.target_kind, 'label', e.target_label, 'status', e.status))
                  FROM block_enforcements e WHERE e.block_id = m.id) AS enforcements
          FROM firewall_ip_metadata m
         WHERE {blocks_window(time_from, time_to)}
         ORDER BY m.added_at DESC LIMIT {DETAIL_FETCH_ROWS}""")
    return rows


def query_breakdown(column, time_from, time_to, limit=8):
    if column not in ("threat_type", "alert_source", "alert_severity", "initiated_from", "added_by"):
        raise ValueError(column)
    rows = db_rows(f"""
        SELECT COALESCE(NULLIF(m.{column}, ''), 'unknown') AS k, count(*) AS n
          FROM firewall_ip_metadata m WHERE {blocks_window(time_from, time_to)}
         GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT {limit}""")
    return [(r["k"], as_int(r["n"])) for r in rows]


def query_enforcement_targets(time_from, time_to):
    rows = db_rows(f"""
        SELECT COALESCE(NULLIF(e.target_kind, ''), 'unknown') AS kind, e.status, count(*) AS n
          FROM block_enforcements e JOIN firewall_ip_metadata m ON m.id = e.block_id
         WHERE {blocks_window(time_from, time_to)}
         GROUP BY 1, 2 ORDER BY 1, 2""")
    targets = {}
    for r in rows:
        targets.setdefault(r["kind"], {})[r["status"]] = as_int(r["n"])
    return targets


def query_still_seen(time_from, time_to):
    """Blocked IPs that still showed up in alerts during the period."""
    return db_rows(f"""
        SELECT m.ip_address, m.threat_type, m.alert_severity, m.alert_source, m.added_at, m.times_seen_in_alerts,
               m.last_seen_in_alert, m.active
          FROM firewall_ip_metadata m
         WHERE m.list_type = 'block' AND {window_sql('m.last_seen_in_alert', False, time_from, time_to)}
         ORDER BY m.times_seen_in_alerts DESC NULLS LAST, m.last_seen_in_alert DESC LIMIT {DETAIL_FETCH_ROWS}""")


def query_removed(time_from, time_to):
    return db_rows(f"""
        SELECT m.ip_address, m.threat_type, m.added_at, m.removed_at, m.removed_by, m.removal_reason
          FROM firewall_ip_metadata m
         WHERE m.list_type = 'block' AND {window_sql('m.removed_at', False, time_from, time_to)}
         ORDER BY m.removed_at DESC LIMIT {DETAIL_FETCH_ROWS}""")


def query_failures(time_from, time_to):
    enforcement = db_rows(f"""
        SELECT e.updated_at AS at, m.ip_address, e.target_kind, e.target_label, e.error
          FROM block_enforcements e LEFT JOIN firewall_ip_metadata m ON m.id = e.block_id
         WHERE e.status = 'failed' AND {window_sql('e.updated_at', True, time_from, time_to)}
         ORDER BY e.updated_at DESC LIMIT {DETAIL_FETCH_ROWS}""")
    policy = db_rows_optional(f"""
        SELECT occurred_at AS at, verb, backend, status, error, left(target::text, 160) AS target
          FROM policy_audit_log
         WHERE {POLICY_VERB} AND status IN ('FAILURE', 'PARTIAL') AND NOT dry_run
           AND {window_sql('occurred_at', True, time_from, time_to)}
         ORDER BY occurred_at DESC LIMIT {DETAIL_FETCH_ROWS}""", "policy_audit_log")
    return {"enforcement": enforcement, "policy": policy}


def query_endpoint_actions(time_from, time_to):
    """Endpoint attacks Athena contained in the period: host isolations and file quarantines / blocks."""
    iso = db_rows_optional(f"""
        SELECT isolated_at AS at, 'Host isolated' AS action, COALESCE(vendor, 'wazuh') AS integration,
               COALESCE(agent_name, agent_id) AS host, threat_type, alert_severity, reason, analyst AS by, wazuh_api_success AS ok,
               machine_action_status AS state
          FROM host_isolation_log
         WHERE action = 'ISOLATE' AND {window_sql('isolated_at', False, time_from, time_to)}
         ORDER BY isolated_at DESC LIMIT {DETAIL_FETCH_ROWS}""", "host_isolation_log")
    files = db_rows_optional(f"""
        SELECT occurred_at AS at, verb, backend AS integration, left(target::text, 160) AS target,
               actor_type || COALESCE(':' || actor_id, '') AS by, backend_ref
          FROM policy_audit_log
         WHERE {FILE_ACTION} AND {window_sql('occurred_at', True, time_from, time_to)}
         ORDER BY occurred_at DESC LIMIT {DETAIL_FETCH_ROWS}""", "policy_audit_log")
    rows = []
    for r in iso:
        rows.append({"at": r.get("at"), "action": "Host isolated", "integration": r.get("integration") or "",
                     "target": r.get("host") or "", "why": r.get("threat_type") or r.get("reason") or "",
                     "severity": r.get("alert_severity") or "", "by": r.get("by") or ""})
    names = {"quarantine_file_defender": "File quarantined", "restrict_execution_defender": "Execution restricted",
             "block_file_sophos": "File blocked"}
    for r in files:
        rows.append({"at": r.get("at"), "action": names.get(r.get("verb"), r.get("verb")), "integration": r.get("integration") or "",
                     "target": (r.get("target") or "").replace("\"", "")[:120], "why": "", "severity": "", "by": r.get("by") or ""})
    rows.sort(key=lambda x: str(x.get("at") or ""), reverse=True)
    return rows


# -----------------------------------------------------------------------------
# File activity on endpoints: Wazuh File Integrity Monitoring (syscheck) alerts in the indexer
# -----------------------------------------------------------------------------
FIM_EVENTS = [("files_deleted", "Files Deleted", "bad", "deleted"),
              ("files_modified", "Files Modified", "med", "modified"),
              ("files_added", "Files Added", "info", "added")]


def es_search(body):
    """POST a search to the indexer with the standard library only. Raises RuntimeError on any problem."""
    url = f"{ES_HOST}/{ES_INDEX_ALERTS}/_search"
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json"})
    if ES_USERNAME or ES_PASSWORD:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{ES_USERNAME}:{ES_PASSWORD}".encode()).decode())
    ctx = None
    if url.startswith("https"):
        ctx = ssl.create_default_context()
        if not ES_VERIFY_SSL:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=ES_QUERY_TIMEOUT, context=ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # network, TLS, auth, bad JSON: all reported the same way
        raise RuntimeError(f"indexer request failed: {exc}") from exc


def fim_filter(time_from, time_to, *extra):
    return {"bool": {"filter": [
        {"term": {"rule.groups": "syscheck"}},
        {"range": {"@timestamp": {"gte": time_from, "lt": time_to, "format": "strict_date_optional_time"}}},
        *extra]}}


def fim_counts(res):
    out = {e: 0 for _k, _l, _t, e in FIM_EVENTS}
    for b in (res.get("aggregations", {}).get("by_event", {}) or {}).get("buckets", []) or []:
        key = str(b.get("key") or "").lower()
        if key in out:
            out[key] = as_int(b.get("doc_count"))
    return out


def fim_doc(hit):
    src = hit.get("_source", {}) or {}
    sc, ag, rule = src.get("syscheck", {}) or {}, src.get("agent", {}) or {}, src.get("rule", {}) or {}
    audit = sc.get("audit", {}) or {}
    return {"at": src.get("@timestamp") or src.get("timestamp"), "event": sc.get("event"), "agent": ag.get("name") or ag.get("id") or "",
            "path": sc.get("path") or "", "level": rule.get("level"), "rule": rule.get("description") or "",
            "user": ((audit.get("effective_user") or {}).get("name") or (audit.get("user") or {}).get("name") or ""),
            "process": (audit.get("process") or {}).get("name") or ""}


def query_fim(time_from, time_to, previous_from, trend_start):
    """File deleted / modified / added on endpoints, from FIM alerts. Never raises: returns available=False instead."""
    if not NRM_FIM_ENABLED:
        return {"available": False, "reason": "File activity is switched off (NRM_FIM_ENABLED=false)."}
    if not ES_PASSWORD:
        return {"available": False, "reason": "File activity is not included: ES_PASSWORD is not set, so the indexer was not queried."}
    try:
        cur = es_search({
            "size": 0, "track_total_hits": True, "query": fim_filter(time_from, time_to),
            "aggs": {"by_event": {"terms": {"field": "syscheck.event", "size": 10}},
                     "top_agents": {"terms": {"field": "agent.name", "size": 8},
                                    "aggs": {"ev": {"terms": {"field": "syscheck.event", "size": 5}}}},
                     "top_modified": {"filter": {"term": {"syscheck.event": "modified"}},
                                      "aggs": {"paths": {"terms": {"field": "syscheck.path", "size": 8}}}}}})
        prev = es_search({"size": 0, "track_total_hits": True, "query": fim_filter(previous_from, time_from),
                          "aggs": {"by_event": {"terms": {"field": "syscheck.event", "size": 10}}}})
        deleted = es_search({"size": DETAIL_FETCH_ROWS, "sort": [{"@timestamp": {"order": "desc"}}],
                             "query": fim_filter(time_from, time_to, {"term": {"syscheck.event": "deleted"}}),
                             "_source": ["@timestamp", "agent.name", "agent.id", "syscheck.path", "syscheck.event",
                                         "syscheck.audit.effective_user.name", "syscheck.audit.user.name",
                                         "syscheck.audit.process.name", "rule.level", "rule.description"]})
        days = es_search({"size": 0, "query": fim_filter(trend_start, time_to),
                          "aggs": {"d": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day", "time_zone": "UTC",
                                                            "format": "yyyy-MM-dd"},
                                         "aggs": {"ev": {"terms": {"field": "syscheck.event", "size": 5}}}}}})
    except RuntimeError as exc:
        log(f"Warning: file activity unavailable ({exc})")
        return {"available": False, "reason": f"File activity could not be read from the indexer: {str(exc)[:200]}"}
    agents = []
    for b in (cur.get("aggregations", {}).get("top_agents", {}) or {}).get("buckets", []) or []:
        evs = {str(e.get("key")).lower(): as_int(e.get("doc_count")) for e in (b.get("ev", {}) or {}).get("buckets", []) or []}
        agents.append({"agent": b.get("key"), "total": as_int(b.get("doc_count")), "deleted": evs.get("deleted", 0),
                       "modified": evs.get("modified", 0), "added": evs.get("added", 0)})
    daily = {}
    for b in (days.get("aggregations", {}).get("d", {}) or {}).get("buckets", []) or []:
        evs = {str(e.get("key")).lower(): as_int(e.get("doc_count")) for e in (b.get("ev", {}) or {}).get("buckets", []) or []}
        daily[b.get("key_as_string")] = evs
    total_deleted = fim_counts(cur)["deleted"]
    return {"available": True, "counts": fim_counts(cur), "previous": fim_counts(prev), "agents": agents,
            "deleted_rows": [fim_doc(h) for h in (deleted.get("hits", {}) or {}).get("hits", []) or []], "deleted_total": total_deleted,
            "top_modified": [{"path": b.get("key"), "n": as_int(b.get("doc_count"))}
                             for b in ((cur.get("aggregations", {}).get("top_modified", {}) or {}).get("paths", {}) or {}).get("buckets", []) or []],
            "daily": daily}


def query_policy_summary(time_from, time_to):
    """Outcome of every block / unblock action the policy engine took, by status."""
    rows = db_rows_optional(f"""
        SELECT verb, status, count(*) AS n FROM policy_audit_log
         WHERE {POLICY_VERB} AND NOT dry_run AND {window_sql('occurred_at', True, time_from, time_to)}
         GROUP BY 1, 2 ORDER BY 3 DESC""", "policy_audit_log")
    return [(r["verb"], r["status"], as_int(r["n"])) for r in rows]


def query_snapshot():
    """Where things stand right now, not tied to the period."""
    blocks = db_rows("""
        SELECT count(*) FILTER (WHERE list_type = 'block' AND active AND removed_at IS NULL
                                 AND (expires_at IS NULL OR expires_at > now())) AS active_blocks,
               count(*) FILTER (WHERE list_type = 'block' AND active AND removed_at IS NULL
                                 AND (expires_at IS NULL OR expires_at > now()) AND expires_at IS NULL) AS permanent_blocks,
               count(*) FILTER (WHERE list_type = 'block') AS all_blocks
          FROM firewall_ip_metadata""")
    return {
        "active_blocks": as_int(blocks[0]["active_blocks"]) if blocks else 0,
        "permanent_blocks": as_int(blocks[0]["permanent_blocks"]) if blocks else 0,
        "all_blocks": as_int(blocks[0]["all_blocks"]) if blocks else 0,
    }


def trend_days_for(report_type, span_days):
    return {"daily": 7, "weekly": 14, "monthly": 30}.get(report_type, max(7, int(span_days) + 1))


def collect_stats(time_from, time_to, report_type="custom"):
    start, end = parse_datetime(time_from), parse_datetime(time_to)
    span = end - start
    previous_from = iso_z(start - span)
    trend_days = trend_days_for(report_type, span.total_seconds() / 86400)
    trend_start = iso_z(end - timedelta(days=trend_days - 1))

    stats = {
        "metrics": query_metric_counts(time_from, time_to),
        "previous": query_metric_counts(previous_from, time_from),
        "trend": query_trend(trend_start, time_to),
        "blocks": query_blocks(time_from, time_to),
        "by_threat": query_breakdown("threat_type", time_from, time_to),
        "by_source": query_breakdown("alert_source", time_from, time_to),
        "by_severity": query_breakdown("alert_severity", time_from, time_to),
        "by_origin": query_breakdown("initiated_from", time_from, time_to),
        "targets": query_enforcement_targets(time_from, time_to),
        "still_seen": query_still_seen(time_from, time_to),
        "removed": query_removed(time_from, time_to),
        "failures": query_failures(time_from, time_to),
        "policy": query_policy_summary(time_from, time_to),
        "endpoint": query_endpoint_actions(time_from, time_to),
        "fim": query_fim(time_from, time_to, previous_from, trend_start),
        "snapshot": query_snapshot(),
        "missing": list(_missing_tables),
        "period": {"from": time_from, "to": time_to},
    }
    stats["risk"] = determine_risk(stats)
    return stats


# -----------------------------------------------------------------------------
# Risk, summary and recommendations (rule-based; nothing leaves the instance)
# -----------------------------------------------------------------------------
def determine_risk(stats):
    failures = stats["metrics"]["enforcement_failures"]
    if failures >= NRM_FAILURE_HIGH_THRESHOLD:
        return "High"
    if failures > 0:
        return "Medium"
    return "Low"


def risk_color(risk):
    return {"Critical": "#991b1b", "High": "#dc2626", "Medium": "#d97706", "Low": "#059669"}.get(risk, "#475569")


def posture_label(stats):
    return {"High": "Enforcement Degraded", "Medium": "Protected - Gaps to Fix", "Low": "Protected"}.get(stats["risk"], "Protected")


def platform_status(stats):
    failures = stats["metrics"]["enforcement_failures"]
    if failures >= NRM_FAILURE_HIGH_THRESHOLD:
        return "Degraded", "bad"
    if failures > 0:
        return "Degraded", "warn"
    return "Operational", "good"


def top_text(pairs, n=3):
    return ", ".join(f"{k} ({v:,})" for k, v in pairs[:n])


def build_narrative(report_type, stats):
    m, p = stats["metrics"], stats["previous"]
    change = m["blocks_added"] - p["blocks_added"]
    trend = "unchanged from" if change == 0 else f"{'up' if change > 0 else 'down'} {abs(change):,} from"
    text = (f"{m['blocks_added']:,} IP block(s) were added in this {report_type} period ({trend} the previous period), "
            f"{m['high_blocked']:,} of them from critical or high severity alerts, and {m['blocks_removed']:,} were lifted. ")
    if stats["by_threat"]:
        text += f"The most common threat type was {top_text(stats['by_threat'], 2)}. "
    if m["enforcement_failures"]:
        text += f"{m['enforcement_failures']:,} enforcement failure(s) need attention. "
    else:
        text += "Every block and action in the period was enforced without error. "
    return text.strip()


def platform_facts(stats):
    s = stats["snapshot"]
    facts = [f"{s['active_blocks']:,} IP(s) are blocked right now ({s['permanent_blocks']:,} with no expiry)."]
    if stats["metrics"]["policy_actions"]:
        facts.append(f"The policy engine completed {stats['metrics']['policy_actions']:,} block action(s) on its own in the period.")
    if stats["metrics"]["endpoint_actions"]:
        facts.append(f"{stats['metrics']['endpoint_actions']:,} endpoint threat(s) were contained: {stats['metrics']['hosts_isolated']:,} host(s) isolated "
                     f"and {stats['metrics']['files_stopped']:,} file action(s) (quarantine, block or execution restriction).")
    fim = stats.get("fim") or {}
    if fim.get("available") and sum(fim["counts"].values()):
        facts.append(f"File Integrity Monitoring saw {fim['counts']['deleted']:,} file(s) deleted, {fim['counts']['modified']:,} modified "
                     f"and {fim['counts']['added']:,} added on endpoints.")
    if stats["still_seen"]:
        facts.append(f"{len(stats['still_seen']):,} blocked IP(s) still appeared in alerts during the period.")
    return facts


def build_key_findings(stats):
    out = []
    high = [b for b in stats["blocks"] if lower(b.get("alert_severity")) in ("critical", "high")]
    if high:
        out.append(f"{len(high):,} of the new blocks came from high or critical severity alerts.")
    unenforced = [b for b in stats["blocks"] if not b.get("enforcements") and not (b["aws"] or b["waf"] or b["cf"])]
    if unenforced:
        out.append(f"{len(unenforced):,} new block(s) have no recorded enforcement target.")
    if stats["still_seen"]:
        top = stats["still_seen"][0]
        out.append(f"{top['ip_address']} is the blocked IP seen most often in alerts ({as_int(top['times_seen_in_alerts']):,} times in total).")
    return out[:4]


def build_positive_observations(stats):
    m = stats["metrics"]
    out = []
    if m["enforcement_failures"] == 0:
        out.append("No block or policy action failed in this period.")
    if m["blocks_added"] > 0 and m["enforcement_failures"] == 0:
        out.append(f"All {m['blocks_added']:,} new block(s) were applied.")
    if stats["snapshot"]["active_blocks"] > 0:
        out.append(f"{stats['snapshot']['active_blocks']:,} blocked IP(s) are being kept out right now.")
    return out


def build_security_recommendations(stats):
    out = []
    high = [b for b in stats["blocks"] if lower(b.get("alert_severity")) in ("critical", "high") and b.get("active")]
    if high:
        out.append("Review the high and critical severity blocks and confirm each source should stay blocked.")
    if stats["still_seen"]:
        out.append("Check why blocked IPs still appear in alerts: confirm the block reached every enforcement point they pass through.")
    if stats["snapshot"]["permanent_blocks"] and stats["snapshot"]["permanent_blocks"] > 50:
        out.append("Review permanent blocks and set an expiry on stale ones.")
    return out


def build_platform_recommendations(stats):
    out = []
    if stats["failures"]["enforcement"]:
        out.append("Fix the failed enforcement targets listed below (credentials, rule limits or connectivity) and re-apply the blocks.")
    if any(s in ("FAILURE", "PARTIAL") for _v, s, _n in stats["policy"]):
        out.append("Check the policy-engine actions that failed or only partly applied.")
    if stats["missing"]:
        out.append("These data sources are not installed here and were skipped: " + ", ".join(stats["missing"]) + ".")
    return out


# -----------------------------------------------------------------------------
# Report theme: the platform's report frame (reports/frame.py), embedded so this script runs on its own.
# Colours are tokens ([[ath:text]]) resolved to the dark or light palette when the page is built.
# -----------------------------------------------------------------------------
import html as _html
import os
import re
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

THEMES = ("dark", "light")
DEFAULT_THEME = "dark"

# Same hues as the app's THEME (components/ThreatLandscape/utils/theme.js), tuned
# for reading a long email: every text colour passes 4.5:1 on its surface.
PALETTES: Dict[str, Dict[str, str]] = {
    "dark": {
        "scheme": "dark",
        "page": "#151519", "card": "#1D1E24", "th": "#25262E", "border": "#34353F", "line": "#2A2B33",
        "text": "#FFFFFF", "text2": "#C3CDE0", "muted": "#9AA9C2", "zero": "#7C8DAB", "link": "#7FB3FF",
        "crit": "#FF6B6B", "high": "#FF9A4D", "med": "#FBBF24", "low": "#A3B1C6",
        "good": "#34D399", "bad": "#FF7B72", "warn": "#FBBF24", "info": "#7FB3FF",
        "crit_bg": "#33191C", "high_bg": "#33231A", "med_bg": "#2B2414", "low_bg": "#25262E",
        "good_bg": "#123026", "bad_bg": "#3A1D22", "warn_bg": "#2B2414", "info_bg": "#182338",
        "crit_chip": "#FF8A8A", "high_chip": "#FFB27A", "med_chip": "#FBBF24", "low_chip": "#CBD5E1",
        "good_chip": "#34D399", "info_chip": "#7FB3FF",
        "bar": "#61A2FF", "track": "#2A2B33", "period": "#16C5C0", "period_bg": "#0F2A2A",
    },
    "light": {
        "scheme": "light",
        "page": "#EEF1F5", "card": "#FFFFFF", "th": "#EEF1F5", "border": "#C9D1DC", "line": "#E3E8EF",
        "text": "#0B1220", "text2": "#334155", "muted": "#475569", "zero": "#64748B", "link": "#1D4ED8",
        "crit": "#B91C1C", "high": "#C2410C", "med": "#A16207", "low": "#475569",
        "good": "#047857", "bad": "#B91C1C", "warn": "#A16207", "info": "#1D4ED8",
        "crit_bg": "#FEE2E2", "high_bg": "#FFEDD5", "med_bg": "#FEF3C7", "low_bg": "#F1F5F9",
        "good_bg": "#DCFCE7", "bad_bg": "#FEE2E2", "warn_bg": "#FEF3C7", "info_bg": "#DBEAFE",
        "crit_chip": "#991B1B", "high_chip": "#9A3412", "med_chip": "#92400E", "low_chip": "#334155",
        "good_chip": "#065F46", "info_chip": "#1E40AF",
        "bar": "#2563EB", "track": "#E2E8F0", "period": "#0F766E", "period_bg": "#E6F6F4",
    },
}

# The brand strip is dark in both themes: the logo's wordmark is white.
BRAND_BG = "#151519"
BRAND_RULE = "#E49E24"
BRAND_TEXT = "#C3CDE0"
LOGO_CID = "athena-logo"
FONT = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"

_TOKEN = re.compile(r"\[\[ath:([a-z_0-9]+)\]\]")

# C.text -> "[[ath:text]]": what report code writes wherever a colour goes.
C = SimpleNamespace(**{name: f"[[ath:{name}]]" for name in PALETTES["dark"]})


def theme_or_default(theme: Optional[str]) -> str:
    return theme if theme in THEMES else DEFAULT_THEME


def resolve(html_body: Optional[str], theme: Optional[str] = None) -> str:
    """The stored report in one theme (unknown or empty theme -> dark)."""
    if not html_body or "[[ath:" not in html_body:
        return html_body or ""
    pal = PALETTES[theme_or_default(theme)]
    return _TOKEN.sub(lambda m: pal.get(m.group(1), m.group(0)), html_body)


# ---------------------------------------------------------------------------
# formatting: one rule for every report
# ---------------------------------------------------------------------------
def esc(value: Any) -> str:
    return _html.escape("" if value is None else str(value))


def n(value: Any) -> str:
    """1234567 -> "1,234,567"; None/"" -> "—"; non-numbers as given."""
    if value is None or value == "":
        return "—"
    try:
        f = float(value)
    except (TypeError, ValueError):
        return esc(value)
    return f"{int(f):,}" if f == int(f) else f"{f:,.1f}"


def pct(part: Any, whole: Any, digits: int = 0) -> str:
    try:
        return f"{(float(part) / float(whole)) * 100:.{digits}f}%" if float(whole) else "—"
    except (TypeError, ValueError):
        return "—"


def _dt(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def utc(value: Any, with_year: bool = True) -> str:
    """'3 Nov 2026 00:19' (UTC); '—' when missing or unreadable."""
    dt = _dt(value)
    if dt is None:
        return "—" if value in (None, "") else esc(value)
    return f"{dt.day} {dt.strftime('%b')}{' ' + str(dt.year) if with_year else ''} {dt.strftime('%H:%M')}"


def utc_date(value: Any) -> str:
    dt = _dt(value)
    return f"{dt.day} {dt.strftime('%b %Y')}" if dt else "—"


def window_text(time_from: Any, time_to: Any) -> str:
    """'2 Nov 00:18 → 3 Nov 2026 00:18' (UTC); one year shown when both share it."""
    a, b = _dt(time_from), _dt(time_to)
    if not a or not b:
        return "—"
    return f"{utc(a, with_year=a.year != b.year)} → {utc(b)}"


def span_text(time_from: Any, time_to: Any) -> str:
    """The window's length in words: '24 h', '7 days'."""
    a, b = _dt(time_from), _dt(time_to)
    if not a or not b:
        return "the same length of time"
    hours = round((b - a).total_seconds() / 3600)
    if hours <= 48:
        return f"{hours} h"
    days = round(hours / 24)
    return f"{days} days"


def change(current: Any, previous: Any, good: Optional[str] = "down") -> Optional[Dict[str, str]]:
    """How a figure moved against the previous period, as one short word.

    good = "down" (fewer is better: alerts), "up" (more is better: closed),
    None (neither: volume). Returns {text, tone} or None when there is no
    previous figure. A rise from a tiny base reads "334×", never "33325.7%";
    a rise from zero reads "new".
    """
    if previous is None or current is None:
        return None
    try:
        cur, prev = float(current), float(previous)
    except (TypeError, ValueError):
        return None
    if cur == prev:
        return {"text": "no change", "tone": "muted"}
    up = cur > prev
    tone = "muted" if good is None else ("good" if (up and good == "up") or (not up and good == "down") else "bad")
    if prev == 0:
        return {"text": "new", "tone": tone}
    ratio = cur / prev
    if ratio >= 10:
        return {"text": f"↑ {ratio:,.0f}×", "tone": tone}
    p = abs(cur - prev) / prev * 100
    shown = f"{p:.0f}%" if p >= 1 else "<1%"
    return {"text": f"{'↑' if up else '↓'} {shown}", "tone": tone}


def change_text(current: Any, previous: Any) -> str:
    """Plain-text twin of change(): '↑ 116% (was 5,974)'."""
    ch = change(current, previous, None)
    return "" if ch is None else f"{ch['text']} (was {n(previous)})"


# ---------------------------------------------------------------------------
# small pieces
# ---------------------------------------------------------------------------
_TONES = {
    "crit": ("crit_chip", "crit_bg"), "high": ("high_chip", "high_bg"), "med": ("med_chip", "med_bg"),
    "low": ("low_chip", "low_bg"), "good": ("good_chip", "good_bg"), "bad": ("crit_chip", "bad_bg"),
    "warn": ("med_chip", "warn_bg"), "info": ("info_chip", "info_bg"), "muted": ("muted", "th"),
}
SEVERITY_TONE = {"critical": "crit", "high": "high", "medium": "med", "low": "low"}


def chip(text: Any, tone: str = "muted") -> str:
    fg, bg = _TONES.get(tone, _TONES["muted"])
    return (f'<span style="display:inline-block;font-size:12px;font-weight:700;line-height:18px;'
            f'color:[[ath:{fg}]];background:[[ath:{bg}]];border:1px solid [[ath:{fg}]];'
            f'border-radius:4px;padding:0 7px;white-space:nowrap;">{esc(text)}</span>')


def sev_chip(severity: Any) -> str:
    """Critical / High / Medium / Low chip; anything else neutral."""
    label = str(severity or "").strip()
    return chip(label.capitalize() if label else "—", SEVERITY_TONE.get(label.lower(), "muted"))


def tone_color(tone: Optional[str]) -> str:
    return {"crit": C.crit, "high": C.high, "med": C.med, "low": C.low, "good": C.good, "bad": C.bad,
            "warn": C.warn, "info": C.info, "muted": C.muted, "zero": C.zero}.get(tone or "", C.text)


def link(text: Any, url: Optional[str], *, strong: bool = True, raw: bool = False, color: Optional[str] = None) -> str:
    """A link into Ageleia; plain text when there is nowhere to go."""
    body = text if raw else esc(text)
    if not url:
        return f'<span style="color:{color or C.text};">{body}</span>'
    weight = "font-weight:600;" if strong else ""
    return f'<a href="{esc(url)}" style="color:{color or C.link};text-decoration:none;{weight}">{body}</a>'


def more(text: str, url: Optional[str]) -> str:
    """An "Open ›" link after a sentence; nothing at all when there is nowhere to go."""
    return link(text, url) if url else ""


def num(value: Any, url: Optional[str] = None, *, tone: Optional[str] = None, bold: bool = False) -> str:
    """A table figure: separators, zero greyed, optional link and tone."""
    zero = value in (0, "0", 0.0)
    color = C.zero if zero else tone_color(tone) if tone else C.text
    text = n(value)
    weight = "font-weight:700;" if bold and not zero else ""
    if url and not zero:
        return f'<a href="{esc(url)}" style="color:{color if tone else C.link};text-decoration:none;font-weight:600;">{text}</a>'
    return f'<span style="color:{color};{weight}">{text}</span>'


def muted(text: Any, raw: bool = False) -> str:
    return f'<span style="color:{C.muted};font-size:12.5px;">{text if raw else esc(text)}</span>'


def paragraphs(text: Any, size: str = "14px") -> str:
    """AI or rule text -> paragraphs (blank lines kept as breaks; a list is one paragraph each)."""
    if isinstance(text, (list, tuple)):
        text = "\n\n".join(str(t) for t in text if t)
    parts = [p.strip() for p in re.split(r"\n\s*\n", str(text or "")) if p.strip()]
    return "".join(f'<p style="margin:0 0 10px;font-size:{size};line-height:1.65;color:{C.text};">{esc(p)}</p>'
                   for p in parts)


def bullets(items: Iterable[Any], ordered: bool = False) -> str:
    items = [i for i in (items or []) if str(i or "").strip()]
    if not items:
        return ""
    tag = "ol" if ordered else "ul"
    lis = "".join(f'<li style="margin:0 0 6px;">{esc(i)}</li>' for i in items)
    return f'<{tag} style="margin:0 0 4px;padding-left:20px;font-size:14px;line-height:1.6;color:{C.text};">{lis}</{tag}>'


# ---------------------------------------------------------------------------
# blocks
# ---------------------------------------------------------------------------
def _label(text: str, color: str = C.text2) -> str:
    return (f'<span style="font-size:13px;font-weight:700;letter-spacing:.6px;text-transform:uppercase;'
            f'color:{color};">{esc(text)}</span>')


def panel(title: str, body: str, *, meta: str = "", link_url: Optional[str] = None,
          link_text: str = "Open in Ageleia ›", tone: Optional[str] = None, raw_meta: bool = False) -> str:
    """The standard section: title (and meta) over the body, a link at the foot."""
    head_color = tone_color(tone) if tone else C.text2
    meta_html = (meta if raw_meta else esc(meta)) if meta else ""
    foot = ""
    if link_url:
        foot = (f'<tr><td align="right" style="padding:10px 20px 14px;font-size:13px;">'
                f'<a href="{esc(link_url)}" style="color:{C.link};text-decoration:none;font-weight:700;">{esc(link_text)}</a></td></tr>')
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{C.card}" '
            f'style="background:{C.card};border:1px solid {C.border};border-radius:8px;border-collapse:separate;">'
            f'<tr><td style="padding:16px 20px 10px;">'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
            f'<td style="vertical-align:bottom;">{_label(title, head_color)}</td>'
            f'<td align="right" style="vertical-align:bottom;font-size:12.5px;color:{C.muted};">{meta_html}</td>'
            f'</tr></table></td></tr>'
            f'<tr><td style="padding:2px 20px {"6px" if foot else "16px"};font-size:14px;color:{C.text};">{body}</td></tr>'
            f'{foot}</table>')


def table(columns: Sequence[Tuple[str, str, str]], rows: Sequence[Sequence[str]], *,
          empty: str = "Nothing in this period.", shown: Optional[int] = None, total: Optional[int] = None,
          group_rows: Optional[Dict[int, str]] = None) -> str:
    """columns: (label, align, width) — width "" for auto. rows: cell HTML.
    shown/total add "Showing 10 of 37" under a capped list. group_rows {row
    index: label} inserts a full-width group heading before that row."""
    th = "".join(
        f'<th align="{a or "left"}" style="padding:8px 10px;font-size:12px;font-weight:700;letter-spacing:.5px;'
        f'text-transform:uppercase;color:{C.text2};background:{C.th};{f"width:{w};" if w else ""}">{esc(lbl)}</th>'
        for lbl, a, w in columns)
    body = []
    for i, row in enumerate(rows):
        if group_rows and i in group_rows:
            body.append(f'<tr><td colspan="{len(columns)}" style="padding:10px 10px 6px;font-size:12.5px;'
                        f'font-weight:700;color:{C.text2};border-bottom:1px solid {C.line};">{group_rows[i]}</td></tr>')
        cells = "".join(
            f'<td align="{columns[j][1] or "left"}" style="padding:9px 10px;font-size:14px;line-height:1.45;'
            f'color:{C.text};border-bottom:1px solid {C.line};vertical-align:top;'
            f'{"font-variant-numeric:tabular-nums;" if columns[j][1] == "right" else ""}">{cell}</td>'
            for j, cell in enumerate(row))
        body.append(f"<tr>{cells}</tr>")
    if not rows:
        body.append(f'<tr><td colspan="{len(columns)}" style="padding:14px 10px;font-size:14px;color:{C.muted};">'
                    f'{esc(empty)}</td></tr>')
    note = ""
    if shown is not None and total is not None and total > shown:
        note = (f'<div style="padding:8px 2px 0;font-size:12.5px;color:{C.muted};">'
                f'Showing {n(shown)} of {n(total)}.</div>')
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">'
            f'<tr>{th}</tr>{"".join(body)}</table>{note}')


def bars(rows: Sequence[Tuple[str, Any, Optional[str]]], *, color: str = C.bar, label_width: str = "190px",
         empty: str = "Nothing in this period.", raw_label: bool = False) -> str:
    """Label, bar (relative to the largest), figure. rows: (label, value, url)."""
    if not rows:
        return f'<div style="font-size:14px;color:{C.muted};">{esc(empty)}</div>'
    top = max(float(v or 0) for _, v, _ in rows) or 1.0
    out = []
    for label, value, url in rows:
        w = max(1, round(float(value or 0) / top * 100)) if value else 0
        lbl = link(label, url, raw=raw_label)
        bar = (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{C.track}" '
               f'style="background:{C.track};border-radius:5px;"><tr>'
               + (f'<td width="{w}%" bgcolor="{color}" style="background:{color};height:10px;border-radius:5px;font-size:0;line-height:0;">&nbsp;</td>' if w else "")
               + (f'<td style="height:10px;font-size:0;line-height:0;">&nbsp;</td>' if w < 100 else "")
               + '</tr></table>')
        out.append(f'<tr><td style="padding:5px 12px 5px 0;width:{label_width};font-size:14px;">{lbl}</td>'
                   f'<td style="padding:5px 0;">{bar}</td>'
                   f'<td align="right" style="padding:5px 0 5px 12px;width:80px;font-size:14px;color:{C.text};'
                   f'font-variant-numeric:tabular-nums;">{n(value)}</td></tr>')
    return f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0">{"".join(out)}</table>'


def stack_bar(parts: Sequence[Tuple[Any, str]], width: str = "100%") -> str:
    """One bar split by value, e.g. [(48133, C.crit), (12005, C.high)]."""
    total = sum(float(v or 0) for v, _ in parts)
    if not total:
        return f'<div style="height:8px;background:{C.track};border-radius:4px;"></div>'
    cells = "".join(f'<td width="{max(1, round(float(v) / total * 100))}%" bgcolor="{c}" style="background:{c};height:8px;'
                    f'font-size:0;line-height:0;">&nbsp;</td>' for v, c in parts if v)
    return (f'<table role="presentation" width="{width}" cellpadding="0" cellspacing="0" style="border-radius:4px;'
            f'overflow:hidden;"><tr>{cells}</tr></table>')


def kv(rows: Sequence[Tuple[str, str]], *, raw: bool = True) -> str:
    """Label / figure lines (both already HTML when raw)."""
    out = "".join(
        f'<tr><td style="padding:7px 0;font-size:14px;color:{C.text};border-bottom:1px solid {C.line};">'
        f'{lbl if raw else esc(lbl)}</td><td align="right" style="padding:7px 0;font-size:14px;color:{C.text};'
        f'border-bottom:1px solid {C.line};font-variant-numeric:tabular-nums;">{val if raw else esc(val)}</td></tr>'
        for lbl, val in rows)
    return f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0">{out}</table>'


def columns(*cells: str, gap: int = 14) -> str:
    """Side-by-side panels (each cell already a panel)."""
    cells = [c for c in cells if c]
    if not cells:
        return ""
    if len(cells) == 1:
        return cells[0]
    w = f"{100 / len(cells):.2f}%"
    tds = []
    for i, c in enumerate(cells):
        pad = f"padding-left:{gap // 2}px;" if i else ""
        pad += f"padding-right:{gap // 2}px;" if i < len(cells) - 1 else ""
        tds.append(f'<td width="{w}" style="vertical-align:top;{pad}">{c}</td>')
    return f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>{"".join(tds)}</tr></table>'


def notice(text: str, tone: str = "info", raw: bool = False) -> str:
    fg, bg = {"good": (C.good, C.good_bg), "bad": (C.bad, C.bad_bg), "warn": (C.warn, C.warn_bg)}.get(tone, (C.info, C.info_bg))
    return (f'<div style="background:{bg};border:1px solid {fg};border-radius:6px;padding:10px 14px;'
            f'font-size:14px;line-height:1.55;color:{C.text};">{text if raw else esc(text)}</div>')


def kpis(tiles: Sequence[Dict[str, Any]]) -> str:
    """The top figures. Each tile: label, value, edge (C.*), and optional
    url, sub, prev (with good="down"|"up"|None) and strong (value in edge colour)."""
    tiles = [t for t in tiles if t]
    if not tiles:
        return ""
    w = f"{100 / len(tiles):.2f}%"
    tds = []
    for i, t in enumerate(tiles):
        value = t.get("value")
        shown = n(value) if not isinstance(value, str) else esc(value)
        vcolor = t["edge"] if t.get("strong") and value not in (0, "0") else C.text
        lines = []
        ch = change(value, t.get("prev"), t.get("good", "down")) if "prev" in t else None
        if ch:
            fg, bg = {"good": (C.good, C.good_bg), "bad": (C.bad, C.bad_bg)}.get(ch["tone"], (C.muted, C.th))
            lines.append(f'<span style="display:inline-block;font-size:12.5px;font-weight:700;color:{fg};background:{bg};'
                         f'border-radius:9px;padding:0 8px;line-height:18px;white-space:nowrap;">{esc(ch["text"])}</span>'
                         f'<span style="font-size:12.5px;color:{C.muted};white-space:nowrap;"> was {n(t.get("prev"))}</span>')
        if t.get("sub"):
            lines.append(f'<span style="font-size:12.5px;color:{C.muted};">{t["sub"] if t.get("raw_sub") else esc(t["sub"])}</span>')
        inner = (f'<div style="font-size:12px;font-weight:700;letter-spacing:.6px;text-transform:uppercase;color:{C.text2};">'
                 f'{esc(t["label"])}</div>'
                 f'<div style="font-size:24px;font-weight:700;line-height:1.25;padding:5px 0 4px;color:{vcolor};'
                 f'font-variant-numeric:tabular-nums;white-space:nowrap;">{shown}</div>'
                 + "".join(f'<div style="line-height:1.5;">{ln}</div>' for ln in lines))
        if t.get("url"):
            inner = f'<a href="{esc(t["url"])}" style="text-decoration:none;color:{C.text};display:block;">{inner}</a>'
        pad = f"padding-left:{5 if i else 0}px;padding-right:{5 if i < len(tiles) - 1 else 0}px;"
        tds.append(f'<td width="{w}" style="vertical-align:top;{pad}">'
                   f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{C.card}" '
                   f'style="background:{C.card};border:1px solid {C.border};border-left:4px solid {t["edge"]};'
                   f'border-radius:8px;border-collapse:separate;"><tr><td style="padding:12px 13px;">{inner}</td></tr></table></td>')
    return f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>{"".join(tds)}</tr></table>'


def attention(items: Sequence[str], *, empty: str = "Nothing stands out in this period.") -> str:
    """Needs attention: 2–4 lines worked out from the figures (HTML each)."""
    items = [i for i in items if i]
    if not items:
        body = f'<div style="font-size:14px;color:{C.good};font-weight:600;">{esc(empty)}</div>'
    else:
        rows = []
        for i, item in enumerate(items, 1):
            border = f"border-top:1px solid {C.line};" if i > 1 else ""
            rows.append(f'<tr><td style="width:34px;padding:9px 0;vertical-align:top;{border}">'
                        f'<div style="width:22px;height:22px;line-height:22px;border-radius:11px;text-align:center;'
                        f'background:{C.bad_bg};color:{C.bad};font-size:12.5px;font-weight:700;">{i}</div></td>'
                        f'<td style="padding:9px 0;font-size:14px;line-height:1.55;color:{C.text};{border}">{item}</td></tr>')
        body = f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0">{"".join(rows)}</table>'
    return panel("Needs attention", body, meta="worked out from the figures, not AI", tone="bad" if items else None)


def ai_summary(summary: Any, *, risk: Any = None, source: str = "ai", extra: str = "",
               more_below: bool = True) -> str:
    """The short narrative near the top. source "rules" labels text a rule
    wrote (AI off or failed), so it is never passed off as AI."""
    if not str(summary or "").strip() and not extra:
        return ""
    title = "Athena AI · Summary" if source == "ai" else "Summary · rule-based (AI off or unavailable)"
    meta = ""
    if risk and str(risk).strip().upper() not in ("N/A", "NA", "UNKNOWN", "NONE"):
        r = str(risk).strip()
        meta = chip(f"Risk: {r}", SEVERITY_TONE.get(r.split()[0].lower(), "info"))
    body = paragraphs(summary) + extra
    if more_below:
        body += f'<div style="font-size:12.5px;color:{C.muted};">The full analysis is at the end of the report.</div>'
    return panel(title, body, meta=meta, raw_meta=True)


def ai_full(sections: Sequence[Tuple[str, str]], *, source: str = "ai") -> str:
    """The rest of the narrative, after the data. sections: (heading, HTML)."""
    parts = [(h, b) for h, b in sections if b and b.strip()]
    if not parts:
        return ""
    body = "".join(f'<div style="font-size:14px;font-weight:700;color:{C.text};padding:4px 0 6px;">{esc(h)}</div>{b}'
                   for h, b in parts)
    title = "Athena AI · Full analysis" if source == "ai" else "Analysis · rule-based (AI off or unavailable)"
    return panel(title, body)


# ---------------------------------------------------------------------------
# the page
# ---------------------------------------------------------------------------
def header(*, title: str, subtitle: str, period: str, facts: Sequence[Tuple[str, str]],
           contents: Sequence[str] = (), open_url: Optional[str] = None, brand: str = "Athena SOC") -> str:
    facts = [(k, v) for k, v in facts if v]
    w = f"{100 / max(1, len(facts)):.2f}%"
    fact_cells = "".join(
        f'<td width="{w}" style="vertical-align:top;padding:0 14px;{"border-left:1px solid " + C.line + ";" if i else "padding-left:0;"}">'
        f'<div style="font-size:11.5px;font-weight:700;letter-spacing:.8px;text-transform:uppercase;color:{C.muted};">{esc(k)}</div>'
        f'<div style="font-size:14px;font-weight:600;line-height:1.4;padding-top:4px;color:{C.text};">{esc(v)}</div></td>'
        for i, (k, v) in enumerate(facts))
    strip = ""
    if contents or open_url:
        left = f'In this report: {esc(" · ".join(contents))}' if contents else ""
        right = (f'<a href="{esc(open_url)}" style="color:{C.link};text-decoration:none;font-weight:700;">Open in Ageleia ›</a>'
                 if open_url else "")
        strip = (f'<tr><td bgcolor="{C.th}" style="background:{C.th};border-top:1px solid {C.line};padding:10px 24px;">'
                 f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
                 f'<td style="font-size:13px;color:{C.text2};">{left}</td>'
                 f'<td align="right" style="font-size:13px;white-space:nowrap;padding-left:12px;">{right}</td>'
                 f'</tr></table></td></tr>')
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{C.card}" '
            f'style="background:{C.card};border:1px solid {C.border};border-radius:12px;border-collapse:separate;overflow:hidden;">'
            f'<tr><td bgcolor="{BRAND_BG}" style="background:{BRAND_BG};border-bottom:3px solid {BRAND_RULE};'
            f'border-radius:11px 11px 0 0;padding:14px 24px;">'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
            f'<td style="vertical-align:middle;"><img src="cid:{LOGO_CID}" alt="{esc(brand)}" height="34" '
            f'style="height:34px;width:auto;display:block;border:0;color:#FFFFFF;font-size:16px;font-weight:700;"></td>'
            f'<td align="right" style="vertical-align:middle;font-size:12px;font-weight:700;letter-spacing:1.4px;'
            f'color:{BRAND_TEXT};">SECURITY REPORT</td></tr></table></td></tr>'
            f'<tr><td style="padding:22px 24px 18px;">'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
            f'<td style="vertical-align:top;"><div style="font-size:28px;font-weight:700;line-height:1.2;color:{C.text};">{esc(title)}</div>'
            f'<div style="font-size:14.5px;line-height:1.5;padding-top:6px;color:{C.text2};">{esc(subtitle)}</div></td>'
            f'<td align="right" style="vertical-align:top;padding-left:16px;">'
            f'<span style="display:inline-block;font-size:12px;font-weight:700;letter-spacing:1px;text-transform:uppercase;'
            f'color:{C.period};background:{C.period_bg};border:1px solid {C.period};border-radius:12px;padding:3px 12px;'
            f'white-space:nowrap;">{esc(period)}</span></td></tr></table>'
            + (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:16px;'
               f'border-top:1px solid {C.line};"><tr><td style="padding-top:14px;">'
               f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>{fact_cells}</tr></table>'
               f'</td></tr></table>' if facts else "")
            + f'</td></tr>{strip}</table>')


def how_to_read(text: str, raw: bool = True) -> str:
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{C.th}" '
            f'style="background:{C.th};border:1px solid {C.border};border-radius:8px;border-collapse:separate;">'
            f'<tr><td style="padding:14px 20px;font-size:13.5px;line-height:1.6;color:{C.text2};">'
            f'<div style="font-size:12px;font-weight:700;letter-spacing:.8px;color:{C.muted};padding-bottom:4px;">HOW TO READ THIS REPORT</div>'
            f'{text if raw else esc(text)}</td></tr></table>')


def footer(*, brand: str, generated: Any, links: Sequence[Tuple[str, Optional[str]]] = (), note: str = "") -> str:
    ls = []
    for label, url in links:
        if not url:
            continue
        href = url if re.match(r"^(https?:|mailto:)", url) else (f"mailto:{url}" if "@" in url else url)
        ls.append(f'<a href="{esc(href)}" style="color:{C.link};text-decoration:none;">{esc(label)}</a>')
    extra = f'<div style="padding-top:4px;">{esc(note)}</div>' if note else ""
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
            f'<td style="padding:4px 4px 0;font-size:12.5px;line-height:1.6;color:{C.muted};">'
            f'<b style="color:{C.text2};">{esc(brand)}</b> · Generated {esc(utc(generated))} UTC · Do not reply to this email.{extra}</td>'
            f'<td align="right" style="padding:4px 4px 0;font-size:12.5px;white-space:nowrap;vertical-align:top;">'
            f'{" · ".join(ls)}</td></tr></table>')


def page(*, title: str, blocks: Sequence[str], preheader: str = "") -> str:
    """The whole email: blocks stacked 14 px apart on the page colour."""
    rows = "".join(f'<tr><td style="padding:{0 if i == 0 else 14}px 0 0;">{b}</td></tr>'
                   for i, b in enumerate(x for x in blocks if x))
    pre = (f'<div style="display:none;max-height:0;overflow:hidden;opacity:0;">{esc(preheader)}</div>'
           if preheader else "")
    return (f'<!doctype html><html><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta name="color-scheme" content="{C.scheme}"><meta name="supported-color-schemes" content="{C.scheme}">'
            f'<title>{esc(title)}</title></head>'
            f'<body style="margin:0;padding:0;background:{C.page};font-family:{FONT};color:{C.text};" bgcolor="{C.page}">{pre}'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{C.page}" style="background:{C.page};">'
            f'<tr><td align="center" style="padding:20px 12px;">'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:760px;width:100%;'
            f'font-family:{FONT};">{rows}</table></td></tr></table></body></html>')




THEME = "light" if os.getenv("REPORT_NRM_THEME", "dark").strip().lower() == "light" else "dark"
LOGO_PATH = os.path.join(SCRIPT_DIR, "assets", "athena-logo.png")


# -----------------------------------------------------------------------------
# Trend chart: dependency-free PNG line chart (e-mail clients do not run scripts or render SVG).
# Drawn in the theme's colours so it sits on the card in dark or light.
# -----------------------------------------------------------------------------
_FONT = {
    "0": "01110 10001 10011 10101 11001 10001 01110", "1": "00100 01100 00100 00100 00100 00100 01110",
    "2": "01110 10001 00001 00010 00100 01000 11111", "3": "11110 00001 00001 01110 00001 00001 11110",
    "4": "00010 00110 01010 10010 11111 00010 00010", "5": "11111 10000 11110 00001 00001 10001 01110",
    "6": "00110 01000 10000 11110 10001 10001 01110", "7": "11111 00001 00010 00100 01000 01000 01000",
    "8": "01110 10001 10001 01110 10001 10001 01110", "9": "01110 10001 10001 01111 00001 00010 01100",
    "-": "00000 00000 00000 11111 00000 00000 00000",
}


def _rgb(hex_colour):
    value = hex_colour.lstrip("#")
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def _png(width, height, rgb_bytes):
    import struct
    import zlib

    def chunk(tag, data):
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    stride = width * 3
    raw = b"".join(b"\x00" + bytes(rgb_bytes[y * stride:(y + 1) * stride]) for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def render_trend_png(trend, width=960, height=300, theme="dark"):
    """One line per key metric, one colour per metric, shared y axis, daily points."""
    pal = PALETTES[theme if theme in PALETTES else "dark"]
    bg = _rgb(pal["card"])
    ss = 2
    ts = 2 * ss
    w, h = width * ss, height * ss
    canvas = bytearray(bytes(bg) * (w * h))

    def put(x, y, colour):
        if 0 <= x < w and 0 <= y < h:
            i = (y * w + x) * 3
            canvas[i:i + 3] = bytes(colour)

    def disc(cx, cy, radius, colour):
        r2 = radius * radius
        for yy in range(int(cy - radius), int(cy + radius) + 1):
            for xx in range(int(cx - radius), int(cx + radius) + 1):
                if (xx - cx) ** 2 + (yy - cy) ** 2 <= r2:
                    put(xx, yy, colour)

    def text(x, y, value, colour, scale):
        for ch in value:
            rows = _FONT.get(ch)
            if rows:
                for ry, row in enumerate(rows.split()):
                    for rx, bit in enumerate(row):
                        if bit == "1":
                            for dy in range(scale):
                                for dx in range(scale):
                                    put(x + rx * scale + dx, y + ry * scale + dy, colour)
            x += 6 * scale

    days, series = trend["days"], trend["series"]
    n = max(1, len(days))
    left, right, top, bottom = 44 * ss, 14 * ss, 14 * ss, 30 * ss
    plot_w, plot_h = w - left - right, h - top - bottom
    peak = max([1] + [v for values in series.values() for v in values])
    ymax = max(4, -(-peak // 4) * 4)
    grey, axis = _rgb(pal["line"]), _rgb(pal["muted"])

    for k in range(5):
        y = top + plot_h - int(plot_h * k / 4)
        for x in range(left, w - right):
            put(x, y, grey)
        label = str(ymax * k // 4)
        text(left - 6 * ss - len(label) * 6 * ts + ts, y - 7 * ts // 2, label, axis, ts)
    colw = plot_w / n

    def px(i):
        return left + (i + 0.5) * colw

    def py(v):
        return top + plot_h - plot_h * v / ymax

    step = max(1, int(-(-(34 * 2 * ss) // max(1.0, colw))))
    for i, day in enumerate(days):
        if i % step == 0:
            label = day[5:]
            text(int(px(i) - len(label) * 6 * ts / 2 + ts / 2), h - bottom + 9 * ss, label, axis, ts)

    for key, _label, colour, _desc, _src in TREND_METRICS:
        rgb = _rgb(pal.get(colour, pal["muted"]))
        values = series.get(key, [0] * n)
        points = [(px(i), py(v)) for i, v in enumerate(values)]
        for (x1, y1), (x2, y2) in zip(points, points[1:]):
            length = max(1, int(((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5))
            for s in range(length * 2 + 1):
                t = s / (length * 2)
                disc(x1 + (x2 - x1) * t, y1 + (y2 - y1) * t, 1.6 * ss, rgb)
        for x, y in points:
            disc(x, y, 3.4 * ss, rgb)
            disc(x, y, 1.5 * ss, bg)

    small = bytearray(width * height * 3)
    for y in range(height):
        r0 = canvas[(2 * y) * w * 3:(2 * y + 1) * w * 3]
        r1 = canvas[(2 * y + 1) * w * 3:(2 * y + 2) * w * 3]
        base = y * width * 3
        for x in range(width):
            a = x * 6
            for c in range(3):
                small[base + x * 3 + c] = (r0[a + c] + r0[a + 3 + c] + r1[a + c] + r1[a + 3 + c]) // 4
    return _png(width, height, small)




# -----------------------------------------------------------------------------
# The email, on the frame
# -----------------------------------------------------------------------------
def fmt_num(value):
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def load_logo():
    """assets/athena-logo.png next to the script if present, else the logo embedded at the end of this file."""
    try:
        with open(LOGO_PATH, "rb") as handle:
            return handle.read()
    except OSError:
        pass
    try:
        return base64.b64decode(LOGO_B64)
    except Exception:  # noqa: BLE001
        return b""


def utcp(value):
    """A stored timestamp (text from the database) as the frame prints it: '3 Nov 2026 00:19'."""
    dt = parse_datetime(value)
    return utc(dt) if dt else "—"


def when(value):
    return f'<span style="white-space:nowrap;">{esc(utcp(value))}</span>'


def who(text):
    return f'<span style="overflow-wrap:anywhere;word-break:break-word;">{esc(text)}</span>'


def subhead(text):
    return (f'<div style="font-size:12.5px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;'
            f'color:{C.text2};padding:0 0 6px;">{esc(text)}</div>')


def sub_text(text):
    return f'<div style="font-size:12.5px;color:{C.muted};">{esc(text)}</div>'


_RISK_TONE = {"High": "high", "Medium": "med", "Low": "good"}


def enforcement_cell(block):
    parts = []
    for e in block.get("enforcements") or []:
        status = str(e.get("status") or "")
        tone = "good" if status == "enforced" else "bad" if status == "failed" else "muted"
        parts.append(chip(f"{e.get('label') or e.get('kind') or 'target'}: {status}", tone))
    if not parts:  # older blocks carry only the per-layer flags
        for flag, name in (("aws", "Network Firewall"), ("waf", "WAF"), ("cf", "Cloudflare")):
            if block.get(flag):
                parts.append(chip(name, "good"))
    return "<br>".join(parts) or muted("none recorded")


def block_state(block):
    if block.get("removed_at"):
        return f"Removed {utcp(block['removed_at'])}"
    if block.get("expires_at"):
        return f"Expires {utcp(block['expires_at'])}"
    return "Active, no expiry" if block.get("active") else "Inactive"


def build_blocks_table(blocks, total):
    cap = MAX_DETAIL_ROWS
    rows = []
    for b in blocks[:cap]:
        reason = (b.get("reason") or "")[:140]
        rows.append([
            when(b.get("added_at")),
            f"<b>{esc(b.get('ip_cidr') or b.get('ip_address'))}</b>",
            sev_chip(b.get("alert_severity")) + sub_text(b.get("alert_source") or ""),
            esc(b.get("threat_type") or "—") + (sub_text(reason) if reason else ""),
            who(b.get("added_by") or "—") + sub_text(b.get("initiated_from") or ""),
            enforcement_cell(b), esc(block_state(b))])
    return table([("Time (UTC)", "left", "92px"), ("Blocked IP", "left", ""), ("Severity / source", "left", ""),
                  ("Threat / reason", "left", ""), ("Blocked by", "left", ""), ("Enforced at", "left", ""),
                  ("State", "left", "")], rows, shown=min(len(blocks), cap), total=total)


def build_breakdown_html(stats):
    def one(title, pairs, colour):
        return panel(title, bars([(k, v, None) for k, v in pairs], color=colour, label_width="120px",
                                 empty="None in this period."))
    return (columns(one("By threat type", stats["by_threat"], C.crit), one("By alert source", stats["by_source"], C.info))
            + '<div style="height:14px"></div>'
            + columns(one("By severity", stats["by_severity"], C.high), one("By origin", stats["by_origin"], C.bar)))


def build_targets_table(targets):
    statuses = [("enforced", "good"), ("failed", "bad"), ("skipped", "muted"), ("removed", "muted"), ("expired", "muted")]
    rows = [[esc(kind)] + [num(targets[kind].get(s_, 0), tone=t if targets[kind].get(s_) else None) for s_, t in statuses]
            for kind in sorted(targets)]
    return table([("Enforcement point", "left", "")] + [(s_.title(), "right", "80px") for s_, _t in statuses], rows)


def build_still_seen_table(rows):
    cap = MAX_DETAIL_ROWS
    out = [[f"<b>{esc(r.get('ip_address'))}</b>", esc(r.get("threat_type") or "—"), sev_chip(r.get("alert_severity")),
            num(r.get("times_seen_in_alerts")), when(r.get("last_seen_in_alert")),
            chip("Active", "good") if r.get("active") else chip("Inactive", "muted")] for r in rows[:cap]]
    return table([("Blocked IP", "left", ""), ("Threat type", "left", ""), ("Severity", "left", ""),
                  ("Seen in alerts (total)", "right", "110px"), ("Last seen (UTC)", "left", "92px"),
                  ("Block", "left", "80px")], out, shown=min(len(rows), cap), total=len(rows))


def build_failures_html(failures):
    cap = MAX_DETAIL_ROWS
    body = ""
    if failures["enforcement"]:
        rows = [[when(r.get("at")), esc(r.get("ip_address") or "—"), esc(r.get("target_label") or r.get("target_kind") or "—"),
                 esc((r.get("error") or "no error text")[:200])] for r in failures["enforcement"][:cap]]
        body += table([("Time (UTC)", "left", "92px"), ("IP", "left", ""), ("Enforcement point", "left", ""), ("Error", "left", "")],
                      rows, shown=min(len(failures["enforcement"]), cap), total=len(failures["enforcement"]))
    if failures["policy"]:
        rows = [[when(r.get("at")), esc(r.get("verb")), esc(r.get("backend")),
                 chip(r.get("status"), "bad" if r.get("status") == "FAILURE" else "warn"),
                 esc((r.get("error") or "")[:160]) + sub_text(r.get("target") or "")] for r in failures["policy"][:cap]]
        body += ('<div style="height:10px"></div>' if body else "") + subhead("Policy-engine actions") + table(
            [("Time (UTC)", "left", "92px"), ("Action", "left", ""), ("Backend", "left", ""), ("Status", "left", "90px"),
             ("Detail", "left", "")], rows, shown=min(len(failures["policy"]), cap), total=len(failures["policy"]))
    return body


def build_endpoint_table(rows, total):
    cap = MAX_DETAIL_ROWS
    out = [[when(r.get("at")), f"<b>{esc(r.get('action'))}</b>", esc(r.get("integration") or "—"), esc(r.get("target") or "—"),
            esc(r.get("severity") or "—"), esc((r.get("why") or "")[:80] or "—"), who(r.get("by") or "—")] for r in rows[:cap]]
    return table([("When (UTC)", "left", "92px"), ("Action", "left", ""), ("Integration", "left", ""), ("Host / target", "left", ""),
                  ("Severity", "left", ""), ("Threat", "left", ""), ("By", "left", "")],
                 out, shown=min(len(rows), cap), total=total)


def build_fim_deleted_table(rows, total):
    cap = MAX_DETAIL_ROWS
    out = [[when(r.get("at")), esc(r.get("agent") or "—"), esc(r.get("path") or "—"), esc(r.get("user") or "—"),
            esc(r.get("process") or "—"), esc(str(r.get("level") if r.get("level") is not None else "—"))] for r in rows[:cap]]
    return table([("When (UTC)", "left", "92px"), ("Host", "left", ""), ("File", "left", ""), ("By user", "left", ""),
                  ("By process", "left", ""), ("Level", "left", "60px")], out, shown=min(len(rows), cap), total=total)


def build_fim_agents_table(agents):
    out = [[f"<b>{esc(a['agent'])}</b>", num(a["deleted"]), num(a["modified"]), num(a["added"]), num(a["total"])] for a in agents]
    return table([("Host", "left", ""), ("Deleted", "right", "80px"), ("Modified", "right", "80px"), ("Added", "right", "80px"),
                  ("Total", "right", "80px")], out)


def build_fim_panels(fim):
    if not fim.get("available"):
        return [notice(fim.get("reason", "File activity is not available."), "info")]
    panels = []
    c = fim["counts"]
    if fim["deleted_rows"]:
        panels.append(panel("Files deleted on endpoints", build_fim_deleted_table(fim["deleted_rows"], fim["deleted_total"])
                            + '<div style="padding-top:8px;">' + muted(
                                "From Wazuh File Integrity Monitoring. A deletion is a change that was detected, not one that was stopped. "
                                "The user and process are shown only where the host's audit data records them.") + "</div>",
                            meta=f"{n(c['deleted'])} in this window", tone="bad"))
    if fim["agents"]:
        extra = ""
        if fim["top_modified"]:
            extra = subhead("Most-changed files") + bullets([f"{p['path']} ({p['n']:,})" for p in fim["top_modified"]])
        panels.append(panel("File activity by host", build_fim_agents_table(fim["agents"]) + extra,
                            meta=f"{n(sum(c.values()))} file events", tone="info"))
    return panels


def build_removed_table(rows):
    cap = MAX_DETAIL_ROWS
    out = [[f"<b>{esc(r.get('ip_address'))}</b>", esc(r.get("threat_type") or "—"), when(r.get("added_at")),
            when(r.get("removed_at")), who(r.get("removed_by") or "system / expiry"), esc((r.get("removal_reason") or "")[:140])]
           for r in rows[:cap]]
    return table([("IP", "left", ""), ("Threat type", "left", ""), ("Blocked (UTC)", "left", "92px"),
                  ("Removed (UTC)", "left", "92px"), ("Removed by", "left", ""), ("Reason", "left", "")],
                 out, shown=min(len(rows), cap), total=len(rows))


def build_summary_panel(report_type, stats):
    risk = stats["risk"]
    status, status_tone = platform_status(stats)
    findings, positives = build_key_findings(stats), build_positive_observations(stats)
    recs = build_security_recommendations(stats) + build_platform_recommendations(stats)
    body = (paragraphs(build_narrative(report_type, stats))
            + f'<div style="font-size:14px;line-height:1.6;color:{C.text};padding:0 0 8px;"><b>Security posture:</b> {esc(posture_label(stats))}</div>'
            + bullets(platform_facts(stats))
            + (subhead("Key findings") + bullets(findings) if findings else "")
            + subhead("Positive observations")
            + (bullets(positives) or muted("No positive observation is available for this period."))
            + '<div style="height:6px"></div>' + subhead("Recommendations")
            + (bullets(recs, ordered=True) or muted("No action is required for this period."))
            + f'<div style="font-size:12.5px;color:{C.muted};padding-top:4px;">Written by rules from the figures above; '
              f'this report uses no AI.</div>')
    meta = chip(f"Overall risk: {risk}", _RISK_TONE.get(risk, "info")) + " " + chip(f"Enforcement: {status}", status_tone)
    return panel("Executive summary · blocked attacks and response", body, meta=meta, raw_meta=True)


def build_glance_panel(stats):
    s_, m = stats["snapshot"], stats["metrics"]
    done = {}
    for _verb, status, count in stats["policy"]:
        done[status] = done.get(status, 0) + count
    outcomes = ", ".join(f"{k} {v:,}" for k, v in sorted(done.items(), key=lambda kv: -kv[1])) or "none"
    rows = [("Blocked IPs right now", num(s_["active_blocks"])), ("…of which with no expiry", num(s_["permanent_blocks"])),
            ("Blocks ever recorded", num(s_["all_blocks"])), ("Blocks lifted in this period", num(m["blocks_removed"])),
            ("Policy-engine outcomes", esc(outcomes))]
    return panel("Activity at a glance", kv(rows) + '<div style="padding-top:8px;">' + muted(
        "NOOP means the IP was already blocked; it is not counted as a new action.") + "</div>")


def kpi_grid(tiles, per_row=3):
    """The top figures in rows of equal tiles. Every tile has the same three lines (label, value, one
    footer line) at fixed heights, so labels, values and footers line up across each row."""
    def cell(t, first, last):
        value = t.get("value")
        shown = n(value) if not isinstance(value, str) else esc(value)
        vcolor = t["edge"] if t.get("strong") and value not in (0, "0") else C.text
        ch = change(value, t.get("prev"), t.get("good", "down")) if "prev" in t else None
        if ch:
            fg, bg = {"good": (C.good, C.good_bg), "bad": (C.bad, C.bad_bg)}.get(ch["tone"], (C.muted, C.th))
            foot = (f'<span style="display:inline-block;font-size:12.5px;font-weight:700;color:{fg};background:{bg};'
                    f'border-radius:9px;padding:0 8px;line-height:20px;">{esc(ch["text"])}</span>'
                    f'<span style="font-size:12.5px;color:{C.muted};"> was {n(t.get("prev"))}</span>')
        else:
            foot = f'<span style="font-size:12.5px;color:{C.muted};">{esc(t.get("sub", ""))}</span>'
        inner = (f'<div style="height:18px;line-height:18px;overflow:hidden;white-space:nowrap;font-size:12px;font-weight:700;'
                 f'letter-spacing:.6px;text-transform:uppercase;color:{C.text2};">{esc(t["label"])}</div>'
                 f'<div style="height:40px;line-height:40px;overflow:hidden;white-space:nowrap;font-size:26px;font-weight:700;'
                 f'color:{vcolor};font-variant-numeric:tabular-nums;">{shown}</div>'
                 f'<div style="height:22px;line-height:22px;overflow:hidden;white-space:nowrap;">{foot}</div>')
        pad = ("padding-left:5px;" if not first else "") + ("padding-right:5px;" if not last else "")
        return (f'<td width="{100 / per_row:.2f}%" valign="top" style="vertical-align:top;{pad}">'
                f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{C.card}" title="{esc(t.get("tip", ""))}" '
                f'style="background:{C.card};border:1px solid {C.border};border-left:4px solid {t["edge"]};border-radius:8px;'
                f'border-collapse:separate;"><tr><td style="padding:12px 14px;">{inner}</td></tr></table></td>')

    chunks = [tiles[i:i + per_row] for i in range(0, len(tiles), per_row)]
    rows = []
    for ri, chunk in enumerate(chunks):
        cells = "".join(cell(t, i == 0, i == len(chunk) - 1) for i, t in enumerate(chunk))
        cells += "".join(f'<td width="{100 / per_row:.2f}%"></td>' for _ in range(per_row - len(chunk)))
        rows.append(f'<tr><td style="padding:0 0 {10 if ri < len(chunks) - 1 else 0}px;">'
                    f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="table-layout:fixed;">'
                    f'<tr>{cells}</tr></table></td></tr>')
    return f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0">{"".join(rows)}</table>'


FIGURE_HELP = [
    ("Threats Blocked", "crit", "New IPs Athena blocked in this period: attacks it stopped."),
    ("Critical / High Blocked", "high", "Those of the blocked IPs that came from critical or high severity alerts."),
    ("Automated Blocks", "info", "Blocks Athena applied on its own through its response rules, with no analyst clicking."),
    ("Endpoint Threats Stopped", "crit", "Attacks contained on endpoints by Athena through Defender or Sophos: hosts cut off from the network "
                                         "and files quarantined or blocked. It is the total of the next two figures."),
    ("Hosts Isolated", "high", "Endpoints Athena cut off from the network so a threat could not spread. They stay isolated until released."),
    ("Files Quarantined / Blocked", "info", "Malicious files Athena had quarantined or blocked on endpoints, or whose execution it restricted."),
    ("Files Deleted", "bad", "Files that Wazuh File Integrity Monitoring saw deleted on endpoints. This shows the change happened; it does not "
                             "say it was stopped, so check any you do not recognise."),
    ("Files Modified", "med", "Files that File Integrity Monitoring saw changed on endpoints. Many are routine, so look at the paths."),
    ("Files Added", "info", "New files File Integrity Monitoring saw appear on endpoints."),
    ("Blocks Removed", "good", "IPs that were blocked earlier and are no longer blocked. An analyst or a rule lifted the block, "
                              "or it reached its expiry. This is not a failure: those IPs can reach the network again."),
    ("Enforcement Failures", "med", "A block Athena tried to put in place at a firewall, WAF, Cloudflare or endpoint, and it did not "
                                   "go through (or only partly). The IP may not actually be blocked there, so each one needs fixing. "
                                   "Zero is the goal."),
    ("Enforcement Status", "good", "Operational means no enforcement failures in this period; Degraded means at least one."),
]


def build_figures_panel():
    rows = "".join(
        f'<tr><td style="padding:7px 12px 7px 0;width:190px;font-size:14px;font-weight:700;color:{getattr(C, tok)};'
        f'border-bottom:1px solid {C.line};vertical-align:top;">{esc(name)}</td>'
        f'<td style="padding:7px 0;font-size:14px;line-height:1.5;color:{C.text};border-bottom:1px solid {C.line};'
        f'vertical-align:top;">{esc(text)}</td></tr>' for name, tok, text in FIGURE_HELP)
    return panel("What these figures mean", f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0">{rows}</table>')


def footer_links():
    return [("Website", os.getenv("ATHENA_WEBSITE", "")), ("Docs", os.getenv("ATHENA_DOCS", "")),
            ("Support", os.getenv("ATHENA_SUPPORT", ""))]


def build_html_report(report_type, time_from, time_to, stats, chart_src="", logo_src=""):
    start, end = parse_datetime(time_from), parse_datetime(time_to)
    m, previous = stats["metrics"], stats["previous"]
    status, status_tone = platform_status(stats)
    snap = stats["snapshot"]

    tiles = []
    fim = stats.get("fim") or {}
    help_ = {name: text for name, _t, text in FIGURE_HELP}
    for key, label, tok, _desc, _src in METRICS:
        if key == "blocks_removed":  # the three file-activity tiles sit between the endpoint row and the removals row
            for fkey, flabel, ftok, fev in FIM_EVENTS:
                if fim.get("available"):
                    tiles.append({"label": flabel, "value": fim["counts"][fev], "edge": getattr(C, ftok), "prev": fim["previous"][fev],
                                  "good": "down" if fev == "deleted" else None, "tip": help_.get(flabel, "")})
                else:
                    tiles.append({"label": flabel, "value": "n/a", "edge": C.muted, "sub": "indexer not read", "tip": fim.get("reason", "")})
        tiles.append({"label": label, "value": m[key], "edge": getattr(C, tok), "prev": previous[key],
                      "good": "down" if key == "enforcement_failures" else None, "tip": _desc})
    tiles.append({"label": "Enforcement Status", "value": status, "edge": tone_color(status_tone), "strong": True,
                  "sub": f"{n(snap['active_blocks'])} IPs blocked now", "tip": FIGURE_HELP[-1][2]})

    blocks = [header(
        title="Blocked Attacks Report",
        subtitle="The threats Athena blocked for this client, and whether the blocks are being enforced",
        period=str(report_type).title(), brand=ATHENA_NAME,
        facts=[("Tenant", TENANT_NAME), ("Window (UTC)", window_text(start, end)),
               ("Compared with", f"previous {span_text(start, end)}"), ("Generated", utc(datetime.now(timezone.utc)))],
        contents=["Summary", "Trend", "What was blocked", "Enforcement"])]
    blocks.append(kpi_grid(tiles, 3))
    blocks.append(build_figures_panel())
    blocks.append(build_summary_panel(report_type, stats))

    days = stats["trend"]["days"]
    legend = "".join(
        f'<span style="display:inline-block;margin:2px 14px 2px 0;font-size:12.5px;color:{C.text2};">'
        f'<span style="display:inline-block;width:12px;height:12px;background:{getattr(C, tok)};border-radius:2px;'
        f'vertical-align:-2px;margin-right:5px;"></span>{esc(label)}</span>' for _k, label, tok, _d, _s in TREND_METRICS)
    blocks.append(panel("Trend of key metrics",
                        f'<div style="margin-bottom:8px;">{legend}</div>'
                        f'<img src="{chart_src}" width="960" alt="Daily trend of key metrics" '
                        f'style="width:100%;max-width:960px;height:auto;border:0;display:block;">'
                        f'<div style="padding-top:8px;font-size:12.5px;color:{C.muted};">Daily values, {esc(days[0][5:])} to '
                        f'{esc(days[-1][5:])} (UTC), by the time each block or action was recorded.</div>',
                        meta=f"{len(days)} days", raw_meta=False))

    if not stats["blocks"] and not stats["removed"] and not stats["endpoint"]:
        blocks.append(notice("No new threats were blocked, no endpoint threats were stopped and no blocks were removed in this reporting period. "
                             "Existing blocks remain in force.", "good"))
    if stats["blocks"]:
        blocks.append(panel("What was blocked", build_blocks_table(stats["blocks"], m["blocks_added"]),
                            meta=f"{n(m['blocks_added'])} in this window", tone="crit"))
        blocks.append(build_breakdown_html(stats))
    if stats["endpoint"]:
        blocks.append(panel("Endpoint threats stopped", build_endpoint_table(stats["endpoint"], m["endpoint_actions"])
                            + '<div style="padding-top:8px;">' + muted(
                                "Hosts isolated and files quarantined or blocked on endpoints, from the Defender and Sophos integrations. "
                                "A quarantine is recorded when Athena's request was accepted; the vendor confirms it shortly after.")
                            + "</div>", meta=f"{n(m['endpoint_actions'])} in this window", tone="crit"))
    blocks.extend(build_fim_panels(stats.get("fim") or {}))
    if stats["targets"]:
        blocks.append(panel("Where the blocks are enforced", build_targets_table(stats["targets"])
                            + '<div style="padding-top:8px;">' + muted(
                                "Enforcement status of the blocks created in this period, per firewall, WAF, Cloudflare or endpoint.")
                            + "</div>"))
    if stats["still_seen"]:
        blocks.append(panel("Blocked IPs still seen in alerts", build_still_seen_table(stats["still_seen"]),
                            meta=f"{n(len(stats['still_seen']))} in this window", tone="high"))
    if stats["failures"]["enforcement"] or stats["failures"]["policy"]:
        blocks.append(panel("Enforcement failures", build_failures_html(stats["failures"]),
                            meta=f"{n(m['enforcement_failures'])} in this window", tone="bad"))
    if stats["removed"]:
        blocks.append(panel("Blocks removed", build_removed_table(stats["removed"]),
                            meta=f"{n(len(stats['removed']))} in this window", tone="good"))
    blocks.append(build_glance_panel(stats))
    blocks.append(how_to_read(
        "File activity (deleted, modified, added) comes from Wazuh File Integrity Monitoring in the indexer and shows what was detected, not what was stopped. "
        "Blocks and what the policy engine did come from this deployment's own records, counted by the time each was "
        "recorded, and are compared with the previous period of the same length. "
        f"{NRM_FAILURE_HIGH_THRESHOLD} or more enforcement failures is shown as Degraded in red; fewer as Degraded in amber. "
        f"Tables list at most {MAX_DETAIL_ROWS} rows. Times are UTC. The summary is written by rules; this report uses no AI."))
    blocks.append(footer(brand=ATHENA_NAME, generated=datetime.now(timezone.utc), links=footer_links(),
                         note=f"Report version {REPORT_VERSION}"))
    pre = (f"{n(m['blocks_added'])} threats blocked · {n(m['high_blocked'])} critical/high · {n(m['blocks_removed'])} removed · "
           f"enforcement {status.lower()}")
    doc = resolve(page(title=f"{ATHENA_NAME} {str(report_type).title()} Blocked Attacks Report", blocks=blocks, preheader=pre), THEME)
    return doc.replace("cid:athena-logo", logo_src) if logo_src else doc


def build_plain_report(report_type, time_from, time_to, stats):
    status, _ = platform_status(stats)
    lines = [f"{ATHENA_NAME} - {report_type.upper()} BLOCKED ATTACKS & RESPONSE REPORT",
             f"Client: {TENANT_NAME}", f"Period: {time_from} to {time_to}", "", "KEY METRICS (vs previous period)"]
    for key, label, _c, _d, _s in METRICS:
        change = stats["metrics"][key] - stats["previous"][key]
        lines.append(f"- {label}: {stats['metrics'][key]:,} ({'+' if change > 0 else ''}{change:,})")
    fim = stats.get("fim") or {}
    for _k, flabel, _t, fev in FIM_EVENTS:
        lines.append(f"- {flabel}: " + (f"{fim['counts'][fev]:,} (was {fim['previous'][fev]:,})" if fim.get("available") else "n/a (indexer not read)"))
    lines.append(f"- Enforcement Status: {status}")

    lines.extend(["", "WHAT THE FIGURES MEAN"] + [f"- {name}: {text}" for name, _tok, text in FIGURE_HELP])
    lines.extend(["", "EXECUTIVE SUMMARY", f"Security posture: {posture_label(stats)} | Overall risk: {stats['risk']}",
                  build_narrative(report_type, stats)])
    lines.extend(f"- {fact}" for fact in platform_facts(stats))
    for title, items in (("Key findings:", build_key_findings(stats)), ("Positive observations:", build_positive_observations(stats)),
                         ("Strengthen security posture:", build_security_recommendations(stats)),
                         ("Optimize the platform:", build_platform_recommendations(stats))):
        if items:
            lines.append(title)
            lines.extend(f"- {i}" for i in items)

    trend = stats["trend"]
    lines.extend(["", f"TREND (daily, {trend['days'][0]} to {trend['days'][-1]})", "Date: " + " ".join(d[5:] for d in trend["days"])])
    for key, label, _c, _d, _s in TREND_METRICS:
        lines.append(f"{label}: " + " ".join(str(v) for v in trend["series"][key]))

    if stats["blocks"]:
        lines.extend(["", f"WHAT WAS BLOCKED ({stats['metrics']['blocks_added']:,} new block(s))"])
        for b in stats["blocks"][:MAX_DETAIL_ROWS]:
            where = ", ".join(f"{e.get('label') or e.get('kind')}:{e.get('status')}" for e in (b.get("enforcements") or [])) or "none recorded"
            lines.append(f"- {format_timestamp(b.get('added_at'))} | {b.get('ip_cidr') or b.get('ip_address')} | {b.get('alert_severity') or 'N/A'} "
                         f"{b.get('alert_source') or ''} | {b.get('threat_type') or 'N/A'} | by {b.get('added_by') or 'N/A'} | enforced: {where}")
        for title, pairs in (("threat type", stats["by_threat"]), ("alert source", stats["by_source"]),
                             ("severity", stats["by_severity"]), ("origin", stats["by_origin"])):
            lines.append(f"By {title}: " + (top_text(pairs, 8) or "none"))
    if stats["endpoint"]:
        lines.extend(["", f"ENDPOINT THREATS STOPPED ({stats['metrics']['endpoint_actions']:,})"])
        for r in stats["endpoint"][:MAX_DETAIL_ROWS]:
            lines.append(f"- {format_timestamp(r.get('at'))} | {r.get('action')} | {r.get('integration') or 'N/A'} | {r.get('target') or 'N/A'} "
                         f"| {r.get('severity') or 'N/A'} | by {r.get('by') or 'N/A'}")
    fim = stats.get("fim") or {}
    if not fim.get("available"):
        lines.extend(["", "FILE ACTIVITY ON ENDPOINTS", fim.get("reason", "Not available.")])
    else:
        c = fim["counts"]
        lines.extend(["", f"FILE ACTIVITY ON ENDPOINTS (deleted {c['deleted']:,}, modified {c['modified']:,}, added {c['added']:,})"])
        for r in fim["deleted_rows"][:MAX_DETAIL_ROWS]:
            lines.append(f"- {format_timestamp(r.get('at'))} | deleted | {r.get('agent') or 'N/A'} | {r.get('path') or 'N/A'} "
                         f"| user {r.get('user') or 'N/A'} | process {r.get('process') or 'N/A'}")
        for a in fim["agents"]:
            lines.append(f"Host {a['agent']}: deleted {a['deleted']:,}, modified {a['modified']:,}, added {a['added']:,}")
    if stats["targets"]:
        lines.extend(["", "WHERE THE BLOCKS ARE ENFORCED"])
        for kind in sorted(stats["targets"]):
            lines.append(f"- {kind}: " + ", ".join(f"{s} {n}" for s, n in stats["targets"][kind].items()))
    if stats["still_seen"]:
        lines.extend(["", "BLOCKED IPS STILL SEEN IN ALERTS"])
        for r in stats["still_seen"][:MAX_DETAIL_ROWS]:
            lines.append(f"- {r.get('ip_address')} | {r.get('threat_type') or 'N/A'} | seen {fmt_num(r.get('times_seen_in_alerts'))}x | last {format_timestamp(r.get('last_seen_in_alert'))}")
    if stats["failures"]["enforcement"] or stats["failures"]["policy"]:
        lines.extend(["", "ENFORCEMENT FAILURES"])
        for r in stats["failures"]["enforcement"][:MAX_DETAIL_ROWS]:
            lines.append(f"- {format_timestamp(r.get('at'))} | {r.get('ip_address')} | {r.get('target_label') or r.get('target_kind')} | {(r.get('error') or '')[:160]}")
        for r in stats["failures"]["policy"][:MAX_DETAIL_ROWS]:
            lines.append(f"- {format_timestamp(r.get('at'))} | {r.get('verb')} via {r.get('backend')} | {r.get('status')} | {(r.get('error') or '')[:160]}")
    if stats["removed"]:
        lines.extend(["", "BLOCKS REMOVED"])
        for r in stats["removed"][:MAX_DETAIL_ROWS]:
            lines.append(f"- {r.get('ip_address')} | removed {format_timestamp(r.get('removed_at'))} by {r.get('removed_by') or 'system / expiry'} | {(r.get('removal_reason') or '')[:120]}")
    s = stats["snapshot"]
    lines.extend(["", "ACTIVITY AT A GLANCE",
                  f"- Blocked IPs right now: {fmt_num(s['active_blocks'])} ({fmt_num(s['permanent_blocks'])} with no expiry)",
                  "", f"Report version: {REPORT_VERSION}"])
    return "\n".join(lines)


# -----------------------------------------------------------------------------
# Output, delivery, entry point
# -----------------------------------------------------------------------------
def save_report_files(report_type, time_from, html_body, plain_body, chart_png=b""):
    os.makedirs(REPORT_OUTPUT_DIR, exist_ok=True)
    date_label = parse_datetime(time_from).strftime("%Y%m%d")
    base = os.path.join(REPORT_OUTPUT_DIR, f"nrm_status_{report_type}_{date_label}")
    with open(f"{base}.html", "w", encoding="utf-8") as handle:
        handle.write(html_body)
    with open(f"{base}.txt", "w", encoding="utf-8") as handle:
        handle.write(plain_body)
    if chart_png:
        with open(f"{base}_trend.png", "wb") as handle:
            handle.write(chart_png)
    log(f"Saved NRM status report files: {base}.html, {base}.txt")


def send_email(recipients, subject, plain_body, html_body, chart_png=b"", logo_png=b""):
    try:
        if not recipients:
            raise RuntimeError("SMTP_RECIPIENT is not configured")
        if not SMTP_USERNAME or not SMTP_PASSWORD:
            raise RuntimeError("SMTP_USERNAME or SMTP_PASSWORD is not configured")
        message = EmailMessage()
        message["Subject"] = subject
        message["To"] = ", ".join(recipients)
        message["From"] = formataddr((f"{ATHENA_NAME} Reports", SMTP_FROM))
        message.set_content(plain_body)
        message.add_alternative(html_body, subtype="html")
        if chart_png:
            message.get_payload()[1].add_related(chart_png, "image", "png", cid="<trend>")
        if logo_png:
            message.get_payload()[1].add_related(logo_png, "image", "png", cid="<athena-logo>")
        server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30) if SMTP_USE_SSL else smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30)
        server.ehlo()
        if SMTP_USE_TLS and not SMTP_USE_SSL:
            server.starttls()
            server.ehlo()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(message)
        server.quit()
        log(f"NRM status report sent successfully to {recipients}")
        return True
    except Exception as exc:
        log(f"Error sending NRM status report email: {exc}")
        return False


def generate_report(report_type, time_from, time_to, recipients):
    log(f"Generating {report_type} NRM status report from {time_from} to {time_to}")
    stats = collect_stats(time_from, time_to, report_type)

    chart_png = render_trend_png(stats["trend"], theme=THEME)
    logo_png = load_logo()
    data_uri = "data:image/png;base64," + base64.b64encode(chart_png).decode("ascii")
    logo_uri = ("data:image/png;base64," + base64.b64encode(logo_png).decode("ascii")) if logo_png else ""
    html_file = build_html_report(report_type, time_from, time_to, stats, data_uri, logo_uri)
    html_mail = build_html_report(report_type, time_from, time_to, stats, "cid:trend", "")
    plain_body = build_plain_report(report_type, time_from, time_to, stats)
    date_label = parse_datetime(time_from).strftime("%b %d, %Y")
    subject = f"[{TENANT_NAME}] Athena SOC {report_type.title()} Blocked Attacks Report - {date_label}"

    delivered, saved = False, False
    if REPORT_NRM_SEND_EMAIL:
        delivered = send_email(recipients, subject, plain_body, html_mail, chart_png, logo_png)
        if not delivered:
            log("Email delivery failed; saving a local copy of the generated NRM status report")
            save_report_files(report_type, time_from, html_file, plain_body, chart_png)
            saved = True
    else:
        log("REPORT_NRM_SEND_EMAIL=false; email delivery skipped")
    if REPORT_NRM_SAVE_OUTPUT and not saved:
        save_report_files(report_type, time_from, html_file, plain_body, chart_png)
    return delivered if REPORT_NRM_SEND_EMAIL else True


def resolve_period(args):
    if len(args) < 2:
        raise ValueError("Usage: reports_nrm_status.py <daily|weekly|monthly|custom> [start_time] [end_time]")
    report_type = args[1].lower()
    now = datetime.now(timezone.utc)
    spans = {"daily": 1, "weekly": 7, "monthly": 30}
    if report_type in spans:
        return report_type, iso_z(now - timedelta(days=spans[report_type])), iso_z(now)
    if report_type == "custom":
        if len(args) < 4:
            raise ValueError("Custom report requires: reports_nrm_status.py custom <start_time> <end_time>")
        start, end = parse_datetime(args[2]), parse_datetime(args[3])
        if not start or not end:
            raise ValueError("Custom start_time and end_time must be valid ISO-8601 timestamps")
        if start >= end:
            raise ValueError("Custom start_time must be earlier than end_time")
        return report_type, args[2], args[3]
    raise ValueError(f"Unknown report type: {report_type}")


def validate_runtime_configuration(recipients):
    if not REPORT_NRM_SEND_EMAIL:
        return
    missing = [name for name, ok in (("SMTP_RECIPIENT", recipients), ("SMTP_USERNAME", SMTP_USERNAME), ("SMTP_PASSWORD", SMTP_PASSWORD)) if not ok]
    if missing:
        raise ReportConfigurationError("Missing required email configuration: " + ", ".join(missing))


def main(args):
    if not REPORT_NRM_ENABLED:
        log("REPORT_NRM_ENABLED=false; skipping NRM status report")
        return 0
    try:
        report_type, time_from, time_to = resolve_period(args)
        validate_runtime_configuration(SMTP_RECIPIENT)
        log(f"NRM status report version: {REPORT_VERSION}")
        log(f"Recipients: {SMTP_RECIPIENT}")
        success = generate_report(report_type, time_from, time_to, SMTP_RECIPIENT)
    except (ReportConfigurationError, ReportDataError, ValueError) as exc:
        log(f"NRM status report aborted: {exc}")
        return 1
    if not success:
        log("NRM status report generation or delivery did not complete successfully")
        return 1
    return 0


# The logo, embedded so this one file is all that has to be copied to the server.
LOGO_B64 = (
    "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"
    "snl7YkvEAYWFnHfdjznx/Iu44ohBUfva54unGhNITJOvuI6hSc/e62Mmwgvz/0VselBEdmuN1DQzOw4DTiOz9ff3B/KVUv334PUL"
    "W2HMLh6Py3x0t0aTYVKKie4/WlRdMrW4HpdfaLeFKKo/R07qNuldOwrZfqEhIsV01bK15OTlc961N3DShZfw8l8f5p0XphEKxsfF"
    "LFplc9/UAN8/2c/IZtR16NPDYPRQk9mLvVs5BLj+fH9i90ASbBve+SzE9C+thJaITl27cMlPf8nx507CME22bSylsjK67lJhd69W"
    "iQ4gzn1RSlFdURG1362SaSPJ4mX2Ik4GhoV/3krmWvemS1qZHUqpt3e36GnjTMRbqeO2hNdKilpMaPZ6vK6+rotKO9f+HOkVrjIM"
    "6NMzepzS0u3U1VQDUNC+A1ffeiePvf0hR5x4susYVTWKJ18N8I+3g2mV2G7kytP9nqtQAowZZtK/MH3hsmmb4v6/B3jnC3eXRlZ2"
    "FpNuuIkn3vucEy+4GMN0YjpWLIiPJezXy2NaaISrqaayAsuKFmRJ+3IkiZfZi4isQvmIiGQoRDc90oydGIWTEqjZv/HaNM6rBUOj"
    "2WN4LR9ZhktzE9c25BE+eV+HZH1rmujXy4jKXlC2YuXC+Qw/vClrqueBfbn1sadZ+M1XTPnd3axesihunC8XWCxfb3PdeX6Kuntf"
    "7A0Drjs3i4dfDKT0duRmC1ecnr5748v5Fi/NCOJiXAFg3GlncPktv6Zrz15x+5Z/F9/3pZ9HMePvMGDXz25pockahSWLl9kbUEqN"
    "ACaEX9YCT+7B6UB61om7lVL/1dYJz0wnOsh2d3Mw8EaGx/SaUtYzw9fVaDKORzHhvT9HZK0Jf9eDPY3utjAunz8vSkw0cvDYI/jT"
    "q2/x+tSnePHhB+JcH9srFH/+R5ArTvdxyGDv2RqD+hgMKzZZuDKJu0Pg+vPSc2/YNrz5SYgZX7mriA6dO3DjfQ8xdsKJCcdYNveb"
    "6GkI9OvlbRL+LsN2/Vy5I70mX6ax11fAvIWmX8xnRfZsU7I0YycOBc4G/tO6s9pnqBGR1Xvq4kqpdFrPe6Xa43HxTxgaTRKUUocB"
    "lwMX7q5renu8Ve71Bgpy49MKI7M5/B2LMXK7phzezWS/7NtZCY83TR/nXXsD97/8Jr2Li+P2NwQVT78e5N0vrLTKZl93jp9sf+LF"
    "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"
)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as exc:
        log(f"Unhandled exception: {exc}")
        sys.exit(1)
