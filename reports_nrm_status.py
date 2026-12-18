#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Athena SOC - Blocked Attacks & Response Report (NRM status)
-----------------------------------------------------------
Same design as reports_gworkspace.py: key-metric cards on top, executive summary,
a daily trend chart, then the detail of what is being blocked and muted.

Unlike the SIEM reports, this one reads the platform's own Postgres database
(the Athena Network Response Management app DB), where every block and mute is
recorded:
  - firewall_ip_metadata   one row per blocked IP (who, why, source, severity, threat type)
  - block_enforcements     where each block is enforced (Network Firewall, WAF, Cloudflare, ...)
  - mute_rules             mutes (signature / IP / group) with classification and hit counts
  - mute_audit_log         mute create / delete history
  - policy_audit_log       every action the policy engine ran (block_*, unblock_*, mute_*)
Tables a client does not have (module not installed) are skipped, not fatal.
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
import subprocess
import sys
import time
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
MAX_DETAIL_ROWS = max(1, int(os.getenv("NRM_MAX_DETAIL_ROWS", "10")))
DETAIL_FETCH_ROWS = max(MAX_DETAIL_ROWS, int(os.getenv("NRM_DETAIL_FETCH_ROWS", "200")))
NRM_FAILURE_HIGH_THRESHOLD = max(1, int(os.getenv("NRM_FAILURE_HIGH_THRESHOLD", "5")))
# Drill-through: when set, every key metric becomes a link. Placeholders: {metric} {from} {to}.
REPORT_DRILL_URL_TEMPLATE = os.getenv("REPORT_DRILL_URL_TEMPLATE", "").strip()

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
POLICY_VERB = "verb ~ '^(un)?(block|mute)_'"

METRICS = [
    ("blocks_added", "Blocks Added", "#dc2626", "New IP blocks created",
     [("firewall_ip_metadata", "firewall_ip_metadata", "added_at", False, "list_type = 'block'")]),
    ("blocks_removed", "Blocks Removed", "#0d9488", "Blocks lifted or expired",
     [("firewall_ip_metadata", "firewall_ip_metadata", "removed_at", False, "list_type = 'block'")]),
    ("mutes_created", "Mutes Created", "#7c3aed", "New alert mutes",
     [("mute_rules", "mute_rules", "created_at", False, "TRUE")]),
    ("policy_actions", "Policy-Engine Actions", "#2563eb", "Block and mute actions the policy engine completed",
     [("policy_audit_log", "policy_audit_log", "occurred_at", True,
       "verb ~ '^(block|mute)_' AND status = 'SUCCESS' AND NOT dry_run")]),
    ("enforcement_failures", "Enforcement Failures", "#f59e0b", "Blocks or actions that failed or only partly applied",
     [("block_enforcements", "block_enforcements", "updated_at", True, "status = 'failed'"),
      ("policy_audit_log", "policy_audit_log", "occurred_at", True,
       f"{POLICY_VERB} AND status IN ('FAILURE', 'PARTIAL') AND NOT dry_run")]),
]
METRIC_KEYS = [m[0] for m in METRICS]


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
# Detail queries: what is being blocked and muted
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


def query_mutes(time_from, time_to):
    return db_rows_optional(f"""
        SELECT created_at, classification, source_type, created_by, reason, conditions::text AS conditions,
               COALESCE(hit_count, 0) AS hit_count, last_hit_at, active
          FROM mute_rules WHERE {window_sql('created_at', False, time_from, time_to)}
         ORDER BY created_at DESC LIMIT {DETAIL_FETCH_ROWS}""", "mute_rules")


def query_mutes_deleted(time_from, time_to):
    rows = db_rows_optional(
        f"SELECT count(*) AS n FROM mute_audit_log WHERE action = 'mute_rule_deleted' "
        f"AND {window_sql('created_at', False, time_from, time_to)}", "mute_audit_log")
    return as_int(rows[0]["n"]) if rows else 0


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


def query_policy_summary(time_from, time_to):
    """Outcome of every block/mute action the policy engine took, by verb and status."""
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
    mutes = db_rows_optional("SELECT count(*) FILTER (WHERE active) AS active_mutes, count(*) AS all_mutes FROM mute_rules",
                             "mute_rules")
    return {
        "active_blocks": as_int(blocks[0]["active_blocks"]) if blocks else 0,
        "permanent_blocks": as_int(blocks[0]["permanent_blocks"]) if blocks else 0,
        "all_blocks": as_int(blocks[0]["all_blocks"]) if blocks else 0,
        "active_mutes": as_int(mutes[0]["active_mutes"]) if mutes else 0,
        "all_mutes": as_int(mutes[0]["all_mutes"]) if mutes else 0,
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
        "mutes": query_mutes(time_from, time_to),
        "mutes_deleted": query_mutes_deleted(time_from, time_to),
        "failures": query_failures(time_from, time_to),
        "policy": query_policy_summary(time_from, time_to),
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
        return "Degraded", "#dc2626"
    if failures > 0:
        return "Degraded", "#d97706"
    return "Operational", "#059669"


def top_text(pairs, n=3):
    return ", ".join(f"{k} ({v:,})" for k, v in pairs[:n])


def build_narrative(report_type, stats):
    m, p = stats["metrics"], stats["previous"]
    change = m["blocks_added"] - p["blocks_added"]
    trend = "unchanged from" if change == 0 else f"{'up' if change > 0 else 'down'} {abs(change):,} from"
    text = (f"{m['blocks_added']:,} IP block(s) were added in this {report_type} period ({trend} the previous period), "
            f"{m['blocks_removed']:,} were lifted and {m['mutes_created']:,} alert mute(s) were created. ")
    if stats["by_threat"]:
        text += f"The most common threat type was {top_text(stats['by_threat'], 2)}. "
    if m["enforcement_failures"]:
        text += f"{m['enforcement_failures']:,} enforcement failure(s) need attention. "
    else:
        text += "Every block and action in the period was enforced without error. "
    return text.strip()


def platform_facts(stats):
    s = stats["snapshot"]
    facts = [f"{s['active_blocks']:,} IP(s) are blocked right now ({s['permanent_blocks']:,} with no expiry); "
             f"{s['active_mutes']:,} mute rule(s) are active."]
    if stats["metrics"]["policy_actions"]:
        facts.append(f"The policy engine completed {stats['metrics']['policy_actions']:,} block/mute action(s) in the period.")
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
# Trend chart: dependency-free PNG line chart (e-mail clients do not run scripts or render SVG)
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


def render_trend_png(trend, width=960, height=300):
    """One line per key metric, one colour per metric, shared y axis, daily points."""
    ss = 2
    ts = 2 * ss
    w, h = width * ss, height * ss
    canvas = bytearray(b"\xff" * (w * h * 3))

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
    grey, axis = _rgb("#cbd5e1"), _rgb("#64748b")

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

    for key, _label, colour, _desc, _src in METRICS:
        rgb = _rgb(colour)
        values = series.get(key, [0] * n)
        points = [(px(i), py(v)) for i, v in enumerate(values)]
        for (x1, y1), (x2, y2) in zip(points, points[1:]):
            length = max(1, int(((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5))
            for s in range(length * 2 + 1):
                t = s / (length * 2)
                disc(x1 + (x2 - x1) * t, y1 + (y2 - y1) * t, 1.6 * ss, rgb)
        for x, y in points:
            disc(x, y, 3.4 * ss, rgb)
            disc(x, y, 1.5 * ss, (255, 255, 255))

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
# HTML helpers
# -----------------------------------------------------------------------------
def fmt_num(value):
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def esc(value):
    return html.escape(str(value if value is not None else ""))


def sev_colour(severity):
    return {"critical": "#991b1b", "high": "#dc2626", "medium": "#d97706", "low": "#64748b"}.get(lower(severity), "#475569")


def drill_url(key, stats):
    if not REPORT_DRILL_URL_TEMPLATE:
        return ""
    from urllib.parse import quote
    period = stats.get("period", {})
    return (REPORT_DRILL_URL_TEMPLATE.replace("{metric}", quote(key))
            .replace("{from}", quote(str(period.get("from", ""))))
            .replace("{to}", quote(str(period.get("to", "")))))


def delta_html(key, current, previous):
    change = current - previous
    if change == 0:
        return "<span style='color:#64748b;'>&#9644; no change</span>"
    worse_when_up = key == "enforcement_failures"
    up = change > 0
    colour = ("#dc2626" if up else "#059669") if worse_when_up else "#64748b"
    return f"<span style='color:{colour};'>{'&#9650;' if up else '&#9660;'} {abs(change):,}</span>"


def metric_tile(label, value, colour, sub_html, href=""):
    inner = f"""
      <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #e2e8f0;border-top:4px solid {colour};border-radius:8px;">
        <tr><td style="padding:12px 10px;text-align:center;">
          <div style="font-size:26px;font-weight:700;color:#0f172a;">{esc(value)}</div>
          <div style="font-size:11px;text-transform:uppercase;color:#64748b;letter-spacing:.4px;margin-top:3px;">{esc(label)}</div>
          <div style="font-size:11px;margin-top:6px;">{sub_html}</div>
        </td></tr>
      </table>"""
    if href:
        inner = f'<a href="{html.escape(href, quote=True)}" style="text-decoration:none;color:inherit;display:block;">{inner}</a>'
    return f'<td style="padding:5px;vertical-align:top;">{inner}</td>'


def build_key_metrics_html(stats):
    metrics, previous = stats["metrics"], stats["previous"]
    tiles = []
    for key, label, colour, _desc, _src in METRICS:
        sub = delta_html(key, metrics[key], previous[key]) + " <span style='color:#94a3b8;'>vs previous period</span>"
        if key == "blocks_added" and metrics[key] > 0:
            hi = sum(1 for b in stats["blocks"] if lower(b.get("alert_severity")) in ("critical", "high"))
            sub = f"<span style='color:#64748b;'>{hi} critical/high severity</span><br>" + sub
        tiles.append(metric_tile(label, fmt_num(metrics[key]), colour, sub, drill_url(key, stats)))
    status, status_colour = platform_status(stats)
    snap = stats["snapshot"]
    tiles.append(metric_tile("Enforcement Status", status, status_colour,
                             f"<span style='color:#64748b;'>{fmt_num(snap['active_blocks'])} IPs blocked now</span>",
                             drill_url("enforcement_status", stats)))
    width = 100 // len(tiles)
    cells = "".join(t.replace("<td style=", f'<td width="{width}%" style=', 1) for t in tiles)
    return f'<table width="100%" cellpadding="0" cellspacing="0"><tr>{cells}</tr></table>'


def section(title, body, accent="#0d47a1"):
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #e2e8f0;border-radius:8px;margin:14px 0;">
      <tr><td style="padding:14px 18px;border-left:4px solid {accent};">
        <h3 style="margin:0 0 12px 0;color:#0f172a;font-size:16px;">{esc(title)}</h3>
        {body}
      </td></tr>
    </table>"""


def table(headers, rows):
    head = "".join(
        f"<th style='text-align:left;padding:8px;background:#f1f5f9;border-bottom:1px solid #cbd5e1;font-size:12px;'>{esc(h)}</th>"
        for h in headers)
    body = "".join(
        "<tr>" + "".join(
            f"<td style='padding:8px;border-bottom:1px solid #e2e8f0;font-size:12px;vertical-align:top;'>{cell}</td>"
            for cell in row) + "</tr>"
        for row in rows)
    return f"<table width='100%' cellpadding='0' cellspacing='0' style='border-collapse:collapse;'><tr>{head}</tr>{body}</table>"


def note(text):
    return f"<p style='margin:8px 0 0 0;color:#64748b;font-size:12px;'>{esc(text)}</p>"


def more_note(total, shown):
    extra = total - shown
    return note(f"+ {extra:,} more not shown.") if extra > 0 else ""


def build_trend_html(stats, chart_src):
    days = stats["trend"]["days"]
    legend = "".join(
        f"<span style='display:inline-block;margin:2px 14px 2px 0;font-size:12px;color:#334155;'>"
        f"<span style='display:inline-block;width:12px;height:12px;background:{colour};border-radius:2px;vertical-align:-2px;margin-right:5px;'></span>{esc(label)}</span>"
        for _key, label, colour, _desc, _src in METRICS)
    body = (f"<div style='margin-bottom:8px;'>{legend}</div>"
            f"<img src=\"{chart_src}\" width=\"960\" alt=\"Daily trend of key metrics\" style=\"width:100%;max-width:960px;height:auto;border:0;display:block;\">"
            f"<p style='margin:8px 0 0 0;color:#64748b;font-size:12px;'>Daily values, {esc(days[0][5:])} to {esc(days[-1][5:])} (UTC), by the time each block, mute or action was recorded.</p>")
    return section("Trend of Key Metrics", body, "#0d47a1")


def build_exec_summary_html(report_type, stats):
    risk = stats["risk"]
    status, status_colour = platform_status(stats)
    findings = build_key_findings(stats)
    positives = build_positive_observations(stats)
    security = build_security_recommendations(stats)
    platform = build_platform_recommendations(stats)

    def bullets(items, ordered=False):
        tag = "ol" if ordered else "ul"
        return f"<{tag} style='margin:0;padding-left:20px;'>" + "".join(f"<li style='margin:5px 0;'>{esc(i)}</li>" for i in items) + f"</{tag}>"

    def box(title, body, bg, edge, head):
        return (f"<div style='background:{bg};border-left:4px solid {edge};padding:11px 13px;border-radius:6px;margin-top:12px;'>"
                f"<div style='font-weight:700;color:{head};margin-bottom:5px;'>{esc(title)}</div>{body}</div>")

    findings_html = ("<div style='margin-top:12px;font-weight:700;'>Key Findings</div>" + bullets(findings)) if findings else ""
    facts = "".join(f"<li style='margin:3px 0;color:#475569;'>{esc(f)}</li>" for f in platform_facts(stats))
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #cbd5e1;border-radius:8px;margin:12px 0;">
      <tr><td style="padding:15px 18px;color:#1e293b;font-size:14px;line-height:1.5;border-left:4px solid {risk_color(risk)};">
        <div style="font-weight:700;font-size:16px;margin-bottom:9px;">Executive Summary &mdash; Blocked Attacks &amp; Response</div>
        <div style="margin-bottom:10px;">
          <span style="display:inline-block;background:{risk_color(risk)};color:#fff;padding:5px 10px;border-radius:14px;font-size:12px;font-weight:700;margin-right:6px;">
            Security Posture: {esc(posture_label(stats))}</span>
          <span style="display:inline-block;background:{status_colour};color:#fff;padding:5px 10px;border-radius:14px;font-size:12px;font-weight:700;">
            Enforcement: {esc(status)}</span>
        </div>
        <div>{esc(build_narrative(report_type, stats))}</div>
        <ul style="margin:8px 0 0 0;padding-left:20px;font-size:13px;">{facts}</ul>
        {findings_html}
        {box('Positive Observations', bullets(positives) if positives else 'No positive observation is available for this period.', '#ecfdf5', '#059669', '#065f46')}
        {box('Strengthen Security Posture', bullets(security, True) if security else 'No security remediation is required for this period.', '#fff7ed', '#d97706', '#92400e')}
        {box('Optimize the Platform', bullets(platform, True) if platform else 'No platform change is recommended; enforcement is healthy.', '#eff6ff', '#2563eb', '#1e3a8a')}
      </td></tr>
    </table>"""


def enforcement_cell(block):
    parts = []
    for e in block.get("enforcements") or []:
        ok = lower(e.get("status")) in ("enforced",)
        colour = "#059669" if ok else ("#dc2626" if lower(e.get("status")) == "failed" else "#64748b")
        name = e.get("label") or e.get("kind") or "target"
        parts.append(f"<span style='color:{colour};'>{esc(name)} ({esc(e.get('status'))})</span>")
    if not parts:  # older blocks have only the per-layer flags
        for flag, name in (("aws", "AWS Network Firewall"), ("waf", "AWS WAF"), ("cf", "Cloudflare")):
            if block.get(flag):
                parts.append(f"<span style='color:#059669;'>{name}</span>")
    return "<br>".join(parts) or "<span style='color:#94a3b8;'>none recorded</span>"


def block_state(block):
    if block.get("removed_at"):
        return f"Removed {esc(format_timestamp(block['removed_at']))}"
    if block.get("expires_at"):
        return f"Expires {esc(format_timestamp(block['expires_at']))}"
    return "Active, no expiry" if block.get("active") else "Inactive"


def build_blocks_table(blocks, total):
    rows = []
    for b in blocks[:MAX_DETAIL_ROWS]:
        sev = b.get("alert_severity") or "N/A"
        rows.append([
            esc(format_timestamp(b.get("added_at"))),
            f"<b>{esc(b.get('ip_cidr') or b.get('ip_address'))}</b>",
            f"<span style='color:{sev_colour(sev)};font-weight:700;'>{esc(sev.title())}</span>"
            f"<div style='color:#64748b;'>{esc(b.get('alert_source') or '')}</div>",
            esc(b.get("threat_type") or "N/A") + (f"<div style='color:#64748b;'>{esc((b.get('reason') or '')[:120])}</div>" if b.get("reason") else ""),
            esc(b.get("added_by") or "N/A") + f"<div style='color:#64748b;'>{esc(b.get('initiated_from') or '')}</div>",
            enforcement_cell(b),
            block_state(b),
        ])
    return (table(["Time", "Blocked IP", "Severity / Source", "Threat type / Reason", "Blocked by", "Enforced at", "State"], rows)
            + more_note(total, min(len(blocks), MAX_DETAIL_ROWS)))


def build_breakdown_html(stats):
    def mini(title, pairs):
        total = sum(v for _k, v in pairs) or 1
        rows = "".join(
            f"<tr><td style='padding:4px 6px;font-size:12px;'>{esc(k)}</td>"
            f"<td style='padding:4px 6px;font-size:12px;width:90px;'><div style='background:#dc2626;height:8px;width:{max(3, int(80 * v / total))}px;border-radius:3px;'></div></td>"
            f"<td style='padding:4px 6px;font-size:12px;text-align:right;'>{v:,}</td></tr>"
            for k, v in pairs) or "<tr><td style='padding:4px 6px;font-size:12px;color:#94a3b8;'>none</td></tr>"
        return (f"<td style='vertical-align:top;padding:0 14px 0 0;'><div style='font-weight:700;font-size:12px;color:#0f172a;margin-bottom:4px;'>{esc(title)}</div>"
                f"<table cellpadding='0' cellspacing='0' width='100%'>{rows}</table></td>")
    cells = (mini("By threat type", stats["by_threat"]) + mini("By alert source", stats["by_source"])
             + mini("By severity", stats["by_severity"]) + mini("By origin", stats["by_origin"]))
    return f"<table width='100%' cellpadding='0' cellspacing='0'><tr>{cells}</tr></table>"


def build_targets_table(targets):
    statuses = ["enforced", "failed", "skipped", "removed", "expired"]
    rows = []
    for kind in sorted(targets):
        counts = targets[kind]
        rows.append([esc(kind)] + [esc(counts.get(s, 0)) if counts.get(s) else "<span style='color:#cbd5e1;'>-</span>" for s in statuses])
    return table(["Enforcement point"] + [s.title() for s in statuses], rows)


def build_still_seen_table(rows):
    out = []
    for r in rows[:MAX_DETAIL_ROWS]:
        out.append([f"<b>{esc(r.get('ip_address'))}</b>", esc(r.get("threat_type") or "N/A"),
                    f"<span style='color:{sev_colour(r.get('alert_severity'))};font-weight:700;'>{esc((r.get('alert_severity') or 'N/A').title())}</span>",
                    esc(fmt_num(r.get("times_seen_in_alerts"))), esc(format_timestamp(r.get("last_seen_in_alert"))),
                    "Active" if r.get("active") else "Inactive"])
    return table(["Blocked IP", "Threat type", "Severity", "Times seen in alerts (total)", "Last seen", "Block"], out) + more_note(len(rows), MAX_DETAIL_ROWS)


def build_removed_table(rows):
    out = [[f"<b>{esc(r.get('ip_address'))}</b>", esc(r.get("threat_type") or "N/A"), esc(format_timestamp(r.get("added_at"))),
            esc(format_timestamp(r.get("removed_at"))), esc(r.get("removed_by") or "system / expiry"), esc((r.get("removal_reason") or "")[:120])]
           for r in rows[:MAX_DETAIL_ROWS]]
    return table(["IP", "Threat type", "Blocked on", "Removed", "Removed by", "Reason"], out) + more_note(len(rows), MAX_DETAIL_ROWS)


def short_conditions(text, limit=110):
    try:
        data = json.loads(text)
        text = ", ".join(f"{k}={v}" for k, v in data.items()) if isinstance(data, dict) else str(data)
    except (TypeError, ValueError, AttributeError):
        text = str(text or "")
    return text if len(text) <= limit else text[:limit - 1] + "…"


def build_mutes_table(rows):
    out = [[esc(format_timestamp(r.get("created_at"))), esc(short_conditions(r.get("conditions"))),
            esc(r.get("classification") or "N/A") + f"<div style='color:#64748b;'>{esc(r.get('source_type') or '')}</div>",
            esc(r.get("created_by") or "N/A"), esc((r.get("reason") or "")[:120]), esc(fmt_num(r.get("hit_count")))]
           for r in rows[:MAX_DETAIL_ROWS]]
    return table(["Time", "Muted", "Classification / Source", "Created by", "Reason", "Hits so far"], out) + more_note(len(rows), MAX_DETAIL_ROWS)


def build_failures_html(failures):
    parts = []
    if failures["enforcement"]:
        rows = [[esc(format_timestamp(r.get("at"))), esc(r.get("ip_address") or "N/A"),
                 esc(r.get("target_label") or r.get("target_kind") or "N/A"), esc((r.get("error") or "no error text")[:200])]
                for r in failures["enforcement"][:MAX_DETAIL_ROWS]]
        parts.append(table(["Time", "IP", "Enforcement point", "Error"], rows) + more_note(len(failures["enforcement"]), MAX_DETAIL_ROWS))
    if failures["policy"]:
        rows = [[esc(format_timestamp(r.get("at"))), esc(r.get("verb")), esc(r.get("backend")), esc(r.get("status")),
                 esc((r.get("error") or "")[:160]) + f"<div style='color:#64748b;'>{esc(r.get('target') or '')}</div>"]
                for r in failures["policy"][:MAX_DETAIL_ROWS]]
        parts.append("<div style='margin-top:12px;font-weight:700;font-size:12px;'>Policy-engine actions</div>"
                     + table(["Time", "Action", "Backend", "Status", "Detail"], rows) + more_note(len(failures["policy"]), MAX_DETAIL_ROWS))
    return "".join(parts)


def build_glance_html(stats):
    s, m = stats["snapshot"], stats["metrics"]
    done = {}
    for verb, status, n in stats["policy"]:
        done[status] = done.get(status, 0) + n
    policy = ", ".join(f"{k} {v:,}" for k, v in sorted(done.items(), key=lambda kv: -kv[1])) or "none"
    cells = [
        ("Blocked IPs right now", f"{fmt_num(s['active_blocks'])} ({fmt_num(s['permanent_blocks'])} with no expiry)"),
        ("Blocks ever recorded", fmt_num(s["all_blocks"])),
        ("Active mute rules", f"{fmt_num(s['active_mutes'])} of {fmt_num(s['all_mutes'])}"),
        ("Mutes deleted in period", fmt_num(stats["mutes_deleted"])),
        ("Policy-engine outcomes", policy),
        ("Blocks lifted in period", fmt_num(m["blocks_removed"])),
    ]
    rows = "".join(
        f"<tr><td style='padding:6px 8px;color:#64748b;font-size:12px;width:190px;'>{esc(k)}</td>"
        f"<td style='padding:6px 8px;font-size:13px;color:#0f172a;'>{esc(v)}</td></tr>" for k, v in cells)
    return section("Activity at a Glance",
                   f"<table width='100%' cellpadding='0' cellspacing='0'>{rows}</table>"
                   + note("Policy-engine outcomes count every block/unblock/mute action it ran; NOOP means the block or mute was already in place."),
                   "#475569")


def build_html_report(report_type, time_from, time_to, stats, chart_src=""):
    from_date = parse_datetime(time_from).strftime("%B %d, %Y %H:%M UTC")
    to_date = parse_datetime(time_to).strftime("%B %d, %Y %H:%M UTC")
    m = stats["metrics"]
    sections = []

    if stats["blocks"]:
        sections.append(section("What Was Blocked", build_blocks_table(stats["blocks"], m["blocks_added"]), "#dc2626"))
        sections.append(section("Blocked Attacks Breakdown", build_breakdown_html(stats), "#dc2626"))
    if stats["targets"]:
        sections.append(section("Where the Blocks Are Enforced", build_targets_table(stats["targets"])
                                + note("Enforcement status of the blocks created in this period, per firewall, WAF, Cloudflare or endpoint."), "#0d47a1"))
    if stats["still_seen"]:
        sections.append(section("Blocked IPs Still Seen in Alerts", build_still_seen_table(stats["still_seen"])
                                + note("Blocked IPs with an alert recorded in this period. A count that keeps rising means the source is still reaching a sensor."), "#d97706"))
    if stats["failures"]["enforcement"] or stats["failures"]["policy"]:
        sections.append(section("Enforcement Failures", build_failures_html(stats["failures"]), "#991b1b"))
    if stats["removed"]:
        sections.append(section("Blocks Removed", build_removed_table(stats["removed"]), "#0d9488"))
    if stats["mutes"]:
        sections.append(section("Mutes Created", build_mutes_table(stats["mutes"])
                                + note("Muted alerts are hidden from analysts. Review each one to make sure it does not hide a real attack."), "#7c3aed"))

    top = ""
    if not stats["blocks"] and not stats["mutes"] and not stats["removed"]:
        top = """
        <table width="100%" cellpadding="0" cellspacing="0" style="background:#ecfdf5;border:1px solid #a7f3d0;border-radius:8px;margin:14px 0;">
          <tr><td style="padding:15px 18px;color:#065f46;font-size:14px;font-weight:700;">
            No IP blocks, block removals or mutes were recorded in this reporting period. Existing blocks remain in force.
          </td></tr>
        </table>"""

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#f8fafc;font-family:Arial,sans-serif;color:#334155;">
  <table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
    <table width="100%" cellpadding="0" cellspacing="0" style="max-width:1100px;background:#f8fafc;">
      <tr><td style="background:#0d47a1;color:#fff;padding:16px 22px;">
        <div style="font-size:20px;font-weight:700;">{esc(ATHENA_NAME)} &mdash; Blocked Attacks &amp; Response Report</div>
        <div style="font-size:12px;margin-top:5px;">Client: {esc(TENANT_NAME)} &nbsp;|&nbsp; {esc(report_type.title())}</div>
        <div style="font-size:12px;margin-top:4px;">{esc(from_date)} &mdash; {esc(to_date)}</div>
      </td></tr>
      <tr><td style="padding:16px 20px;">
        {build_key_metrics_html(stats)}
        {build_exec_summary_html(report_type, stats)}
        {build_trend_html(stats, chart_src) if chart_src else ''}
        {top}
        {''.join(sections)}
        {build_glance_html(stats)}
      </td></tr>
    </table>
  </td></tr></table>
</body>
</html>"""


def build_plain_report(report_type, time_from, time_to, stats):
    status, _ = platform_status(stats)
    lines = [f"{ATHENA_NAME} - {report_type.upper()} BLOCKED ATTACKS & RESPONSE REPORT",
             f"Client: {TENANT_NAME}", f"Period: {time_from} to {time_to}", "", "KEY METRICS (vs previous period)"]
    for key, label, _c, _d, _s in METRICS:
        change = stats["metrics"][key] - stats["previous"][key]
        lines.append(f"- {label}: {stats['metrics'][key]:,} ({'+' if change > 0 else ''}{change:,})")
    lines.append(f"- Enforcement Status: {status}")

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
    for key, label, _c, _d, _s in METRICS:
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
    if stats["mutes"]:
        lines.extend(["", "MUTES CREATED"])
        for r in stats["mutes"][:MAX_DETAIL_ROWS]:
            lines.append(f"- {format_timestamp(r.get('created_at'))} | {short_conditions(r.get('conditions'))} | {r.get('classification')} | by {r.get('created_by')} | hits {fmt_num(r.get('hit_count'))}")

    s = stats["snapshot"]
    lines.extend(["", "ACTIVITY AT A GLANCE",
                  f"- Blocked IPs right now: {fmt_num(s['active_blocks'])} ({fmt_num(s['permanent_blocks'])} with no expiry) | Active mute rules: {fmt_num(s['active_mutes'])}",
                  f"- Mutes deleted in period: {fmt_num(stats['mutes_deleted'])}", "", f"Report version: {REPORT_VERSION}"])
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


def send_email(recipients, subject, plain_body, html_body, chart_png=b""):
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

    chart_png = render_trend_png(stats["trend"])
    data_uri = "data:image/png;base64," + base64.b64encode(chart_png).decode("ascii")
    html_file = build_html_report(report_type, time_from, time_to, stats, data_uri)
    html_mail = build_html_report(report_type, time_from, time_to, stats, "cid:trend")
    plain_body = build_plain_report(report_type, time_from, time_to, stats)
    date_label = parse_datetime(time_from).strftime("%b %d, %Y")
    subject = f"[{TENANT_NAME}] Athena SOC {report_type.title()} Blocked Attacks Report - {date_label}"

    delivered, saved = False, False
    if REPORT_NRM_SEND_EMAIL:
        delivered = send_email(recipients, subject, plain_body, html_mail, chart_png)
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


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as exc:
        log(f"Unhandled exception: {exc}")
        sys.exit(1)
