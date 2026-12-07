"""Capture redacted domain events at the transaction that owns the evidence."""

import logging
import os
from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import quote, urlsplit
from uuid import uuid4

from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core import telemetry
from app.core.app_timezone import ensure_utc
from app.core.config import get_settings
from app.services import event_journal
from app.services.siem_templates import BASE_REDACTION, SIEM_SCHEMA_VERSION
from app.utils.domain_validator import validate_domain

_PENDING = "dmarq.telemetry.after_commit"


def enabled():
    settings = get_settings()
    return (
        settings.DMARQ_EVENT_FEED_ENABLED
        or settings.DMARQ_JSON_LOGS
        or settings.DMARQ_OTLP_LOGS
        or bool(telemetry.instruments)
    )


def after_commit(db, callback, *args):
    tx = db.get_nested_transaction() or db.get_transaction()
    if tx is None:
        tx = db.begin()
    db.info.setdefault(_PENDING, {}).setdefault(tx, []).append((callback, args))


@event.listens_for(Session, "after_commit")
def _committed(db):
    tx = db.get_nested_transaction() or db.get_transaction()
    pending = db.info.get(_PENDING, {})
    calls = pending.pop(tx, [])
    if not calls:
        return
    if tx.nested:
        pending.setdefault(tx.parent, []).extend(calls)
        return
    for callback, args in calls:
        try:
            callback(*args)
        except Exception:
            # A broken stdout pipe or SDK must never report a committed import as failed.
            logging.getLogger(__name__).warning("Post-commit telemetry delivery failed")


@event.listens_for(Session, "after_transaction_end")
def _discard(db, transaction):
    db.info.get(_PENDING, {}).pop(transaction, None)


def _capture(
    db,
    workspace_id,
    domain,
    event_type,
    metrics,
    extensions,
    severity="info",
    event_id=None,
    entity=None,
):
    settings = get_settings()
    if not (
        settings.DMARQ_EVENT_FEED_ENABLED or settings.DMARQ_JSON_LOGS or settings.DMARQ_OTLP_LOGS
    ):
        return
    if workspace_id is None or not domain:
        return
    domain_valid, _, _ = validate_domain(domain, check_dns=False)
    payload = {
        "schema_version": SIEM_SCHEMA_VERSION,
        "event_type": event_type,
        "event_id": event_id or uuid4().hex,
        "event_time": datetime.now(timezone.utc).isoformat(),
        "severity": severity,
        "source": {
            "application": "dmarq",
            "instance": os.getenv("DMARQ_INSTANCE_ID", "dmarq"),
            "environment": settings.ENVIRONMENT,
        },
        "entity": {"domain": domain if domain_valid else "unknown", **(entity or {})},
        "metrics": metrics,
        "extensions": {"dmarq.workspace.id": workspace_id, **extensions},
        "redaction": dict(BASE_REDACTION),
    }
    if domain_valid:
        name = quote(domain, safe="")
        kind = extensions.get("dmarq.report.kind")
        row_id = extensions.get("dmarq.report.row_id")
        path = {
            "aggregate": f"/public/domains/{name}/reports",
            "forensic": f"/forensics/{row_id}",
            "tls": f"/tls-reports?domain={name}",
        }.get(kind, "/public/alerts")
        payload["extensions"]["dmarq.evidence.path"] = settings.API_V1_STR + path
        base = _public_base(settings.PUBLIC_BASE_URL)
        if base:
            payload["links"] = {"domain_url": f"{base}/domains/{name}"}
    if settings.DMARQ_EVENT_FEED_ENABLED:
        event_journal.append(db, workspace_id, payload)
    if settings.DMARQ_JSON_LOGS or settings.DMARQ_OTLP_LOGS:
        after_commit(db, telemetry.publish, payload)


def _public_base(value):
    if not value:
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if (
        parts.scheme in {"https", "http"}
        and parts.hostname
        and parts.username is None
        and not parts.query
        and not parts.fragment
    ):
        return value.rstrip("/")
    return None


def _iso(value):
    if not value:
        return None
    if isinstance(value, int):
        try:
            return datetime.fromtimestamp(value, timezone.utc).isoformat()
        except (ValueError, OSError, OverflowError):
            return None
    return ensure_utc(value).isoformat()


def imported(db, domain, kind, row_id, begin, end, *, passed=0, failed=0):
    if not enabled():
        return
    metrics = {}
    ext = {
        "dmarq.report.kind": kind,
        "dmarq.report.row_id": row_id,
        "dmarq.report.begin": _iso(begin),
        "dmarq.report.end": _iso(end),
    }
    if kind == "aggregate":
        metrics.update(message_count=passed + failed, aligned_count=passed, failed_count=failed)
    if kind == "tls":
        ext.update({"dmarq.tls.successful_sessions": passed, "dmarq.tls.failed_sessions": failed})
    _capture(db, domain.workspace_id, domain.name, "dmarq.report.imported", metrics, ext)
    if telemetry.instruments:
        after_commit(db, _import_metrics, kind, passed, failed)


def _import_metrics(kind, passed, failed):
    telemetry.report_unit(kind, "stored")
    if kind in {"aggregate", "tls"}:
        name = "dmarq.dmarc.messages" if kind == "aggregate" else "dmarq.tls.sessions"
        telemetry.measure(name, passed, outcome="pass" if kind == "aggregate" else "success")
        telemetry.measure(name, failed, outcome="fail")


def alert_created(db, alert, occurrence):
    if not enabled():
        return
    rule = alert.get("rule")
    types = {
        "new_sender_source": "dmarq.sender.new",
        "compliance_drop": "dmarq.compliance.drop",
        "missing_reports": "dmarq.reports.missing",
    }
    fields = {
        "current_rate": "compliance_rate",
        "previous_rate": "previous_compliance_rate",
        "drop": "drop_points",
        "missing_days": "missing_days",
        "message_count": "message_count",
        "failed_messages": "failed_count",
    }
    metrics = {
        dest: alert[src] for src, dest in fields.items() if isinstance(alert.get(src), (int, float))
    }
    entity = {"alert_rule": rule}
    if rule == "new_sender_source":
        try:
            entity["sender_ip"] = str(ip_address(alert.get("source_ip")))
        except ValueError:
            pass
    _capture(
        db,
        alert.get("workspace_id"),
        alert.get("domain"),
        types.get(rule, "dmarq.alert.created"),
        metrics,
        {},
        "high" if alert.get("severity") == "error" else "medium",
        event_id=occurrence,
        entity=entity,
    )
