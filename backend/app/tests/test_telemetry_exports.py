import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Event
from urllib.request import urlopen
from uuid import uuid4

import jsonschema
import pytest
from sqlalchemy import create_engine, delete
from sqlalchemy.orm import Session

from app.core import telemetry
from app.core.config import get_settings
from app.core.database import Base, _make_sync_db_url
from app.models.export_event import ExportEvent
from app.models.workspace import Workspace
from app.services import event_journal
from app.services.alert_history import record_alert_evaluation
from app.services.api_tokens import ALL_API_TOKEN_SCOPES, create_api_token
from app.services.forensic_parser import ForensicParser
from app.services.forensic_persistence import save_forensic_report
from app.services.report_persistence import save_parsed_report
from app.services.siem_templates import SIEM_EVENT_SCHEMA
from app.services.tls_report_parser import TLSReportParser
from app.services.tls_report_persistence import save_tls_report
from app.services.workspaces import get_or_create_default_workspace
from app.tests.test_forensic_parser import SAMPLE_FORENSIC_EMAIL
from app.tests.test_public_api import MINIMAL_REPORT
from app.tests.test_tls_report_parser import sample_tls_report_bytes


@pytest.fixture
def feed(monkeypatch):
    monkeypatch.setattr(get_settings(), "DMARQ_EVENT_FEED_ENABLED", True)


def test_ingest_counts_outer_commit_and_matches_live_event(db_session, feed, monkeypatch, capsys):
    settings = get_settings()
    monkeypatch.setattr(settings, "DMARQ_JSON_LOGS", True)
    monkeypatch.setattr(settings, "DMARQ_PROMETHEUS_ENABLED", True)
    monkeypatch.setattr(settings, "DMARQ_PROMETHEUS_PORT", 0)
    telemetry.start(settings)
    try:
        workspace = get_or_create_default_workspace(db_session)
        record = MINIMAL_REPORT["records"][0]
        report = {
            **MINIMAL_REPORT,
            "records": [
                {**record, "count": 80},
                {**record, "count": 20, "dkim_result": "fail", "spf_result": "fail"},
            ],
        }
        # A real outer write before the savepoint mirrors the mailbox connector.
        db_session.connection().exec_driver_sql("BEGIN")
        with db_session.begin_nested():
            save_parsed_report(db_session, report, workspace_id=workspace.id)
        db_session.rollback()
        assert db_session.query(ExportEvent).count() == 0
        with pytest.raises(RuntimeError), db_session.begin_nested():
            save_parsed_report(db_session, report, workspace_id=workspace.id)
            raise RuntimeError("discard savepoint")
        db_session.commit()
        assert db_session.query(ExportEvent).count() == 0
        save_parsed_report(db_session, report, workspace_id=workspace.id)
        db_session.commit()
        _, created = save_parsed_report(db_session, report, workspace_id=workspace.id)
        assert not created

        tls = TLSReportParser.parse_file(sample_tls_report_bytes(), "report.json")
        save_tls_report(db_session, tls, workspace_id=workspace.id)
        db_session.commit()
        tls["policies"].append(
            {
                **tls["policies"][0],
                "policy_domain": "second.example",
                "total_successful_sessions": 3,
                "total_failure_sessions": 2,
            }
        )
        assert save_tls_report(db_session, tls, workspace_id=workspace.id)["duplicates"] == 1
        db_session.commit()
        forensic = ForensicParser.parse_bytes(SAMPLE_FORENSIC_EMAIL)
        forensic.update(original_subject="sensitive-subject", original_to="private@recipient.test")
        save_forensic_report(db_session, forensic, workspace_id=workspace.id)
        db_session.commit()

        with urlopen(f"http://127.0.0.1:{telemetry._server.server_port}/metrics") as response:
            scrape = response.read().decode()
        for series in (
            'dmarq_dmarc_messages_total{outcome="pass"} 80.0',
            'dmarq_dmarc_messages_total{outcome="fail"} 20.0',
            'dmarq_tls_sessions_total{outcome="success"} 128.0',
            'dmarq_tls_sessions_total{outcome="fail"} 9.0',
            'dmarq_report_units_total{kind="aggregate",outcome="duplicate"} 1.0',
        ):
            assert series in scrape
        events = event_journal.read_page(db_session, workspace.id)["events"]
        assert len(events) == 4
        for entry in events:
            jsonschema.validate(entry, SIEM_EVENT_SCHEMA)
        logger = logging.getLogger("app.test")
        try:
            raise ValueError("password=seeded-test-value")
        except ValueError:
            logger.exception("Malformed report %s", "private@recipient.test")
        logging.getLogger("uvicorn.access").info(
            '%s - "%s %s HTTP/%s" %d', "client", "GET", "/?token=seeded-test-value", "1.1", 401
        )
        output = capsys.readouterr().out
        assert all(
            secret not in output
            for secret in ("private@recipient.test", "sensitive-subject", "seeded-test-value")
        )
        lines = [json.loads(line) for line in output.splitlines()]
        assert [
            line["body"] for line in lines if line["event_name"] == "dmarq.report.imported"
        ] == events
        assert "example.com" not in scrape
    finally:
        telemetry.stop()


def test_alerts_emit_once_per_occurrence(db_session, feed):
    workspace = get_or_create_default_workspace(db_session)
    alert = {
        "domain": "example.com",
        "workspace_id": workspace.id,
        "rule": "missing_reports",
        "missing_days": 5,
        "detail": "private@recipient.test",
    }
    for alerts in ([alert], [alert], [], [alert]):
        record_alert_evaluation(db_session, alerts)
    events = event_journal.read_page(db_session, workspace.id)["events"]
    assert len(events) == len({e["event_id"] for e in events}) == 2
    for e in events:
        jsonschema.validate(e, SIEM_EVENT_SCHEMA)
        assert e["event_type"] == "dmarq.reports.missing"
        assert e["metrics"]["missing_days"] == 5
        assert "private@" not in json.dumps(e)


def test_public_replay_and_retention(client, db_session, feed):
    first = get_or_create_default_workspace(db_session)
    second = Workspace(name="Other", slug="journal-other")
    db_session.add(second)
    db_session.commit()

    def headers(workspace, scope):
        token = create_api_token(
            db_session,
            name="consumer",
            workspace_id=workspace.id,
            scopes=[scope],
            allowed_scopes=ALL_API_TOKEN_SCOPES,
        )
        return {"X-API-Key": token.secret}

    url = "/api/v1/public/events"
    a, b = headers(first, "events:read"), headers(second, "events:read")
    assert client.get(url).status_code == 401
    assert client.get(url, headers=headers(first, "reports:read")).status_code == 403
    assert any(
        item["key"] == "events" and item["available"]
        for item in client.get("/api/v1/public/exports", headers=a).json()["public_endpoints"]
    )
    start = client.get(url, headers=a).json()["next_cursor"]
    for number in range(3):
        event_journal.append(db_session, first.id, {"number": number})
    db_session.commit()
    page = client.get(url, headers=a, params={"cursor": start, "limit": 2}).json()
    assert page["events"] == [{"number": 0}, {"number": 1}]
    assert client.get(url, headers=a, params={"cursor": start, "limit": 2}).json() == page
    assert client.get(url, headers=b, params={"cursor": page["next_cursor"]}).status_code == 400
    assert client.get(url, headers=b).json()["events"] == []
    db_session.query(ExportEvent).filter(ExportEvent.position <= 2).update(
        {"captured_at": datetime.utcnow() - timedelta(days=31)}
    )
    db_session.commit()
    event_journal.purge(db_session)
    expired = client.get(url, headers=a, params={"cursor": start})
    assert expired.status_code == 410
    restart = expired.json()["detail"]["restart_cursor"]
    assert client.get(url, headers=a, params={"cursor": restart}).json()["events"] == [
        {"number": 2}
    ]


@pytest.mark.parametrize("dialect", ["sqlite", "postgresql"])
def test_concurrent_writer_cannot_pass_an_uncommitted_position(dialect, tmp_path, feed):
    if dialect == "postgresql":
        url = os.environ.get("TEST_POSTGRESQL_URL")
        if not url:
            pytest.skip("requires TEST_POSTGRESQL_URL for a migrated test database")
        engine = create_engine(_make_sync_db_url(url))
    else:
        engine = create_engine(f"sqlite:///{tmp_path}/concurrent.sqlite")
        Base.metadata.create_all(engine)
    with Session(engine) as db, db.begin():
        workspace = Workspace(name="concurrent", slug=uuid4().hex)
        db.add(workspace)
        db.flush()
        workspace_id = workspace.id
    entered = Event()

    def writer():
        with Session(engine) as db, db.begin():
            entered.set()
            event_journal.append(db, workspace_id, {"n": 2})

    try:
        with ThreadPoolExecutor(1) as pool:
            with Session(engine) as db, db.begin():
                event_journal.append(db, workspace_id, {"n": 1})
                pending = pool.submit(writer)
                assert entered.wait(3)
                with Session(engine) as reader:
                    page = event_journal.read_page(reader, workspace_id)
                    assert page["events"] == []
            pending.result(timeout=5)
        with Session(engine) as reader:
            assert event_journal.read_page(reader, workspace_id, page["next_cursor"])["events"] == [
                {"n": 1},
                {"n": 2},
            ]
    finally:
        with Session(engine) as db, db.begin():
            db.execute(delete(Workspace).where(Workspace.id == workspace_id))
        engine.dispose()


def test_http_metrics_use_full_templates_and_bounded_labels(db_session, test_app, monkeypatch):
    from fastapi.testclient import TestClient

    from app.core.database import get_db

    settings = get_settings()
    monkeypatch.setattr(settings, "DMARQ_PROMETHEUS_ENABLED", True)
    monkeypatch.setattr(settings, "DMARQ_PROMETHEUS_PORT", 0)
    test_app.dependency_overrides[get_db] = lambda: db_session
    with TestClient(test_app) as client:
        forbidden = client.get("/api/v1/public/domains/private.example/reports?token=hidden-value")
        assert forbidden.status_code == 401
        client.request("UNRECOGNIZED", "/private.example")
        with urlopen(f"http://127.0.0.1:{telemetry._server.server_port}/metrics") as response:
            metrics = response.read().decode()
        assert 'route="/api/v1/public/domains/{domain_id}/reports"' in metrics
        assert 'method="OTHER"' in metrics
        assert not any(
            raw in metrics for raw in ("private.example", "hidden-value", "UNRECOGNIZED")
        )


def test_new_sender_exports_normalized_address_and_no_freeform_fields(db_session, feed):
    workspace = get_or_create_default_workspace(db_session)
    alert = {
        "domain": "example.test",
        "workspace_id": workspace.id,
        "rule": "new_sender_source",
        "source_ip": "2001:0db8::1",
        "detail": "private@recipient.test",
    }
    record_alert_evaluation(db_session, [alert])
    event = event_journal.read_page(db_session, workspace.id)["events"][0]
    assert event["entity"] == {
        "domain": "example.test",
        "sender_ip": "2001:db8::1",
        "alert_rule": "new_sender_source",
    }
    assert "private@" not in json.dumps(event)
    jsonschema.validate(event, SIEM_EVENT_SCHEMA)
