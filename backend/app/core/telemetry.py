"""Process-local instruments. The SDK is initialized only for configured sinks."""

import logging
import os
import time
from uuid import uuid4

from app.services.release_info import build_release_info

_UPLOADS = {
    "upload_report": "aggregate",
    "upload_tls_report": "tls",
    "upload_forensic_report": "forensic",
}
_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
instruments = {}
_meter_provider = None
_server = None
_log_handler = None


def measure(name, value=1, **labels):
    instrument = instruments.get(name)
    if instrument is not None:
        if name.endswith(".duration"):
            instrument.record(value, labels)
        else:
            instrument.add(value, labels)


def import_attempt(method, outcome, seconds):
    measure("dmarq.import.attempts", method=method, outcome=outcome)
    measure("dmarq.import.duration", max(0, seconds), method=method)


def report_unit(kind, outcome):
    measure("dmarq.report.units", kind=kind, outcome=outcome)


def start(settings):
    global _meter_provider, _server, _log_handler
    if not any(
        (
            settings.DMARQ_PROMETHEUS_ENABLED,
            settings.DMARQ_OTLP_METRICS,
            settings.DMARQ_OTLP_LOGS,
            settings.DMARQ_JSON_LOGS,
        )
    ):
        return
    from opentelemetry.sdk.resources import Resource

    resource = Resource.create(
        {
            "service.name": os.getenv("OTEL_SERVICE_NAME", "dmarq"),
            "service.version": build_release_info(settings)["version"],
            "service.instance.id": os.getenv("DMARQ_INSTANCE_ID") or str(uuid4()),
            "deployment.environment.name": settings.ENVIRONMENT,
        }
    )
    readers = []
    if settings.DMARQ_PROMETHEUS_ENABLED:
        from opentelemetry.exporter.prometheus import PrometheusMetricReader
        from prometheus_client import CollectorRegistry, start_http_server

        registry = CollectorRegistry()
        readers.append(PrometheusMetricReader(registry=registry, scope_info_enabled=False))
    if settings.DMARQ_OTLP_METRICS:
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

        readers.append(PeriodicExportingMetricReader(OTLPMetricExporter(timeout=3)))
    if readers:
        from opentelemetry.sdk.metrics import MeterProvider

        _meter_provider = MeterProvider(
            metric_readers=readers, resource=resource, shutdown_on_exit=False
        )
        meter = _meter_provider.get_meter("dmarq")
        for name, description in {
            "http.requests": "Completed HTTP requests.",
            "http.errors": "HTTP requests ending in a client or server error.",
            "import.attempts": "Completed upload, email webhook, and mailbox import attempts.",
            "report.units": "Report processing outcomes (one unit per TLS policy entry).",
            "dmarc.messages": "Messages in newly committed aggregate reports, by DMARC alignment.",
            "tls.sessions": "SMTP TLS sessions in newly committed report policies.",
            "webhook.attempts": "Outbound webhook delivery attempts by resulting delivery state.",
        }.items():
            key = "dmarq." + name
            instruments[key] = meter.create_counter(key, description=description)
        for name, boundaries in {
            "dmarq.http.duration": (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
            "dmarq.import.duration": (0.1, 0.5, 1, 5, 15, 30, 60, 300, 900),
        }.items():
            instruments[name] = meter.create_histogram(
                name,
                unit="s",
                description="Elapsed time in seconds.",
                explicit_bucket_boundaries_advisory=boundaries,
            )
        meter.create_observable_gauge(
            "dmarq.scheduler.last_success",
            callbacks=[_scheduler_success],
            unit="s",
            description="Unix timestamp of the last successful scheduler cycle.",
        )
        if settings.DMARQ_PROMETHEUS_ENABLED:
            _server, _ = start_http_server(
                settings.DMARQ_PROMETHEUS_PORT,
                addr=settings.DMARQ_PROMETHEUS_HOST,
                registry=registry,
            )
    if settings.DMARQ_JSON_LOGS or settings.DMARQ_OTLP_LOGS:
        from app.core.telemetry_logs import ExportHandler

        _log_handler = ExportHandler(resource, settings)
        _log_handler.install()


def _scheduler_success(_options):
    from datetime import datetime

    from opentelemetry.metrics import Observation

    from app.services.runtime_status import get_scheduler_status

    last = get_scheduler_status()["last_success_at"]
    if last:
        yield Observation(datetime.fromisoformat(last).timestamp())


def publish(event):
    if _log_handler is not None:
        _log_handler.domain_event(event)


def stop():
    global _meter_provider, _server, _log_handler
    instruments.clear()
    if _server is not None:
        _server.shutdown()
        _server.server_close()
        _server = None
    if _meter_provider is not None:
        try:
            _meter_provider.shutdown(timeout_millis=5000)
        except Exception:
            logging.getLogger(__name__).warning("Metric exporter shutdown failed")
        finally:
            _meter_provider = None
    if _log_handler is not None:
        _log_handler.uninstall()
        _log_handler = None


class MetricsMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not instruments:
            return await self.app(scope, receive, send)
        started = time.monotonic()
        status = 500

        async def observe(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, observe)
        finally:
            _record_request(scope, status, time.monotonic() - started)


def _record_request(scope, status, elapsed):
    # Included routers in FastAPI's lazy routing implementation keep the local
    # route at scope["route"] and its fully prefixed template in this context.
    matched = scope.get("fastapi", {}).get("effective_route_context") or scope.get("route")
    route = getattr(matched, "path_format", None) or "unmatched"
    method = scope["method"] if scope["method"] in _HTTP_METHODS else "OTHER"
    labels = {"route": route, "method": method, "status_class": f"{status // 100}xx"}
    measure("dmarq.http.requests", **labels)
    measure("dmarq.http.duration", elapsed, **labels)
    if status >= 400:
        measure("dmarq.http.errors", **labels)
    if method == "POST" and status not in (401, 403):
        endpoint = getattr(scope.get("endpoint"), "__name__", "")
        if endpoint in _UPLOADS:
            import_attempt("upload", "success" if status < 400 else "failed", elapsed)
            if status in (400, 413, 415, 422):
                report_unit(_UPLOADS[endpoint], "rejected")
        elif endpoint in {"receive_email", "receive_raw_email"}:
            import_attempt("webhook", "success" if status < 400 else "failed", elapsed)
