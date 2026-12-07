"""Emit a common, allowlisted log record to stdout and OTLP."""

import json
import logging
import sys
import time
from datetime import datetime, timezone
from threading import Thread

from opentelemetry._logs import SeverityNumber
from opentelemetry.trace import get_current_span


class ExportHandler(logging.Handler):
    def __init__(self, resource, settings):
        super().__init__()
        self.stdout = settings.DMARQ_JSON_LOGS
        self.resource = dict(resource.attributes)
        self.provider = None
        self.logger = None
        self.previous = {}
        if settings.DMARQ_OTLP_LOGS:
            from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter
            from opentelemetry.sdk._logs import LoggerProvider
            from opentelemetry.sdk._logs.export import BatchLogRecordProcessor

            self.provider = LoggerProvider(resource=resource, shutdown_on_exit=False)
            processor = BatchLogRecordProcessor(OTLPLogExporter(timeout=3), max_queue_size=2048)
            self.provider.add_log_record_processor(processor)
            self.logger = self.provider.get_logger("dmarq")

    def install(self):
        for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access"):
            logger = logging.getLogger(name)
            self.previous[name] = (logger.handlers[:], logger.propagate)
            if self.stdout:
                logger.handlers = [self] if not name else []
                logger.propagate = bool(name)
            elif not logger.propagate or not name:
                logger.addHandler(self)

    def uninstall(self):
        for name, (handlers, propagate) in self.previous.items():
            logger = logging.getLogger(name)
            logger.handlers, logger.propagate = handlers, propagate
        if self.provider:
            # SDK shutdown drains the bounded batch queue and stops its worker.
            # The logging SDK does not expose a timeout on provider.shutdown().
            # Limit the application shutdown wait even if the transport stalls.
            worker = Thread(target=self.provider.shutdown, name="dmarq-log-shutdown", daemon=True)
            worker.start()
            worker.join(timeout=5)
            if worker.is_alive():
                logging.getLogger(__name__).warning("Log exporter shutdown timed out")

    def emit(self, record):
        # Free-form arguments, exception messages and preformatted strings may
        # contain entire reports or credentials. Only retain literal messages
        # from the emitting call site. Leave interpolation placeholders intact.
        attributes = {
            "code.function.name": record.funcName,
            "code.line.number": record.lineno,
            "code.file.name": record.filename,
        }
        if record.exc_info and record.exc_info[0]:
            attributes["error.type"] = record.exc_info[0].__name__
        body = "Application diagnostic"
        frame = sys._getframe(1)
        while frame:
            if frame.f_code.co_filename == record.pathname:
                if isinstance(record.msg, str) and any(
                    record.msg is item for item in frame.f_code.co_consts
                ):
                    body = record.msg
                break
            frame = frame.f_back
        if record.name == "uvicorn.access":
            body = "HTTP request completed"
            if (
                isinstance(record.args, tuple)
                and len(record.args) == 5
                and isinstance(record.args[4], int)
            ):
                attributes["http.response.status_code"] = record.args[4]
        local_only = record.name.startswith(("opentelemetry", "urllib3", "requests"))
        self.write(
            record.name, body, attributes, record.levelno, int(record.created * 1e9), local_only
        )

    def domain_event(self, event):
        level = {"medium": logging.WARNING, "high": logging.ERROR, "critical": logging.CRITICAL}
        self.write(
            event["event_type"],
            event,
            {},
            level.get(event["severity"], logging.INFO),
            time.time_ns(),
        )

    def write(self, name, body, attributes, level, timestamp, local_only=False):
        # Python INFO=20 maps to OTel INFO=9, WARNING=30 to WARN=13.
        severity = SeverityNumber(min(21, max(1, (level // 10) * 4 + 1)))
        severity_text = logging.getLevelName(level)
        if self.stdout:
            entry = {
                "timestamp": datetime.fromtimestamp(timestamp / 1e9, timezone.utc).isoformat(),
                "severity_text": severity_text,
                "severity_number": severity.value,
                "event_name": name,
                "body": body,
                "attributes": attributes,
                "resource": self.resource,
            }
            span = get_current_span().get_span_context()
            if span.is_valid:
                entry.update(trace_id=f"{span.trace_id:032x}", span_id=f"{span.span_id:016x}")
            try:
                print(json.dumps(entry, separators=(",", ":")), flush=True)
            except (OSError, ValueError):
                # stdout can be closed while OTLP remains available.
                pass
        if self.logger and not local_only:
            self.logger.emit(
                timestamp=timestamp,
                severity_number=severity,
                severity_text=severity_text,
                event_name=name,
                body=body,
                attributes=attributes,
            )
