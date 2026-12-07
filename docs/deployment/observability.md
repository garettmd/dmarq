# Metrics, logs, and event replay

DMARQ can send deployment-wide telemetry to an operator's monitoring stack. Applications with a workspace API token can independently consume redacted report and alert events. All exporters and event capture are off by default.

## Try the Compose example

From this checkout, bootstrap the environment with `./scripts/bootstrap-docker-env.sh`, then build the fork and start the example.

```sh
docker compose -f docker-compose.yml -f docker-compose.build.yml \
  -f docker-compose.observability.yml up -d --build
```

Import a report through the usual UI. Open Prometheus at `http://localhost:9090` and query `dmarq_report_units_total`. The Collector's debug exporter reports received batches in its container logs. Replace that exporter in `deploy/observability/collector.yaml` to forward data to your backend. The example exposes the scrape listener and Collector only on the Compose network. Choose one metrics path when forwarding to a shared backend to avoid counting the same observations twice.

## Configure independent outputs

| Environment variable | Default | Effect |
| --- | --- | --- |
| `DMARQ_PROMETHEUS_ENABLED` | `false` | Serve Prometheus text at `/metrics` on a dedicated listener |
| `DMARQ_PROMETHEUS_HOST`, `DMARQ_PROMETHEUS_PORT` | `127.0.0.1`, `9464` | Scrape address, one listener per process |
| `DMARQ_OTLP_METRICS`, `DMARQ_OTLP_LOGS` | `false` each | Push the selected signals using OTLP over HTTP/protobuf |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | SDK default, `http://localhost:4318` | Collector base URL. The SDK appends `/v1/metrics` and `/v1/logs`. Signal-specific endpoint overrides take full URLs |
| `DMARQ_JSON_LOGS` | `false` | Write one structured JSON record per line on stdout |
| `DMARQ_INSTANCE_ID` | Optional | Identify this instance in SIEM events. Set a unique value per process to also use it as the OTel service instance ID |
| `DMARQ_EVENT_FEED_ENABLED` | `false` | Capture new report and alert events for replay |
| `DMARQ_EVENT_RETENTION_DAYS` | `30` | Replay window from capture time, configurable from 1 to 3650 days |

Set `OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_EXPORTER_OTLP_CERTIFICATE` through deployment secrets when required by the Collector. An unreachable Collector produces local diagnostics. Network export is asynchronous, with bounded batches, retries, and a three-second exporter timeout. Live logs and process counters can be lost during downtime. The journal commits in the same database transaction as the captured evidence.

For Helm, use the following values with an image built from this fork. The chart creates a dedicated ClusterIP metrics Service. Ingress continues to target the application port. Supply OTLP credentials through the chart's existing Secret.

```yaml
metrics:
  enabled: true
  ingressFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: monitoring
networkPolicy:
  enabled: true
config:
  extraEnv:
    DMARQ_OTLP_METRICS: "true"
    DMARQ_OTLP_LOGS: "true"
    DMARQ_EVENT_FEED_ENABLED: "true"
    OTEL_EXPORTER_OTLP_ENDPOINT: http://otel-collector.monitoring.svc:4318
```

## Metric contract

Counters start at zero for each process. An instrument with no observations may be absent. Use `rate` or `increase` per instance before summing across instances. The OTLP names use dots. The Prometheus reader translates dots to underscores, appends `_total` for counters, and appends `_seconds` for durations and the scheduler gauge.

| OTLP instrument | Type and unit | Dimensions and meaning |
| --- | --- | --- |
| `dmarq.http.requests`, `dmarq.http.errors` | Counters, requests | `route`, `method`, `status_class`. Errors are HTTP 4xx and 5xx. Unmatched paths share one label |
| `dmarq.http.duration` | Histogram, seconds | Same dimensions, elapsed request time |
| `dmarq.import.attempts` | Counter, attempts | `method` is upload, webhook, imap, gmail_api, m365_graph, or other. `outcome` is success, warning, or failed. Upload and direct email intake use HTTP outcome. Mailbox attempts use persisted import history |
| `dmarq.import.duration` | Histogram, seconds | `method`, elapsed import attempt time |
| `dmarq.report.units` | Counter, report units | `kind` is aggregate, forensic, or tls. `outcome` is stored, duplicate, or rejected. Each TLS policy entry is one unit once parsed. An unparseable report is one rejection |
| `dmarq.dmarc.messages` | Counter, messages | `outcome` is pass or fail. Each aggregate row contributes its reported message count. Passing either aligned DKIM or aligned SPF counts once |
| `dmarq.tls.sessions` | Counter, sessions | `outcome` is success or fail. Only newly stored policies contribute |
| `dmarq.scheduler.last_success` | Gauge, UTC epoch seconds | Last successful polling cycle, absent until the first success |
| `dmarq.webhook.attempts` | Counter, delivery attempts | `outcome` is delivered, pending (will retry), failed (attempts exhausted), or abandoned (endpoint disabled or missing) |

To graph the fraction of recently **imported messages** that failed DMARC, use this PromQL expression. Historical backfills affect the time of import. Use the reporting window in the event for a chart by observation time.

```promql
sum(rate(dmarq_dmarc_messages_total{outcome="fail"}[15m]))
/
sum(rate(dmarq_dmarc_messages_total[15m]))
```

## Logs and evidence

JSON records carry `timestamp`, `severity_number`, `severity_text`, `event_name`, `body`, `attributes`, and `resource`. An active trace context adds `trace_id` and `span_id`. Structured application diagnostics retain their source location, literal message template when available, and exception type. Runtime interpolation values, request URLs, headers, and exception messages are omitted. Uvicorn access records include the HTTP status.

Report and alert logs carry a [versioned SIEM envelope](../reference/siem-integrations.md) in the structured body. The replay API returns that same envelope, including its stable `event_id`. Report events contain the monitored domain, internal evidence row ID, report kind, report window where available, and aggregate counts. Follow `extensions["dmarq.evidence.path"]` with credentials authorized for the referenced evidence. The forensic event carries sample metadata only. New-sender alerts identify the validated sender IP in the event body. New senders, compliance drops, missing reports, and threshold alerts are emitted once per alert occurrence. Live logs are deployment-wide. Authorize the receiving Collector accordingly.

## Consume a workspace's events

Issue a token with the explicit `events:read` scope through `POST /api/v1/api-tokens`. Use it in `X-API-Key` on `GET /api/v1/public/events`. A request without a cursor starts with the oldest retained event. The default page size is 100 and `limit` accepts 1–500. Save the returned `next_cursor` after processing the page, including an empty initial page. Poll again with that cursor for subsequent events.

This example drains available pages into a local SQLite database. Set `DMARQ_URL` and `DMARQ_TOKEN` in the consumer environment. Use a separate database per instance and workspace. The event insert and checkpoint commit together, so rerunning the program after an interruption is safe.

```python
import json
import os
import sqlite3

import requests

db = sqlite3.connect("mail-health-events.sqlite")
db.execute("CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
db.execute("CREATE TABLE IF NOT EXISTS checkpoint (id INTEGER PRIMARY KEY, cursor TEXT)")
url = os.environ["DMARQ_URL"].rstrip("/") + "/api/v1/public/events"
headers = {"X-API-Key": os.environ["DMARQ_TOKEN"]}

while True:
    saved = db.execute("SELECT cursor FROM checkpoint WHERE id = 1").fetchone()
    response = requests.get(url, headers=headers, params={"cursor": saved[0]} if saved else {},
                            timeout=10)
    if response.status_code == 410:
        raise RuntimeError(f"Replay gap. Earliest available bookmark: {response.json()['detail']['restart_cursor']}")
    response.raise_for_status()
    page = response.json()
    with db:
        for event in page["events"]:
            db.execute("INSERT OR IGNORE INTO events VALUES (?, ?)",
                       (event["event_id"], json.dumps(event)))
        db.execute("INSERT OR REPLACE INTO checkpoint VALUES (1, ?)", (page["next_cursor"],))
    if not page["events"]:
        break
```

A `410 Gone` means some events after the saved cursor expired. Reconcile older evidence using the workspace's report and posture APIs, then resume from `detail.restart_cursor`. A cursor from a different workspace returns `400`. Enabling the feed starts a new history from that point. Existing reports remain available through the export catalog at `/api/v1/public/exports`.
