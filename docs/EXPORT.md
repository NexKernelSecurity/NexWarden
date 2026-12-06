# Export and metrics

NexWarden plugs into an existing security stack in two ways:

- **Event export**: events ([EVENTS.md](EVENTS.md)) are pushed to one or more
  sinks: a JSON lines file, syslog (RFC 5424 or CEF), Wazuh, Elasticsearch /
  OpenSearch, Splunk HEC, OpenTelemetry (OTLP/gRPC) and signed webhooks.
- **Metrics**: a Prometheus endpoint, with a Grafana dashboard in
  [deploy/grafana/nexwarden.json](https://github.com/NexKernelSecurity/NexWarden/blob/main/deploy/grafana/nexwarden.json).

Both are off by default. Export never affects enforcement: a sink that cannot
start (unreadable token, bad CA file) is logged and skipped, and a slow or
unreachable destination only fills that sink's queue and spool.

## How a sink works

```
pipeline ──try_send──▶ queue (bounded) ──▶ batch ──▶ destination
                          │ full: drop, count        │ down: spool to disk, back off, drain in order
```

- Each sink has its **own bounded queue** (`queue`, default 10 000 events). The
  pipeline never waits for a sink: a full queue drops the event and counts it in
  `nexwarden_sink_queue_dropped_total`.
- The sink sends **batches** of up to `batch` events, at least every `flush_ms`.
- A **retryable** failure (connection refused, timeout, HTTP 401/403/408/429/5xx,
  gRPC unavailable...) writes the batch to the **disk spool**,
  `<state_dir>/spool/<sink name>/` (files 0600). While anything is spooled, new
  batches go to the spool too, so order is kept.
- **Retry with backoff**: the oldest spool segment is retried after 1 s, doubling
  up to 60 s, with jitter. Once it is accepted, the spool drains oldest first and
  the sink goes back to sending directly.
- The spool is bounded by `spool_max_bytes` (default 256 MiB): when full, the
  oldest segment is dropped and counted in `nexwarden_sink_spool_dropped_total`.
  `spool_max_bytes = 0` disables the spool (events are dropped while the
  destination is down).
- A **rejected** batch (HTTP 400, a mapping error...) is dropped and counted in
  `nexwarden_sink_rejected_total`: retrying it would never succeed.
- Spooled events survive an agent restart. At shutdown the agent waits up to 5 s
  for sinks to flush; anything left goes to the spool.
- Delivery is **at least once**: an event whose acknowledgement was lost is sent
  again. Every event has a unique `id`; Elasticsearch documents use it as `_id`,
  so duplicates are not indexed twice.

## Common settings

Every sink is a `[[sink.<type>]]` table in the config file (changes need a
restart). Settings every sink takes, with their defaults:

```toml
[[sink.file]]
name = "file"                   # unique per agent; spool directory and metrics label (default: the type)
events = ["alert", "decision", "security"]  # exec, exit, connect, decision, alert, modbus, security
redact = []                     # args, user, uid, host
queue = 10000
batch = 500
flush_ms = 500
spool_max_bytes = 268435456
```

`events` selects what the sink receives: `decision` is a `connect` that was
denied or that enforce mode would deny (also audit-rule matches); `connect` is
every network event. Raw network events can be many per second on a busy host;
send them to a file or a log pipeline, not a webhook.

### Redaction

`redact` removes fields from what this sink receives, anywhere in the event
(including `ancestors` and `identity`), so a SIEM can get alerts without command
lines or user names while a local file keeps everything:

| Value | Effect |
|---|---|
| `args` | every `args` becomes `["<redacted>"]` |
| `user` | `user` and `group` become `"<redacted>"` |
| `uid` | `uid` and `gid` become `null` |
| `host` | `host` becomes `"<redacted>"` |

Secrets inside arguments (`--password x`, `TOKEN=x`, `user:pass@` in URLs) are
already masked for every consumer by `[enrich] redact_keys`.

### Credentials and TLS

Tokens, passwords, API keys and HMAC secrets are read from files
(`*_file`, absolute paths, trailing newline ignored), never written in the config.
Keep them `0600 root:root`. TLS uses the system CA store plus an optional PEM
`ca_file`; certificates are always verified.

## Sinks

### JSON lines file

```toml
[[sink.file]]
path = "/var/log/nexwarden/events.jsonl"   # directory created 0750, file 0640
format = "native"                          # native | ecs | ocsf
max_bytes = 104857600                      # rotate at 100 MiB: events.jsonl.1 ... .<max_files>
max_files = 5
events = ["exec", "connect", "alert"]
```

For Filebeat, Fluent Bit, Vector or any log shipper.

### Syslog (RFC 5424, CEF)

```toml
[[sink.syslog]]
address = "siem.plant.local:6514"
protocol = "tls"                # udp | tcp | tls
format = "cef"                  # rfc5424 (default) | cef | json
facility = "local4"
app_name = "nexwarden"
# ca_file = "/etc/nexwarden/siem-ca.pem"
# server_name = "siem.plant.local"   # TLS name, when address is an IP
```

- `rfc5424`: `<pri>1 <time> <host> nexwarden <pid> <msgid> - <native JSON>`, with
  msgid `exec`, `exit`, `connect` or `alert`. TCP/TLS use octet-counting framing
  (RFC 6587).
- `cef`: BSD header, then a CEF line ([EVENTS.md](EVENTS.md#cef)), for ArcSight,
  QRadar, Sentinel's CEF connector and most SIEMs. Newline framing.
- `json`: BSD header, `nexwarden: ` and the native JSON. Newline framing.

Severity follows the event: critical alerts are `crit`, denies `warning`,
plain events `info`.

### Wazuh

```toml
[[sink.wazuh]]
address = "wazuh-manager.plant.local:514"
protocol = "tcp"
```

The same settings as syslog, with the `json` format Wazuh's JSON decoder
expects. Install the decoder and rules from [deploy/wazuh/](https://github.com/NexKernelSecurity/NexWarden/blob/main/deploy/wazuh/README.md).

### Elasticsearch / OpenSearch

```toml
[[sink.elasticsearch]]
url = "https://es.plant.local:9200"
index = "logs-nexwarden-default"           # a data stream name works (op_type create)
api_key_file = "/etc/nexwarden/es-api-key" # base64 "id:key"; or username + password_file
# pipeline = "geoip"                       # ingest pipeline
# ca_file = "/etc/nexwarden/es-ca.pem"
timeout_secs = 10
```

Batches go to the `_bulk` API as `create` operations keyed by the event `id`, with
documents in ECS ([EVENTS.md](EVENTS.md#ecs-mapping)). Per-document results are
checked: 409 (already indexed) counts as delivered, 429 and 5xx are retried,
other errors are rejected and counted. OpenSearch accepts the same requests.

### Splunk HEC

```toml
[[sink.splunk]]
url = "https://splunk.plant.local:8088"
token_file = "/etc/nexwarden/hec-token"
index = "ot_security"                      # optional; the token's default otherwise
sourcetype = "nexwarden:event"
source = "nexwarden"
format = "native"                          # native | ecs | ocsf
```

Posts to `/services/collector/event` with `time` (from the event), `host`,
`source`, `sourcetype` and `index` set per event.

### OpenTelemetry (OTLP/gRPC)

```toml
[[sink.otlp]]
endpoint = "https://otel-collector.plant.local:4317"   # http:// for plaintext
headers = { "authorization" = "Bearer …" }              # gRPC metadata, e.g. for a vendor endpoint
# ca_file = "/etc/nexwarden/otel-ca.pem"
```

Each event is a log record: `time_unix_nano` from the event, severity from the
event (INFO, WARN for denies and medium alerts, ERROR for high, FATAL for
critical), body = the one-line summary, attributes = the ECS fields flattened
(`process.executable`, `destination.ip`, `nexwarden.verdict`...). The resource
carries `service.name = nexwarden`, `service.version` and `host.name`. A partial
success counts the refused records as rejected.

### Webhook (HMAC-signed)

```toml
[[sink.webhook]]
url = "https://soar.plant.local/hooks/nexwarden"
secret_file = "/etc/nexwarden/webhook-secret"
format = "native"                          # native | ecs | ocsf
headers = { "x-tenant" = "plant-a" }
events = ["alert"]
```

Each batch is POSTed as a JSON array with:

| Header | Value |
|---|---|
| `X-NexWarden-Timestamp` | Unix seconds when the batch was signed |
| `X-NexWarden-Signature` | `v1=` + hex HMAC-SHA256(secret, `<timestamp>` + `.` + raw body) |
| `X-NexWarden-Schema` | `native/1.2`, `ecs/1.2` or `ocsf/1.2` |

A receiver must recompute the HMAC over the raw body bytes, compare in constant
time, and reject timestamps older than a few minutes (replay). In Python:

```python
import hmac, hashlib, time
def verify(secret: bytes, ts: str, body: bytes, sig: str) -> bool:
    if abs(time.time() - int(ts)) > 300:
        return False
    mac = hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("v1=" + mac, sig)
```

2xx is success; 400-level answers other than 401/403/408/429 reject the batch.

## Prometheus metrics

```toml
[metrics]
enabled = true
listen = "127.0.0.1:9475"
```

`GET /metrics` returns the Prometheus text format. The endpoint has no
authentication: keep it on loopback (or a management interface) and scrape
through a local agent (Prometheus agent mode, Grafana Alloy, an SSH tunnel). The
agent warns at startup when it listens on a non-loopback address.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `nexwarden_build_info` | gauge | `version` | Always 1. |
| `nexwarden_mode` | gauge | `mode` | 1 for the current mode. |
| `nexwarden_events_total` | counter | `type` | Events by type: `exec`, `exit`, or the hook (`connect4`, `listen`...). `rate()` = events/s. |
| `nexwarden_denies_total` | counter | `identity`, `exe`, `verdict` | `deny` (blocked) and `would_deny` (enforce would block), per identity. At most `max_identity_labels` identities; the rest are `identity="other"`. |
| `nexwarden_alerts_total` | counter | `rule` | Alerts raised, per rule. |
| `nexwarden_ringbuf_dropped_total` | counter | | Events lost because the kernel ring buffer was full. |
| `nexwarden_pipeline_dropped_total` | counter | | Events dropped because the pipeline queue was full. |
| `nexwarden_pipeline_queue_depth` / `_capacity` | gauge | | Events waiting between the ring buffer reader and the pipeline. |
| `nexwarden_enrich_cache_hits_total` / `_misses_total` | counter | `cache` | `process` (classified process cache) and `hash` (binary hash cache). |
| `nexwarden_policy_generation` | gauge | | Policy generation in the kernel (bumps on every install). |
| `nexwarden_policy_version`, `nexwarden_policy_entries`, `nexwarden_policy_error` | gauge | | Applied policy version, kernel entries, 1 if the last load failed. |
| `nexwarden_map_entries` / `nexwarden_map_capacity` | gauge | `map` | Kernel map usage (`IDENTITY`, `PROCESS_TABLE`, `POLICY_0`, `POLICY_1`), counted every `map_usage_interval_secs`. |
| `nexwarden_sink_*` | | `sink`, `type` | Per sink: `sent_total`, `failures_total`, `rejected_total`, `queue_dropped_total`, `spooled_total`, `spool_dropped_total`, `spool_bytes`, `queue_depth`, `queue_capacity`, `up`. |
| `nexwarden_agent_*` | | | Every internal counter of the periodic `metrics` log line. |

Suggested alerts: `increase(nexwarden_ringbuf_dropped_total[5m]) > 0`,
`nexwarden_sink_up == 0` for 10m, `nexwarden_policy_error == 1`,
`nexwarden_map_entries / nexwarden_map_capacity > 0.9`,
`increase(nexwarden_alerts_total{rule="threat_intel"}[5m]) > 0`.

### Grafana

Import [deploy/grafana/nexwarden.json](https://github.com/NexKernelSecurity/NexWarden/blob/main/deploy/grafana/nexwarden.json)
(Dashboards → New → Import) and pick the Prometheus data source. It shows mode
and policy state, events/s by type, alerts by rule, denies by identity, drops,
queue depth, cache hit rate, map usage and per-sink delivery.
