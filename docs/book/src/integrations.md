# Integrations

NexWarden fits into what you already run: your SIEM, your metrics, your
deployment tooling. Nothing here is needed for enforcement, and no integration
can slow it down: export never blocks the pipeline or the kernel.

## SIEM and log pipelines

Events (connections, decisions, alerts, security events) can be sent to several
destinations at once, each with its own queue, filter, redaction and disk spool
for outages:

| Destination | Sink | Format |
|---|---|---|
| Any log shipper (Filebeat, Fluent Bit, Vector) | `file` | JSON lines, rotated |
| Syslog servers, SIEMs that take CEF | `syslog` | RFC 5424 or CEF, over UDP, TCP or TLS |
| Wazuh | `wazuh` | Wazuh manager; decoders and rules in [`deploy/wazuh/`](https://github.com/NexKernelSecurity/NexWarden/tree/main/deploy/wazuh) |
| Elasticsearch, OpenSearch | `elasticsearch` | Bulk API, ECS field names |
| Splunk | `splunk` | HTTP Event Collector |
| OpenTelemetry collectors | `otlp` | OTLP/gRPC logs |
| Anything with an HTTP endpoint (SOAR, chat-ops) | `webhook` | JSON, HMAC-SHA256 signed |

Every exported field is documented in [Events and alerts](EVENTS.md), with ECS
and OCSF mappings. Configuration of each sink: [Export and metrics](EXPORT.md).

A minimal Wazuh setup:

```toml
[[sink.wazuh]]
address = "wazuh-manager.plant.local:514"
protocol = "tcp"
```

## Metrics and dashboards

`nexwardend` serves Prometheus metrics (`[metrics] enabled = true`, on loopback
by default): events, decisions and denies per identity, alerts per rule, event
loss, kernel map usage, policy generation and per-sink export health. A Grafana
dashboard is in
[`deploy/grafana/nexwarden.json`](https://github.com/NexKernelSecurity/NexWarden/blob/main/deploy/grafana/nexwarden.json).

Metrics worth an alert:

- `nexwarden_tamper_detected_total` increasing: someone interfered with the
  agent's kernel programs or maps.
- `nexwarden_denies_total` increasing after a change: a deploy needs a policy
  update.
- `nexwarden_ringbuf_dropped_total` or `nexwarden_pipeline_dropped_total`
  increasing: the host produces more events than the agent
  keeps up with (the decisions themselves are unaffected).

## Deployment

- **systemd** on any distribution: the .deb and .rpm packages, or the tarball
  ([Installing](INSTALL.md)).
- **Configuration management** (Ansible, Salt, Puppet): install the package,
  template `/etc/nexwarden/config.toml` and the policy file (`policy.path`), and
  `systemctl reload nexwardend`. Mode and policy can also be set through the CLI
  from your automation; every change is audited.
- **Kubernetes:** the Helm chart in
  [`deploy/helm/nexwarden`](https://github.com/NexKernelSecurity/NexWarden/tree/main/deploy/helm/nexwarden)
  runs one privileged agent per node; the chart's `config` and `policy` values
  become its config and policy ([Installing](INSTALL.md#kubernetes)).
- **Containers without an orchestrator:** the image
  `ghcr.io/nexkernelsecurity/nexwarden` ([Installing](INSTALL.md#container-image)).

## Automation

The CLI talks to the agent over a local gRPC API (`nexwarden.v1`, defined in
[`agent.proto`](https://github.com/NexKernelSecurity/NexWarden/blob/main/nexwarden-api/proto/nexwarden/v1/agent.proto)).
For scripts, every command takes `--json` or `--yaml`, and exit codes are
stable ([CLI](CLI.md)):

```sh
# In a deployment pipeline: exit 6 means the new policy would block observed traffic.
nexwarden policy diff policy.yaml --days 7 --json > diff.json
```

Policies are plain YAML with a JSON Schema (`nexwarden policy schema`), so they
can be linted in CI (`nexwarden policy lint` works without an agent), reviewed in
pull requests, and signed with minisign before they reach a host.
