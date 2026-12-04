// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! The exported event schema (docs/EVENTS.md): the native v1 event, built by the
//! pipeline as JSON, and its renderings as ECS, OCSF and CEF.
//!
//! Every mapping reads the native event, so a field added there only needs a line
//! here and in docs/EVENTS.md (a test checks that every emitted field is documented).

use std::net::SocketAddr;

use serde_json::{Map, Value, json};

/// Version of the native schema (`schema_version`). Minor: fields added; major:
/// a field renamed, removed or changing type.
pub const SCHEMA_VERSION: &str = "1.2";
/// ECS version the `ecs` rendering follows.
pub const ECS_VERSION: &str = "8.17.0";
/// OCSF version the `ocsf` rendering follows.
pub const OCSF_VERSION: &str = "1.4.0";
/// Agent version reported in ECS `agent.version`, OCSF `metadata.product` and CEF.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Rendering of an event for a sink.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// The native v1 event.
    #[default]
    Native,
    /// Elastic Common Schema.
    Ecs,
    /// Open Cybersecurity Schema Framework.
    Ocsf,
}

/// Renders `v` in `f`.
pub fn render(f: Format, v: &Value) -> Value {
    match f {
        Format::Native => v.clone(),
        Format::Ecs => ecs(v),
        Format::Ocsf => ocsf(v),
    }
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn n(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

/// The native event type: `exec`, `exit`, `connect`, `modbus` or `alert`.
pub fn kind(v: &Value) -> &str {
    s(v, "event").unwrap_or("unknown")
}

/// Whether a network event was denied, or would have been in enforce mode.
pub fn is_decision(v: &Value) -> bool {
    s(v, "verdict") == Some("deny") || flag(v, "would_deny") || flag(v, "audit_rule")
}

fn flag(v: &Value, name: &str) -> bool {
    v.get("flags")
        .and_then(Value::as_array)
        .is_some_and(|f| f.iter().any(|x| x.as_str() == Some(name)))
}

fn endpoint(v: &Value, k: &str) -> Option<SocketAddr> {
    s(v, k)?.parse().ok()
}

/// Event time in Unix milliseconds (0 if the time does not parse).
pub fn unix_ms(v: &Value) -> i64 {
    s(v, "time")
        .and_then(|t| t.parse::<jiff::Timestamp>().ok())
        .map_or(0, |t| t.as_millisecond())
}

/// Severity: `low`, `medium`, `high` or `critical` for alerts, `medium` for
/// (would-be) denied connections, `high` for (would-be) denied Modbus requests,
/// otherwise `info`.
pub fn severity(v: &Value) -> &str {
    match kind(v) {
        "alert" => s(v, "severity").unwrap_or("medium"),
        "connect" if is_decision(v) => "medium",
        "modbus" if is_decision(v) => "high",
        "security" => "low",
        _ => "info",
    }
}

/// Severity on syslog's scale (RFC 5424: 2 critical .. 6 informational).
pub fn syslog_severity(v: &Value) -> u8 {
    match severity(v) {
        "critical" => 2,
        "high" => 3,
        "medium" => 4,
        "low" => 5,
        _ => 6,
    }
}

/// CEF severity (0..10).
fn cef_severity(v: &Value) -> u8 {
    match severity(v) {
        "critical" => 10,
        "high" => 8,
        "medium" => 5,
        "low" => 3,
        _ => 1,
    }
}

fn process_name(v: &Value) -> &str {
    s(v, "exe").or_else(|| s(v, "comm")).unwrap_or("?")
}

/// One-line human summary (syslog MSG, OTLP body, alert text).
pub fn message(v: &Value) -> String {
    let pid = n(v, "tgid").unwrap_or(0);
    let who = format!("{}[{pid}]", process_name(v));
    match kind(v) {
        "exec" => format!("exec {who}"),
        "exit" => format!("exit {who}"),
        "alert" => s(v, "summary").map_or_else(|| format!("alert {who}"), str::to_owned),
        "security" => {
            let action = s(v, "action").unwrap_or("security");
            match (n(v, "target"), s(v, "op")) {
                (Some(t), _) => format!("{action} {who} -> pid {t}"),
                (None, Some(op)) => format!("{action} {op} {who}"),
                (None, None) => format!("{action} {who}"),
            }
        }
        _ => {
            let modbus = modbus_action(v);
            let hook = modbus.as_deref().or(s(v, "hook")).unwrap_or("");
            let verdict = if flag(v, "would_deny") {
                "would_deny"
            } else {
                s(v, "verdict").unwrap_or("allow")
            };
            match (s(v, "local"), s(v, "remote")) {
                (_, Some(r)) if s(v, "direction") == Some("inbound") => {
                    format!(
                        "{verdict} {hook} {who} {} <- {r}",
                        s(v, "local").unwrap_or("?")
                    )
                }
                (l, Some(r)) => format!("{verdict} {hook} {who} {} -> {r}", l.unwrap_or("?")),
                (Some(l), None) => format!("{hook} {who} {l}"),
                (None, None) => format!("{hook} {who}"),
            }
        }
    }
}

/// `modbus <function> unit <id>` (or `modbus <status>`) for Modbus events.
fn modbus_action(v: &Value) -> Option<String> {
    if kind(v) != "modbus" {
        return None;
    }
    Some(match (s(v, "modbus_function"), n(v, "modbus_unit_id")) {
        (Some(f), Some(u)) => format!("modbus {f} unit {u}"),
        _ => format!("modbus {}", s(v, "modbus_status").unwrap_or("frame")),
    })
}

/// Native fields ECS and OCSF have no place for, kept under `nexwarden`.
const UNMAPPED: [&str; 13] = [
    "action",
    "op",
    "target",
    "target_identity_id",
    "check",
    "modbus_message",
    "modbus_status",
    "modbus_transaction",
    "modbus_length",
    "modbus_unit_id",
    "modbus_function_code",
    "modbus_function",
    "modbus_exception",
];

/// (source, destination) as the network sees them: the initiator is the source.
fn src_dst(v: &Value) -> (Option<SocketAddr>, Option<SocketAddr>) {
    let (l, r) = (endpoint(v, "local"), endpoint(v, "remote"));
    if s(v, "direction") == Some("inbound") {
        (r, l)
    } else {
        (l, r)
    }
}

fn ip_str(a: &SocketAddr) -> String {
    match a.ip() {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| v6.to_string(), |v4| v4.to_string()),
        ip => ip.to_string(),
    }
}

/// Inserts `value` at a dotted path, creating objects on the way; nulls are skipped.
fn put(root: &mut Map<String, Value>, path: &str, value: impl Into<Value>) {
    let value = value.into();
    if value.is_null() {
        return;
    }
    let mut parts = path.split('.').peekable();
    let mut cur = root;
    while let Some(p) = parts.next() {
        if parts.peek().is_none() {
            cur.insert(p.to_owned(), value);
            return;
        }
        let next = cur
            .entry(p.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !next.is_object() {
            *next = Value::Object(Map::new());
        }
        let Some(obj) = next.as_object_mut() else {
            return;
        };
        cur = obj;
    }
}

fn opt(v: &Value, k: &str) -> Value {
    v.get(k).cloned().unwrap_or(Value::Null)
}

/// The event in Elastic Common Schema.
pub fn ecs(v: &Value) -> Value {
    let mut m = Map::new();
    let kind = kind(v);
    put(&mut m, "@timestamp", opt(v, "time"));
    put(&mut m, "ecs.version", ECS_VERSION);
    put(&mut m, "message", message(v));
    put(&mut m, "event.id", opt(v, "id"));
    put(&mut m, "event.module", "nexwarden");
    put(&mut m, "event.dataset", "nexwarden.events");
    put(
        &mut m,
        "event.kind",
        if kind == "alert" { "alert" } else { "event" },
    );
    put(&mut m, "agent.type", "nexwarden");
    put(&mut m, "agent.version", AGENT_VERSION);
    put(&mut m, "host.name", opt(v, "host"));
    put(&mut m, "host.hostname", opt(v, "host"));
    // Process and user.
    put(&mut m, "process.pid", opt(v, "tgid"));
    put(&mut m, "process.parent.pid", opt(v, "ppid"));
    put(&mut m, "process.name", opt(v, "comm"));
    put(&mut m, "process.executable", opt(v, "exe"));
    put(&mut m, "process.hash.sha256", opt(v, "sha256"));
    if let Some(args) = v.get("args").and_then(Value::as_array) {
        put(&mut m, "process.args", Value::Array(args.clone()));
        put(&mut m, "process.args_count", args.len());
        let line: Vec<&str> = args.iter().filter_map(Value::as_str).collect();
        put(&mut m, "process.command_line", line.join(" "));
    }
    put(
        &mut m,
        "user.id",
        v.get("uid").map(|u| Value::from(u.to_string())),
    );
    put(&mut m, "user.name", opt(v, "user"));
    put(
        &mut m,
        "group.id",
        v.get("gid").map(|g| Value::from(g.to_string())),
    );
    put(&mut m, "group.name", opt(v, "group"));
    if let Some(c) = v.get("container").filter(|c| c.is_object()) {
        put(&mut m, "container.id", opt(c, "id"));
        put(&mut m, "container.runtime", opt(c, "runtime"));
        put(&mut m, "container.image.name", opt(c, "image"));
        put(&mut m, "orchestrator.namespace", opt(c, "namespace"));
        put(&mut m, "orchestrator.resource.name", opt(c, "pod"));
        if c.get("pod").is_some() {
            put(&mut m, "orchestrator.type", "kubernetes");
            put(&mut m, "orchestrator.resource.type", "pod");
        }
    }
    // Event classification.
    let denied = s(v, "verdict") == Some("deny");
    match kind {
        "exec" => {
            put(&mut m, "event.category", json!(["process"]));
            put(&mut m, "event.type", json!(["start"]));
            put(&mut m, "event.action", "exec");
        }
        "exit" => {
            put(&mut m, "event.category", json!(["process"]));
            put(&mut m, "event.type", json!(["end"]));
            put(&mut m, "event.action", "exit");
        }
        "security" => {
            put(&mut m, "event.category", json!(["process"]));
            put(&mut m, "event.type", json!(["access"]));
            put(&mut m, "event.action", opt(v, "action"));
            put(&mut m, "process.target.pid", opt(v, "target"));
        }
        _ => {
            let hook = s(v, "hook").unwrap_or(kind);
            if kind == "modbus" {
                put(&mut m, "network.protocol", "modbus");
            }
            let ty = if denied {
                json!(["connection", "denied"])
            } else if hook == "sock_create" || hook == "packet_socket" {
                json!(["creation"])
            } else {
                json!(["connection", "start"])
            };
            put(&mut m, "event.category", json!(["network"]));
            put(&mut m, "event.type", ty);
            put(&mut m, "event.action", hook);
            put(
                &mut m,
                "event.outcome",
                if denied { "failure" } else { "success" },
            );
        }
    }
    if kind == "alert" {
        put(&mut m, "event.category", json!(["intrusion_detection"]));
        put(&mut m, "event.type", json!(["indicator"]));
        put(&mut m, "event.action", opt(v, "rule"));
        put(&mut m, "event.severity", syslog_severity(v));
        put(&mut m, "rule.id", opt(v, "rule"));
        put(&mut m, "rule.name", opt(v, "rule"));
        put(&mut m, "rule.description", opt(v, "summary"));
        put(&mut m, "rule.ruleset", "nexwarden");
        put(&mut m, "threat.indicator.ip", opt(v, "indicator"));
    }
    // Network.
    match s(v, "direction") {
        Some("outbound") => put(&mut m, "network.direction", "egress"),
        Some("inbound") => put(&mut m, "network.direction", "ingress"),
        _ => {}
    }
    if let Some(p) = s(v, "protocol").filter(|p| *p != "-") {
        put(&mut m, "network.transport", p);
    }
    let (src, dst) = src_dst(v);
    let mut related = Vec::new();
    for (side, a) in [("source", src), ("destination", dst)] {
        if let Some(a) = a {
            if s(v, "remote").is_none() {
                continue; // listen / socket creation: no connection
            }
            let ip = ip_str(&a);
            put(&mut m, &format!("{side}.ip"), ip.clone());
            put(&mut m, &format!("{side}.port"), a.port());
            if !a.ip().is_unspecified() {
                related.push(Value::from(ip));
            }
        }
    }
    if s(v, "hook") == Some("listen")
        && let Some(l) = endpoint(v, "local")
    {
        put(&mut m, "server.ip", ip_str(&l));
        put(&mut m, "server.port", l.port());
    }
    if let Some(a) = src.or(dst) {
        put(
            &mut m,
            "network.type",
            if a.is_ipv4() || ip_str(&a).contains('.') {
                "ipv4"
            } else {
                "ipv6"
            },
        );
    }
    if !related.is_empty() {
        put(&mut m, "related.ip", Value::Array(related));
    }
    if let Some(u) = s(v, "user") {
        put(&mut m, "related.user", json!([u]));
    }
    if let Some(h) = s(v, "sha256") {
        put(&mut m, "related.hash", json!([h]));
    }
    // Everything ECS has no field for.
    for k in [
        "schema_version",
        "identity_id",
        "identity",
        "hook",
        "verdict",
        "mode",
        "flags",
        "unit",
        "partial",
        "family",
        "ethertype",
        "ancestors",
        "kernel_identity_id",
        "trigger",
        "trigger_id",
        "severity",
    ]
    .into_iter()
    .chain(UNMAPPED)
    {
        if let Some(x) = v.get(k).filter(|x| !x.is_null()) {
            put(&mut m, &format!("nexwarden.{k}"), x.clone());
        }
    }
    Value::Object(m)
}

/// The event in OCSF: Network Activity (4001) for network events, Process
/// Activity (1007) for exec/exit, Detection Finding (2004) for alerts.
pub fn ocsf(v: &Value) -> Value {
    let kind = kind(v);
    let denied = s(v, "verdict") == Some("deny");
    let (class_uid, category_uid, activity_id, activity) = match kind {
        "exec" => (1007, 1, 1, "Launch"),
        "exit" => (1007, 1, 2, "Terminate"),
        "alert" => (2004, 2, 1, "Create"),
        "security" if v.get("target").is_some() => (1007, 1, 4, "Inject"),
        "security" => (1007, 1, 99, "Other"),
        _ if denied => (4001, 4, 5, "Refuse"),
        _ if s(v, "hook") == Some("listen") => (4001, 4, 7, "Listen"),
        _ if s(v, "remote").is_none() => (4001, 4, 99, "Other"),
        _ => (4001, 4, 1, "Open"),
    };
    let severity_id = match severity(v) {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    };
    let mut m = Map::new();
    put(&mut m, "class_uid", class_uid);
    put(&mut m, "category_uid", category_uid);
    put(&mut m, "activity_id", activity_id);
    put(&mut m, "activity_name", activity);
    put(&mut m, "type_uid", class_uid * 100 + activity_id);
    put(&mut m, "time", unix_ms(v));
    put(&mut m, "severity_id", severity_id);
    put(&mut m, "message", message(v));
    put(&mut m, "metadata.version", OCSF_VERSION);
    put(&mut m, "metadata.uid", opt(v, "id"));
    put(&mut m, "metadata.product.name", "NexWarden");
    put(&mut m, "metadata.product.vendor_name", "NEXKERNEL");
    put(&mut m, "metadata.product.version", AGENT_VERSION);
    put(&mut m, "device.hostname", opt(v, "host"));
    put(&mut m, "device.type_id", 0);
    // The process: the actor of network activity, the subject of process activity.
    let mut p = Map::new();
    put(&mut p, "pid", opt(v, "tgid"));
    put(&mut p, "name", opt(v, "comm"));
    put(&mut p, "file.path", opt(v, "exe"));
    if let Some(e) = s(v, "exe") {
        put(&mut p, "file.name", e.rsplit('/').next().unwrap_or(e));
    }
    if let Some(h) = s(v, "sha256") {
        put(
            &mut p,
            "file.hashes",
            json!([{ "algorithm_id": 3, "algorithm": "SHA-256", "value": h }]),
        );
    }
    if let Some(args) = v.get("args").and_then(Value::as_array) {
        let line: Vec<&str> = args.iter().filter_map(Value::as_str).collect();
        put(&mut p, "cmd_line", line.join(" "));
    }
    put(&mut p, "parent_process.pid", opt(v, "ppid"));
    put(
        &mut p,
        "user.uid",
        v.get("uid").map(|u| Value::from(u.to_string())),
    );
    put(&mut p, "user.name", opt(v, "user"));
    if let Some(c) = v.get("container").filter(|c| c.is_object()) {
        put(&mut p, "container.uid", opt(c, "id"));
        put(&mut p, "container.image.name", opt(c, "image"));
        put(&mut p, "container.runtime", opt(c, "runtime"));
    }
    let process = Value::Object(p);
    let mut user = Map::new();
    put(
        &mut user,
        "uid",
        v.get("uid").map(|u| Value::from(u.to_string())),
    );
    put(&mut user, "name", opt(v, "user"));
    let user = Value::Object(user);
    let (src, dst) = src_dst(v);
    let ep = |a: Option<SocketAddr>| a.map(|a| json!({ "ip": ip_str(&a), "port": a.port() }));
    let mut net = Map::new();
    if s(v, "remote").is_some() {
        put(&mut net, "src_endpoint", ep(src));
        put(&mut net, "dst_endpoint", ep(dst));
    } else if s(v, "hook") == Some("listen") {
        put(&mut net, "src_endpoint", ep(endpoint(v, "local")));
    }
    let mut conn = Map::new();
    match s(v, "direction") {
        Some("inbound") => put(&mut conn, "direction_id", 1),
        Some("outbound") => put(&mut conn, "direction_id", 2),
        _ => {}
    }
    if let Some(p) = s(v, "protocol").filter(|p| *p != "-") {
        put(&mut conn, "protocol_name", p);
    }
    match s(v, "family") {
        Some("inet") => put(&mut conn, "protocol_ver_id", 4),
        Some("inet6") => put(&mut conn, "protocol_ver_id", 6),
        _ => {}
    }
    if !conn.is_empty() {
        net.insert("connection_info".into(), Value::Object(conn));
    }
    match kind {
        "exec" | "exit" | "security" => {
            put(&mut m, "process", process);
            put(&mut m, "actor.user", user);
            put(&mut m, "status_id", 1);
        }
        "alert" => {
            put(&mut m, "finding_info.uid", opt(v, "id"));
            put(&mut m, "finding_info.title", opt(v, "summary"));
            put(&mut m, "finding_info.types", json!([s(v, "rule")]));
            put(&mut m, "finding_info.analytic.name", opt(v, "rule"));
            put(&mut m, "finding_info.analytic.type_id", 1);
            put(&mut m, "finding_info.analytic.type", "Rule");
            put(&mut m, "status_id", 1);
            let mut ev = net;
            ev.insert("process".into(), process);
            put(&mut m, "evidences", Value::Array(vec![Value::Object(ev)]));
        }
        _ => {
            put(&mut m, "actor.process", process);
            put(&mut m, "actor.user", user);
            for (k, x) in net {
                m.insert(k, x);
            }
            put(&mut m, "action_id", if denied { 2 } else { 1 });
            put(&mut m, "action", if denied { "Denied" } else { "Allowed" });
            put(&mut m, "disposition_id", if denied { 2 } else { 1 });
            put(&mut m, "status_id", if denied { 2 } else { 1 });
        }
    }
    let mut unmapped = Map::new();
    for k in [
        "schema_version",
        "identity_id",
        "identity",
        "hook",
        "verdict",
        "mode",
        "flags",
        "unit",
        "partial",
        "ethertype",
        "trigger",
        "trigger_id",
        "indicator",
    ]
    .into_iter()
    .chain(UNMAPPED)
    {
        if let Some(x) = v.get(k).filter(|x| !x.is_null()) {
            unmapped.insert(k.to_owned(), x.clone());
        }
    }
    put(&mut m, "unmapped.nexwarden", Value::Object(unmapped));
    Value::Object(m)
}

fn cef_header(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn cef_value(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// The event as one CEF line (`CEF:0|NEXKERNEL|NexWarden|...`).
pub fn cef(v: &Value) -> String {
    let kind = kind(v);
    let (sig, name) = match kind {
        "alert" => (
            s(v, "rule").unwrap_or("alert").to_owned(),
            s(v, "summary").unwrap_or("alert").to_owned(),
        ),
        "connect" => {
            let hook = s(v, "hook").unwrap_or("connect");
            let what = if s(v, "verdict") == Some("deny") {
                "denied"
            } else if flag(v, "would_deny") {
                "would be denied"
            } else {
                "allowed"
            };
            (format!("net:{hook}"), format!("{hook} {what}"))
        }
        "modbus" => {
            let what = if s(v, "verdict") == Some("deny") {
                "denied"
            } else if flag(v, "would_deny") || flag(v, "audit_rule") {
                "violation"
            } else {
                "allowed"
            };
            let f = s(v, "modbus_function")
                .or(s(v, "modbus_status"))
                .unwrap_or("frame");
            (format!("ot:modbus:{f}"), format!("modbus {f} {what}"))
        }
        "security" => {
            let action = s(v, "action").unwrap_or("security");
            (format!("sec:{action}"), format!("process {action}"))
        }
        k => (format!("proc:{k}"), format!("process {k}")),
    };
    let mut ext: Vec<(&str, String)> = vec![("rt", unix_ms(v).to_string())];
    let mut add = |k: &'static str, x: Option<String>| {
        if let Some(x) = x {
            ext.push((k, x));
        }
    };
    let (src, dst) = src_dst(v);
    if s(v, "remote").is_some() {
        add("src", src.as_ref().map(ip_str));
        add("spt", src.map(|a| a.port().to_string()));
        add("dst", dst.as_ref().map(ip_str));
        add("dpt", dst.map(|a| a.port().to_string()));
    }
    add(
        "proto",
        s(v, "protocol")
            .filter(|p| *p != "-")
            .map(str::to_uppercase),
    );
    add(
        "deviceDirection",
        match s(v, "direction") {
            Some("inbound") => Some("0".into()),
            Some("outbound") => Some("1".into()),
            _ => None,
        },
    );
    add("act", s(v, "verdict").map(str::to_owned));
    add("dvchost", s(v, "host").map(str::to_owned));
    add("spid", n(v, "tgid").map(|p| p.to_string()));
    add("sproc", s(v, "comm").map(str::to_owned));
    add("suid", v.get("uid").map(|u| u.to_string()));
    add("suser", s(v, "user").map(str::to_owned));
    add("filePath", s(v, "exe").map(str::to_owned));
    add("fileHash", s(v, "sha256").map(str::to_owned));
    add("externalId", s(v, "id").map(str::to_owned));
    add("msg", Some(message(v)));
    add("cs1Label", n(v, "identity_id").map(|_| "identityId".into()));
    add("cs1", n(v, "identity_id").map(|i| format!("{i:016x}")));
    add("cs2Label", s(v, "unit").map(|_| "systemdUnit".into()));
    add("cs2", s(v, "unit").map(str::to_owned));
    add(
        "cs3Label",
        v.get("flags")
            .filter(|f| f.as_array().is_some_and(|a| !a.is_empty()))
            .map(|_| "flags".into()),
    );
    add(
        "cs3",
        v.get("flags")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            }),
    );
    add(
        "cs4Label",
        n(v, "modbus_unit_id").map(|_| "modbusUnitId".into()),
    );
    add("cs4", n(v, "modbus_unit_id").map(|u| u.to_string()));
    add(
        "cn1Label",
        n(v, "modbus_function_code").map(|_| "modbusFunctionCode".into()),
    );
    add("cn1", n(v, "modbus_function_code").map(|f| f.to_string()));
    let ext: Vec<String> = ext
        .iter()
        .map(|(k, x)| format!("{k}={}", cef_value(x)))
        .collect();
    format!(
        "CEF:0|NEXKERNEL|NexWarden|{}|{}|{}|{}|{}",
        cef_header(AGENT_VERSION),
        cef_header(&sig),
        cef_header(&name),
        cef_severity(v),
        ext.join(" ")
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A denied outbound connection, as the pipeline emits it.
    pub fn connect() -> Value {
        json!({
            "event": "connect", "schema_version": SCHEMA_VERSION, "id": "5f0c1d2e3a4b5c6d-17",
            "time": "2026-12-04T10:00:00.123456Z", "host": "hmi-01", "hook": "connect4",
            "tgid": 4242, "ppid": 1, "comm": "curl", "exe": "/usr/bin/curl", "sha256": "ab".repeat(32),
            "uid": 1000, "user": "operator", "unit": null, "container": null, "partial": false,
            "identity_id": 77, "identity": { "exe": "/usr/bin/curl", "id": 77 },
            "direction": "outbound", "family": "inet", "protocol": "tcp", "verdict": "deny",
            "mode": "enforce", "flags": ["no_rule"], "local": "10.0.0.5:51000", "remote": "93.184.216.34:443",
        })
    }

    #[test]
    fn ecs_maps_a_denied_connection() {
        let e = ecs(&connect());
        assert_eq!(e["@timestamp"], "2026-12-04T10:00:00.123456Z");
        assert_eq!(e["event"]["type"], json!(["connection", "denied"]));
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["source"]["ip"], "10.0.0.5");
        assert_eq!(e["destination"]["port"], 443);
        assert_eq!(e["network"]["direction"], "egress");
        assert_eq!(e["network"]["type"], "ipv4");
        assert_eq!(e["process"]["executable"], "/usr/bin/curl");
        assert_eq!(e["user"]["id"], "1000");
        assert_eq!(e["related"]["ip"], json!(["10.0.0.5", "93.184.216.34"]));
        assert_eq!(e["nexwarden"]["identity_id"], 77);
    }

    #[test]
    fn inbound_swaps_source_and_destination() {
        let mut v = connect();
        v["direction"] = "inbound".into();
        v["hook"] = "inet_accept".into();
        v["verdict"] = "allow".into();
        v["local"] = "10.0.0.5:502".into();
        v["remote"] = "10.0.0.9:40000".into();
        let e = ecs(&v);
        assert_eq!(
            (e["source"]["ip"].clone(), e["destination"]["port"].clone()),
            (json!("10.0.0.9"), json!(502))
        );
        let o = ocsf(&v);
        assert_eq!(o["connection_info"]["direction_id"], 1);
        assert_eq!(o["src_endpoint"]["ip"], "10.0.0.9");
        assert_eq!(o["activity_id"], 1);
    }

    #[test]
    fn ocsf_maps_network_activity() {
        let o = ocsf(&connect());
        assert_eq!(o["class_uid"], 4001);
        assert_eq!(o["type_uid"], 400105);
        assert_eq!(o["time"], 1_796_378_400_123i64);
        assert_eq!(o["action_id"], 2);
        assert_eq!(
            o["dst_endpoint"],
            json!({ "ip": "93.184.216.34", "port": 443 })
        );
        assert_eq!(
            o["actor"]["process"]["file"]["hashes"][0]["algorithm_id"],
            3
        );
        assert_eq!(o["metadata"]["uid"], "5f0c1d2e3a4b5c6d-17");
        assert_eq!(o["unmapped"]["nexwarden"]["identity_id"], 77);
    }

    #[test]
    fn ipv6_endpoints() {
        let mut v = connect();
        v["family"] = "inet6".into();
        v["local"] = "[fd00::5]:51000".into();
        v["remote"] = "[2606:4700::1111]:53".into();
        let e = ecs(&v);
        assert_eq!(e["destination"]["ip"], "2606:4700::1111");
        assert_eq!(e["network"]["type"], "ipv6");
        assert_eq!(ocsf(&v)["connection_info"]["protocol_ver_id"], 6);
    }

    #[test]
    fn cef_escapes_and_maps() {
        let mut v = connect();
        v["comm"] = "a|b=c".into();
        let c = cef(&v);
        assert!(c.starts_with("CEF:0|NEXKERNEL|NexWarden|"), "{c}");
        assert!(c.contains("|net:connect4|connect4 denied|5|"), "{c}");
        assert!(
            c.contains(" src=10.0.0.5 spt=51000 dst=93.184.216.34 dpt=443 proto=TCP"),
            "{c}"
        );
        assert!(c.contains("sproc=a|b\\=c"), "{c}");
        assert!(c.contains("act=deny"), "{c}");
        assert!(c.contains("cs1=000000000000004d"), "{c}");
    }

    #[test]
    fn messages() {
        assert_eq!(
            message(&connect()),
            "deny connect4 /usr/bin/curl[4242] 10.0.0.5:51000 -> 93.184.216.34:443"
        );
        let l = json!({ "event": "connect", "hook": "listen", "tgid": 7, "comm": "nc", "local": "0.0.0.0:4444" });
        assert_eq!(message(&l), "listen nc[7] 0.0.0.0:4444");
        assert_eq!(ocsf(&l)["activity_id"], 7);
        assert_eq!(ecs(&l)["server"]["port"], 4444);
    }
}
