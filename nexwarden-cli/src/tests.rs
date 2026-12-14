// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! CLI snapshot tests (insta) against a mock API server on a temporary socket.
//! Review changed snapshots, then accept them with `INSTA_UPDATE=always cargo test`.

use std::{collections::HashMap, path::Path, pin::Pin};

use clap::Parser as _;
use nexwarden_api::v1::{
    self as pb,
    agent_server::{Agent, AgentServer},
};
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use super::*;

const T0: u64 = 1_796_000_000_000; // 2026-11-30T...

/// Canned answers; `deny` makes every mutating call fail as for a non-root caller.
struct Mock {
    deny: bool,
}

fn denied() -> Status {
    Status::permission_denied("this call changes the agent: root only")
}

fn blocked() -> Vec<pb::BlockedFlow> {
    vec![pb::BlockedFlow {
        exe: "/usr/bin/curl".into(),
        user: "root".into(),
        direction: "outbound".into(),
        protocol: "tcp".into(),
        peer: "93.184.216.34/32".into(),
        name: "example.com".into(),
        port: 443,
        count: 7,
        last_ms: T0,
    }]
}

fn version(v: u64, name: &str, current: bool) -> pb::PolicyVersion {
    pb::PolicyVersion {
        version: v,
        name: name.into(),
        applied_ms: T0 + v * 60_000,
        applied_by: "root".into(),
        source: format!("/etc/nexwarden/{name}.yaml"),
        sha256: format!("{v:0>64}"),
        rules: 3,
        current,
    }
}

type Events = Pin<Box<dyn Stream<Item = Result<pb::Event, Status>> + Send>>;

#[tonic::async_trait]
impl Agent for Mock {
    async fn status(
        &self,
        _: Request<pb::StatusRequest>,
    ) -> Result<Response<pb::StatusResponse>, Status> {
        Ok(Response::new(pb::StatusResponse {
            version: "0.1.0".into(),
            mode: "enforce".into(),
            mode_source: "nexwarden mode".into(),
            unknown_action: "allow".into(),
            uptime_secs: 93_784,
            kernel: Some(pb::KernelInfo {
                release: "5.15.0-203-generic".into(),
                features: vec![
                    pb::Feature {
                        name: "btf".into(),
                        available: true,
                        detail: "/sys/kernel/btf/vmlinux".into(),
                    },
                    pb::Feature {
                        name: "bpf_lsm".into(),
                        available: false,
                        detail: "BPF LSM (boot with lsm=...,bpf)".into(),
                    },
                ],
            }),
            programs: vec!["nw_exec".into(), "nw_connect4".into(), "nw_recvmsg4".into()],
            loss: Some(pb::EventLoss {
                kernel_dropped: 0,
                channel_dropped: 12,
                events_read: 48_210,
            }),
            policy: Some(pb::PolicyInfo {
                name: "plant-a".into(),
                version: 3,
                source: "/var/lib/nexwarden/policies/3.yaml".into(),
                generation: 9,
                entries: 214,
                covered: 6,
                dns_resolved: 4,
                dns_learned: 2,
                error: String::new(),
            }),
            metrics: HashMap::from([("events_read".into(), 48_210)]),
        }))
    }

    type EventsStream = Events;

    async fn events(&self, req: Request<pb::EventsRequest>) -> Result<Response<Events>, Status> {
        let r = req.into_inner();
        let ev =
            |t: u64, pid: u32, exe: &str, remote: &str, verdict: &str, flags: &[&str]| pb::Event {
                time: output::time(T0 + t),
                tgid: pid,
                comm: exe.rsplit('/').next().unwrap_or_default().into(),
                exe: exe.into(),
                identity_id: 42,
                hook: "connect4".into(),
                direction: "outbound".into(),
                protocol: "tcp".into(),
                local: "10.0.0.5:51000".into(),
                remote: remote.into(),
                verdict: verdict.into(),
                mode: "enforce".into(),
                flags: flags.iter().map(|f| (*f).into()).collect(),
                json: "{}".into(),
            };
        let all = vec![
            ev(
                0,
                812,
                "/opt/historian/bin/collector",
                "10.20.0.7:502",
                "allow",
                &[],
            ),
            ev(
                1_000,
                977,
                "/usr/bin/curl",
                "93.184.216.34:443",
                "deny",
                &["would_deny", "no_rule"],
            ),
            ev(
                2_000,
                812,
                "/opt/historian/bin/collector",
                "10.20.0.8:502",
                "allow",
                &[],
            ),
        ];
        let out: Vec<Result<pb::Event, Status>> = all
            .into_iter()
            .filter(|e| r.verdict.is_empty() || e.verdict == r.verdict)
            .filter(|e| r.process.is_empty() || e.exe.contains(&r.process))
            .map(Ok)
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(out))))
    }

    async fn procs(
        &self,
        _: Request<pb::ProcsRequest>,
    ) -> Result<Response<pb::ProcsResponse>, Status> {
        Ok(Response::new(pb::ProcsResponse {
            identities: vec![
                pb::Identity {
                    id: 42,
                    exe: "/opt/historian/bin/collector".into(),
                    sha256: "ab".repeat(32),
                    unit: "historian.service".into(),
                    image: String::new(),
                    user: "scada".into(),
                    partial: false,
                    first_seen_ms: T0,
                    flows: 2,
                    connections: 1_204,
                    last_seen_ms: T0 + 5_000,
                },
                pb::Identity {
                    id: 7,
                    exe: "/usr/bin/curl".into(),
                    sha256: String::new(),
                    unit: String::new(),
                    image: String::new(),
                    user: "root".into(),
                    partial: true,
                    first_seen_ms: T0,
                    flows: 1,
                    connections: 7,
                    last_seen_ms: T0 + 1_000,
                },
            ],
        }))
    }

    async fn flows(
        &self,
        req: Request<pb::FlowsRequest>,
    ) -> Result<Response<pb::FlowsResponse>, Status> {
        if req.get_ref().identity != "42"
            && !"/opt/historian/bin/collector".contains(&req.get_ref().identity)
        {
            return Err(Status::not_found(format!(
                "no identity matches {:?}",
                req.get_ref().identity
            )));
        }
        let f = |peer: &str, name: &str, port: u32, count: u64| pb::Flow {
            identity: 42,
            exe: "/opt/historian/bin/collector".into(),
            direction: "outbound".into(),
            protocol: "tcp".into(),
            peer: peer.into(),
            name: name.into(),
            port,
            count,
            first_ms: T0,
            last_ms: T0 + 5_000,
        };
        Ok(Response::new(pb::FlowsResponse {
            flows: vec![
                f("10.20.0.0/24", "", 502, 1_200),
                f("10.0.0.53/32", "hist.plant.local", 5432, 4),
            ],
        }))
    }

    async fn ot_assets(
        &self,
        req: Request<pb::OtAssetsRequest>,
    ) -> Result<Response<pb::OtAssetsResponse>, Status> {
        let a = |peer: &str,
                 protocol: &str,
                 port: u32,
                 exe: &str,
                 units: Vec<u32>,
                 functions: Vec<u32>| pb::OtAsset {
            peer: peer.into(),
            protocol: protocol.into(),
            transport: "tcp".into(),
            port,
            direction: "outbound".into(),
            identity: 42,
            exe: exe.into(),
            user: "historian".into(),
            first_ms: T0,
            last_ms: T0 + 5_000,
            count: 1_200,
            units,
            functions,
        };
        let mut assets = vec![
            a(
                "10.20.0.11",
                "modbus-tcp",
                502,
                "/opt/historian/bin/collector",
                vec![1, 2],
                vec![3, 4],
            ),
            a("10.20.0.30", "opc-ua", 4840, "", vec![], vec![]),
        ];
        if req.get_ref().since_days == 1 {
            assets.truncate(1);
        }
        Ok(Response::new(pb::OtAssetsResponse { assets }))
    }

    async fn export(
        &self,
        _: Request<pb::ExportRequest>,
    ) -> Result<Response<pb::ExportResponse>, Status> {
        Ok(Response::new(pb::ExportResponse {
            observed_json: serde_json::to_string(&observed()).unwrap_or_default(),
        }))
    }

    async fn list_policies(
        &self,
        _: Request<pb::ListPoliciesRequest>,
    ) -> Result<Response<pb::ListPoliciesResponse>, Status> {
        Ok(Response::new(pb::ListPoliciesResponse {
            versions: vec![
                version(3, "plant-a", true),
                version(2, "plant-a", false),
                version(1, "learned", false),
            ],
        }))
    }

    async fn set_mode(
        &self,
        req: Request<pb::SetModeRequest>,
    ) -> Result<Response<pb::SetModeResponse>, Status> {
        let r = req.into_inner();
        if self.deny && !r.dry_run {
            return Err(denied());
        }
        let enforce = r.mode == "enforce";
        Ok(Response::new(pb::SetModeResponse {
            previous: "audit".into(),
            mode: if r.reset { "learn".into() } else { r.mode },
            applied: !r.dry_run,
            would_block: if enforce { blocked() } else { Vec::new() },
            would_block_connections: if enforce { 7 } else { 0 },
        }))
    }

    async fn apply_policy(
        &self,
        req: Request<pb::ApplyPolicyRequest>,
    ) -> Result<Response<pb::ApplyPolicyResponse>, Status> {
        let r = req.into_inner();
        if self.deny && !r.dry_run {
            return Err(denied());
        }
        let p = nexwarden_policy::from_str(&r.yaml, &r.source)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let mut v = version(4, &p.metadata.name, true);
        v.rules = p.rules.len() as u32;
        Ok(Response::new(pb::ApplyPolicyResponse {
            version: Some(v),
            lint: vec![],
            generation: if r.dry_run { 0 } else { 10 },
        }))
    }

    async fn rollback_policy(
        &self,
        _: Request<pb::RollbackPolicyRequest>,
    ) -> Result<Response<pb::RollbackPolicyResponse>, Status> {
        if self.deny {
            return Err(denied());
        }
        Ok(Response::new(pb::RollbackPolicyResponse {
            from_version: 3,
            version: Some(version(2, "plant-a", true)),
            generation: 10,
        }))
    }
}

/// What the mock agent observed: the historian talks Modbus to four PLCs and to
/// its database by name; curl went to example.com.
fn observed() -> Observed {
    use nexwarden_policy::{
        ProcessIdentity,
        net::{Cidr, Direction, addr16},
        observed::{ObservedFlow, ObservedIdentity, ObservedName},
    };
    let ident = |exe: &str, unit: Option<&str>, user: &str| ProcessIdentity {
        exe: exe.into(),
        sha256: Some("ab".repeat(32)),
        unit: unit.map(Into::into),
        container_image: None,
        user: Some(user.into()),
    };
    let collector = ident(
        "/opt/historian/bin/collector",
        Some("historian.service"),
        "scada",
    );
    let curl = ident("/usr/bin/curl", None, "root");
    let host = |s: &str| Cidr::host(addr16(s.parse().unwrap()));
    let flow = |id: u64, peer: &str, port: u16, count: u64| ObservedFlow {
        identity: id,
        direction: Direction::Outbound,
        protocol: 6,
        peer: host(peer),
        port,
        count,
        first_ms: T0,
        last_ms: T0 + 5_000,
    };
    let (c, u) = (collector.id(), curl.id());
    Observed {
        now_ms: T0 + 10_000,
        identities: vec![
            ObservedIdentity {
                id: c,
                identity: collector,
                partial: false,
                first_seen_ms: T0,
            },
            ObservedIdentity {
                id: u,
                identity: curl,
                partial: false,
                first_seen_ms: T0,
            },
        ],
        flows: vec![
            flow(c, "10.20.0.7", 502, 300),
            flow(c, "10.20.0.8", 502, 300),
            flow(c, "10.20.0.9", 502, 300),
            flow(c, "10.20.0.10", 502, 300),
            flow(c, "10.0.0.53", 5432, 4),
            flow(u, "93.184.216.34", 443, 7),
        ],
        names: vec![
            ObservedName {
                addr: addr16("10.0.0.53".parse().unwrap()),
                name: "hist.plant.local".into(),
                last_ms: T0,
            },
            ObservedName {
                addr: addr16("93.184.216.34".parse().unwrap()),
                name: "example.com".into(),
                last_ms: T0,
            },
        ],
    }
}

async fn mock(dir: &Path, deny: bool) -> std::path::PathBuf {
    let sock = dir.join("api.sock");
    let l = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(AgentServer::new(Mock { deny }))
            .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(l)),
    );
    sock
}

/// Runs the CLI; returns "exit: N" plus stdout (and the error message, as main prints it).
async fn cli(sock: &Path, args: &[&str]) -> String {
    let mut argv = vec!["nexwarden", "--socket", sock.to_str().unwrap()];
    argv.extend_from_slice(args);
    let mut out = Vec::new();
    let parsed = Cli::try_parse_from(argv).unwrap();
    let format = format_of(&parsed);
    let code = match run(parsed, &mut out, false).await {
        Ok(c) => c,
        Err(f) => {
            out.extend_from_slice(render_error(format, &f).as_bytes());
            f.code
        }
    };
    format!("exit: {code}\n{}", String::from_utf8(out).unwrap())
}

const POLICY: &str = "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: plant-a }\ndefaultAction: deny\ninclude: [pack.yaml]\nrules:\n  - name: historian\n    selector: { exe: /opt/historian/bin/collector, user: scada }\n    network:\n      - { protocol: tcp, cidr: 10.20.0.0/24, ports: [502, \"5000-5010\"] }\n      - { protocol: tcp, dns: hist.plant.local, ports: [5432] }\n";
const PACK: &str = "apiVersion: nexwarden/v1\nkind: RulePack\nmetadata: { name: base }\nrules:\n  - name: ntp\n    selector: { unit: chrony.service }\n    network: [ { protocol: udp, cidr: 0.0.0.0/0, ports: [123] } ]\n";

fn files(dir: &Path) -> std::path::PathBuf {
    std::fs::write(dir.join("pack.yaml"), PACK).unwrap();
    std::fs::write(dir.join("policy.yaml"), POLICY).unwrap();
    dir.join("policy.yaml")
}

#[tokio::test]
async fn read_only_commands() {
    let d = tempfile::tempdir().unwrap();
    let s = mock(d.path(), false).await;
    insta::assert_snapshot!("status", cli(&s, &["status"]).await);
    insta::assert_snapshot!("status_json", cli(&s, &["--json", "status"]).await);
    insta::assert_snapshot!("procs", cli(&s, &["procs"]).await);
    insta::assert_snapshot!("procs_yaml", cli(&s, &["--yaml", "procs"]).await);
    insta::assert_snapshot!(
        "flows",
        cli(&s, &["flows", "--identity", "collector"]).await
    );
    insta::assert_snapshot!(
        "flows_unknown",
        cli(&s, &["flows", "--identity", "nginx"]).await
    );
    insta::assert_snapshot!("ot_assets", cli(&s, &["ot", "assets"]).await);
    insta::assert_snapshot!(
        "ot_assets_json",
        cli(&s, &["--json", "ot", "assets", "--since-days", "1"]).await
    );
    insta::assert_snapshot!("events", cli(&s, &["events"]).await);
    insta::assert_snapshot!(
        "events_deny_json",
        cli(&s, &["--json", "events", "--verdict", "deny"]).await
    );
    insta::assert_snapshot!("policy_list", cli(&s, &["policy", "list"]).await);
    insta::assert_snapshot!(
        "events_follow",
        cli(&s, &["events", "--follow", "--process", "collector"]).await
    );
    insta::assert_snapshot!(
        "events_follow_yaml",
        cli(&s, &["--yaml", "events", "--follow", "--verdict", "deny"]).await
    );
    insta::assert_snapshot!(
        "policy_generate",
        cli(&s, &["policy", "generate", "--name", "plant-a"]).await
    );
    insta::assert_snapshot!(
        "policy_generate_json",
        cli(&s, &["--json", "policy", "generate", "--name", "plant-a"]).await
    );
    // 0 is the agent's default window (learn.window_days), not "since now".
    let default = cli(&s, &["policy", "generate", "--name", "plant-a"]).await;
    let zero_args = ["policy", "generate", "--name", "plant-a", "--since-days", "0"];
    let zero = cli(&s, &zero_args).await;
    assert_eq!(zero, default);
    assert!(zero.contains("collector-historian-scada"), "{zero}");
    // The diff replays observed flows: the historian's are allowed, curl is not covered (deny).
    let p = files(d.path());
    let p = p.to_str().unwrap();
    insta::assert_snapshot!(
        "policy_diff",
        cli(&s, &["policy", "diff", p])
            .await
            .replace(p, "policy.yaml")
    );
    insta::assert_snapshot!(
        "policy_diff_json",
        cli(&s, &["--json", "policy", "diff", p])
            .await
            .replace(p, "policy.yaml")
    );
}

#[tokio::test]
async fn mutating_commands() {
    let d = tempfile::tempdir().unwrap();
    let s = mock(d.path(), false).await;
    let p = files(d.path());
    let p = p.to_str().unwrap();
    insta::assert_snapshot!(
        "mode_enforce_dry_run",
        cli(&s, &["mode", "enforce", "--dry-run"]).await
    );
    insta::assert_snapshot!("mode_learn", cli(&s, &["mode", "learn"]).await);
    let apply = cli(&s, &["policy", "apply", p]).await.replace(p, "POLICY");
    insta::assert_snapshot!("policy_apply", apply);
    insta::assert_snapshot!("policy_rollback", cli(&s, &["policy", "rollback"]).await);
}

#[tokio::test]
async fn failures_have_their_exit_codes() {
    let d = tempfile::tempdir().unwrap();
    let s = mock(d.path(), true).await;
    let p = files(d.path());
    let p = p.to_str().unwrap();
    insta::assert_snapshot!("denied_apply", cli(&s, &["policy", "apply", p]).await);
    insta::assert_snapshot!("denied_rollback", cli(&s, &["policy", "rollback"]).await);
    let none = Path::new("/nonexistent/nexwarden/api.sock");
    insta::assert_snapshot!("unreachable", cli(none, &["status"]).await);
    // With --json / --yaml, errors are objects too.
    insta::assert_snapshot!(
        "denied_rollback_json",
        cli(&s, &["--json", "policy", "rollback"]).await
    );
    insta::assert_snapshot!("unreachable_yaml", cli(none, &["--yaml", "status"]).await);
    std::fs::write(d.path().join("bad.yaml"), "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: x }\ndefaultAction: deny\nrules:\n  - name: a\n    selector: { exe: curl }\n").unwrap();
    let bad = d.path().join("bad.yaml");
    let out = cli(none, &["policy", "validate", bad.to_str().unwrap()])
        .await
        .replace(bad.to_str().unwrap(), "bad.yaml");
    insta::assert_snapshot!("invalid_policy", out);
}

#[tokio::test]
async fn local_policy_commands() {
    let d = tempfile::tempdir().unwrap();
    let p = files(d.path());
    let none = Path::new("/nonexistent/nexwarden/api.sock");
    let p_s = p.to_str().unwrap();
    insta::assert_snapshot!(
        "validate",
        cli(none, &["policy", "validate", p_s])
            .await
            .replace(p_s, "policy.yaml")
    );
    insta::assert_snapshot!(
        "lint",
        cli(none, &["policy", "lint", p_s])
            .await
            .replace(p_s, "policy.yaml")
    );
}

#[test]
fn applied_policies_are_flattened_without_losing_rules() {
    let d = tempfile::tempdir().unwrap();
    let p = nexwarden_policy::load(&files(d.path())).unwrap();
    let flat = flatten(&p).unwrap();
    assert!(!flat.contains("include"));
    assert_eq!(nexwarden_policy::from_str(&flat, "flat").unwrap(), p);
}

#[tokio::test]
async fn doctor_agent_row() {
    let d = tempfile::tempdir().unwrap();
    let s = mock(d.path(), false).await;
    let checks = [
        agent_check(&s).await,
        agent_check(Path::new("/nonexistent/nexwarden/api.sock")).await,
    ];
    let mut buf = Vec::new();
    let code = print_doctor(
        &mut Out {
            w: &mut buf,
            format: Format::Human,
            color: false,
        },
        &checks,
    )
    .unwrap();
    insta::assert_snapshot!(
        "doctor_agent",
        format!("exit: {code}\n{}", String::from_utf8(buf).unwrap())
    );
}

#[test]
fn doctor_output() {
    use doctor::tests::{Fake, host};
    let render = |good: bool| {
        let h = host(good);
        let sys = Fake {
            euid: 0,
            synced: Some(good),
            free: Some(if good { 8 << 30 } else { 50 << 20 }),
        };
        let checks = doctor::run(h.path(), Path::new("/var/lib/nexwarden"), &sys);
        let mut buf = Vec::new();
        let code = print_doctor(
            &mut Out {
                w: &mut buf,
                format: Format::Human,
                color: false,
            },
            &checks,
        )
        .unwrap();
        format!("exit: {code}\n{}", String::from_utf8(buf).unwrap())
    };
    insta::assert_snapshot!("doctor_good", render(true));
    insta::assert_snapshot!("doctor_bad", render(false));
}
