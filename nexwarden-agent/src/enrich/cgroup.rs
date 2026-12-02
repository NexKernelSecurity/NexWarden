// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! systemd unit, container and Kubernetes pod from a cgroup v2 path, plus container
//! metadata (image, pod name/namespace) from the runtimes' on-disk state.
//!
//! Recognised layouts (systemd and cgroupfs drivers):
//! - `/system.slice/nginx.service`, `/user.slice/user-1000.slice/user@1000.service/app.slice/x.service`
//! - docker: `/system.slice/docker-<id>.scope`, `/docker/<id>`
//! - containerd (CRI): `.../kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope`
//! - CRI-O: `.../crio-<id>.scope`; podman: `/machine.slice/libpod-<id>.scope`
//! - cgroupfs kubelet: `/kubepods/burstable/pod<uid>/<id>` (runtime unknown: `cri`)

use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::cache::BoundedMap;

/// Container runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    /// Docker / moby.
    Docker,
    /// containerd (usually via the Kubernetes CRI).
    Containerd,
    /// CRI-O.
    Crio,
    /// Podman.
    Podman,
    /// Kubernetes with the cgroupfs driver: runtime not encoded in the path.
    Cri,
}

/// Container a process runs in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Container {
    /// Full container id.
    pub id: String,
    /// Runtime.
    pub runtime: Runtime,
    /// Kubernetes pod UID, from the cgroup path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
    /// Kubernetes pod name, from runtime state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    /// Kubernetes namespace, from runtime state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Image reference, from runtime state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
}

/// What a cgroup path says about a process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CgroupInfo {
    /// Innermost systemd unit (`.service` or `.scope`), excluding container scopes.
    pub unit: Option<String>,
    /// Container, if any.
    pub container: Option<Container>,
}

fn is_container_id(s: &str) -> bool {
    s.len() >= 12 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn container_scope(component: &str) -> Option<(Runtime, &str)> {
    let name = component.strip_suffix(".scope")?;
    let (rt, id) = [
        ("docker-", Runtime::Docker),
        ("cri-containerd-", Runtime::Containerd),
        ("crio-", Runtime::Crio),
        ("libpod-", Runtime::Podman),
    ]
    .into_iter()
    .find_map(|(prefix, rt)| name.strip_prefix(prefix).map(|id| (rt, id)))?;
    // conmon (podman/CRI-O monitor) scopes are not the container itself.
    is_container_id(id).then_some((rt, id))
}

fn pod_uid(component: &str) -> Option<String> {
    let name = component.strip_suffix(".slice").unwrap_or(component);
    let uid = name
        .rsplit_once("-pod")
        .map(|(_, u)| u)
        .or_else(|| name.strip_prefix("pod"))?;
    (uid.len() >= 32
        && uid
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'_' || b == b'-'))
    .then(|| uid.replace('_', "-"))
}

/// Parses a cgroup v2 path.
pub fn parse(path: &str) -> CgroupInfo {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let mut info = CgroupInfo::default();
    let kube = parts.iter().any(|p| p.starts_with("kubepods"));
    let mut container: Option<(Runtime, &str)> = None;
    for (i, p) in parts.iter().enumerate() {
        if let Some(c) = container_scope(p) {
            container = Some(c);
        } else if *p == "docker" && parts.get(i + 1).is_some_and(|id| is_container_id(id)) {
            container = parts.get(i + 1).map(|id| (Runtime::Docker, *id));
        } else if kube && i + 1 == parts.len() && is_container_id(p) && container.is_none() {
            container = Some((Runtime::Cri, p));
        } else if (p.ends_with(".service") || p.ends_with(".scope")) && container.is_none() {
            info.unit = Some((*p).to_owned());
        }
    }
    info.container = container.map(|(runtime, id)| Container {
        id: id.to_owned(),
        runtime,
        pod_uid: parts.iter().find_map(|p| pod_uid(p)),
        pod: None,
        namespace: None,
        image: None,
    });
    info
}

/// The unit as part of an identity: long-lived `.service` units only. Session and
/// transient scopes/services (`session-3.scope`, `run-u42.service`) change per login
/// or run and would split one program into many identities.
pub fn stable_unit(unit: &str) -> Option<&str> {
    let transient = unit
        .strip_prefix("run-u")
        .and_then(|r| r.strip_suffix(".service"))
        .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
    (unit.ends_with(".service") && !transient).then_some(unit)
}

/// (pod name, namespace, image).
type Meta = (Option<String>, Option<String>, Option<String>);

/// Reads container metadata from runtime state, cached per container id.
pub struct ContainerMeta {
    root: PathBuf,
    cache: BoundedMap<String, Meta>,
}

const MAX_JSON: u64 = 4 * 1024 * 1024;

fn read_json(path: &Path) -> Option<Value> {
    if std::fs::metadata(path).ok()?.len() > MAX_JSON {
        return None;
    }
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn s(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(str::to_owned)
}

impl ContainerMeta {
    /// Metadata reader for runtime state under `root`.
    pub fn new(root: &Path, entries: usize) -> Self {
        Self {
            root: root.to_owned(),
            cache: BoundedMap::new(entries),
        }
    }

    /// Fills pod name, namespace and image where the runtime state has them.
    pub fn fill(&mut self, c: &mut Container) {
        let (pod, ns, image) = match self.cache.get(&c.id) {
            Some(v) => v.clone(),
            None => {
                let v = self.lookup(c);
                self.cache.insert(c.id.clone(), v.clone());
                v
            }
        };
        (c.pod, c.namespace, c.image) = (pod, ns, image);
    }

    fn lookup(&self, c: &Container) -> Meta {
        let id = &c.id;
        let oci = |v: &Value, pod: &str, ns: &str, img: &str| {
            let a = &v["annotations"];
            (s(&a[pod]), s(&a[ns]), s(&a[img]))
        };
        let containerd = || {
            let tasks = self
                .root
                .join("run/containerd/io.containerd.runtime.v2.task");
            std::fs::read_dir(tasks)
                .ok()?
                .flatten()
                .find_map(|ns| read_json(&ns.path().join(id).join("config.json")))
        };
        let crio = || {
            ["run/containers/storage", "var/lib/containers/storage"]
                .iter()
                .find_map(|d| {
                    read_json(
                        &self
                            .root
                            .join(d)
                            .join("overlay-containers")
                            .join(id)
                            .join("userdata/config.json"),
                    )
                })
        };
        let from_containerd = |v: Value| {
            oci(
                &v,
                "io.kubernetes.cri.sandbox-name",
                "io.kubernetes.cri.sandbox-namespace",
                "io.kubernetes.cri.image-name",
            )
        };
        let from_crio = |v: Value| {
            oci(
                &v,
                "io.kubernetes.pod.name",
                "io.kubernetes.pod.namespace",
                "io.kubernetes.cri-o.ImageName",
            )
        };
        match c.runtime {
            Runtime::Docker => read_json(
                &self
                    .root
                    .join("var/lib/docker/containers")
                    .join(id)
                    .join("config.v2.json"),
            )
            .map(|v| {
                let cfg = &v["Config"];
                let l = &cfg["Labels"];
                (
                    s(&l["io.kubernetes.pod.name"]),
                    s(&l["io.kubernetes.pod.namespace"]),
                    s(&cfg["Image"]),
                )
            })
            .unwrap_or_default(),
            Runtime::Containerd => containerd().map(from_containerd).unwrap_or_default(),
            Runtime::Crio | Runtime::Podman => crio().map(from_crio).unwrap_or_default(),
            Runtime::Cri => containerd()
                .map(from_containerd)
                .or_else(|| crio().map(from_crio))
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrich::testfs::FakeHost;

    const ID: &str = "4f1e9d7c2b3a4f1e9d7c2b3a4f1e9d7c2b3a4f1e9d7c2b3a4f1e9d7c2b3a4f1e";
    const UID: &str = "1b2c3d4e_5f60_4a1b_8c2d_3e4f5a6b7c8d";

    fn c(runtime: Runtime) -> Option<(Runtime, String)> {
        Some((runtime, ID.to_owned()))
    }
    fn short(info: &CgroupInfo) -> Option<(Runtime, String)> {
        info.container.as_ref().map(|c| (c.runtime, c.id.clone()))
    }

    #[test]
    fn systemd_units() {
        assert_eq!(
            parse("/system.slice/nginx.service").unit.as_deref(),
            Some("nginx.service")
        );
        let user = parse("/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo.service");
        assert_eq!(user.unit.as_deref(), Some("app-foo.service"));
        assert_eq!(
            parse("/user.slice/user-1000.slice/session-3.scope")
                .unit
                .as_deref(),
            Some("session-3.scope")
        );
        assert_eq!(parse("/").unit, None);
        assert!(parse("/system.slice/nginx.service").container.is_none());
    }

    #[test]
    fn container_runtimes() {
        let docker = parse(&format!("/system.slice/docker-{ID}.scope"));
        assert_eq!((short(&docker), docker.unit), (c(Runtime::Docker), None));
        assert_eq!(short(&parse(&format!("/docker/{ID}"))), c(Runtime::Docker));
        assert_eq!(
            short(&parse(&format!(
                "/machine.slice/libpod-{ID}.scope/container"
            ))),
            c(Runtime::Podman)
        );
        assert!(
            parse(&format!("/machine.slice/libpod-conmon-{ID}.scope"))
                .container
                .is_none()
        );
        assert_eq!(
            short(&parse(&format!("/system.slice/crio-{ID}.scope"))),
            c(Runtime::Crio)
        );
    }

    #[test]
    fn kubernetes_pods() {
        let k = parse(&format!(
            "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{UID}.slice/cri-containerd-{ID}.scope"
        ));
        let ctr = k.container.unwrap();
        assert_eq!((ctr.runtime, ctr.id.as_str()), (Runtime::Containerd, ID));
        assert_eq!(
            ctr.pod_uid.as_deref(),
            Some("1b2c3d4e-5f60-4a1b-8c2d-3e4f5a6b7c8d")
        );
        let fs = parse(&format!(
            "/kubepods/besteffort/pod{}/{ID}",
            UID.replace('_', "-")
        ));
        let ctr = fs.container.unwrap();
        assert_eq!(ctr.runtime, Runtime::Cri);
        assert!(ctr.pod_uid.is_some());
    }

    #[test]
    fn stable_units_exclude_transient_ones() {
        assert_eq!(stable_unit("nginx.service"), Some("nginx.service"));
        assert_eq!(stable_unit("session-3.scope"), None);
        assert_eq!(stable_unit("run-u42.service"), None);
        assert_eq!(stable_unit("run-user.service"), Some("run-user.service"));
    }

    #[test]
    fn metadata_from_runtime_state() {
        let h = FakeHost::new();
        h.file(
            &format!("var/lib/docker/containers/{ID}/config.v2.json"),
            r#"{"Config":{"Image":"nginx:1.27","Labels":{"io.kubernetes.pod.name":"web-0","io.kubernetes.pod.namespace":"plant"}}}"#,
        );
        h.file(
            &format!("run/containerd/io.containerd.runtime.v2.task/k8s.io/{ID}/config.json"),
            r#"{"annotations":{"io.kubernetes.cri.sandbox-name":"hmi-7","io.kubernetes.cri.sandbox-namespace":"ot","io.kubernetes.cri.image-name":"registry.local/hmi:2.1"}}"#,
        );
        let mut meta = ContainerMeta::new(h.root(), 16);
        let mut d = parse(&format!("/docker/{ID}")).container.unwrap();
        meta.fill(&mut d);
        assert_eq!(
            (d.pod.as_deref(), d.namespace.as_deref(), d.image.as_deref()),
            (Some("web-0"), Some("plant"), Some("nginx:1.27"))
        );

        let mut meta = ContainerMeta::new(h.root(), 16);
        let mut k = parse(&format!("/kubepods/pod{UID}/cri-containerd-{ID}.scope"))
            .container
            .unwrap();
        meta.fill(&mut k);
        assert_eq!(
            (k.pod.as_deref(), k.namespace.as_deref(), k.image.as_deref()),
            (Some("hmi-7"), Some("ot"), Some("registry.local/hmi:2.1"))
        );

        // (fresh cache: the tests reuse one id across runtimes, real ids are unique)
        let mut meta = ContainerMeta::new(h.root(), 16);
        let mut p = parse(&format!("/machine.slice/libpod-{ID}.scope"))
            .container
            .unwrap();
        meta.fill(&mut p);
        assert_eq!(p.image, None);
    }
}
