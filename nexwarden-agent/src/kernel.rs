// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Loading, attaching, pinning and detaching the kernel programs.

use std::{
    fs::File,
    path::{Path, PathBuf},
};

use anyhow::Context as _;
use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, HashMap, LpmTrie, MapData, lpm_trie::Key as LpmKey},
    programs::{
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSock, CgroupSockAddr, TracePoint,
        links::{FdLink, PinnedLink},
    },
};
use nexwarden_common::{
    Config as KernelConfig, ModbusAllow, ModbusKey, ModbusSettings, PolicyKey, ProcessInfo, action,
    maps, mode,
};
use nexwarden_policy::compile::{Entry, ModbusEntry};
use tracing::{info, warn};

use crate::{
    config::{Config, Mode, OnExit, UnknownAction},
    enrich::Snapshot,
    events, tracefs,
};

/// Tracepoints, in attach order (process tracking before network hooks).
const TRACEPOINTS: &[(&str, &str, &str, bool)] = &[
    ("nw_exec", "sched", "sched_process_exec", true),
    ("nw_fork", "sched", "sched_process_fork", true),
    ("nw_exit", "sched", "sched_process_exit", true),
    ("nw_inet_state", "sock", "inet_sock_set_state", true),
    ("nw_socket", "syscalls", "sys_enter_socket", false), // AF_PACKET only; optional
];
const SOCK_ADDR: &[&str] = &[
    "nw_connect4",
    "nw_connect6",
    "nw_sendmsg4",
    "nw_sendmsg6",
    "nw_recvmsg4",
    "nw_recvmsg6",
];
/// Modbus/TCP inspection (cgroup_skb). They return at once while no policy
/// turns inspection on.
const SKB: &[(&str, CgroupSkbAttachType)] = &[
    ("nw_modbus_out", CgroupSkbAttachType::Egress),
    ("nw_modbus_in", CgroupSkbAttachType::Ingress),
];
const PINNED_MAPS: &[&str] = &[maps::IDENTITY, maps::POLICY_0, maps::POLICY_1, maps::MODE];
// bpf_link_create (5.7+) rejects non-zero flags for cgroups; cgroup links always
// coexist with other programs, so "Single" here does not exclude anyone.
const LINK_MODE: CgroupAttachMode = CgroupAttachMode::Single;

/// Loaded and attached programs.
pub struct Kernel {
    /// The object (owns programs, maps and, in detach mode, the links).
    pub ebpf: Ebpf,
    pinned_maps: Vec<PathBuf>,
    pinned_links: Vec<PinnedLink>,
    attached: Vec<&'static str>,
}

/// MODE map value for a config.
pub fn kernel_config(cfg: &Config) -> KernelConfig {
    KernelConfig {
        mode: match cfg.agent.mode {
            Mode::Learn => mode::LEARN,
            Mode::Audit => mode::AUDIT,
            Mode::Enforce => mode::ENFORCE,
        },
        unknown_action: match cfg.agent.unknown_action {
            UnknownAction::Allow => action::ALLOW,
            UnknownAction::Deny => action::DENY,
        },
        // Set by the policy engine when it installs a policy.
        ..KernelConfig::default()
    }
}

fn links_dir(cfg: &Config) -> PathBuf {
    cfg.agent.pin_dir.join("links")
}

impl Kernel {
    /// Loads the object with the configured ring buffer size and writes MODE.
    pub fn load(cfg: &Config) -> anyhow::Result<Self> {
        let tfs = tracefs::root().context("tracefs not mounted (/sys/kernel/tracing)")?;
        let fork_child_pid = tracefs::locate(&tfs, "sched", "sched_process_fork", "child_pid", 4)?;
        let ebpf = EbpfLoader::new()
            .map_max_entries(maps::EVENTS, cfg.agent.ringbuf_bytes)
            .override_global("FORK_CHILD_PID", &fork_child_pid, true)
            .load(aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/nexwarden-ebpf"
            )))
            .context("loading eBPF object")?;
        let mut k = Self {
            ebpf,
            pinned_maps: Vec::new(),
            pinned_links: Vec::new(),
            attached: Vec::new(),
        };
        k.set_mode(cfg)?;
        Ok(k)
    }

    /// Writes MODE from the config.
    pub fn set_mode(&mut self, cfg: &Config) -> anyhow::Result<()> {
        let map = self.ebpf.map_mut(maps::MODE).context("MODE missing")?;
        Array::<_, KernelConfig>::try_from(map)?.set(0, &kernel_config(cfg), 0)?;
        Ok(())
    }

    /// Pins IDENTITY, POLICY and MODE under `pin_dir` (for the CLI and tests).
    pub fn pin_maps(&mut self, dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating {} (is bpffs mounted?)", dir.display()))?;
        for name in PINNED_MAPS {
            let path = dir.join(name);
            let _ = std::fs::remove_file(&path); // previous run
            self.ebpf
                .map(name)
                .with_context(|| format!("map {name} missing"))?
                .pin(&path)
                .with_context(|| format!("pinning {name} at {}", path.display()))?;
            self.pinned_maps.push(path);
        }
        Ok(())
    }

    /// Attaches everything. With `on_exit = "keep"` every link is pinned under
    /// `<pin_dir>/links` so it survives the agent. Links pinned by a previous run are
    /// released only after the new ones are attached (no unprotected gap); in
    /// detach mode they are released too, so an old keep-mode run never lingers.
    pub fn attach(&mut self, cfg: &Config) -> anyhow::Result<()> {
        let keep = cfg.agent.on_exit == OnExit::Keep;
        let old: Vec<PathBuf> = std::fs::read_dir(links_dir(cfg))
            .map(|d| d.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        if keep {
            std::fs::create_dir_all(links_dir(cfg)).context("creating link pin dir")?;
        }
        let tfs = tracefs::root().context("tracefs not mounted (/sys/kernel/tracing)")?;
        let mut new_links: Vec<(&'static str, FdLink)> = Vec::new();
        for &(prog, cat, name, required) in TRACEPOINTS {
            match self.attach_tracepoint(&tfs, prog, cat, name, keep) {
                Ok(link) => {
                    self.attached.push(prog);
                    new_links.extend(link.map(|l| (prog, l)));
                }
                Err(e) if !required => {
                    warn!("{prog} not attached ({e:#}); AF_PACKET sockets will not be reported")
                }
                Err(e) => return Err(e),
            }
        }
        let cgroup = File::open(&cfg.agent.cgroup)
            .with_context(|| format!("opening cgroup {}", cfg.agent.cgroup.display()))?;
        for &prog in SOCK_ADDR {
            let p: &mut CgroupSockAddr = self
                .ebpf
                .program_mut(prog)
                .with_context(|| format!("{prog} missing"))?
                .try_into()?;
            p.load().with_context(|| format!("loading {prog}"))?;
            let id = p
                .attach(&cgroup, LINK_MODE)
                .with_context(|| format!("attaching {prog}"))?;
            if keep {
                new_links.push((prog, p.take_link(id)?.try_into()?));
            }
            self.attached.push(prog);
        }
        let p: &mut CgroupSock = self
            .ebpf
            .program_mut("nw_sock_create")
            .context("nw_sock_create missing")?
            .try_into()?;
        p.load().context("loading nw_sock_create")?;
        let id = p
            .attach(&cgroup, LINK_MODE)
            .context("attaching nw_sock_create")?;
        if keep {
            new_links.push(("nw_sock_create", p.take_link(id)?.try_into()?));
        }
        self.attached.push("nw_sock_create");
        for &(prog, at) in SKB {
            let p: &mut CgroupSkb = self
                .ebpf
                .program_mut(prog)
                .with_context(|| format!("{prog} missing"))?
                .try_into()?;
            p.load().with_context(|| format!("loading {prog}"))?;
            let id = p
                .attach(&cgroup, at, LINK_MODE)
                .with_context(|| format!("attaching {prog}"))?;
            if keep {
                new_links.push((prog, p.take_link(id)?.try_into()?));
            }
            self.attached.push(prog);
        }

        for path in &old {
            match std::fs::remove_file(path) {
                Ok(()) => {
                    info!(pin = %path.display(), "released link left attached by a previous run")
                }
                Err(e) => warn!(pin = %path.display(), "could not release old link: {e}"),
            }
        }
        for (prog, link) in new_links {
            let path = links_dir(cfg).join(prog);
            self.pinned_links.push(
                link.pin(&path)
                    .with_context(|| format!("pinning link {}", path.display()))?,
            );
        }
        info!(programs = ?self.attached, on_exit = ?cfg.agent.on_exit, cgroup = %cfg.agent.cgroup.display(), "kernel programs attached");
        Ok(())
    }

    fn attach_tracepoint(
        &mut self,
        tfs: &Path,
        prog: &str,
        cat: &str,
        name: &str,
        keep: bool,
    ) -> anyhow::Result<Option<FdLink>> {
        tracefs::verify(tfs, cat, name)?;
        let p: &mut TracePoint = self
            .ebpf
            .program_mut(prog)
            .with_context(|| format!("{prog} missing"))?
            .try_into()?;
        p.load().with_context(|| format!("loading {prog}"))?;
        let id = p
            .attach(cat, name)
            .with_context(|| format!("attaching {prog} to {cat}/{name}"))?;
        if !keep {
            return Ok(None);
        }
        let link: FdLink = p
            .take_link(id)?
            .try_into()
            .context("tracepoint link cannot be pinned on this kernel")?;
        Ok(Some(link))
    }

    /// Programs attached so far.
    pub fn attached(&self) -> Vec<String> {
        self.attached.iter().map(|p| (*p).to_owned()).collect()
    }

    /// Takes a map out of the loaded object.
    pub fn take_map(&mut self, name: &str) -> anyhow::Result<aya::maps::Map> {
        self.ebpf
            .take_map(name)
            .with_context(|| format!("map {name} missing"))
    }

    /// Graceful shutdown: detach (drop links, remove pins) or leave everything
    /// attached and pinned, per `on_exit`.
    pub fn shutdown(self, cfg: &Config) {
        match cfg.agent.on_exit {
            OnExit::Keep => {
                info!(mode = ?cfg.agent.mode, links = %links_dir(cfg).display(), "on_exit=keep: programs stay attached in their last mode");
            }
            OnExit::Detach => {
                for p in &self.pinned_maps {
                    if let Err(e) = std::fs::remove_file(p) {
                        warn!("unpinning {}: {e}", p.display());
                    }
                }
                let attached = self.attached.clone();
                drop(self); // closes the link fds: the kernel detaches every program
                info!(programs = ?attached, "kernel programs detached");
            }
        }
    }
}

/// Kernel maps used by the pipeline (IDENTITY read/write, PROCESS_TABLE read).
pub struct AyaMaps {
    identity: HashMap<MapData, u32, u64>,
    table: HashMap<MapData, u32, ProcessInfo>,
    mode: Array<MapData, KernelConfig>,
    banks: [LpmTrie<MapData, PolicyKey, u32>; 2],
    modbus_settings: Array<MapData, ModbusSettings>,
    modbus: [LpmTrie<MapData, ModbusKey, ModbusAllow>; 2],
}

impl AyaMaps {
    /// Takes the maps out of the loaded object (after pinning).
    pub fn take(k: &mut Kernel) -> anyhow::Result<Self> {
        Ok(Self {
            identity: HashMap::try_from(k.take_map(maps::IDENTITY)?)?,
            table: HashMap::try_from(k.take_map(maps::PROCESS_TABLE)?)?,
            mode: Array::try_from(k.take_map(maps::MODE)?)?,
            banks: [
                LpmTrie::try_from(k.take_map(maps::POLICY_0)?)?,
                LpmTrie::try_from(k.take_map(maps::POLICY_1)?)?,
            ],
            modbus_settings: Array::try_from(k.take_map(maps::MODBUS_SETTINGS)?)?,
            modbus: [
                LpmTrie::try_from(k.take_map(maps::MODBUS_0)?)?,
                LpmTrie::try_from(k.take_map(maps::MODBUS_1)?)?,
            ],
        })
    }
}

impl crate::identity::KernelMaps for AyaMaps {
    fn usage(&self) -> Vec<crate::metrics::MapUsage> {
        use aya::maps::IterableMap as _;
        fn cap(m: &MapData) -> u64 {
            m.info().map_or(0, |i| u64::from(i.max_entries()))
        }
        let mut v = vec![
            crate::metrics::MapUsage {
                name: maps::IDENTITY,
                used: self.identity.keys().filter(Result::is_ok).count() as u64,
                capacity: cap(self.identity.map()),
            },
            crate::metrics::MapUsage {
                name: maps::PROCESS_TABLE,
                used: self.table.keys().filter(Result::is_ok).count() as u64,
                capacity: cap(self.table.map()),
            },
        ];
        for (name, bank) in [maps::POLICY_0, maps::POLICY_1]
            .into_iter()
            .zip(&self.banks)
        {
            v.push(crate::metrics::MapUsage {
                name,
                used: bank.keys().filter(Result::is_ok).count() as u64,
                capacity: cap(bank.map()),
            });
        }
        for (name, bank) in [maps::MODBUS_0, maps::MODBUS_1]
            .into_iter()
            .zip(&self.modbus)
        {
            v.push(crate::metrics::MapUsage {
                name,
                used: bank.keys().filter(Result::is_ok).count() as u64,
                capacity: cap(bank.map()),
            });
        }
        v
    }
    fn write_modbus_bank(
        &mut self,
        generation: u32,
        settings: &ModbusSettings,
        entries: &[ModbusEntry],
    ) -> anyhow::Result<()> {
        let bank = &mut self.modbus[(generation % 2) as usize];
        let keys: Vec<_> = bank.keys().collect::<Result<_, _>>()?;
        for k in &keys {
            bank.remove(k)?;
        }
        for e in entries {
            bank.insert(&LpmKey::new(e.prefix_len(), e.key()), &e.allow(), 0)?;
        }
        Ok(self.modbus_settings.set(generation % 2, settings, 0)?)
    }
    fn identity(&self, tgid: u32) -> Option<u64> {
        self.identity.get(&tgid, 0).ok()
    }
    fn set_identity(&mut self, tgid: u32, id: u64) -> anyhow::Result<()> {
        Ok(self.identity.insert(&tgid, &id, 0)?)
    }
    fn clear_identity(&mut self, tgid: u32) -> anyhow::Result<()> {
        Ok(self.identity.remove(&tgid)?)
    }
    fn config(&self) -> anyhow::Result<KernelConfig> {
        Ok(self.mode.get(&0, 0)?)
    }
    fn set_config(&mut self, c: &KernelConfig) -> anyhow::Result<()> {
        Ok(self.mode.set(0, c, 0)?)
    }
    fn clear_policy_bank(&mut self, generation: u32) -> anyhow::Result<usize> {
        let bank = &mut self.banks[(generation % 2) as usize];
        let keys: Vec<_> = bank.keys().collect::<Result<_, _>>()?;
        for k in &keys {
            bank.remove(k)?;
        }
        Ok(keys.len())
    }
    fn insert_policy(&mut self, generation: u32, e: &Entry) -> anyhow::Result<()> {
        let bank = &mut self.banks[(generation % 2) as usize];
        Ok(bank.insert(&LpmKey::new(e.prefix_len, e.key.key()), &e.action, 0)?)
    }
    fn process(&self, tgid: u32) -> Option<Snapshot> {
        let p = self.table.get(&tgid, 0).ok()?;
        let filename = events::cstr(&p.filename);
        Some(Snapshot {
            ppid: p.ppid,
            uid: p.uid,
            gid: p.gid,
            comm: events::cstr(&p.comm),
            filename: (!filename.is_empty()).then_some(filename),
        })
    }
}
