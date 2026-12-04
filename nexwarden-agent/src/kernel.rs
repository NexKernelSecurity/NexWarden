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
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSock, CgroupSockAddr, Lsm,
        TracePoint,
        links::{FdLink, PinnedLink},
    },
};
use nexwarden_common::{
    Config as KernelConfig, ModbusAllow, ModbusKey, ModbusSettings, PIN_PREFIX_LEN, PolicyKey,
    ProcessInfo, action, maps, mode, protected_key, security::bpf_cmd,
};
use nexwarden_policy::compile::{Entry, ModbusEntry};
use tracing::{info, warn};

use crate::{
    config::{Config, Mode, OnExit, UnknownAction},
    enrich::Snapshot,
    events, tracefs,
};

/// Tracepoints, in attach order (process tracking before network hooks): program,
/// category, event names (the first that exists), required, what is lost without it.
const TRACEPOINTS: &[(&str, &str, &[&str], bool, &str)] = &[
    ("nw_exec", "sched", &["sched_process_exec"], true, ""),
    ("nw_fork", "sched", &["sched_process_fork"], true, ""),
    ("nw_exit", "sched", &["sched_process_exit"], true, ""),
    ("nw_inet_state", "sock", &["inet_sock_set_state"], true, ""),
    (
        "nw_socket",
        "syscalls",
        &["sys_enter_socket"],
        false,
        "AF_PACKET sockets",
    ),
    (
        "nw_ptrace",
        "syscalls",
        &["sys_enter_ptrace"],
        false,
        "ptrace attach",
    ),
    (
        "nw_vm_writev",
        "syscalls",
        &["sys_enter_process_vm_writev"],
        false,
        "process_vm_writev",
    ),
    (
        "nw_io_uring",
        "io_uring",
        URING_EVENTS,
        false,
        "io_uring network operations",
    ),
];
/// io_uring submission tracepoint: renamed in 5.18.
const URING_EVENTS: &[&str] = &["io_uring_submit_req", "io_uring_submit_sqe"];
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
    /// Pinned objects and the object id each pin must still refer to.
    pins: Vec<(PathBuf, u32)>,
    /// Pinned links and the program id each must still run.
    link_progs: Vec<(PathBuf, u32)>,
    /// The BPF LSM guard is attached.
    pub lsm_guard: bool,
    /// The agent's host pid, when known.
    agent_tgid: Option<u32>,
}

fn guard(ebpf: &mut Ebpf) -> anyhow::Result<&mut Lsm> {
    Ok(ebpf
        .program_mut("nw_bpf_guard")
        .context("nw_bpf_guard missing")?
        .try_into()?)
}

/// The map's kernel data, for the map types the object uses.
fn map_data(m: &aya::maps::Map) -> Option<&MapData> {
    use aya::maps::Map as M;
    match m {
        M::Array(d)
        | M::HashMap(d)
        | M::LruHashMap(d)
        | M::LpmTrie(d)
        | M::PerCpuArray(d)
        | M::PerCpuHashMap(d)
        | M::RingBuf(d) => Some(d),
        _ => None,
    }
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
    /// `agent_tgid` is the agent's host pid, when known (the LSM guard exempts it).
    pub fn load(cfg: &Config, agent_tgid: Option<u32>) -> anyhow::Result<Self> {
        let tfs = tracefs::root().context("tracefs not mounted (/sys/kernel/tracing)")?;
        let fork_child_pid = tracefs::locate(&tfs, "sched", "sched_process_fork", "child_pid", 4)?;
        let mut shifts = Vec::new();
        for &(name, global) in tracefs::SHIFT_GLOBALS {
            let Some(&(cat, ..)) = tracefs::EXPECTED.iter().find(|e| e.1 == name) else {
                anyhow::bail!("no expected layout for {name}");
            };
            // A missing or different event fails when its program attaches.
            if let Ok(s) = tracefs::verify(&tfs, cat, name) {
                shifts.push((global, s));
            }
        }
        // Without the event the program is not attached, so the default is unused.
        let uring_opcode = URING_EVENTS
            .iter()
            .find_map(|n| tracefs::locate(&tfs, "io_uring", n, "opcode", 1).ok())
            .unwrap_or(32);
        let mut pin_prefix = [0u8; PIN_PREFIX_LEN];
        let prefix = format!("{}/", cfg.agent.pin_dir.display());
        if prefix.len() >= PIN_PREFIX_LEN {
            anyhow::bail!(
                "agent.pin_dir is too long ({} bytes, at most {})",
                prefix.len() - 1,
                PIN_PREFIX_LEN - 2
            );
        }
        pin_prefix[..prefix.len()].copy_from_slice(prefix.as_bytes());
        let mut loader = EbpfLoader::new();
        for (global, s) in &shifts {
            loader.override_global(global, s, true);
        }
        let ebpf = loader
            .map_max_entries(maps::EVENTS, cfg.agent.ringbuf_bytes)
            .override_global("FORK_CHILD_PID", &fork_child_pid, true)
            .override_global("URING_OPCODE", &uring_opcode, true)
            .override_global("AGENT_TGID", &agent_tgid.unwrap_or(0), true)
            .override_global("PIN_PREFIX", &pin_prefix, true)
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
            pins: Vec::new(),
            link_progs: Vec::new(),
            lsm_guard: false,
            agent_tgid,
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
            let map = self
                .ebpf
                .map(name)
                .with_context(|| format!("map {name} missing"))?;
            map.pin(&path)
                .with_context(|| format!("pinning {name} at {}", path.display()))?;
            if let Some(info) = map_data(map).and_then(|d| d.info().ok()) {
                self.pins.push((path.clone(), info.id()));
            }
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
        for &(prog, cat, names, required, lost) in TRACEPOINTS {
            let name = names
                .iter()
                .find(|n| tfs.join("events").join(cat).join(n).is_dir())
                .unwrap_or(&names[0]);
            match self.attach_tracepoint(&tfs, prog, cat, name, keep) {
                Ok(link) => {
                    self.attached.push(prog);
                    new_links.extend(link.map(|l| (prog, l)));
                }
                Err(e) if !required => {
                    warn!("{prog} not attached ({e:#}); {lost} will not be reported")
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
            if let Ok(info) = link.info() {
                self.pins.push((path.clone(), info.id()));
                self.link_progs.push((path.clone(), info.program_id()));
            }
            self.pinned_links.push(
                link.pin(&path)
                    .with_context(|| format!("pinning link {}", path.display()))?,
            );
        }
        if cfg.tamper.lsm_guard {
            match self.attach_lsm_guard() {
                Ok(()) => {
                    self.lsm_guard = true;
                    info!(
                        "BPF LSM guard attached: other processes cannot open NexWarden's programs, maps and pins"
                    );
                }
                Err(e) => {
                    warn!("tamper.lsm_guard is on but the BPF LSM guard is not attached: {e:#}")
                }
            }
        }
        info!(programs = ?self.attached, on_exit = ?cfg.agent.on_exit, cgroup = %cfg.agent.cgroup.display(), "kernel programs attached");
        Ok(())
    }

    /// Attaches `nw_bpf_guard` to the `bpf` LSM hook and lists the objects it
    /// protects. Needs `bpf` in the kernel's active LSMs (`lsm=...,bpf` at boot).
    fn attach_lsm_guard(&mut self) -> anyhow::Result<()> {
        if self.agent_tgid.is_none() {
            // The guard exempts the agent by host pid; without it, it would deny the
            // agent's own pin checks.
            anyhow::bail!("the agent's host pid is unknown (/proc is not the host PID namespace)");
        }
        let lsms = std::fs::read_to_string("/sys/kernel/security/lsm")
            .context("reading /sys/kernel/security/lsm (securityfs)")?;
        if !lsms.trim().split(',').any(|l| l == "bpf") {
            anyhow::bail!(
                "BPF LSM is not active (boot with lsm=...,bpf; active: {})",
                lsms.trim()
            );
        }
        let mut keys = Vec::new();
        for (_, m) in self.ebpf.maps() {
            if let Some(info) = map_data(m).and_then(|d| d.info().ok()) {
                keys.push(protected_key(bpf_cmd::MAP_GET_FD_BY_ID, info.id()));
            }
        }
        for (_, p) in self.ebpf.programs() {
            if let Ok(info) = p.info() {
                keys.push(protected_key(bpf_cmd::PROG_GET_FD_BY_ID, info.id()));
            }
        }
        for (path, id) in &self.pins {
            if self.link_progs.iter().any(|(p, _)| p == path) {
                keys.push(protected_key(bpf_cmd::LINK_GET_FD_BY_ID, *id));
            }
        }
        let btf = aya::Btf::from_sys_fs().context("reading kernel BTF")?;
        let p = guard(&mut self.ebpf)?;
        p.load("bpf", &btf).context("loading nw_bpf_guard")?;
        if let Ok(info) = p.info() {
            keys.push(protected_key(bpf_cmd::PROG_GET_FD_BY_ID, info.id()));
        }
        let mut protected: HashMap<_, u64, u8> = HashMap::try_from(
            self.ebpf
                .map_mut(maps::PROTECTED)
                .context("PROTECTED missing")?,
        )?;
        for k in keys {
            protected.insert(&k, &1u8, 0)?;
        }
        guard(&mut self.ebpf)?
            .attach()
            .context("attaching nw_bpf_guard")?;
        self.attached.push("nw_bpf_guard");
        Ok(())
    }

    /// Self-check of the pinned objects: each pin still refers to the map or link
    /// the agent pinned, and each pinned link still runs the agent's program.
    /// Returns what differs (empty when intact).
    pub fn check_pins(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for (path, want) in &self.pins {
            let got = if self.link_progs.iter().any(|(p, _)| p == path) {
                PinnedLink::from_pin(path)
                    .map_err(anyhow::Error::from)
                    .and_then(|l| Ok(FdLink::from(l).info()?))
                    .map(|i| i.id())
            } else {
                aya::maps::MapInfo::from_pin(path)
                    .map(|i| i.id())
                    .map_err(anyhow::Error::from)
            };
            match got {
                Ok(id) if id == *want => {}
                Ok(id) => problems.push(format!(
                    "{} was replaced (object id {id}, pinned {want})",
                    path.display()
                )),
                Err(e) => problems.push(format!("{} is gone or unreadable: {e:#}", path.display())),
            }
        }
        for (path, want) in &self.link_progs {
            if let Ok(info) = PinnedLink::from_pin(path)
                .map_err(anyhow::Error::from)
                .and_then(|l| Ok(FdLink::from(l).info()?))
                && info.program_id() != *want
            {
                problems.push(format!(
                    "{} runs program {} instead of {want}",
                    path.display(),
                    info.program_id()
                ));
            }
        }
        problems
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
    /// What the agent wrote, for [`verify`](crate::identity::KernelMaps::verify).
    written: Written,
}

/// The agent's writes, to tell them from anyone else's.
struct Written {
    config: Option<KernelConfig>,
    /// Per bank: entry count and an order-independent fingerprint.
    banks: [(usize, u64); 2],
    /// `tgid -> identity` written for live processes.
    identities: crate::cache::BoundedMap<u32, u64>,
    /// Every identity id written (forked children inherit their parent's).
    ids: crate::cache::BoundedMap<u64, ()>,
    /// IDENTITY mismatches seen at the last check (reported when seen twice, so a
    /// write racing an exec is not reported).
    suspects: Vec<u32>,
}

/// Fingerprint of one policy entry.
fn entry_hash(prefix_len: u32, k: &PolicyKey, action: u32) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut h = std::hash::DefaultHasher::new();
    (
        prefix_len,
        k.identity,
        k.protocol,
        k.direction,
        k.port,
        k.addr,
        action,
    )
        .hash(&mut h);
    h.finish()
}

/// IDENTITY entries checked at most per self-check.
const IDENTITY_CHECK_MAX: usize = 131_072;

impl AyaMaps {
    /// Takes the maps out of the loaded object (after pinning).
    pub fn take(k: &mut Kernel) -> anyhow::Result<Self> {
        let mode: Array<MapData, KernelConfig> = Array::try_from(k.take_map(maps::MODE)?)?;
        // Written by `Kernel::load`: the self-check starts from it.
        let config = Some(mode.get(&0, 0)?);
        Ok(Self {
            identity: HashMap::try_from(k.take_map(maps::IDENTITY)?)?,
            table: HashMap::try_from(k.take_map(maps::PROCESS_TABLE)?)?,
            mode,
            banks: [
                LpmTrie::try_from(k.take_map(maps::POLICY_0)?)?,
                LpmTrie::try_from(k.take_map(maps::POLICY_1)?)?,
            ],
            modbus_settings: Array::try_from(k.take_map(maps::MODBUS_SETTINGS)?)?,
            modbus: [
                LpmTrie::try_from(k.take_map(maps::MODBUS_0)?)?,
                LpmTrie::try_from(k.take_map(maps::MODBUS_1)?)?,
            ],
            written: Written {
                config,
                banks: [(0, 0); 2],
                identities: crate::cache::BoundedMap::new(IDENTITY_CHECK_MAX),
                ids: crate::cache::BoundedMap::new(IDENTITY_CHECK_MAX),
                suspects: Vec::new(),
            },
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
        self.written.identities.insert(tgid, id);
        self.written.ids.insert(id, ());
        Ok(self.identity.insert(&tgid, &id, 0)?)
    }
    fn clear_identity(&mut self, tgid: u32) -> anyhow::Result<()> {
        self.written.identities.remove(&tgid);
        Ok(self.identity.remove(&tgid)?)
    }
    fn forget(&mut self, tgid: u32) {
        self.written.identities.remove(&tgid);
    }
    fn config(&self) -> anyhow::Result<KernelConfig> {
        Ok(self.mode.get(&0, 0)?)
    }
    fn set_config(&mut self, c: &KernelConfig) -> anyhow::Result<()> {
        self.mode.set(0, c, 0)?;
        self.written.config = Some(*c);
        Ok(())
    }
    fn clear_policy_bank(&mut self, generation: u32) -> anyhow::Result<usize> {
        let i = (generation % 2) as usize;
        let bank = &mut self.banks[i];
        let keys: Vec<_> = bank.keys().collect::<Result<_, _>>()?;
        for k in &keys {
            bank.remove(k)?;
        }
        self.written.banks[i] = (0, 0);
        Ok(keys.len())
    }
    fn insert_policy(&mut self, generation: u32, e: &Entry) -> anyhow::Result<()> {
        let i = (generation % 2) as usize;
        let key = e.key.key();
        self.banks[i].insert(&LpmKey::new(e.prefix_len, key), &e.action, 0)?;
        let (n, sum) = self.written.banks[i];
        self.written.banks[i] = (
            n + 1,
            sum.wrapping_add(entry_hash(e.prefix_len, &key, e.action)),
        );
        Ok(())
    }
    fn verify(&mut self) -> Vec<String> {
        let mut problems = Vec::new();
        let Some(want) = self.written.config else {
            return problems; // nothing written yet
        };
        match self.mode.get(&0, 0) {
            Ok(c) if c == want => {}
            Ok(c) => problems.push(format!(
                "MODE was changed by another process: mode {} unknown_action {} generation {} (written: {} {} {})",
                c.mode, c.unknown_action, c.policy_gen, want.mode, want.unknown_action, want.policy_gen
            )),
            Err(e) => problems.push(format!("MODE unreadable: {e}")),
        }
        let i = (want.policy_gen % 2) as usize;
        let (mut n, mut sum) = (0usize, 0u64);
        for item in self.banks[i].iter() {
            match item {
                Ok((k, action)) => {
                    n += 1;
                    sum = sum.wrapping_add(entry_hash(k.prefix_len(), &k.data(), action));
                }
                Err(e) => {
                    problems.push(format!("policy bank {i} unreadable: {e}"));
                    break;
                }
            }
        }
        if (n, sum) != self.written.banks[i] {
            problems.push(format!(
                "the active policy bank was changed by another process ({n} entries, {} written)",
                self.written.banks[i].0
            ));
        }
        let mut suspects = Vec::new();
        for item in self.identity.iter().take(IDENTITY_CHECK_MAX) {
            let Ok((tgid, id)) = item else { break };
            let ok = match self.written.identities.get(&tgid) {
                Some(&w) => w == id,
                // A forked child inherits its parent's identity.
                None => self.written.ids.get(&id).is_some(),
            };
            if !ok {
                suspects.push(tgid);
            }
        }
        for tgid in &suspects {
            if self.written.suspects.contains(tgid) {
                problems.push(format!(
                    "IDENTITY of pid {tgid} was written by another process"
                ));
            }
        }
        self.written.suspects = suspects;
        problems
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
