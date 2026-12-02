# NexWarden architecture

Status: bootstrap. Only the exec tracepoint and the logging path exist. Everything else below is the target design.

```mermaid
flowchart LR
    subgraph Kernel["Kernel (nexwarden-ebpf)"]
        TP["tracepoints<br/>sched_process_exec / exit"]
        CG["cgroup sock_addr hooks<br/>connect4/6, sendmsg"]
        SK["cgroup_skb / LSM<br/>socket hooks"]
        MAPS[("policy maps<br/>(allow-lists, mode)")]
        RB[["ring buffer"]]
        TP --> RB
        CG --> RB
        SK --> RB
        MAPS -. verdict .-> CG
        MAPS -. verdict .-> SK
    end

    subgraph Agent["nexwardend (nexwarden-agent)"]
        direction LR
        ENR["enrich<br/>exe path, SHA-256, parent,<br/>user, cgroup, systemd unit"]
        LE["learn / evaluate<br/>(nexwarden-policy)"]
        ENF["enforce<br/>audit · dry-run · enforce"]
        EXP["export<br/>logs, metrics, SIEM"]
        ENR --> LE --> ENF --> EXP
    end

    RB --> ENR
    ENF -- update --> MAPS
    EXP --> API["local API"]
    API <--> CLI["nexwarden CLI"]
```

## Flow

1. **Kernel programs** attribute each process and network event to a task and push fixed-size `#[repr(C)]` records (from `nexwarden-common`) into a ring buffer. Enforcement hooks consult policy maps to allow or deny in-kernel.
2. **Enrich** resolves what the kernel cannot cheaply provide: binary hash, parent chain, systemd unit and container identity.
3. **Learn/evaluate** builds the baseline in learning mode and evaluates events against policy (`nexwarden-policy`) afterwards.
4. **Enforce** pushes allow-policies into kernel maps. In audit mode nothing is blocked; dry-run reports what enforce would have blocked; enforce blocks.
5. **Export** writes structured events and metrics. The CLI talks to the agent through a local API.

## Today

`nexwarden-ebpf` has a single program, `nexwarden_exec`, on `sched/sched_process_exec`. It logs tgid, uid and comm through aya-log. `nexwardend` loads it, attaches it, and forwards aya-log records into `tracing` until it gets SIGINT/SIGTERM.
