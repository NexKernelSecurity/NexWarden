# Configuration

`nexwardend` reads `/etc/nexwarden/config.toml`, or the path given with `--config`. If the file is missing, it uses the defaults below and logs a warning. Every key is optional: a file only needs the settings it changes. Unknown keys and invalid values are rejected at startup and on reload.

Reload with `systemctl reload nexwardend` (or `kill -HUP <pid>`). A reload that fails validation is logged and ignored, and the running config stays in place. Settings marked **restart** are not applied by a reload: the agent logs which ones changed and keeps the old values until it restarts. Everything else takes effect immediately; `agent.mode` and `agent.unknown_action` are written to the kernel `MODE` map at once.

Command-line flags (`--mode`, `--unknown`, `--state-dir`, `--pin-dir`, `--cgroup`, `--ringbuf-bytes`, `--stdout-events`) override the file. They're meant for tests and one-off runs.

## Default configuration

This block is checked by a unit test (`config::tests::documented_default_matches_code`), so it always matches the built-in defaults.

```toml
[agent]
# learn | audit | enforce. Only "enforce" ever blocks traffic.
mode = "learn"
# allow | deny: action for processes the agent has not classified yet (enforce mode only).
unknown_action = "allow"
# detach | keep: what happens to the kernel programs when the agent exits or crashes.
#   detach: programs detach with the process (also on a crash); nothing is enforced
#           while the agent is down, and nothing is blocked by a stale policy.
#   keep:   links and maps are pinned in pin_dir and stay attached in their last mode.
on_exit = "detach"                          # restart (links are pinned, or not, at attach time)
state_dir = "/var/lib/nexwarden"            # restart
pin_dir = "/sys/fs/bpf/nexwarden"           # restart; needs bpffs mounted at /sys/fs/bpf
cgroup = "/sys/fs/cgroup"                   # restart; cgroup v2 root = whole host
ringbuf_bytes = 16777216                    # restart; power of two >= 4096
channel_capacity = 65536                    # restart; events buffered before the pipeline
metrics_interval_secs = 60                  # 0 disables the periodic metrics log line

[enrich]
host_root = "/"                             # restart; e.g. "/host" when running in a container
max_ancestors = 5                           # parent chain depth recorded per process (max 16)
max_args = 32                               # arguments kept per process
max_arg_len = 256                           # characters kept per argument
# Values of arguments whose key contains one of these (case-insensitive) are replaced by
# "<redacted>": "--password x", "--password=x", "TOKEN=x", and URL user:password@ parts.
redact_keys = ["password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key", "auth", "credential", "private", "session", "cookie"]
hash_max_bytes = 536870912                  # binaries larger than this are not hashed
process_cache_entries = 16384               # restart
hash_cache_entries = 8192                   # restart
startup_scan = true                         # classify processes already running at startup

[flows]
ipv4_prefix = 32                            # remote IPv4 addresses aggregated to /32
ipv6_prefix = 64                            # remote IPv6 addresses aggregated to /64
max_entries = 1000000
max_age_days = 90

[decisions]
log_allowed = false                         # by default only deny / would_deny / audit-rule
max_entries = 1000000
max_age_days = 30

[log]
format = "json"                             # restart; json | text
level = "info"                              # tracing filter; RUST_LOG overrides it

[sink]
stdout_events = false                       # one enriched JSON line per event on stdout
# Export sinks: none by default. Each is a [[sink.<type>]] table of its own (restart);
# types file, syslog, wazuh, elasticsearch, splunk, otlp, webhook. See docs/EXPORT.md.

[metrics]
enabled = false                             # restart; Prometheus endpoint at http://<listen>/metrics
listen = "127.0.0.1:9475"                   # restart; keep it on loopback (or a management interface)
max_identity_labels = 256                   # identities labelled in nexwarden_denies_total; the rest count as "other"
map_usage_interval_secs = 30                # how often kernel map usage is counted (it walks the maps)

[alerts]
# Built-in detections (docs/EVENTS.md, "Alerts"). They run in every mode and never block.
enabled = true
disabled_rules = []                         # server_first_outbound, temp_exe_network, deleted_exe_network, new_listener, raw_socket, threat_intel, ptrace_network_identity, io_uring_network, tamper
# Basenames (or absolute paths) of server binaries whose first outbound connection to a
# new destination is an alert.
server_binaries = ["nginx", "apache2", "httpd", "lighttpd", "caddy", "haproxy", "sshd", "postgres", "mysqld", "mariadbd", "redis-server", "mongod", "memcached", "named", "dovecot", "vsftpd", "proftpd", "smbd", "slapd", "php-fpm", "mosquitto", "influxd"]
temp_paths = ["/tmp/", "/var/tmp/", "/dev/shm/"]   # executables under these (or a memfd) using the network
# Processes (basename or path) allowed to open raw or packet sockets without an alert.
raw_socket_allow = ["ping", "ping6", "arping", "traceroute", "dhclient", "dhcpcd", "systemd-networkd", "NetworkManager", "lldpd", "tcpdump", "nexwardend"]
# threat_intel_file = "/etc/nexwarden/threat-intel.txt"   # one IP or CIDR per line, # comments; reloaded on change
suppress_secs = 3600                        # the same alert (rule, identity, key) fires at most once per window

[policy]
# Policy YAML (docs/POLICY.md). Missing file = no policy: nothing is enforced beyond
# unknown_action. Re-read on reload; a policy that fails to load keeps the old one.
path = "/etc/nexwarden/policy.yaml"
# minisign public keys ("RW..." lines or whole minisign.pub files). When set, the policy
# file and every included file need a valid <file>.minisig by one of them, and
# `nexwarden policy apply` needs the file's signature: unsigned policies are rejected.
trusted_keys = []

[tamper]
# Self-protection (docs/THREAT-MODEL.md). Failures raise critical `tamper` alerts.
check_interval_secs = 10                    # heartbeat of the socket hooks, pins, MODE/policy/IDENTITY contents (0 = off)
lsm_guard = false                           # restart; BPF LSM (lsm=...,bpf): other processes cannot open the agent's BPF objects

[limits]
# Routine events (allowed connections, exec, exit) written per second; the rest are
# counted (events_sampled) and summarized in a warning each second, not written.
# Decisions, alerts and security events always pass. The store and policy still see everything.
events_per_second = 5000                    # 0 = no limit

[dns]
sniff = true                                # restart; learn answers from DNS responses, per process (CAP_NET_RAW at start)
resolve = true                              # also resolve policy names in the agent (counts for every selected process)
resolv_conf = "/etc/resolv.conf"            # restart; nameservers for resolving policy names
min_ttl_secs = 30                           # answers are kept at least this long (+5 min grace)
max_ttl_secs = 3600                         # policy names are re-resolved at least this often

[api]
socket = "/run/nexwarden/api.sock"          # restart; gRPC socket for the nexwarden CLI (0660 root:nexwarden)

[learn]
window_days = 7                             # default window of `policy generate` and `policy diff`
```

## Notes

- **Choosing `on_exit`:** pick `keep` only once the policy is trusted. With `keep` and `mode = "enforce"`, a crashed agent leaves enforcement running, but nothing classifies new processes. New binaries then hit `unknown_action`. Children that fork without exec'ing inherit their parent's identity in the kernel either way.
- **Startup scan:** `startup_scan` classifies long-running services (sshd, PLC gateways, HMIs) that started before the agent. Without it they only get classified at their first network activity.
- **Containerized agent:** set `host_root` when the agent runs in a container with the host's `/proc`, `/etc` and `/run` mounted under it. Enrichment from `/proc` is disabled automatically when that procfs doesn't belong to the host PID namespace, because event PIDs would not match it.
