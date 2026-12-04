# NexWarden for Wazuh

NexWarden's `[[sink.wazuh]]` sends every event as a syslog line whose program
name is `nexwarden` and whose message is the native JSON event
([docs/EVENTS.md](../../docs/EVENTS.md)). The decoder hands that JSON to Wazuh's
`JSON_Decoder`, so every field is available as `data.<field>` in alerts.

## 1. Agent side (`/etc/nexwarden/nexwarden.toml`)

```toml
[[sink.wazuh]]
name = "wazuh"
address = "wazuh-manager.example:514"   # the manager's syslog listener
protocol = "tcp"                        # udp, tcp or tls
events = ["alert", "decision"]
```

## 2. Manager side

Accept syslog from the host in `/var/ossec/etc/ossec.conf`:

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>tcp</protocol>
  <allowed-ips>10.0.0.0/24</allowed-ips>
</remote>
```

Install the decoder and rules, then restart:

```sh
cp nexwarden_decoders.xml /var/ossec/etc/decoders/
cp nexwarden_rules.xml    /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/decoders/nexwarden_decoders.xml /var/ossec/etc/rules/nexwarden_rules.xml
systemctl restart wazuh-manager
```

Check with `/var/ossec/bin/wazuh-logtest`, pasting a line such as:

```
<164>Dec  4 10:00:00 hmi-01 nexwarden: {"event":"alert","rule":"raw_socket","severity":"medium","summary":"/tmp/x opened a raw or packet socket","exe":"/tmp/x","tgid":7}
```

It must decode as `nexwarden` and match rule 100714.

## Rules

| ID | Level | Matches |
|---|---|---|
| 100700 | 0 | Any NexWarden event (parent). |
| 100701 | 3 | Network event. |
| 100702 | 10 | Denied connection. |
| 100703 | 6 | Connection enforce mode would deny (audit). |
| 100710 | 8 | Any built-in alert. |
| 100711 | 12 | `server_first_outbound` |
| 100712 | 12 | `temp_exe_network` |
| 100713 | 8 | `new_listener` |
| 100714 | 8 | `raw_socket` |
| 100715 | 14 | `threat_intel` |
| 100716 | 12 | `deleted_exe_network` |
| 100717 | 12 | `ptrace_network_identity` |
| 100718 | 8 | `io_uring_network` |
| 100719 | 15 | `tamper` |
| 100730 | 3 | Security event (ptrace, process_vm_writev, io_uring, BPF LSM denial). |

IDs 100700-100799 are reserved for NexWarden; change them if they collide with
local rules.
