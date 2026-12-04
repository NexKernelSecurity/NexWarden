# NexWarden OT lab

A five-minute demo of NexWarden's OT protection: a cell network with a simulated
PLC, an HMI that reads it, and an attacker that writes to it. NexWarden lets the
HMI's reads through and blocks the writes.

```
  cell network 172.30.0.0/24 (docker bridge)

  hmi       172.30.0.20  /opt/hmi/bin/hmi   reads registers 0-3 (FC 3) ──┐
                                                                         ├──► plc  172.30.0.10:502
  attacker  172.30.0.66  python3            writes register 0 (FC 6) ──┘     pymodbus, unit 1

  nexwardend runs on the docker host and sees every container's sockets.
```

The policy (`policy.yaml`) includes the `modbus-tcp` pack and enforces it: only
`/opt/hmi/bin/hmi` may connect to the PLC on port 502, and only with read
functions 1-4.

## Requirements

- A Linux host with docker and docker compose, kernel 5.15+ with BTF and cgroup v2
  (`nexwarden doctor` checks). Not Docker Desktop on macOS or Windows: the agent
  needs to run on the kernel the containers use.
- A NexWarden build: `cargo build --release` in the repository root
  (see the toolchain setup in CLAUDE.md).

## Run it

**1. Start the lab, without NexWarden** (first build pulls `python:3.12-slim` and
pymodbus):

```sh
cd examples/ot-lab
docker compose up -d --build
docker compose logs -f hmi attacker
```

The attacker's writes succeed, and the HMI shows the setpoint jump to 9999:

```
attacker-1  | attacker: WRITE OK, setpoint is now 9999
hmi-1       | hmi: setpoint=9999 pump=50% valve=75% alarm=0
```

Reset the PLC with `docker compose restart plc`.

**2. Start NexWarden** in another terminal (enforce mode, the lab policy):

```sh
./run-agent.sh
```

**3. Watch.** Within seconds:

```
hmi-1       | hmi: setpoint=1200 pump=50% valve=75% alarm=0
attacker-1  | BLOCKED: connect() refused by this host (EPERM)
```

The attacker is not the HMI binary, so the Modbus guard refuses its `connect()`.
The HMI keeps reading.

**4. A compromised HMI.** Now the attacker uses the HMI binary itself, which is
allowed to connect, to send a write:

```sh
docker compose exec -e CONNECT_RETRIES=10 hmi /opt/hmi/bin/hmi /lab/client.py write 0 9999
# BLOCKED: no response in 3s (request dropped)
```

`CONNECT_RETRIES` lets the client retry a refused `connect()`. A process that
started a moment ago is unknown until NexWarden classifies it, and the enforced
guard refuses unknown processes. That usually takes well under a second.

The connection is allowed, but the kernel inspector sees function code 6 (write
single register), which isn't on the HMI's read-only allow-list, and drops the
request. The PLC never receives it:

```sh
docker compose exec -e CONNECT_RETRIES=10 hmi /opt/hmi/bin/hmi /lab/client.py read 0
# 1200
```

**5. Events and inventory.**

```sh
tail -n 5 /tmp/nexwarden-otlab/events.jsonl | jq -c '{event, exe, remote, verdict, flags, modbus_function}'
sudo ../../target/release/nexwarden --socket /tmp/nexwarden-otlab/api.sock ot assets
```

```
{"event":"connect","exe":"/usr/local/bin/python3.12","remote":"172.30.0.10:502","verdict":"deny","flags":["would_deny","ot_guard"],"modbus_function":null}
{"event":"modbus","exe":"/opt/hmi/bin/hmi","remote":"172.30.0.10:502","verdict":"deny","flags":["would_deny","ot_guard"],"modbus_function":"write_single_register"}

PEER         PROTOCOL    PORT     DIR       PROCESS                    SEEN  UNITS  FUNCTIONS  ...
172.30.0.10  modbus-tcp  502/tcp  outbound  /opt/hmi/bin/hmi           42    1      3,6        ...
172.30.0.10  modbus-tcp  502/tcp  outbound  /usr/local/bin/python3.12  6     -      -          ...
```

**6. Audit instead of enforce.** Remove `enforceGuards` from `policy.yaml` and
send `SIGHUP` to nexwardend (or restart `./run-agent.sh`). The attacker's writes
succeed again, and each one is reported with the `ot_guard` flag: this is how a
real rollout starts (docs/OT-SAFETY.md).

## Clean up

Stop `run-agent.sh` with Ctrl-C (NexWarden detaches; nothing stays enforced), then:

```sh
docker compose down
```

## Automated

`cargo xtask ot-lab-test` runs steps 1-5 with assertions (needs root, docker and
the eBPF toolchain); CI runs it on every push.

## Troubleshooting

- **The HMI is blocked too.** NexWarden identifies the HMI by its executable
  path as the host kernel reports it. Check `nexwarden procs` for the path it
  sees and adjust `selector.exe` in `policy.yaml`.
- **Nothing is blocked.** Check that `nexwarden status` shows mode `enforce` and
  the `ot-lab` policy, and that the containers were started (or restarted) after
  the agent: connections opened before the policy was installed are not
  inspected. The HMI and attacker open a new connection for every request, so
  they pick it up within seconds.
