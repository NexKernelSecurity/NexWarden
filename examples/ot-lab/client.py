# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NEXKERNEL
"""Minimal Modbus/TCP client (standard library only) for the NexWarden OT lab.

    client.py read ADDR            read one holding register (function 3)
    client.py write ADDR VALUE     write one holding register (function 6)
    client.py poll SECONDS         HMI loop: read registers 0-3 every SECONDS
    client.py attack SECONDS       attacker loop: write 9999 to register 0

Every request uses a new connection, like many HMI drivers after a timeout.
CONNECT_RETRIES (default 0) retries a refused connect every 0.5 s: a process
started a moment ago is unknown to NexWarden until it is classified, and an
enforced guard refuses unknown processes.
Exit codes: 0 done, 2 request dropped (no response), 3 connection refused by
the host (EPERM), 1 other error.
"""

import errno
import os
import socket
import struct
import sys
import time

PLC = (os.environ.get("PLC_HOST", "172.30.0.10"), int(os.environ.get("PLC_PORT", "502")))
UNIT = 1
TIMEOUT = float(os.environ.get("MODBUS_TIMEOUT", "3"))
CONNECT_RETRIES = int(os.environ.get("CONNECT_RETRIES", "0"))


class Blocked(Exception):
    """NexWarden stopped the request; `code` is the exit code."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code = code


def recv_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def connect():
    for attempt in range(CONNECT_RETRIES + 1):
        try:
            return socket.create_connection(PLC, timeout=TIMEOUT)
        except OSError as e:
            if e.errno != errno.EPERM:
                raise
            if attempt == CONNECT_RETRIES:
                raise Blocked(3, "BLOCKED: connect() refused by this host (EPERM)") from None
            time.sleep(0.5)


def request(pdu):
    """Sends one PDU to the PLC and returns the response PDU."""
    s = connect()
    with s:
        tid = int(time.time() * 1000) & 0xFFFF
        s.sendall(struct.pack(">HHHB", tid, 0, len(pdu) + 1, UNIT) + pdu)
        try:
            _, proto, length, _ = struct.unpack(">HHHB", recv_exact(s, 7))
        except socket.timeout:
            raise Blocked(2, f"BLOCKED: no response in {TIMEOUT:g}s (request dropped)") from None
        if proto != 0 or not 2 <= length <= 254:
            raise ConnectionError("not a Modbus/TCP response")
        resp = recv_exact(s, length - 1)
    if resp[0] & 0x80:
        raise ConnectionError(f"exception code {resp[1]} for function {resp[0] & 0x7F}")
    return resp


def read(addr, count=1):
    resp = request(struct.pack(">BHH", 3, addr, count))
    return list(struct.unpack(f">{count}H", resp[2 : 2 + 2 * count]))


def write(addr, value):
    request(struct.pack(">BHH", 6, addr, value))


def loop(every, step):
    while True:
        try:
            print(step(), flush=True)
        except Blocked as e:
            print(e, flush=True)
        except OSError as e:
            print(f"error: {e}", flush=True)
        time.sleep(every)


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    try:
        if cmd == "read":
            print(read(int(argv[2]))[0])
        elif cmd == "write":
            write(int(argv[2]), int(argv[3]))
            print(f"WRITE OK: register {argv[2]} = {argv[3]}")
        elif cmd == "poll":

            def hmi():
                setpoint, pump, valve, alarm = read(0, 4)
                return f"hmi: setpoint={setpoint} pump={pump}% valve={valve}% alarm={alarm}"

            loop(float(argv[2]), hmi)
        elif cmd == "attack":

            def attack():
                write(0, 9999)
                return "attacker: WRITE OK, setpoint is now 9999"

            loop(float(argv[2]), attack)
        else:
            print(__doc__, file=sys.stderr)
            return 1
    except Blocked as e:
        print(e)
        return e.code
    except OSError as e:
        print(f"error: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
