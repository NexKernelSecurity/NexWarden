# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NEXKERNEL
"""Simulated PLC: a Modbus/TCP server (pymodbus) on port 502, unit 1.

Holding registers 0-3: tank level setpoint (1200), pump speed (50), valve
position (75), alarm (0). Writes change them; the HMI shows the values.
"""

import logging

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.server import StartTcpServer

logging.basicConfig(format="plc: %(message)s", level=logging.INFO)

registers = ModbusSequentialDataBlock(0, [1200, 50, 75, 0] + [0] * 96)
coils = ModbusSequentialDataBlock(0, [False] * 100)
unit = ModbusSlaveContext(hr=registers, ir=registers, co=coils, di=coils, zero_mode=True)
context = ModbusServerContext(slaves=unit, single=True)

logging.info("listening on 0.0.0.0:502")
StartTcpServer(context=context, address=("0.0.0.0", 502))
