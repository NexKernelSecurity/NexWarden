# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NEXKERNEL
#
# One image for the three lab containers: the PLC (pymodbus server), the HMI and
# the attacker (stdlib Modbus clients).
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

COPY requirements.txt /lab/
RUN pip install --no-cache-dir --require-hashes -r /lab/requirements.txt

COPY plc.py client.py /lab/

# The HMI is its own binary, so NexWarden tells it apart from any other Python
# by executable path. (In a plant, this is the vendor's HMI executable.)
RUN mkdir -p /opt/hmi/bin && cp "$(readlink -f /usr/local/bin/python3)" /opt/hmi/bin/hmi

# The copied interpreter still finds its standard library under /usr/local.
ENV PYTHONHOME=/usr/local PYTHONUNBUFFERED=1
