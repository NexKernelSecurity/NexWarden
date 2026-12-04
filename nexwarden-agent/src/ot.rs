// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! OT protocols the passive asset inventory recognises (`nexwarden ot assets`).
//!
//! A peer is an OT asset when the host talks to it on one of these well-known
//! ports, or on a port a policy guard covers (the guard's name is then the
//! protocol). Recognition is by port only: nothing is parsed except Modbus,
//! whose unit ids and function codes come from the kernel inspector.

use nexwarden_common::proto;

/// (name, IP protocol, server port) of the protocols the OT packs cover.
pub const PROTOCOLS: &[(&str, u8, u16)] = &[
    ("modbus-tcp", proto::TCP, 502),
    ("dnp3", proto::TCP, 20000),
    ("dnp3", proto::UDP, 20000),
    ("s7comm", proto::TCP, 102),
    ("opc-ua", proto::TCP, 4840),
    ("opc-ua", proto::TCP, 4843),
    ("ethernet-ip", proto::TCP, 44818),
    ("ethernet-ip", proto::UDP, 44818),
    ("ethernet-ip", proto::UDP, 2222),
    ("bacnet", proto::UDP, 47808),
    ("iec-104", proto::TCP, 2404),
    ("mqtt", proto::TCP, 1883),
    ("mqtt", proto::TCP, 8883),
];

/// The well-known OT protocol on (IP protocol, server port), if any.
pub fn protocol_of(protocol: u8, port: u16) -> Option<&'static str> {
    PROTOCOLS
        .iter()
        .find(|(_, p, n)| *p == protocol && *n == port)
        .map(|(name, _, _)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The inventory knows every port the shipped OT packs guard.
    #[test]
    fn every_pack_port_is_recognised() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../policies/packs/ot");
        for f in std::fs::read_dir(dir).unwrap() {
            let path = f.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            let pack: nexwarden_policy::model::RulePackFile =
                serde_yaml_ng::from_str(&text).unwrap();
            for g in &pack.guards {
                for (p, ranges) in [(proto::TCP, &g.tcp), (proto::UDP, &g.udp)] {
                    for port in ranges.iter().flat_map(|r| r.lo..=r.hi) {
                        assert_eq!(
                            protocol_of(p, port),
                            Some(g.name.as_str()),
                            "{}",
                            path.display()
                        );
                    }
                }
            }
        }
        assert_eq!(protocol_of(proto::UDP, 502), None);
    }
}
