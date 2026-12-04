// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! The kernel matrix: every platform the integration suite runs on, in one place.
//! `.github/workflows/kernel-matrix.yml` lists the same names (a test checks it),
//! and `cargo xtask kernel-test <name>` runs one of them, in CI and locally alike.

/// How a target's kernel is booted.
pub enum Boot {
    /// A distro cloud image under QEMU with cloud-init (`vm.rs`): the distro's own
    /// kernel and systemd, so the packaged unit is checked too. The image's
    /// directory must serve SHA256SUMS, SHA512SUMS or CHECKSUM.
    Cloud(&'static str),
    /// An upstream kernel in a little-vm-helper image (`lvh.rs`):
    /// `quay.io/lvh-images/complexity-test:<tag>`. Tags are pinned by build date
    /// so a run is reproducible; bump them together.
    Lvh(&'static str),
}

/// One platform of the matrix.
pub struct Target {
    /// Name used by `kernel-test` and the workflow matrix.
    pub name: &'static str,
    /// Row label in docs/COMPATIBILITY.md.
    pub label: &'static str,
    /// How its kernel is booted.
    pub boot: Boot,
}

/// The matrix, in the order of the compatibility table.
pub const TARGETS: &[Target] = &[
    Target {
        name: "linux-5.15",
        label: "Linux 5.15 LTS (upstream)",
        boot: Boot::Lvh("5.15-20261021.083220"),
    },
    Target {
        name: "linux-6.1",
        label: "Linux 6.1 LTS (upstream)",
        boot: Boot::Lvh("6.1-20261021.083220"),
    },
    Target {
        name: "linux-6.6",
        label: "Linux 6.6 LTS (upstream)",
        boot: Boot::Lvh("6.6-20261021.083220"),
    },
    Target {
        name: "linux-6.12",
        label: "Linux 6.12 LTS (upstream)",
        boot: Boot::Lvh("6.12-20261021.083220"),
    },
    Target {
        name: "linux-stable",
        label: "Linux 7.2 stable (upstream)",
        boot: Boot::Lvh("7.2-20261021.083220"),
    },
    Target {
        name: "ubuntu-22.04",
        label: "Ubuntu 22.04 LTS",
        boot: Boot::Cloud(
            "https://cloud-images.ubuntu.com/releases/jammy/release/ubuntu-22.04-server-cloudimg-amd64.img",
        ),
    },
    Target {
        name: "ubuntu-24.04",
        label: "Ubuntu 24.04 LTS",
        boot: Boot::Cloud(
            "https://cloud-images.ubuntu.com/releases/noble/release/ubuntu-24.04-server-cloudimg-amd64.img",
        ),
    },
    Target {
        name: "debian-12",
        label: "Debian 12",
        boot: Boot::Cloud(
            "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2",
        ),
    },
    Target {
        name: "rocky-9",
        label: "Rocky Linux 9 (RHEL 9 kernel)",
        boot: Boot::Cloud(
            "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2",
        ),
    },
];

/// The target called `name`.
pub fn find(name: &str) -> anyhow::Result<&'static Target> {
    TARGETS.iter().find(|t| t.name == name).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown kernel target {name}; targets: {}",
            TARGETS
                .iter()
                .map(|t| t.name)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The workflow runs exactly the targets defined here.
    #[test]
    fn workflow_matrix_matches_targets() {
        let wf = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../.github/workflows/kernel-matrix.yml"
        ))
        .unwrap();
        let line = wf
            .lines()
            .find(|l| l.trim_start().starts_with("target: ["))
            .unwrap();
        let listed: Vec<&str> = line
            .split_once('[')
            .unwrap()
            .1
            .trim_end()
            .trim_end_matches(']')
            .split(',')
            .map(|s| s.trim().trim_matches('"'))
            .collect();
        let ours: Vec<&str> = TARGETS.iter().map(|t| t.name).collect();
        assert_eq!(listed, ours);
    }
}
