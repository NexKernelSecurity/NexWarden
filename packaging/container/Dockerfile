# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NEXKERNEL
# NexWarden container image (docs/INSTALL.md): the static musl binaries from
# `cargo xtask dist` on distroless/static (CA certificates, tzdata, /etc/passwd
# with a nonroot user; no shell, no package manager). Built by release.yml with
# the repository as context after copying the binaries to target/image/<arch>/:
#   docker buildx build --platform linux/amd64,linux/arm64 -f packaging/container/Dockerfile .
#
# The image runs as the distroless nonroot user (65532) by default, which is
# enough for the CLI (`nexwarden policy lint`, `policy schema`, ...). The agent
# itself needs root and kernel capabilities on the host: the DaemonSet
# (deploy/kubernetes/nexwarden.yaml, deploy/helm/nexwarden) runs it as uid 0,
# privileged, in the host PID namespace.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETARCH
LABEL org.opencontainers.image.title="nexwarden" \
      org.opencontainers.image.description="Process-aware network defense agent for Linux" \
      org.opencontainers.image.vendor="NEXKERNEL" \
      org.opencontainers.image.licenses="Apache-2.0 AND (GPL-2.0-only OR MIT)" \
      org.opencontainers.image.source="https://github.com/NexKernelSecurity/NexWarden"

COPY --chmod=0755 target/image/${TARGETARCH}/nexwardend /usr/sbin/nexwardend
COPY --chmod=0755 target/image/${TARGETARCH}/nexwarden /usr/bin/nexwarden
# No --chmod: BuildKit would also apply it to the /etc/nexwarden it creates.
COPY packaging/container/config.toml /etc/nexwarden/config.toml

USER 65532:65532
ENTRYPOINT ["/usr/sbin/nexwardend"]
CMD ["--config", "/etc/nexwarden/config.toml"]
