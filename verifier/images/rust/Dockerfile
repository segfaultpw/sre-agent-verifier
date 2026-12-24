# syntax=docker/dockerfile:1
# Verifier image: Rust, for the runner's lockfile mode only (`cargo update`): no semgrep, no
# compiler toolchain beyond what resolving a lockfile asks for. Build with the verifier/ directory as
# the context:
#   docker build -f verifier/images/rust/Dockerfile verifier/
# Both bases are pinned by the digest of the multi-arch index (amd64 and arm64).
FROM rust:1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS rust
# cargo, rustc and rustc's own libraries, taken out of the toolchain: rustup and its `cargo` proxy stay
# behind, because the proxy reads a repository's rust-toolchain file and downloads what it names. The
# official image ships the toolchain's libraries world-writable, which the runner's image must not.
RUN mkdir -p /out/bin /out/lib \
 && toolchain=$(rustc --print sysroot) \
 && cp "$toolchain/bin/cargo" "$toolchain/bin/rustc" /out/bin/ \
 && cp -a "$toolchain"/lib/*.so* /out/lib/ \
 && chmod -R go-w /out

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

ENV DEBIAN_FRONTEND=noninteractive
# The Debian security archive publishes fixes before the base image is rebuilt, and the gate blocks
# every fixable HIGH, so the installed packages are brought up to the archive's current ones before
# the tools are added.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends bash ca-certificates curl git jq util-linux coreutils \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --shell /bin/bash sandbox \
 && mkdir -p /work /etc/verifier \
 && chmod 0711 /work

COPY --from=rust /out /opt/rust

# No directory the unprivileged user can write may be one root executes from or has on its PATH
# (the runner is root, the repository's commands are not): the base's own world-writable
# directories lose their write bits. verifier/test/image_audit.sh proves it in the built image.
RUN --mount=type=bind,source=harden-writable.sh,target=/tmp/harden-writable.sh \
    bash /tmp/harden-writable.sh sandbox

COPY run.sh /usr/local/bin/verifier-run
COPY images/rust/step.env /etc/verifier/step.env
RUN chmod 0755 /usr/local/bin/verifier-run

ENV VERIFIER_RUNTIME=rust
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/verifier-run"]
