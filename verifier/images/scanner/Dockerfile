# syntax=docker/dockerfile:1
# Verifier image: the image scanner, for the runner's image mode only. It holds Trivy, which lists
# the packages of a container image and is given no vulnerability database: the platform matches.
# No semgrep, no compiler. Build with the verifier/ directory as the context:
#   docker build -f verifier/images/scanner/Dockerfile verifier/
# The base is pinned by the digest of the multi-arch index (amd64 and arm64), and Trivy by its
# version and by the checksum of each architecture's archive in verifier/trivy/trivy.lock.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS fetch
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl sqlite3
COPY trivy/trivy.lock trivy/empty-java-db.sh /tmp/trivy/
RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) archive=trivy_0.77.0_Linux-64bit.tar.gz ;; \
      arm64) archive=trivy_0.77.0_Linux-ARM64.tar.gz ;; \
      *) echo "no Trivy archive is pinned for this architecture" >&2; exit 1 ;; \
    esac; \
    cd /tmp/trivy; \
    curl -fsSL -o "$archive" "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/$archive"; \
    grep "  $archive\$" trivy.lock | sha256sum -c -; \
    mkdir -p /out/bin; \
    tar -xzf "$archive" --no-same-owner -C /out/bin trivy; \
    bash empty-java-db.sh /out/java-db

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

COPY --from=fetch /out /opt/trivy
COPY trivy/packages.jq /opt/trivy/packages.jq
# Root's, and closed to group and other: the unprivileged user runs Trivy and can change none of it.
RUN chmod -R u=rwX,go=rX /opt/trivy

# No directory the unprivileged user can write may be one root executes from or has on its PATH
# (the runner is root, what it starts is not): the base's own world-writable directories lose their
# write bits. verifier/test/image_audit.sh proves it in the built image.
RUN --mount=type=bind,source=harden-writable.sh,target=/tmp/harden-writable.sh \
    bash /tmp/harden-writable.sh sandbox

COPY run.sh /usr/local/bin/verifier-run
COPY images/scanner/step.env /etc/verifier/step.env
RUN chmod 0755 /usr/local/bin/verifier-run

ENV VERIFIER_RUNTIME=scanner
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/verifier-run"]
