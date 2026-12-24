# syntax=docker/dockerfile:1
# Verifier image: Ruby, for the runner's lockfile mode only (`bundle lock`): no semgrep, no compiler.
# Build with the verifier/ directory as the context:
#   docker build -f verifier/images/ruby/Dockerfile verifier/
# The base is pinned by the digest of the multi-arch index (amd64 and arm64).
FROM ruby:3.4-slim-trixie@sha256:b52345aadece7434239b7d331ac4e812e79ebbb1d27b9180b2c2685e880fdd8d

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

# No directory the unprivileged user can write may be one root executes from or has on its PATH
# (the runner is root, the repository's commands are not): the base's own world-writable
# directories (its GEM_HOME among them) lose their write bits. verifier/test/image_audit.sh proves it
# in the built image.
RUN --mount=type=bind,source=harden-writable.sh,target=/tmp/harden-writable.sh \
    bash /tmp/harden-writable.sh sandbox

COPY run.sh /usr/local/bin/verifier-run
COPY images/ruby/step.env /etc/verifier/step.env
RUN chmod 0755 /usr/local/bin/verifier-run

ENV VERIFIER_RUNTIME=ruby
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/verifier-run"]
