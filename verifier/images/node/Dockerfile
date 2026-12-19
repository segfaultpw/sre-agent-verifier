# syntax=docker/dockerfile:1
# Verifier image: Node, for JavaScript and TypeScript repositories. Build with the
# verifier/ directory as the context:
#   docker build -f verifier/images/node/Dockerfile verifier/
# The base is pinned by the digest of the multi-arch index (amd64 and arm64).
FROM node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7

ENV DEBIAN_FRONTEND=noninteractive
# The Debian security archive publishes fixes (libzstd1, login.defs and passwd, zlib1g, and others
# as they come) before the base image is rebuilt, and the gate blocks every fixable HIGH, so the
# installed packages are brought up to the archive's current ones before the tools are added.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends bash ca-certificates curl git jq util-linux coreutils build-essential python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --shell /bin/bash sandbox \
 && mkdir -p /work /etc/verifier \
 && chmod 0711 /work \
 && corepack enable

# The base's npm bundles libraries an image scan reports (fixable HIGH findings), and no
# npm release carries the fixed ones yet. Floors: the first release of each major line
# that fixes every advisory open against it, each with the sha512 its tarball must have (the
# registry's own integrity for that release, which the script checks against the download).
# Once the base's npm is newer this does nothing.
RUN --mount=type=bind,source=images/node/fix-npm-bundled.sh,target=/tmp/fix-npm-bundled.sh \
    bash /tmp/fix-npm-bundled.sh \
      --min brace-expansion@5.0.11=sha512-awigjhi6cLTh90bdw6+QJ9CtmJmyYhEIi70iCbc8Rozn04Fw9FeQIBjv/E22FFGuCGx1bLJyUfB64x/szUSXUg== \
      --min ip-address@10.3.1=sha512-1e9d3kb97NHJTIJDZW9rKqW2h6+dFa50Dy0fpPSMQp2ADje5gvKsXmdiK6dwY5t76TaTt5+P5N1Y/LoToIxP6g== \
      --min tar@7.5.24=sha512-to/OxuCk5DeVONcjjODT7aeoRq5NIPPlfPc0tNML+wLlnf6u5BcJz97Uukv3pT3jzorkFhUevylkAiBr+ZmV2w== \
      --min undici@6.29.1=sha512-EvRlUt/QqAEvXdQeRMYUfwOQsfzpDztykrG2owGEE/rBOBoYv9uF39ZzsNDh4lTFHhTr2XOZjKkYgueD12ZmGA==

# semgrep, for the runner's scan mode and a repository profile's `analysis` commands: a pinned,
# hash-checked install under /opt/semgrep with its own standalone Python (python-standalone.lock,
# semgrep.lock; see the script's header), `/usr/local/bin/semgrep` a root-owned wrapper. Nothing
# is fetched when it runs, and it parses files without running them.
RUN --mount=type=bind,source=semgrep,target=/tmp/semgrep-install \
    bash /tmp/semgrep-install/install-semgrep.sh --python 3.13.16+20261013 --semgrep 1.183.0

# No directory the unprivileged user can write may be one root executes from or has on its PATH
# (the runner is root, the repository's commands are not): the base's own world-writable
# directories lose their write bits. verifier/test/image_audit.sh proves it in the built image.
RUN --mount=type=bind,source=harden-writable.sh,target=/tmp/harden-writable.sh \
    bash /tmp/harden-writable.sh sandbox

COPY run.sh /usr/local/bin/verifier-run
COPY images/node/step.env /etc/verifier/step.env
RUN chmod 0755 /usr/local/bin/verifier-run

ENV VERIFIER_RUNTIME=node
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/verifier-run"]
