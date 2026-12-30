# SRE Agent verifier

The container images [SRE Agent](https://sreagent.app) uses to verify a proposed code fix
before anyone reviews it, and the runner inside them. A verification clones your
repository at a base commit, runs your repository's own commands before and after the
proposed patch, reports what happened and exits.

The same images run on SRE Agent's hosted verifier and, when you choose to run
verification in your own AWS account, on infrastructure you own. This repository is here
so you can read exactly what runs there.

## Images

One per runtime, multi-arch (`amd64` and `arm64`):

| Runtime | Image |
| --- | --- |
| Elixir | `ghcr.io/segfaultpw/sre-agent-verifier-elixir` |
| JavaScript and TypeScript | `ghcr.io/segfaultpw/sre-agent-verifier-node` |
| Python | `ghcr.io/segfaultpw/sre-agent-verifier-python` |
| Go | `ghcr.io/segfaultpw/sre-agent-verifier-go` |
| Java | `ghcr.io/segfaultpw/sre-agent-verifier-java` |
| PHP | `ghcr.io/segfaultpw/sre-agent-verifier-php` |
| Rust (lockfile runs only) | `ghcr.io/segfaultpw/sre-agent-verifier-rust` |
| Ruby (lockfile runs only) | `ghcr.io/segfaultpw/sre-agent-verifier-ruby` |
| Image scanner (image scans only) | `ghcr.io/segfaultpw/sre-agent-verifier-scanner` |

Pin an image by digest, never by tag. SRE Agent tells you which digests it accepts and,
when one is retired, which one to move to.

## What the runner does, and does not do

- It receives one URL and nothing else. Everything a run needs (a read-only, single
  repository token, the proposed files and the commands) is fetched from that URL, which
  works once and expires in minutes.
- Your repository's commands run as an unprivileged user that cannot read the runner's
  environment, its token or its directory.
- Each command has a time limit and an output limit, and the whole run has a deadline.
- The result is sent to a one-time URL and holds no secret.

Since runner version 3 the same image can also run as a **session**: one container start
and one clone that run your repository's configured commands for several jobs while SRE
Agent's fix agent works on a fix, until SRE Agent ends the session. Before each job the
runner puts the git directory, the tree and the unprivileged user's home and temporary
directories back to what the end of setup left (the paths setup left ignored, such as your
dependency caches, survive, and so does what a job writes inside them; the contract lists
exactly what persists), a job can only name commands from the list the session started with
and the runner runs that list's text, never a job's own, and a command that runs past its job
clock is ended, with everything it started. After setup, commands reach no network unless the
repository's setting allows it; on the hosted verifier that is enforced by an egress proxy
and per-run secrets the platform revokes, on your own verifier your network rules decide.
Everything a runner of version 2 was given still works with version 3.

Since runner version 4 the same image can also run a **scan**: one clone of a repository at a
pinned commit, [semgrep](https://semgrep.dev) run over it with SRE Agent's static analysis rules,
and the findings reported once. A scan runs none of your repository's commands (semgrep parses
files and runs none of them), it runs as the same unprivileged user with no network at all, the
clone token is revoked before semgrep starts, and nothing is written back to the repository.
semgrep is in every image, installed from hash-locked files (`verifier/semgrep/`), with its own
Python under `/opt/semgrep` that your repository's commands do not see.

Since runner version 5 the same image can also run a **lockfile run**: one clone at a pinned commit and one
package manager command, chosen by the runner itself from a table keyed by the lockfile's file name (npm,
Yarn, pnpm, Go keyed by `go.mod`, Mix and Composer), that moves named packages to named versions in one lockfile. The
bootstrap carries no command, only names and versions, and each one is checked against a strict pattern for
its ecosystem before anything is cloned or run and passed to the tool as a separate argument. Install and
lifecycle scripts are off by flag and by environment variable, the tool runs as the same unprivileged user
with only the registries of its runtime reachable, and the runner returns the lockfile and its manifest
(only what changed, never more than those two files, and nothing at all when any other tracked file
changed). The result is checked against the lockfile itself, not the tool's exit status.

Runner version 6 adds uv, Poetry and Pipenv (in the Python image) and Cargo and Bundler (in two new images,
`rust` and `ruby`, which serve lockfile runs only). For these five only the lockfile is returned, the
manifest is put back and checked, and what a tool would run or build from your repository is refused before
it starts, except that Bundler evaluates your `Gemfile` and Poetry may build the version it was asked for
(see "The kinds of version 6" in the contract).

Since runner version 7 the same image can also run an **image scan**: no repository, one container image
pulled from its registry by Trivy and the list of its packages (names, versions, distribution and digest)
reported once. It runs nothing of the image, hands a registry password to Trivy through its environment
only, and is served by the `scanner` image (see "Image mode" in the contract).

The runner is root and a repository's commands are not, so it never executes anything those
commands could have written: everything it runs as root is looked up on one fixed `PATH`, set
before its first command and never taken from the image, and it refuses to start (exit `2`)
when one of those programs, or a directory on the way, can be changed by anyone but root. The
images ship no directory the commands can write outside their home, `/tmp`, `/var/tmp`,
`/dev/shm` and `/dev/mqueue`, and `verifier/test/contract.sh` audits that in every image.

The full contract is [`verifier/contract.md`](verifier/contract.md), and the runner is
[`verifier/run.sh`](verifier/run.sh).
The platform side keeps a pinned copy of both files and checks it against this repository, so a
change to the contract is deliberate on both sides.

## How the images are built

Every image is built from a base pinned by digest, contract-tested inside the image
(`verifier/test/contract.sh`), and scanned with Trivy. A fixable HIGH or CRITICAL
vulnerability blocks publishing. The images are rebuilt every week so operating system and
toolchain fixes reach them without anyone touching the Dockerfiles. See
[`.github/workflows/verifier-images.yml`](.github/workflows/verifier-images.yml).

## The scanner image

The `scanner` image lists the packages of a container image. It holds [Trivy](https://trivy.dev) 0.77.0 as a
package lister only (no vulnerability database; SRE Agent matches the list against advisories on its side).
Trivy is pinned by the checksums in `verifier/trivy/trivy.lock`. A line that says `UNPINNED` or does not match
the downloaded archive fails the build, so no unchecked binary is ever published. To pin it, or to move to
another release (then change the version in the Dockerfile, the lock and `IMAGE_SCANNER` in `run.sh`), put the
two lines this prints in place of the lock's two, keeping its comment, which names the URL they came from:

```bash
curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_checksums.txt \
  | grep -E '  trivy_0\.77\.0_Linux-(64bit|ARM64)\.tar\.gz$' | LC_ALL=C sort -k2
```

To build the image for both architectures and smoke-test it (needs Docker and the network):

```bash
docker build -f verifier/images/scanner/Dockerfile -t verifier-contract-scanner:local verifier/
docker buildx build --platform linux/amd64,linux/arm64 -f verifier/images/scanner/Dockerfile verifier/
bash verifier/test/contract.sh scanner
for image in python:3.13-slim maven:3-eclipse-temurin-21; do
  docker save "$image" -o /tmp/smoke.tar
  docker run --rm --network none -v /tmp/smoke.tar:/smoke.tar:ro --entrypoint bash verifier-contract-scanner:local -c '
    mkdir -p /tmp/cache/java-db && cp /opt/trivy/java-db/* /tmp/cache/java-db/ &&
    /opt/trivy/bin/trivy image --format cyclonedx --offline-scan --skip-java-db-update --disable-telemetry \
      --skip-version-check --cache-dir /tmp/cache --output /tmp/out.json --input /smoke.tar &&
    jq -c -f /opt/trivy/packages.jq /tmp/out.json | jq "{os, package_total, truncated}" &&
    test ! -e /tmp/cache/db'
done
docker run --rm --entrypoint bash verifier-contract-scanner:local -c '
  mkdir -p /tmp/cache/java-db && cp /opt/trivy/java-db/* /tmp/cache/java-db/ &&
  /opt/trivy/bin/trivy image --image-src remote --format cyclonedx --offline-scan --skip-java-db-update \
    --disable-telemetry --skip-version-check --max-image-size 10GB --platform linux/arm64 --cache-dir /tmp/cache \
    --output /tmp/out.json -- public.ecr.aws/docker/library/alpine:3.22 && jq ".os" <(jq -f /opt/trivy/packages.jq /tmp/out.json)'
```

## Running verification in your own account

Use the `verifier` module of
[terraform-sre-agent](https://github.com/segfaultpw/terraform-sre-agent). It deploys a
small poller in your account that asks SRE Agent for work over an outbound HTTPS request
and starts these images. SRE Agent never connects to your account.

## Tests

The tests use the Python standard library only:

```bash
python3 -I -m unittest discover -s tests -v
```

They cover the image sources (every base pinned by digest, the pinned inputs of the node and
python images, the scanner exception), the scripts the Dockerfiles run, this repository's
workflow, and the runner's session mode and network rule (`run.sh` driven against a loopback
platform and a local proxy, in `tests/test_session.py` and `tests/test_session_network.py`),
and that the runner never executes a program the repository could have planted
(`tests/test_root_path.py`), and scan mode (`tests/test_scan.py`), image mode (`tests/test_image.py`
against a stand-in for Trivy) and the scanner image's filter and pins (`tests/test_trivy.py`), lockfile mode
(`tests/test_lockfile.py` against a stand-in for each package manager, `tests/test_lockfile_real_tools.py`
against the real npm, Yarn 1, pnpm, Go, Composer, uv, Poetry, Pipenv, Cargo and Bundler on a local registry, when the
host has them, `tests/test_lockfile_kinds.py` for the kinds of version 6 against stand-ins, and
`tests/test_bootstrap_proxy_user.py` for the proxy user derived from each kind of bootstrap URL), the
semgrep install (`tests/test_semgrep.py`) and the copy of the platform's shared rule fixtures
(`tests/test_sync_fixtures.py`).
They need `bash`, `git`, `jq`, `curl`, `openssl` and `tar`; set
`VERIFIER_TESTS_REQUIRE_TOOLS=1` to fail instead of skip when one is missing. The publishing
workflow runs them first, and nothing is built or published when one fails.
`verifier/test/contract.sh RUNTIME` runs the runner contract inside a real image and needs Docker.

## Dependency updates

Dependabot (`.github/dependabot.yml`) proposes new base digests for `verifier/images/*` and
new versions of the GitHub Actions the workflow uses, weekly. The Go image follows the
floating tag of the 1.26 line and `verifier/test/contract.sh` fails it below Go 1.26.10, Node
stays on its even (long-term support) lines and the JDK on its long-term support releases.
The weekly rebuild also re-resolves every base digest itself.

## Contributing

This repository is the source of the images and the runner. Issues and pull requests are
welcome. A change to `verifier/run.sh` or `verifier/contract.md` changes what the platform
runs against, so it is made together with the platform's pinned copy.
