#!/usr/bin/env bash
# Installs the package managers the runner's lockfile mode calls in the python image: uv, Poetry and
# Pipenv, under /opt/lock-tools, away from the image's Python and off the PATH, so that a repository's
# own `poetry` in a verification is never shadowed. Run once, as root, after fix-pip-vendored.sh (the
# image's pip does the installing) and before harden-writable.sh.
#
# Everything fetched is pinned by hash in the three lock-tools-*.lock files next to this script
# (pip --require-hashes --only-binary :all: --no-deps: nothing is resolved here and no build step
# runs). Poetry and Pipenv each get a virtualenv of their own, without pip. uv is one binary.
# /opt/lock-tools/bin holds the three entry points, root's and closed to group and other. The two
# Python ones keep the current directory (a customer's repository) and the user's site directory off
# the import path of the tool and of every Python it starts.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
prefix=/opt/lock-tools
work=$(mktemp -d)
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
pinned=(--require-hashes --only-binary :all: --no-deps)

mkdir -p "$prefix/bin"

python3 -m pip install "${pinned[@]}" --target "$work/uv" -r "$here/lock-tools-uv.lock"
install -m 0755 "$work/uv/bin/uv" "$prefix/bin/uv"

for tool in poetry pipenv; do
  python3 -m venv --without-pip "$prefix/$tool"
  python3 -m pip --python "$prefix/$tool/bin/python" install "${pinned[@]}" -r "$here/lock-tools-$tool.lock"
  printf '#!/bin/sh\nexport PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1\nexec %s "$@"\n' "$prefix/$tool/bin/$tool" >"$prefix/bin/$tool"
  chmod 0755 "$prefix/bin/$tool"
done

chown -R root:root "$prefix"
chmod -R go-w "$prefix"

"$prefix/bin/uv" --version
HOME="$work" "$prefix/bin/poetry" --version
HOME="$work" "$prefix/bin/pipenv" --version
find "$work" -mindepth 1 -delete
rmdir "$work"
