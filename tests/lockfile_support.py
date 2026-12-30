"""What the lockfile tests share: one fixture per ecosystem (a lockfile before and after, with the
package manager's own file format), a stand-in for every package manager that records how it was
started and rewrites the lockfile the way a real one would, and a case that runs verifier/run.sh in
lockfile mode against the loopback platform of verifier/test. Standard library only."""

import json
import os
import stat
import textwrap

from session_support import RUN_PATH, SessionCase, git

LOCKFILE_PATH = "/webhooks/verifier/lockfiles/l1/SIGSECRET/bootstrap"

# The stand-in. One file, started under the name of each package manager (a link to it). It records
# its argument vector, its environment and its working directory per call, and then does what
# FAKE_MODE says to the tree (FAKE_LOCK_NEW is the lockfile a real tool would have written, copied
# over the lockfile's own file name in the directory the tool was started in).
STUB = r"""#!/usr/bin/env bash
tool=${0##*/}
mkdir -p "$FAKE_DIR"
if [ "$1" = --version ]; then echo "${FAKE_PNPM_VERSION:-10.0.0}"; exit 0; fi
if [ "$1 $2 $3" = "config get overrides" ]; then echo "${FAKE_PNPM_OVERRIDES:-}"; exit 0; fi
n=1
while [ -e "$FAKE_DIR/$tool-$n.argv" ]; do n=$((n + 1)); done
# What the manifest and the workspace file held when the tool was started.
[ ! -f "${FAKE_MANIFEST_NAME:-package.json}" ] || cp "${FAKE_MANIFEST_NAME:-package.json}" "$FAKE_DIR/$tool-$n.manifest"
[ ! -f pnpm-workspace.yaml ] || cp pnpm-workspace.yaml "$FAKE_DIR/$tool-$n.workspace"
printf '%s\n' "$@" >"$FAKE_DIR/$tool-$n.argv"
env >"$FAKE_DIR/$tool-$n.env"
pwd >"$FAKE_DIR/$tool-$n.cwd"
if [ -f "$FAKE_RESULTS/setup_done.json" ]; then echo yes >"$FAKE_DIR/$tool-$n.after-setup-done"; else echo no >"$FAKE_DIR/$tool-$n.after-setup-done"; fi
echo "progress of $tool: proxy was ${HTTPS_PROXY:-unset}"
here=$(pwd)
root=$here
while [ ! -d "$root/.git" ] && [ "$root" != / ]; do root=${root%/*}; [ -n "$root" ] || root=/; done
case "${FAKE_MODE:-edit}" in
  edit) cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; if [ -n "${FAKE_MANIFEST_NEW:-}" ] && [ -f "$FAKE_MANIFEST_NEW" ]; then cp "$FAKE_MANIFEST_NEW" "$here/$FAKE_MANIFEST_NAME"; fi ;;
  emptied) : >"$here/$FAKE_LOCK_NAME" ;;
  edit_both) cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; echo '{"edited": true}' >"$here/$FAKE_MANIFEST_NAME" ;;
  manifest_only) echo '{"edited": true}' >"$here/$FAKE_MANIFEST_NAME" ;;
  loud) for n in $(seq 1 400); do echo "line $n of the tool's noisy output, padding padding padding padding padding padding" >&2; done; cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME" ;;
  none) ;;
  other) cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; echo changed >>"$root/README" ;;
  hide) cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; echo changed >>"$root/README"; git -C "$root" update-index --assume-unchanged README; git -C "$root" update-index --skip-worktree calc.sh; echo hidden >>"$root/calc.sh" ;;
  stray) cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; echo new >"$root/stray.txt" ;;
  cache) cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; mkdir -p "$here/node_modules/leaf" "$here/deps/leaf" "$here/_build/dev"; echo x >"$here/node_modules/leaf/index.js"; echo x >"$here/deps/leaf/mix.exs"; echo x >"$here/_build/dev/x" ;;
  fail) echo "npm error code E404: boom" >&2; echo "proxy http://u:SETUPCRED@h" >&2; exit 1 ;;
  sleep) sleep 120 ;;
  big) head -c 70000000 /dev/zero | tr '\0' 'x' ;;
  link) rm -f "$here/$FAKE_LOCK_NAME"; ln -s /etc/passwd "$here/$FAKE_LOCK_NAME" ;;
  delete) rm -f "$here/$FAKE_LOCK_NAME" ;;
  oversize) head -c 16000001 /dev/zero | tr '\0' 'a' >"$here/$FAKE_LOCK_NAME" ;;
  huge) { cat "$FAKE_LOCK_NEW"; head -c 12000000 /dev/urandom | base64 -w0 | head -c 15990000; } >"$here/$FAKE_LOCK_NAME"; head -c 12000000 /dev/urandom | base64 -w0 | head -c 15990000 >"$here/$FAKE_MANIFEST_NAME" ;;
  missing) exit 127 ;;
  peer) if grep -q devDependencies "$here/package.json"; then cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; fi ;;
  catalog) if grep -q "~1.2.0" "$here/pnpm-workspace.yaml"; then cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; fi ;;
  say) cat "$FAKE_OUTPUT"; exit 1 ;;
  needs_all) if grep -qx -- --with-all-dependencies "$FAKE_DIR/$tool-$n.argv"; then cp "$FAKE_LOCK_NEW" "$here/$FAKE_LOCK_NAME"; else printf '  Problem 1\n    - held by the lock file\n\nUse the option --with-all-dependencies (-W) to allow upgrades.\n' >&2; exit 2; fi ;;
  stuck) printf 'Loading composer repositories\n  Problem 1\n    - vendor/leaf 1.2.0 requires x/y ^2 -> found nothing.\n\nUse the option --with-all-dependencies (-W) to allow upgrades.\n' >&2; exit 2 ;;
esac
"""

TOOLS = ("npm", "pnpm", "yarn", "go", "mix", "composer")


def npm_lock_multi(pairs):
    packages = {"": {"name": "app", "version": "1.0.0", "dependencies": {name: "^1.0.0" for name, _ in pairs}}}
    for name, version in pairs:
        packages["node_modules/" + name] = {"version": version, "resolved": "https://registry.example/x.tgz", "integrity": "sha512-aa"}
        packages["node_modules/other/node_modules/" + name] = {"version": "0.0.1"}
    return json.dumps({"name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": True, "packages": packages}, indent=2) + "\n"


def npm_lock(version, name="leaf"):
    return npm_lock_multi([(name, version)])


def npm_lock_v1(version, name="leaf"):
    return json.dumps(
        {"name": "app", "lockfileVersion": 1, "dependencies": {"outer": {"version": "1.0.0", "dependencies": {name: {"version": version}}}}},
        indent=2,
    ) + "\n"


def yarn1_lock(version, name="leaf"):
    return textwrap.dedent(
        """\
        # THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
        # yarn lockfile v1


        "%(name)s@^1.0.0", %(name)s@~1.0.0:
          version "%(version)s"
          resolved "https://registry.yarnpkg.com/x.tgz#abc"
          integrity sha512-aa

        other@^2.0.0:
          version "2.0.0"
        """
    ) % {"name": name, "version": version}


def yarn_berry_lock(version, name="leaf"):
    return textwrap.dedent(
        """\
        # This file is generated by running "yarn install" inside your project.
        # Manual changes might be lost - proceed with caution!

        __metadata:
          version: 8
          cacheKey: 10c0

        "%(name)s@npm:^1.0.0":
          version: %(version)s
          resolution: "%(name)s@npm:%(version)s"
          checksum: 10c0/abc
          languageName: node
          linkType: hard

        "other@npm:^2.0.0":
          version: 2.0.0
        """
    ) % {"name": name, "version": version}


def pnpm_lock(version, name="leaf", style="9"):
    key = {"9": "%s@%s", "6": "/%s@%s", "5": "/%s/%s"}[style] % (name, version)
    quoted = "'%s'" % key if name.startswith("@") else key
    return textwrap.dedent(
        """\
        lockfileVersion: '%(style)s.0'

        importers:
          .:
            dependencies:
              %(name)s:
                specifier: ^1.0.0
                version: %(version)s

        packages:
          %(key)s:
            resolution: {integrity: sha512-aa}

        snapshots:
          %(key)s: {}
        """
    ) % {"style": style, "name": name if not name.startswith("@") else "'%s'" % name, "version": version, "key": quoted}


def go_sum(version, name="example.com/leaf"):
    return "%(n)s v%(v)s h1:aaa=\n%(n)s v%(v)s/go.mod h1:bbb=\nexample.com/other v1.0.0 h1:ccc=\n" % {"n": name, "v": version}


def go_mod(version, name="example.com/leaf"):
    return "module example.com/app\n\ngo 1.21\n\nrequire (\n\t%s v%s\n\texample.com/other v1.0.0\n)\n" % (name, version)


def mix_lock(version, name="leaf"):
    return '%%{\n  "other": {:hex, :other, "1.0.0", "aa", [:mix], [], "hexpm", "bb"},\n  "%s": {:hex, :%s, "%s", "cc", [:mix], [], "hexpm", "dd"},\n}\n' % (name, name, version)


def composer_lock(version, name="vendor/leaf", prefix=""):
    return json.dumps(
        {"packages": [{"name": name, "version": prefix + version}], "packages-dev": [{"name": "vendor/dev", "version": "1.0.0"}]}, indent=4
    ) + "\n"


BIG_FILLER_ENTRIES = 50_000


def big_yarn1(updates, version_of):
    """A Yarn 1 lockfile of about 15 MB: BIG_FILLER_ENTRIES ordinary entries, then one entry for each update at the
    version `version_of(name)` (the last lines of the file, where a scan from the top reads the most)."""
    head = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n"
    body = []
    for n in range(BIG_FILLER_ENTRIES):
        body.append(
            '"filler-%(n)d@^1.0.0", filler-%(n)d@~1.0.0:\n  version "1.0.%(m)d"\n'
            '  resolved "https://registry.yarnpkg.com/filler-%(n)d/-/filler-%(n)d-1.0.%(m)d.tgz#0123456789abcdef0123456789abcdef01234567"\n'
            "  integrity sha512-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef==\n\n" % {"n": n, "m": n % 10}
        )
    tail = ['"%(n)s@^1.0.0":\n  version "%(v)s"\n\n' % {"n": name, "v": version_of(name)} for name, _ in updates]
    return head + "".join(body) + "".join(tail)


def big_pnpm(updates, version_of):
    head = "lockfileVersion: '9.0'\n\npackages:\n\n"
    body = []
    for n in range(2 * BIG_FILLER_ENTRIES):
        body.append("  filler-%d@1.0.%d:\n    resolution: {integrity: sha512-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef==}\n\n" % (n, n % 10))
    snap = ["\nsnapshots:\n\n"] + ["  %s@%s: {}\n" % (name, version_of(name)) for name, _ in updates]
    return head + "".join(body) + "".join(snap)


def big_package_lock(updates, version_of):
    packages = {"": {"name": "app", "version": "1.0.0"}}
    for n in range(BIG_FILLER_ENTRIES + BIG_FILLER_ENTRIES // 10):
        packages["node_modules/filler-%d" % n] = {
            "version": "1.0.%d" % (n % 10),
            "resolved": "https://registry.npmjs.org/filler-%d/-/filler-%d-1.0.0.tgz" % (n, n),
            "integrity": "sha512-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef==",
        }
    for name, _ in updates:
        packages["node_modules/" + name] = {"version": version_of(name)}
    return json.dumps({"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": packages}, indent=2) + "\n"


def fixtures():
    """One entry per row of the command table, in the shape the tests walk: the ecosystem the bootstrap
    names, where the files are, the lockfile before and after, the update, the tool and the argument
    vector (each call, in order) the runner must start."""
    return {
        "npm": dict(
            eco="npm", tool="npm", lock="package-lock.json", manifest="package.json", dir="",
            before=npm_lock("1.0.0"), after=npm_lock("1.2.0"), updates=[("leaf", "1.2.0")],
            manifest_text='{"name": "app", "dependencies": {"leaf": "^1.0.0"}}\n',
            calls=[["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--", "leaf@1.2.0"]],
        ),
        "npm-transitive": dict(
            eco="npm", tool="npm", lock="package-lock.json", manifest="package.json", dir="",
            before=npm_lock("1.0.0"), after=npm_lock("1.2.0"), updates=[("leaf", "1.2.0")],
            calls=[["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]] * 2,
        ),
        "npm-scoped-two-in-a-subdirectory": dict(
            eco="npm", tool="npm", lock="package-lock.json", manifest="package.json", dir="web/app",
            before=npm_lock_multi([("@scope/leaf", "1.0.0"), ("Other_Pkg.js", "1.0.0")]),
            after=npm_lock_multi([("@scope/leaf", "1.2.0"), ("Other_Pkg.js", "1.9.0-rc.1+build.5")]),
            updates=[("@scope/leaf", "1.2.0"), ("Other_Pkg.js", "1.9.0-rc.1+build.5")],
            manifest_text='{"name": "app", "devDependencies": {"@scope/leaf": "^1.0.0"}}\n',
            # Only the manifest's own is named; the stand-in's lockfile moves both.
            calls=[["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--", "@scope/leaf@1.2.0"]],
        ),
        "pnpm": dict(
            eco="npm", tool="pnpm", lock="pnpm-lock.yaml", manifest="package.json", dir="",
            before=pnpm_lock("1.0.0"), after=pnpm_lock("1.2.0"), updates=[("leaf", "1.2.0")],
            manifest_text='{"name": "app", "dependencies": {"leaf": "^1.0.0"}}\n',
            calls=[["update", "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile", "--", "leaf@1.2.0"]],
        ),
        "yarn-v1": dict(
            eco="npm", tool="yarn", lock="yarn.lock", manifest="package.json", dir="",
            before=yarn1_lock("1.0.0"), after=yarn1_lock("1.2.0"), updates=[("leaf", "1.2.0")],
            manifest_text='{"name": "app", "dependencies": {"leaf": "^1.0.0"}}\n',
            calls=[["upgrade", "--ignore-scripts", "--ignore-engines", "--non-interactive", "--no-progress", "--", "leaf@1.2.0"]],
        ),
        "yarn-berry": dict(
            eco="npm", tool="yarn", lock="yarn.lock", manifest="package.json", dir="",
            before=yarn_berry_lock("1.0.0"), after=yarn_berry_lock("1.2.0"), updates=[("leaf", "1.2.0")],
            manifest_text='{"name": "app", "dependencies": {"leaf": "^1.0.0"}}\n',
            calls=[["up", "--mode=update-lockfile", "--", "leaf@^1.2.0"]],
        ),
        "go": dict(
            eco="Go", tool="go", lock="go.mod", manifest="go.sum", dir="",
            before=go_mod("1.0.0"), after=go_mod("1.2.0"), updates=[("example.com/leaf", "1.2.0")],
            manifest_text=go_sum("1.0.0"), manifest_after=go_sum("1.2.0"),
            calls=[["get", "--", "example.com/leaf@v1.2.0"], ["mod", "tidy"]],
        ),
        "mix": dict(
            eco="Hex", tool="mix", lock="mix.lock", manifest="mix.exs", dir="",
            before=mix_lock("1.0.0"), after=mix_lock("1.2.0"), updates=[("leaf", "1.2.0")],
            calls=[["deps.update", "--", "leaf"]],
        ),
        "composer": dict(
            eco="Packagist", tool="composer", lock="composer.lock", manifest="composer.json", dir="",
            before=composer_lock("1.0.0", prefix="v"), after=composer_lock("1.2.0", prefix="v"), updates=[("vendor/leaf", "1.2.0")],
            calls=[
                [
                    "update", "--no-scripts", "--no-plugins", "--no-install", "--no-interaction", "--no-progress",
                    "--ignore-platform-reqs", "--with-dependencies", "--with", "vendor/leaf:1.2.0", "--", "vendor/leaf",
                ]
            ],
        ),
    }


class LockfileCase(SessionCase):
    """A fixture repository with one lockfile and its manifest, stand-ins for the package managers on
    the PATH of the commands, and `run_lockfile`."""

    def setUp(self):
        super().setUp()
        self.fake = self.dir / "fake"
        self.fake.mkdir()
        self.stubs = self.dir / "tool-bin"
        self.stubs.mkdir()
        stub = self.stubs / "stub-tool"
        stub.write_text(STUB)
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        for tool in TOOLS:
            os.symlink("stub-tool", self.stubs / tool)
        self.step_env = self.dir / "step.env"
        self.new_lock = self.dir / "lock-new"

    def commit_fixture(self, fx, before=None, already=False):
        """Commits the fixture's two files; `already` commits them as the tool would leave them."""
        base = self.origin / fx["dir"] if fx["dir"] else self.origin
        base.mkdir(parents=True, exist_ok=True)
        if already:
            before = fx["after"]
        (base / fx["lock"]).write_text(before if before is not None else fx["before"])
        manifest = fx.get("manifest_after", fx.get("manifest_text", '{"name": "app"}\n')) if already else fx.get("manifest_text", '{"name": "app"}\n')
        (base / fx["manifest"]).write_text(manifest)
        (self.origin / "README").write_text("original\n")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", "lockfile fixture")
        self.sha = git(self.origin, "rev-parse", "HEAD")

    @staticmethod
    def path_of(fx, name):
        return "%s/%s" % (fx["dir"], name) if fx["dir"] else name

    def bootstrap(self, fx, **overrides):
        lockfile = {
            "ecosystem": fx["eco"],
            "lockfile_path": self.path_of(fx, fx["lock"]),
            "manifest_path": self.path_of(fx, fx["manifest"]),
            "updates": [{"name": n, "version": v} for n, v in fx["updates"]],
        }
        override = overrides.pop("lockfile", {})
        if isinstance(override, dict):
            lockfile.update(override)
        else:
            lockfile = override
        bootstrap = {
            "mode": "lockfile",
            "repo_url": self.repo_url(),
            "repo_token": "ghs_lockfile_token",
            "base_sha": self.sha,
            "result_url": "http://127.0.0.1:@PORT@/result",
            "setup_done_url": "http://127.0.0.1:@PORT@/setup_done",
            "wall_clock_seconds": 120,
            "lockfile": lockfile,
        }
        bootstrap.update(overrides)
        return {k: v for k, v in bootstrap.items() if v is not None}

    def run_lockfile(self, fx, mode="edit", bootstrap=None, scenario=None, extra=None, after=None, manifest_after=None, timeout=120, step_env=None, path=LOCKFILE_PATH):
        content = after if after is not None else fx["after"]
        if isinstance(content, bytes):
            self.new_lock.write_bytes(content)
        else:
            self.new_lock.write_text(content)
        new_manifest = manifest_after if manifest_after is not None else fx.get("manifest_after")
        self.new_manifest = self.dir / "manifest-new"
        if new_manifest is not None:
            if isinstance(new_manifest, bytes):
                self.new_manifest.write_bytes(new_manifest)
            else:
                self.new_manifest.write_text(new_manifest)
            lines_manifest = ["FAKE_MANIFEST_NEW=%s" % self.new_manifest]
        else:
            lines_manifest = []
        lines = [
            "FAKE_DIR=%s" % self.fake,
            "FAKE_RESULTS=%s" % self.results,
            "FAKE_MODE=%s" % mode,
            "FAKE_LOCK_NEW=%s" % self.new_lock,
            "FAKE_LOCK_NAME=%s" % fx["lock"],
            "FAKE_MANIFEST_NAME=%s" % fx["manifest"],
        ] + lines_manifest
        lines += step_env or []
        self.step_env.write_text("\n".join(lines) + "\n")
        scenario = dict(scenario or {})
        scenario.setdefault("validate_result", "lockfile")
        scenario["bootstrap"] = bootstrap if bootstrap is not None else self.bootstrap(fx)
        platform = self.platform(scenario)
        env = {
            "PATH": "%s:%s" % (self.stubs, os.environ["PATH"]),
            "VERIFIER_STEP_ENV_FILE": str(self.step_env),
        }
        env.update(extra or {})
        done = self.run_runner(platform, path=path, extra=env, timeout=timeout)
        return platform, done

    def report(self, platform):
        return platform.body("result.json")

    def seen(self, name):
        path = self.fake / name
        return path.read_text() if path.exists() else None

    def calls(self, tool):
        found, n = [], 1
        while (self.fake / ("%s-%d.argv" % (tool, n))).exists():
            found.append((self.fake / ("%s-%d.argv" % (tool, n))).read_text().splitlines())
            n += 1
        return found

    def uploaded(self, platform):
        """The PUT of the result: (its encoding, the number of bytes that went over the wire)."""
        (put,) = platform.requests("PUT", "/result")
        return put["encoding"], put["bytes"]

    def file_of(self, report, path):
        import base64

        found = [f for f in report["files"] if f["path"] == path]
        self.assertEqual(len(found), 1, "no file %s in %s" % (path, [f["path"] for f in report["files"]]))
        return base64.b64decode(found[0]["content_base64"]).decode()


__all__ = ["LOCKFILE_PATH", "RUN_PATH", "LockfileCase", "fixtures"]
