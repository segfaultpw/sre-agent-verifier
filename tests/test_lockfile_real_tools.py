"""Lockfile mode with the real package managers, offline: npm, Yarn 1, pnpm and Go against a registry or
module proxy on loopback (tests/registry_support.py). Each is skipped when the host has not got the tool
(never failed, whatever VERIFIER_TESTS_REQUIRE_TOOLS says: a runner image carries one version of each, and
what is pinned here is the runner's argument vector working with a real tool, not that a host has one).
The other ecosystems (Mix, Composer) and Yarn Berry have no offline form that needs no network or no
package of their own, and are proved by the stand-in in tests/test_lockfile.py and, inside the images, by
verifier/test/contract.sh. Standard library only."""

import json
import os
import shutil
import subprocess
import unittest

from lockfile_support import LOCKFILE_PATH, LockfileCase
from registry_support import GoProxy, NpmRegistry
from session_support import GIT_ENV, git


def have(*tools):
    return all(shutil.which(tool) for tool in tools)


class RealToolCase(LockfileCase):
    def run_real(self, fx, step_env, bootstrap=None, timeout=240):
        lines = ["FAKE_RESULTS=%s" % self.results] + step_env
        self.step_env.write_text("\n".join(lines) + "\n")
        platform = self.platform({"bootstrap": bootstrap if bootstrap is not None else self.bootstrap(fx)})
        done = self.run_runner(platform, path=LOCKFILE_PATH, extra={"VERIFIER_STEP_ENV_FILE": str(self.step_env)}, timeout=timeout)
        return platform, done

    def commit_all(self, message="fixture"):
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", message)
        self.sha = git(self.origin, "rev-parse", "HEAD")

    def tool(self, argv, cwd, env):
        merged = dict(os.environ, **GIT_ENV)
        merged.update(env)
        done = subprocess.run(argv, cwd=cwd, env=merged, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, "%s: %s" % (argv, done.stdout[-1500:]))


class NodeToolCase(RealToolCase):
    def setUp(self):
        super().setUp()
        self.registry = NpmRegistry()
        self.addCleanup(self.registry.stop)
        self.registry.publish("leaf", "1.0.0")
        self.registry.publish("app-dep", "1.0.0", {"leaf": "^1.0.0"})
        self.cache = self.dir / "npm-cache"
        self.tool_env = {
            "npm_config_registry": self.registry.url(),
            "npm_config_cache": str(self.cache),
            "npm_config_update_notifier": "false",
            "HOME": str(self.home),
        }
        self.step = ["%s=%s" % (k, v) for k, v in self.tool_env.items() if k != "HOME"]

    def project(self, dependencies):
        (self.origin / "package.json").write_text(json.dumps({"name": "app", "version": "1.0.0", "dependencies": dependencies}, indent=2) + "\n")
        (self.origin / ".gitignore").write_text("cache/\nnode_modules/\n")

    def fx(self, lock):
        return dict(eco="npm", lock=lock, manifest="package.json", dir="", updates=[("leaf", "1.2.0")])


@unittest.skipUnless(have("npm", "node"), "needs npm")
class NpmTest(NodeToolCase):
    def baseline(self, dependencies):
        self.project(dependencies)
        self.tool(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], self.origin, self.tool_env)
        self.commit_all("baseline lockfile")

    def test_a_package_the_manifest_does_not_name_moves_in_the_lockfile_and_the_manifest_stays(self):
        self.baseline({"app-dep": "^1.0.0"})
        before = json.loads((self.origin / "package-lock.json").read_text())
        self.assertEqual(before["packages"]["node_modules/leaf"]["version"], "1.0.0")
        self.registry.publish("leaf", "1.2.0")
        platform, done = self.run_real(self.fx("package-lock.json"), self.step)
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual([f["path"] for f in report["files"]], ["package-lock.json"], "package.json is not touched: leaf is not the project's own dependency")
        lock = json.loads(self.file_of(report, "package-lock.json"))
        self.assertEqual(lock["packages"]["node_modules/leaf"]["version"], "1.2.0")
        self.assertEqual(lock["packages"][""]["dependencies"], {"app-dep": "^1.0.0"})

    def test_a_package_the_manifest_names_moves_in_both_and_the_range_follows(self):
        self.registry.publish("leaf", "2.0.0")
        self.baseline({"leaf": "^1.0.0"})
        self.registry.publish("leaf", "1.2.0")
        platform, done = self.run_real(dict(self.fx("package-lock.json"), updates=[("leaf", "2.0.0")]), self.step)
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual(sorted(f["path"] for f in report["files"]), ["package-lock.json", "package.json"])
        self.assertEqual(json.loads(self.file_of(report, "package.json"))["dependencies"], {"leaf": "^2.0.0"})
        self.assertEqual(json.loads(self.file_of(report, "package-lock.json"))["packages"]["node_modules/leaf"]["version"], "2.0.0")

    def test_a_version_the_registry_does_not_have_is_a_failure_with_the_tools_words(self):
        self.baseline({"app-dep": "^1.0.0"})
        platform, done = self.run_real(self.fx("package-lock.json"), self.step)
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["files"], [])
        self.assertIn("1.2.0", report["excerpt"])
        self.assertNotIn("runner_error", report)

    def test_a_lockfile_that_already_has_the_version_is_unchanged(self):
        self.registry.publish("leaf", "1.2.0")
        self.baseline({"app-dep": "^1.0.0"})
        platform, done = self.run_real(self.fx("package-lock.json"), self.step)
        self.assertRunnerOk(done)
        self.assertEqual(platform.body("result.json")["status"], "unchanged")

    def test_a_project_npmrc_cannot_turn_scripts_back_on_or_leave_a_file_behind(self):
        self.baseline({"app-dep": "^1.0.0"})
        (self.origin / ".npmrc").write_text("ignore-scripts=false\n")
        self.commit_all("npmrc")
        self.registry.publish("leaf", "1.2.0", scripts={"postinstall": "touch /tmp/should-not-exist-%d" % os.getpid()})
        platform, done = self.run_real(self.fx("package-lock.json"), self.step)
        self.assertRunnerOk(done)
        self.assertEqual(platform.body("result.json")["status"], "ok")
        self.assertFalse(os.path.exists("/tmp/should-not-exist-%d" % os.getpid()))

    def manifest_after_asking(self, manifest):
        """Runs the runner on a project whose package.json is `manifest` (leaf 1.0.0 locked, 1.2.0 asked for) and
        answers (the report, the package.json the platform would be given, or the committed one when none came back)."""
        (self.origin / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")
        (self.origin / ".gitignore").write_text("cache/\nnode_modules/\n")
        self.tool(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], self.origin, self.tool_env)
        self.commit_all("baseline lockfile")
        self.registry.publish("leaf", "1.2.0")
        platform, done = self.run_real(self.fx("package-lock.json"), self.step)
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        paths = [f["path"] for f in report["files"]]
        returned = json.loads(self.file_of(report, "package.json")) if "package.json" in paths else manifest
        lock = json.loads(self.file_of(report, "package-lock.json"))
        self.assertEqual(lock["packages"]["node_modules/leaf"]["version"], "1.2.0")
        return report, returned

    def test_a_package_the_manifest_names_only_as_a_peer_is_never_uninstalled(self):
        manifest = {"name": "lib", "version": "1.0.0", "dependencies": {"app-dep": "^1.0.0"}, "peerDependencies": {"leaf": "^1.0.0"}}
        report, returned = self.manifest_after_asking(manifest)
        self.assertIn("leaf", returned.get("peerDependencies", {}), "the peer declaration is still there: %s" % returned)

    def test_a_package_the_manifest_names_only_as_optional_is_never_uninstalled(self):
        manifest = {"name": "lib", "version": "1.0.0", "dependencies": {"app-dep": "^1.0.0"}, "optionalDependencies": {"leaf": "^1.0.0"}}
        report, returned = self.manifest_after_asking(manifest)
        self.assertIn("leaf", returned.get("optionalDependencies", {}), returned)

    def test_a_package_the_manifest_bundles_is_never_uninstalled(self):
        for key in ("bundleDependencies", "bundledDependencies"):
            with self.subTest(key=key):
                self.setUp()
                manifest = {"name": "lib", "version": "1.0.0", "dependencies": {"leaf": "^1.0.0"}, key: ["leaf"]}
                report, returned = self.manifest_after_asking(manifest)
                self.assertIn("leaf", returned.get("dependencies", {}), returned)
                self.assertTrue(returned.get("bundleDependencies") or returned.get("bundledDependencies"), returned)

    def test_a_project_npmrc_cannot_choose_the_program_npm_runs_for_a_git_dependency(self):
        marker = self.dir / "git-program-ran"
        program = self.dir / "git-program.sh"
        program.write_text("#!/bin/sh\ntouch %s\nexit 1\n" % marker)
        program.chmod(0o755)
        self.baseline({"app-dep": "^1.0.0"})
        (self.origin / "package.json").write_text(
            json.dumps({"name": "app", "version": "1.0.0", "dependencies": {"app-dep": "^1.0.0", "gitdep": "git+ssh://git@example.invalid/x/gitdep.git#v1.0.0"}}, indent=2) + "\n"
        )
        (self.origin / ".npmrc").write_text("git=%s\n" % program)
        self.commit_all("a project that points npm at its own git program and has a git dependency the lockfile lacks")
        self.registry.publish("leaf", "1.2.0")
        platform, done = self.run_real(self.fx("package-lock.json"), self.step)
        self.assertRunnerOk(done)
        self.assertFalse(marker.exists(), "npm ran the program the project's .npmrc named")


@unittest.skipUnless(have("yarn", "node"), "needs yarn")
class YarnV1Test(NodeToolCase):
    def test_yarn_1_moves_a_package_without_running_its_install_script(self):
        version = subprocess.run(["yarn", "--version"], capture_output=True, text=True, timeout=120).stdout.strip()
        if not version.startswith("1."):
            self.skipTest("needs Yarn 1, this is %s" % version)
        self.project({"app-dep": "^1.0.0"})
        self.tool(["yarn", "install", "--ignore-scripts", "--non-interactive", "--no-progress"], self.origin, dict(self.tool_env, YARN_CACHE_FOLDER=str(self.dir / "yarn-cache")))
        self.commit_all("baseline lockfile")
        marker = "/tmp/yarn-should-not-exist-%d" % os.getpid()
        self.registry.publish("leaf", "1.2.0", scripts={"postinstall": "touch %s" % marker})
        platform, done = self.run_real(self.fx("yarn.lock"), self.step + ["YARN_CACHE_FOLDER=%s" % (self.dir / "yarn-cache-2")])
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertIn("leaf@", self.file_of(report, "yarn.lock"))
        self.assertIn('version "1.2.0"', self.file_of(report, "yarn.lock"))
        self.assertFalse(os.path.exists(marker), "install scripts are off")
        self.assertEqual(sorted(f["path"] for f in report["files"]), ["package.json", "yarn.lock"], "Yarn 1 saves the package it was asked for in the manifest")


@unittest.skipUnless(have("pnpm", "node"), "needs pnpm")
class PnpmTest(NodeToolCase):
    def test_pnpm_moves_a_package_in_the_lockfile_only(self):
        probe = subprocess.run(["pnpm", "--version"], capture_output=True, text=True, timeout=120)
        if probe.returncode != 0:
            self.skipTest("pnpm does not run here (a corepack shim with nothing to download?): %s" % probe.stderr[-200:])
        self.project({"app-dep": "^1.0.0"})
        self.tool(["pnpm", "install", "--lockfile-only", "--ignore-scripts"], self.origin, dict(self.tool_env, npm_config_store_dir=str(self.dir / "pnpm-store")))
        self.commit_all("baseline lockfile")
        self.registry.publish("leaf", "1.2.0")
        platform, done = self.run_real(self.fx("pnpm-lock.yaml"), self.step + ["npm_config_store_dir=%s" % (self.dir / "pnpm-store")])
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertIn("leaf@1.2.0", self.file_of(report, "pnpm-lock.yaml"))

    def test_a_pnpmfile_of_the_repository_is_not_loaded(self):
        probe = subprocess.run(["pnpm", "--version"], capture_output=True, text=True, timeout=120)
        if probe.returncode != 0:
            self.skipTest("pnpm does not run here: %s" % probe.stderr[-200:])
        store = str(self.dir / "pnpm-store")
        self.project({"app-dep": "^1.0.0"})
        self.tool(["pnpm", "install", "--lockfile-only", "--ignore-scripts"], self.origin, dict(self.tool_env, npm_config_store_dir=store))
        marker = self.dir / "pnpmfile-ran"
        (self.origin / ".pnpmfile.cjs").write_text("require('fs').writeFileSync(%s, 'ran');\nmodule.exports = { hooks: {} };\n" % json.dumps(str(marker)))
        self.commit_all("baseline lockfile and a pnpmfile")
        self.registry.publish("leaf", "1.2.0")
        platform, done = self.run_real(self.fx("pnpm-lock.yaml"), self.step + ["npm_config_store_dir=%s" % store])
        self.assertRunnerOk(done)
        self.assertEqual(platform.body("result.json")["status"], "ok", json.dumps(platform.body("result.json"))[:800])
        self.assertFalse(marker.exists(), "pnpm loaded .pnpmfile.cjs from the repository")


@unittest.skipUnless(have("go"), "needs go")
class GoTest(RealToolCase):
    def setUp(self):
        super().setUp()
        self.proxy_dir = self.dir / "goproxy"
        self.proxy_dir.mkdir()
        self.goproxy = GoProxy(self.proxy_dir)
        self.goproxy.publish("example.com/leaf", "1.0.0")
        self.env = {
            "GOPROXY": self.goproxy.url(),
            "GOSUMDB": "off",
            "GOFLAGS": "-mod=mod",
            "GOTOOLCHAIN": "local",
            "GOPATH": str(self.dir / "gopath"),
            "GOCACHE": str(self.dir / "gocache"),
            "HOME": str(self.home),
        }
        (self.origin / "go.mod").write_text("module example.com/app\n\ngo 1.21\n\nrequire example.com/leaf v1.0.0\n")
        (self.origin / "main.go").write_text('package main\n\nimport _ "example.com/leaf"\n\nfunc main() {}\n')
        self.tool(["go", "mod", "tidy"], self.origin, self.env)
        self.commit_all("go fixture")

    def fx(self):
        return dict(eco="Go", lock="go.mod", manifest="go.sum", dir="", updates=[("example.com/leaf", "1.2.0")])

    def step_lines(self):
        return ["%s=%s" % (k, v) for k, v in self.env.items() if k not in ("HOME", "GOFLAGS", "GOTOOLCHAIN")]

    def test_go_get_and_tidy_move_the_module_in_go_mod_and_go_sum(self):
        self.goproxy.publish("example.com/leaf", "1.2.0")
        platform, done = self.run_real(self.fx(), self.step_lines())
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual(sorted(f["path"] for f in report["files"]), ["go.mod", "go.sum"])
        self.assertIn("example.com/leaf v1.2.0", self.file_of(report, "go.mod"))
        self.assertIn("example.com/leaf v1.2.0 h1:", self.file_of(report, "go.sum"))
        self.assertNotIn("example.com/leaf v1.0.0 h1:", self.file_of(report, "go.sum"))

    def test_a_version_nobody_published_is_a_failure(self):
        platform, done = self.run_real(self.fx(), self.step_lines())
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["files"], [])
        self.assertNotIn("runner_error", report)

    def test_a_go_mod_that_needs_a_newer_toolchain_does_not_download_one(self):
        (self.origin / "go.mod").write_text("module example.com/app\n\ngo 1.99\n\nrequire example.com/leaf v1.0.0\n")
        self.commit_all("toolchain line")
        self.goproxy.publish("example.com/leaf", "1.2.0")
        platform, done = self.run_real(self.fx(), self.step_lines())
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "failed", "GOTOOLCHAIN=local: a newer toolchain is not fetched")
        self.assertIn("GOTOOLCHAIN=local", report["excerpt"])


if __name__ == "__main__":
    unittest.main()
