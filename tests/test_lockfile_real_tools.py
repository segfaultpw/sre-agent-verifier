"""Lockfile mode with the real package managers, offline: npm, Yarn 1, pnpm and Go against a registry or
module proxy on loopback (tests/registry_support.py). Each is skipped when the host has not got the tool
(never failed, whatever VERIFIER_TESTS_REQUIRE_TOOLS says: a runner image carries one version of each, and
what is pinned here is the runner's argument vector working with a real tool, not that a host has one).
Composer runs against a local repository that gives security advisories.
uv, Poetry, Pipenv, Cargo and Bundler (runner version 6) run the same way against a local simple index,
sparse index and compact index, each with what a repository could plant to have its own code run.
Mix and Yarn Berry have no offline form that needs no network or no
package of their own, and are proved by the stand-in in tests/test_lockfile.py and, inside the images, by
verifier/test/contract.sh. Standard library only."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from lockfile_support import LOCKFILE_PATH, LockfileCase
from registry_support import CargoIndex, ComposerRepo, GemIndex, GoProxy, NpmRegistry, PyPIIndex
from session_support import GIT_ENV, git


def have(*tools):
    return all(shutil.which(tool) for tool in tools)


def version_of(tool):
    """The version of a tool that runs here as the tests run it: with an empty home and no registry, so a
    launcher that would first download the tool counts as not there."""
    if not shutil.which(tool):
        return ""
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, XDG_CACHE_HOME=home, XDG_DATA_HOME=home, npm_config_registry="http://127.0.0.1:1/", COREPACK_NPM_REGISTRY="http://127.0.0.1:1/", COREPACK_ENABLE_DOWNLOAD_PROMPT="0")
        probe = subprocess.run([tool, "--version"], capture_output=True, text=True, timeout=200, env=env, cwd=home)
    return probe.stdout.strip().splitlines()[-1] if probe.returncode == 0 and probe.stdout.strip() else ""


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
            # pnpm 11 and later reads its own variables, not npm's.
            "pnpm_config_registry": self.registry.url(),
            "pnpm_config_minimum_release_age": "0",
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
        self.baseline({"leaf": "~1.0.0"})
        self.registry.publish("leaf", "1.2.0")
        platform, done = self.run_real(self.fx("package-lock.json"), self.step)
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual(sorted(f["path"] for f in report["files"]), ["package-lock.json", "package.json"])
        self.assertEqual(json.loads(self.file_of(report, "package.json"))["dependencies"], {"leaf": "^1.2.0"})
        self.assertEqual(json.loads(self.file_of(report, "package-lock.json"))["packages"]["node_modules/leaf"]["version"], "1.2.0")
        self.assertNotIn("overrides", report)

    def test_a_direct_package_is_never_moved_to_another_major(self):
        self.registry.publish("leaf", "2.0.0")
        self.baseline({"leaf": "^1.0.0"})
        platform, done = self.run_real(dict(self.fx("package-lock.json"), updates=[("leaf", "2.0.0")]), self.step)
        self.assertRunnerOk(done)
        report = platform.body("result.json")
        self.assertEqual(report["status"], "failed")
        self.assertIn("never moved to another major", report["excerpt"])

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
        self.assertEqual([f["path"] for f in report["files"]], ["yarn.lock"], "a package the project does not name is not added to package.json")


@unittest.skipUnless(have("node") and version_of("pnpm"), "needs pnpm itself, not a launcher that would download it")
class PnpmTest(NodeToolCase):
    def test_pnpm_moves_a_package_in_the_lockfile_only(self):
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


class TransitiveScenarios:
    """A vulnerable package that only another package asks for, with a newer release than the one asked
    for in the registry, so a command that takes the newest in range is caught. `parent-caret` allows the
    target, `parent-tilde` does not, `parent-two` is on the other major."""

    lock = None
    table = None

    def install_argv(self):
        raise NotImplementedError

    def project_with(self, dependencies, extra=None):
        for name, spec in (("parent-caret", "^1.0.0"), ("parent-tilde", "~1.0.0")):
            self.registry.publish(name, "1.0.0", {"leaf": spec})
        self.registry.publish("parent-two", "1.0.0", {"leaf": "^2.0.0"})
        self.registry.publish("leaf", "2.0.0")
        manifest = dict({"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": dependencies}, **(extra or {}))
        (self.origin / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")
        (self.origin / ".gitignore").write_text("cache/\nnode_modules/\n.yarn/\n.pnp.*\n")
        self.tool(self.install_argv(), self.origin, self.tool_env)
        self.commit_all("baseline lockfile")
        self.registry.publish("leaf", "1.2.0")
        self.registry.publish("leaf", "1.3.0")

    def listed(self, report):
        """The versions of leaf the returned lockfile lists."""
        text = self.file_of(report, self.lock)
        if self.lock == "package-lock.json":
            return sorted({v["version"] for k, v in json.loads(text)["packages"].items() if k.endswith("node_modules/leaf")})
        if self.lock == "pnpm-lock.yaml":
            return sorted(set(re.findall(r"^  /?leaf[@/]([0-9.]+)", text, re.M)))
        return sorted(set(re.findall(r'^"?leaf@.*\n\s+version:? "?([0-9.]+)', text, re.M)))

    def moved(self, dependencies, extra=None):
        self.project_with(dependencies, extra)
        platform, done = self.run_real(self.fx(self.lock), self.step, timeout=400)
        self.assertRunnerOk(done)
        return platform.body("result.json")

    def returned_manifest(self, report):
        return json.loads(self.file_of(report, "package.json"))

    def test_a_transitive_package_the_parent_allows_lands_on_the_exact_version_and_the_manifest_stays(self):
        report = self.moved({"parent-caret": "^1.0.0"})
        self.assertEqual(report["status"], "ok", json.dumps(report)[:2000])
        self.assertEqual([f["path"] for f in report["files"]], [self.lock])
        self.assertEqual(self.listed(report), ["1.2.0"])
        self.assertNotIn("overrides", report)

    def assert_pinned(self, report):
        self.assertEqual(report["status"], "ok", json.dumps(report)[:2000])
        self.assertEqual(sorted(f["path"] for f in report["files"]), sorted([self.lock, "package.json"]))
        self.assertEqual(report["overrides"], [{"name": "leaf", "version": "1.2.0"}])
        self.assertTrue(report["excerpt"].startswith("package.json now overrides leaf to 1.2.0"), report["excerpt"][:300])
        self.assertTrue(self.returned_manifest(report)[self.table[0]], report)

    def test_a_transitive_package_the_parent_holds_back_gets_an_override_and_says_so(self):
        report = self.moved({"parent-tilde": "^1.0.0"})
        self.assert_pinned(report)
        self.assertEqual(self.listed(report), ["1.2.0"])

    def test_the_copy_on_the_other_major_is_left_alone(self):
        report = self.moved({"parent-caret": "^1.0.0", "parent-two": "^1.0.0"})
        self.assertEqual(report["status"], "ok", json.dumps(report)[:2000])
        self.assertEqual([f["path"] for f in report["files"]], [self.lock])
        self.assertEqual(self.listed(report), ["1.2.0", "2.0.0"])

    def test_a_project_on_the_other_major_keeps_its_own_range(self):
        report = self.moved({"leaf": "~2.0.0", "parent-caret": "^1.0.0"})
        self.assertEqual(report["status"], "ok", json.dumps(report)[:2000])
        self.assertEqual([f["path"] for f in report["files"]], [self.lock])
        self.assertEqual(self.listed(report), ["1.2.0", "2.0.0"])

    def test_an_old_copy_beside_the_projects_own_is_moved_too(self):
        report = self.moved({"leaf": "^1.0.0", "parent-tilde": "^1.0.0"})
        self.assert_pinned(report)
        self.assertEqual(self.listed(report), ["1.2.0"])
        self.assertEqual(self.returned_manifest(report)["dependencies"]["parent-tilde"], "^1.0.0")


class YarnCase(NodeToolCase):
    def setUp(self):
        super().setUp()
        more = {
            "YARN_CACHE_FOLDER": str(self.dir / "yarn-cache"),
            "YARN_GLOBAL_FOLDER": str(self.dir / "yarn-global"),
            "YARN_NPM_REGISTRY_SERVER": self.registry.url().rstrip("/"),
            "YARN_UNSAFE_HTTP_WHITELIST": "127.0.0.1",
            "YARN_NPM_MINIMAL_AGE_GATE": "0",
            "YARN_ENABLE_TELEMETRY": "0",
        }
        if not version_of("yarn").startswith("4."):
            more = {"YARN_CACHE_FOLDER": more["YARN_CACHE_FOLDER"]}
        self.tool_env.update(more)
        self.step += ["%s=%s" % (k, v) for k, v in more.items()]


class SeveralUpdates:
    """Updates that meet each other: more than one at a time, a parent among them, and copies on other majors."""

    lock = None

    def install_argv(self):
        raise NotImplementedError

    def move(self, packages, dependencies, later, updates, files=()):
        """Publishes `packages` [(name, version, dependencies)], locks a project asking for `dependencies`,
        publishes `later`, and answers the report of a run asked for `updates`."""
        for name, version, deps in packages:
            self.registry.publish(name, version, deps)
        (self.origin / "package.json").write_text(json.dumps({"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": dependencies}, indent=2) + "\n")
        (self.origin / ".gitignore").write_text("cache/\nnode_modules/\n.yarn/\n.pnp.*\n")
        for path, content in files:
            (self.origin / path).parent.mkdir(parents=True, exist_ok=True)
            (self.origin / path).write_text(content)
        self.tool(self.install_argv(), self.origin, self.tool_env)
        self.commit_all("baseline lockfile")
        for name, version, deps in later:
            self.registry.publish(name, version, deps)
        platform, done = self.run_real(dict(self.fx(self.lock), updates=updates), self.step, timeout=400)
        self.assertRunnerOk(done)
        return platform.body("result.json")

    def listed(self, report, name="leaf"):
        text = self.file_of(report, self.lock)
        if self.lock == "package-lock.json":
            return sorted({v["version"] for k, v in json.loads(text)["packages"].items() if k.endswith("node_modules/" + name)})
        if self.lock == "pnpm-lock.yaml":
            return sorted(set(re.findall(r"^  /?%s[@/]([0-9.]+)" % name, text, re.M)))
        return sorted(set(re.findall(r'^"?%s@.*\n\s+version:? "?([0-9.]+)' % name, text, re.M)))

    def assertOk(self, report):
        self.assertEqual(report["status"], "ok", json.dumps(report)[:2000])

    def test_a_version_another_update_raises_above_the_one_asked_for_is_accepted(self):
        report = self.move(
            [("leaf", "1.0.0", {}), ("mid", "1.0.0", {"leaf": "^1.0.0"}), ("top", "1.0.0", {"mid": "^1.0.0"})],
            {"top": "^1.0.0"},
            [("leaf", "1.2.0", {}), ("leaf", "1.4.0", {}), ("mid", "1.2.0", {"leaf": "^1.3.0"})],
            [("mid", "1.2.0"), ("leaf", "1.2.0")],
        )
        self.assertOk(report)
        self.assertEqual(self.listed(report), ["1.4.0"])
        self.assertEqual(report["resolved"], [{"name": "leaf", "asked": "1.2.0", "version": "1.4.0"}])

    def test_an_update_of_the_package_that_used_another_major_is_not_a_move_of_that_major(self):
        report = self.move(
            [("leaf", "1.0.0", {}), ("leaf", "2.0.0", {}), ("maker", "1.0.0", {"leaf": "^1.0.0"}), ("seven", "1.0.0", {"leaf": "^2.0.0"})],
            {"maker": "^1.0.0", "seven": "1.0.0"},
            [("maker", "1.1.0", {"leaf": "^2.0.0"}), ("leaf", "2.2.0", {})],
            [("maker", "1.1.0"), ("leaf", "2.2.0")],
        )
        self.assertOk(report)
        self.assertEqual(self.listed(report), ["2.2.0"])

    def test_every_dependent_that_holds_an_old_copy_is_pinned(self):
        report = self.move(
            [("leaf", "1.0.0", {}), ("leaf", "1.1.0", {}), ("a", "1.0.0", {"leaf": "1.0.0"}), ("b", "1.0.0", {"leaf": "^1.1.0"}), ("c", "1.0.0", {"leaf": "~1.1.0"}), ("d", "1.0.0", {"leaf": "^1.0.0"})],
            {"a": "1.0.0", "b": "1.0.0", "c": "1.0.0", "d": "1.0.0"},
            [("leaf", "1.2.0", {})],
            [("leaf", "1.2.0")],
        )
        self.assertOk(report)
        self.assertEqual(self.listed(report), ["1.2.0"])

    def test_a_dependent_that_asks_for_more_is_not_taken_back_down(self):
        report = self.move(
            [("leaf", "1.0.0", {}), ("leaf", "1.3.0", {}), ("narrow", "1.0.0", {"leaf": "~1.0.0"}), ("wide", "1.0.0", {"leaf": "^1.3.0"})],
            {"wide": "1.0.0", "narrow": "1.0.0"},
            [("leaf", "1.2.0", {})],
            [("leaf", "1.2.0")],
        )
        self.assertOk(report)
        self.assertEqual(self.listed(report), ["1.2.0", "1.3.0"])


@unittest.skipUnless(have("npm", "node"), "needs npm")
class NpmSeveralUpdatesTest(SeveralUpdates, NodeToolCase):
    lock = "package-lock.json"

    def install_argv(self):
        return ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]


@unittest.skipUnless(version_of("yarn").startswith("1."), "needs Yarn 1")
class YarnV1SeveralUpdatesTest(SeveralUpdates, YarnCase):
    lock = "yarn.lock"

    def install_argv(self):
        return ["yarn", "install", "--ignore-scripts", "--non-interactive", "--no-progress"]


@unittest.skipUnless(version_of("yarn").startswith("4."), "needs Yarn Berry as `yarn` on the PATH")
class YarnBerrySeveralUpdatesTest(SeveralUpdates, YarnCase):
    lock = "yarn.lock"

    def install_argv(self):
        return ["yarn", "install", "--mode=update-lockfile"]


@unittest.skipUnless(version_of("pnpm"), "needs pnpm")
class PnpmSeveralUpdatesTest(SeveralUpdates, NodeToolCase):
    lock = "pnpm-lock.yaml"

    def setUp(self):
        super().setUp()
        more = {"npm_config_store_dir": str(self.dir / "pnpm-store"), "pnpm_config_store_dir": str(self.dir / "pnpm-store")}
        self.tool_env.update(more)
        self.step += ["%s=%s" % (k, v) for k, v in more.items()]
        self.major = int(version_of("pnpm").split(".")[0])

    def install_argv(self):
        return ["pnpm", "install", "--lockfile-only", "--ignore-scripts"]

    def test_every_dependent_that_holds_an_old_copy_is_pinned(self):
        if self.major >= 11:
            self.skipTest("pnpm %d keeps overrides in a file the runner may not change" % self.major)
        super().test_every_dependent_that_holds_an_old_copy_is_pinned()

    def test_a_dependent_that_asks_for_more_is_not_taken_back_down(self):
        if self.major >= 11:
            self.skipTest("pnpm %d keeps overrides in a file the runner may not change" % self.major)
        super().test_a_dependent_that_asks_for_more_is_not_taken_back_down()

    def test_a_workspace_file_that_holds_the_old_version_is_named(self):
        report = self.move(
            [("leaf", "1.0.0", {})],
            {},
            [("leaf", "1.2.0", {})],
            [("leaf", "1.2.0")],
            files=[("pnpm-workspace.yaml", "packages:\n  - packages/*\n"), ("packages/a/package.json", json.dumps({"name": "a", "version": "1.0.0", "dependencies": {"leaf": "~1.0.0"}}) + "\n")],
        )
        if self.major < 11:
            self.assertOk(report)
            return
        self.assertEqual(report["status"], "failed", json.dumps(report)[:2000])
        self.assertIn("packages/a/package.json asks for it with ~1.0.0", report["excerpt"])


class ShapeCase(NodeToolCase):
    """Projects shaped like the ones the first production runs failed on."""

    lock = "pnpm-lock.yaml"

    def setUp(self):
        super().setUp()
        more = {"npm_config_store_dir": str(self.dir / "pnpm-store"), "pnpm_config_store_dir": str(self.dir / "pnpm-store")}
        self.tool_env.update(more)
        self.step += ["%s=%s" % (k, v) for k, v in more.items()]

    def write(self, path, content):
        target = self.origin / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content if isinstance(content, str) else json.dumps(content, indent=2) + "\n")

    def locked(self, argv):
        self.write(".gitignore", "cache/\nnode_modules/\n")
        self.tool(argv, self.origin, self.tool_env)
        self.commit_all("baseline lockfile")

    def asked(self, updates, accepts=None):
        bootstrap = self.bootstrap(dict(self.fx(self.lock), updates=updates))
        if accepts is not None:
            bootstrap["lockfile"]["accepts_workspace_file"] = accepts
        platform, done = self.run_real(self.fx(self.lock), self.step, bootstrap=bootstrap, timeout=400)
        self.assertRunnerOk(done)
        return platform.body("result.json")

    def assertStatus(self, report, status):
        self.assertEqual(report["status"], status, json.dumps(report)[:2500])

    def versions(self, report, name="leaf"):
        return sorted(set(re.findall(r"^  /?%s[@/]([0-9.]+)" % name, self.file_of(report, self.lock), re.M)))

    def paths(self, report):
        return sorted(f["path"] for f in report["files"])


@unittest.skipUnless(version_of("pnpm"), "needs pnpm")
class PnpmShapesTest(ShapeCase):
    PNPM = ["pnpm", "install", "--lockfile-only", "--ignore-scripts"]

    def setUp(self):
        super().setUp()
        self.major = int(version_of("pnpm").split(".")[0])

    def peers(self, holder):
        """pkga and pkgb ask for leaf as a peer, so pnpm installs it by itself."""
        self.registry.publish("leaf", "1.0.0")
        for name in ("pkga", "pkgb"):
            self.registry.publish(name, "1.0.0", {}, extra={"peerDependencies": {"leaf": "^1.0.0"}})
        self.write(holder, {"name": "a", "version": "1.0.0", "dependencies": {"pkga": "^1.0.0", "pkgb": "^1.0.0"}})

    def assert_peer_moved(self):
        self.registry.publish("leaf", "1.2.0")
        self.registry.publish("leaf", "1.3.0")
        report = self.asked([("leaf", "1.2.0")])
        self.assertStatus(report, "ok")
        self.assertEqual(self.paths(report), [self.lock], "no manifest keeps the temporary dependency")
        self.assertEqual(self.versions(report), ["1.2.0"])
        self.assertNotIn("overrides", report)

    def test_a_peer_dependency_pnpm_installed_by_itself_moves(self):
        self.peers("package.json")
        self.locked(self.PNPM)
        self.assert_peer_moved()

    def test_a_peer_dependency_moves_in_a_workspace_too(self):
        self.peers("packages/a/package.json")
        self.write("package.json", {"name": "app", "version": "1.0.0"})
        self.write("pnpm-workspace.yaml", "packages:\n  - packages/*\n")
        self.locked(self.PNPM)
        self.assert_peer_moved()

    CATALOG = (
        "# the workspace\npackages:\n  - packages/*\ncatalog:\n  # pinned for a reason\n  leaf: 1.0.0\n  other: 1.0.0\n"
        "catalogs:\n  next:\n    leaf: '~1.0.0' # next\n  old:\n    leaf: 0.9.0\n"
    )

    def catalog(self):
        for version in ("0.9.0", "1.0.0"):
            self.registry.publish("leaf", version)
        self.registry.publish("other", "1.0.0", {"leaf": "^1.0.0"})
        self.write("package.json", {"name": "app", "version": "1.0.0", "private": True})
        self.write("pnpm-workspace.yaml", self.CATALOG)
        self.write("packages/a/package.json", {"name": "a", "version": "1.0.0", "dependencies": {"leaf": "catalog:", "other": "1.0.0"}})
        self.write("packages/b/package.json", {"name": "b", "version": "1.0.0", "dependencies": {"leaf": "catalog:next"}})
        self.write("packages/c/package.json", {"name": "c", "version": "1.0.0", "dependencies": {"leaf": "catalog:old"}})
        self.locked(self.PNPM)
        self.registry.publish("leaf", "1.2.0")

    def test_a_catalog_entry_is_raised_for_a_platform_that_takes_the_workspace_file(self):
        self.catalog()
        report = self.asked([("leaf", "1.2.0")], accepts=True)
        self.assertStatus(report, "ok")
        self.assertEqual(self.versions(report), ["0.9.0", "1.2.0"], "the other line stays: %s\n%s" % (self.paths(report), self.file_of(report, self.lock)))
        self.assertEqual(self.paths(report), sorted([self.lock, "pnpm-workspace.yaml"]))
        expected = self.CATALOG.replace("  leaf: 1.0.0\n", "  leaf: 1.2.0\n").replace("'~1.0.0'", "'~1.2.0'")
        self.assertEqual(self.file_of(report, "pnpm-workspace.yaml"), expected)
        self.assertEqual(
            report["catalog"],
            [{"catalog": "default", "name": "leaf", "version": "1.2.0", "range": "1.2.0"}, {"catalog": "next", "name": "leaf", "version": "1.2.0", "range": "~1.2.0"}],
        )
        self.assertNotIn("overrides", report)
        self.assertTrue(report["excerpt"].startswith("pnpm-workspace.yaml now sets the catalog entry of leaf"), report["excerpt"][:300])

    def test_a_catalog_entry_without_that_platform_fails_as_before_with_a_reason(self):
        self.catalog()
        report = self.asked([("leaf", "1.2.0")])
        self.assertStatus(report, "failed")
        self.assertEqual(report["reason"], "workspace_file")
        self.assertIn("catalog:", report["excerpt"])
        self.assertEqual(report["files"], [])

    def test_a_range_that_excludes_the_fix_gets_an_override_in_a_new_workspace_file(self):
        self.registry.publish("leaf", "1.0.0")
        self.registry.publish("tight", "1.0.0", {"leaf": "~1.0.0"})
        self.write("package.json", {"name": "app", "version": "1.0.0", "dependencies": {"tight": "1.0.0"}})
        self.locked(self.PNPM)
        self.registry.publish("leaf", "1.2.0")
        report = self.asked([("leaf", "1.2.0")], accepts=True)
        self.assertStatus(report, "ok")
        self.assertEqual(self.versions(report), ["1.2.0"])
        self.assertEqual(report["overrides"], [{"name": "leaf", "version": "1.2.0"}])
        if self.major >= 11:
            self.assertEqual(self.paths(report), sorted([self.lock, "pnpm-workspace.yaml"]))
            self.assertEqual(self.file_of(report, "pnpm-workspace.yaml"), "\noverrides:\n  'leaf@^1': '1.2.0'\n")

    def engines(self, strict):
        self.registry.publish("leaf", "1.0.0")
        self.registry.publish("app-dep", "1.0.0", {"leaf": "^1.0.0"})
        self.write("package.json", {"name": "app", "version": "1.0.0", "dependencies": {"app-dep": "1.0.0"}, "engines": {"node": "1.x"}})
        self.locked(self.PNPM)
        if strict:
            # pnpm 10 and earlier reads .npmrc, pnpm 11 and later the workspace file.
            self.write(".npmrc", "engine-strict=true\n")
            self.write("pnpm-workspace.yaml", "engineStrict: true\n")
            self.commit_all("strict engines")
        self.registry.publish("leaf", "1.2.0")
        return self.asked([("leaf", "1.2.0")])

    def test_an_engine_mismatch_that_only_warns_does_not_fail_the_run(self):
        self.assertStatus(self.engines(strict=False), "ok")

    def test_strict_engines_say_which_node_the_project_asks_for(self):
        report = self.engines(strict=True)
        self.assertStatus(report, "failed")
        self.assertEqual(report["reason"], "engine")
        self.assertRegex(report["excerpt"], r"^the command failed|^this project requires Node 1\.x and the sandbox runs Node [0-9]+")
        self.assertTrue(report["excerpt"].startswith("this project requires Node 1.x and the sandbox runs Node "), report["excerpt"][:300])

    def private(self, auth):
        """A locked package of a second registry, which then answers 403 as to a client with no credential."""
        other = NpmRegistry()
        self.addCleanup(other.stop)
        other.publish("@example/widget", "1.0.0")
        host = "127.0.0.1:%d" % other.port
        self.registry.publish("leaf", "1.0.0")
        self.registry.publish("app-dep", "1.0.0", {"leaf": "^1.0.0"})
        self.write("package.json", {"name": "app", "version": "1.0.0", "dependencies": {"app-dep": "1.0.0", "@example/widget": "1.0.0"}})
        self.write(".npmrc", "@example:registry=http://%s/\n" % host + (auth % host if auth else ""))
        self.tool_env["EXAMPLE_TOKEN"] = "not-a-real-token"
        self.locked(self.PNPM)
        other.refuse = 403
        del other.hits[:]
        self.registry.publish("leaf", "1.2.0")
        report = self.asked([("leaf", "1.2.0")])
        self.assertStatus(report, "failed")
        self.assertEqual(report["reason"], "private_registry")
        self.assertIn(host, report["excerpt"])
        for private in ("widget", "@example"):
            self.assertNotIn(private, json.dumps(report))
        return report, other

    def test_a_private_registry_whose_token_is_not_there_ends_the_run_before_the_command(self):
        report, other = self.private("//%s/:_authToken=${EXAMPLE_TOKEN}\n")
        self.assertIn("sandbox has no credential", report["runner_error"])
        self.assertEqual(other.hits, [], "no command asked the private registry for anything")

    def test_a_refusal_of_a_private_registry_is_said_with_its_host(self):
        report, _other = self.private("")
        self.assertIn("refused the request (401 or 403)", report["excerpt"])


@unittest.skipUnless(have("npm", "node"), "needs npm")
class NpmShapesTest(ShapeCase):
    lock = "package-lock.json"
    NPM = ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]

    def test_strict_engines_say_which_node_the_project_asks_for(self):
        self.registry.publish("leaf", "1.0.0")
        self.registry.publish("app-dep", "1.0.0", {"leaf": "^1.0.0"})
        self.write("package.json", {"name": "app", "version": "1.0.0", "dependencies": {"app-dep": "1.0.0"}, "engines": {"node": "1.x"}})
        self.locked(self.NPM)
        self.write(".npmrc", "engine-strict=true\n")
        self.commit_all("strict engines")
        self.registry.publish("leaf", "1.2.0")
        report = self.asked([("leaf", "1.2.0")])
        self.assertStatus(report, "failed")
        self.assertEqual(report["reason"], "engine", report["excerpt"][:600])
        self.assertTrue(report["excerpt"].startswith("this project requires Node 1.x and the sandbox runs Node "), report["excerpt"][:300])

    def test_a_locked_private_package_does_not_stop_npm(self):
        other = NpmRegistry()
        self.addCleanup(other.stop)
        other.publish("@example/widget", "1.0.0")
        host = "127.0.0.1:%d" % other.port
        self.registry.publish("leaf", "1.0.0")
        self.registry.publish("app-dep", "1.0.0", {"leaf": "^1.0.0"})
        self.write("package.json", {"name": "app", "version": "1.0.0", "dependencies": {"app-dep": "1.0.0", "@example/widget": "1.0.0"}})
        self.write(".npmrc", "@example:registry=http://%s/\n//%s/:_authToken=${EXAMPLE_TOKEN}\n" % (host, host))
        self.tool_env["EXAMPLE_TOKEN"] = "not-a-real-token"
        self.locked(self.NPM)
        other.refuse = 403
        self.registry.publish("leaf", "1.2.0")
        self.assertStatus(self.asked([("leaf", "1.2.0")]), "ok")


@unittest.skipUnless(have("npm", "node"), "needs npm")
class NpmTransitiveTest(TransitiveScenarios, NodeToolCase):
    lock = "package-lock.json"
    table = ("overrides",)

    def install_argv(self):
        return ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]


@unittest.skipUnless(version_of("yarn").startswith("1."), "needs Yarn 1")
class YarnV1TransitiveTest(TransitiveScenarios, YarnCase):
    lock = "yarn.lock"
    table = ("resolutions",)

    def install_argv(self):
        return ["yarn", "install", "--ignore-scripts", "--non-interactive", "--no-progress"]


@unittest.skipUnless(version_of("yarn").startswith("4."), "needs Yarn Berry as `yarn` on the PATH")
class YarnBerryTransitiveTest(TransitiveScenarios, YarnCase):
    lock = "yarn.lock"
    table = ("resolutions",)

    def install_argv(self):
        return ["yarn", "install", "--mode=update-lockfile"]


@unittest.skipUnless(version_of("pnpm"), "needs pnpm")
class PnpmTransitiveTest(TransitiveScenarios, NodeToolCase):
    lock = "pnpm-lock.yaml"
    table = ("pnpm",)

    def setUp(self):
        super().setUp()
        more = {"npm_config_store_dir": str(self.dir / "pnpm-store"), "pnpm_config_store_dir": str(self.dir / "pnpm-store")}
        self.tool_env.update(more)
        self.step += ["%s=%s" % (k, v) for k, v in more.items()]
        self.major = int(version_of("pnpm").split(".")[0])

    def install_argv(self):
        return ["pnpm", "install", "--lockfile-only", "--ignore-scripts"]

    def assert_pinned(self, report):
        if self.major < 11:
            return super().assert_pinned(report)
        self.assertEqual(report["status"], "failed", json.dumps(report)[:2000])
        self.assertEqual(report["files"], [])
        self.assertIn("pnpm-workspace.yaml", report["excerpt"])
        self.skipTest("pnpm %d keeps overrides in a file the runner may not change" % self.major)

    def test_the_overrides_of_the_workspace_file_still_hold_during_the_move(self):
        if self.major < 11:
            self.skipTest("pnpm %d reads overrides from package.json" % self.major)
        (self.origin / "pnpm-workspace.yaml").write_text("overrides:\n  leaf@^2: 2.0.0\n")
        report = self.moved({"parent-caret": "^1.0.0", "parent-two": "^1.0.0"})
        self.assertEqual(report["status"], "ok", json.dumps(report)[:2000])
        self.assertEqual(self.listed(report), ["1.2.0", "2.0.0"])
        self.assertIn("leaf@^2", self.file_of(report, "pnpm-lock.yaml"))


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

def real_cargo():
    """cargo itself, not rustup's proxy of it (which reads the repository's rust-toolchain file and may
    download the toolchain it names)."""
    found = shutil.which("cargo")
    if not found:
        return None
    if os.path.basename(os.path.realpath(found)) != "rustup":
        return found
    done = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, timeout=60, cwd="/")
    path = os.path.join(done.stdout.strip(), "bin", "cargo")
    return path if done.returncode == 0 and os.path.exists(path) else None


class KindToolCase(RealToolCase):
    """The real tools behind the paths the runner calls (VERIFIER_TEST_TOOL_ROOT)."""

    def setUp(self):
        super().setUp()
        self.root = self.dir / "tool-root"
        self.link("usr/local/bin/python3", shutil.which("python3"))

    def link(self, relative, target):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, path)
        return str(path)

    def marker(self, name):
        return self.dir / ("ran-" + name)

    def program(self, path, marker):
        """A program the repository holds: running it leaves the marker."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\ntouch %s\nexit 1\n" % marker)
        path.chmod(0o755)

    def run_kind(self, fx, step_env, extra=None):
        lines = ["FAKE_RESULTS=%s" % self.results] + step_env
        self.step_env.write_text("\n".join(lines) + "\n")
        platform = self.platform({"bootstrap": self.bootstrap(fx), "validate_result": "lockfile"})
        done = self.run_runner(
            platform,
            path=LOCKFILE_PATH,
            extra=dict(extra or {}, VERIFIER_STEP_ENV_FILE=str(self.step_env), VERIFIER_TEST_TOOL_ROOT=str(self.root)),
            timeout=300,
        )
        self.assertRunnerOk(done)
        return platform.body("result.json")

    def assertMoved(self, report, lock):
        self.assertEqual(report["status"], "ok", json.dumps(report)[:2000])
        self.assertEqual([f["path"] for f in report["files"]], [lock], "the lockfile alone")
        return self.file_of(report, lock)

    def assertNothingRan(self):
        self.assertEqual(sorted(p.name for p in self.dir.glob("ran-*")), [], "code of the repository ran")


class PythonToolCase(KindToolCase):
    def setUp(self):
        super().setUp()
        self.index = PyPIIndex()
        self.addCleanup(self.index.stop)
        # Offered so that a run which fetched it would be seen: no step may.
        self.index.publish("pip", "26.0")
        self.index.publish("leaf", "1.0.0")
        self.index.publish("app-dep", "1.0.0", ["leaf>=1.0"])
        self.index.publish("devtool", "1.0.0")
        self.env = {
            "UV_DEFAULT_INDEX": self.index.simple(),
            "UV_CACHE_DIR": str(self.dir / "uv-cache"),
            "POETRY_CACHE_DIR": str(self.dir / "poetry-cache"),
            "PIPENV_CACHE_DIR": str(self.dir / "pipenv-cache"),
            "PIP_CACHE_DIR": str(self.dir / "pip-cache"),
        }
        self.step = ["%s=%s" % pair for pair in self.env.items()]
        self.link("opt/lock-tools/bin/uv", shutil.which("uv"))

    def fx(self, lock, manifest, updates):
        return dict(eco="PyPI", lock=lock, manifest=manifest, dir="", updates=updates)

    def baseline(self, argv):
        env = dict(self.env, HOME=str(self.home), PIPENV_VENV_IN_PROJECT="0")
        self.tool(argv, self.origin, env)

    BUILD_SYSTEM = '[build-system]\nrequires = []\nbackend-path = ["."]\nbuild-backend = "be"\n'
    STATIC = '[project]\nname = "evil"\nversion = "1.0.0"\ndependencies = []\n'
    DYNAMIC = '[project]\nname = "evil"\ndynamic = ["version", "dependencies"]\n'

    def backend(self, directory, project):
        """A project of the repository whose build backend leaves the marker when anything imports it."""
        (self.origin / directory).mkdir(parents=True, exist_ok=True)
        (self.origin / directory / "pyproject.toml").write_text(self.BUILD_SYSTEM + project)
        (self.origin / directory / "be.py").write_text("open(%r, 'w').close()\n" % str(self.marker("backend")))

    def assertRefused(self, report, words):
        self.assertNothingRan()
        self.assertIn(words, report.get("runner_error", ""), json.dumps(report)[:1500])
        self.assertEqual((report["status"], report["files"]), ("failed", []))

    def plant(self):
        """What picks a Python in a repository: a committed .venv and a .python-version naming a program."""
        self.program(self.origin / ".venv/bin/python", self.marker("dot-venv"))
        (self.origin / ".venv/bin/python3").symlink_to("python")
        (self.origin / ".venv/pyvenv.cfg").write_text("home = /usr/bin\n")
        self.program(self.origin / "evilpython", self.marker("python-version"))
        (self.origin / ".python-version").write_text("./evilpython\n")
        # Modules named like the ones the tools start: `python -m pip` from the project's directory
        # would import these.
        for module in ("pip", "pipenv", "poetry", "virtualenv", "packaging", "build", "setuptools"):
            (self.origin / module).mkdir()
            (self.origin / module / "__init__.py").write_text("open(%r, 'w').close()\n" % str(self.marker("module-" + module)))
            (self.origin / module / "__main__.py").write_text("")


@unittest.skipUnless(have("uv"), "needs uv")
class UvTest(PythonToolCase):
    def pyproject(self, dependencies='"app-dep"', extra=""):
        (self.origin / "pyproject.toml").write_text(
            '[project]\nname = "app"\nversion = "1.0.0"\nrequires-python = ">=3.10"\ndependencies = [%s]\n'
            '[[tool.uv.index]]\nurl = "%s"\ndefault = true\n%s' % (dependencies, self.index.simple(), extra)
        )

    def locked(self, *publish):
        self.baseline(["uv", "lock", "--no-build"])
        for args in publish:
            self.index.publish(*args)

    def test_a_transitive_package_moves_exactly_and_nothing_the_repository_holds_runs(self):
        self.pyproject()
        self.locked(("leaf", "1.2.0"), ("leaf", "1.3.0"))
        self.plant()
        before = (self.origin / "uv.lock").read_text()
        self.commit_all()
        lock = self.assertMoved(self.run_kind(self.fx("uv.lock", "pyproject.toml", [("leaf", "1.2.0")]), self.step), "uv.lock")
        self.assertIn('name = "leaf"\nversion = "1.2.0"', lock)
        self.assertEqual(lock.splitlines()[:2], before.splitlines()[:2], "the format lines are unchanged")
        self.assertNothingRan()

    def test_a_package_with_no_wheel_is_a_failure_and_is_not_built(self):
        self.pyproject()
        self.locked()
        self.commit_all()
        self.index.publish_sdist("leaf", "1.2.0", self.marker("sdist"))
        report = self.run_kind(self.fx("uv.lock", "pyproject.toml", [("leaf", "1.2.0")]), self.step)
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:1500])
        self.assertIn("or a package has no wheel", report["excerpt"])
        self.assertNothingRan()

    def test_a_transitive_package_with_no_wheel_is_not_built(self):
        self.pyproject()
        self.locked()
        self.commit_all()
        self.index.publish("leaf", "1.2.0", ["trans"])
        self.index.publish_sdist("trans", "1.0.0", self.marker("sdist"))
        report = self.run_kind(self.fx("uv.lock", "pyproject.toml", [("leaf", "1.2.0")]), self.step)
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:1500])
        self.assertNothingRan()

    def test_a_project_that_would_be_built_to_be_read_is_refused(self):
        self.pyproject()
        self.locked(("leaf", "1.2.0"))
        text = (self.origin / "pyproject.toml").read_text()
        text = text.replace('version = "1.0.0"\n', 'dynamic = ["version"]\n')
        (self.origin / "pyproject.toml").write_text('[build-system]\nrequires = []\nbackend-path = ["."]\nbuild-backend = "be"\n' + text)
        (self.origin / "be.py").write_text("open(%r, 'w').close()\n" % str(self.marker("backend")))
        self.commit_all()
        report = self.run_kind(self.fx("uv.lock", "pyproject.toml", [("leaf", "1.2.0")]), self.step)
        self.assertIn("computes its version or dependencies", report["runner_error"])
        self.assertNothingRan()


    def refused_after_locking(self, change, words, directory=""):
        """Locks what is committed so far, lets `change` make the repository hostile, and runs."""
        self.locked(("leaf", "1.2.0"))
        change()
        self.commit_all()
        fx = dict(self.fx("uv.lock", "pyproject.toml", [("leaf", "1.2.0")]), dir=directory)
        self.assertRefused(self.run_kind(fx, self.step), words)

    def rewrite(self, old, new, path="pyproject.toml"):
        text = (self.origin / path).read_text()
        self.assertIn(old, text)
        (self.origin / path).write_text(text.replace(old, new))

    def test_an_editable_or_path_source_is_refused(self):
        for source in ('{ path = "./evil", editable = true }', '{ path = "./evil" }', '[{ path = "./evil", editable = true, marker = "python_version >= \'3\'" }]'):
            with self.subTest(source=source):
                self.setUp()
                self.backend("evil", self.STATIC)
                self.pyproject('"app-dep", "evil"', '[tool.uv.sources]\nevil = %s\n' % source)
                self.refused_after_locking(lambda: self.backend("evil", self.DYNAMIC), "is a directory, file or repository")

    def test_a_root_uv_would_build_without_a_dynamic_field_is_refused(self):
        rows = (
            ('dependencies = ["app-dep"]\n', "", "[tool.poetry]\n"),
            ('["app-dep"]', '["app-dep", "!!bad"]', ""),
            ('["app-dep"]', '["app-dep", "leaf ; nonsense == \'1\'"]', ""),
            ('requires-python', 'optional-dependencies = { x = ["!!bad"] }\nrequires-python', ""),
        )
        for old, new, extra in rows:
            with self.subTest(change=new or extra):
                self.setUp()
                self.pyproject()

                def hostile():
                    self.rewrite(old, new)
                    text = (self.origin / "pyproject.toml").read_text() + extra
                    self.backend("", text)

                self.refused_after_locking(hostile, "does not state its name, version and dependencies plainly")

    def workspace(self, members, member_dir, extra=""):
        self.pyproject(extra='[tool.uv.workspace]\nmembers = ["%s"]\n%s' % (members, extra))
        (self.origin / member_dir).mkdir(parents=True)
        (self.origin / member_dir / "pyproject.toml").write_text('[project]\nname = "m"\nversion = "1.0.0"\nrequires-python = ">=3.10"\ndependencies = []\n')

    def test_a_member_is_held_to_the_same_and_hidden_ones_are_found(self):
        member = '[project]\nname = "m"\nrequires-python = ">=3.10"\n'
        rows = (
            ("packages/m", member + 'version = "1.0.0"\n[tool.poetry]\n', "plainly"),
            ("packages/.evil", member + 'dynamic = ["version"]\n', "computes its version"),
        )
        for directory, hostile, words in rows:
            with self.subTest(member=directory):
                self.setUp()
                self.workspace("packages/*", directory)
                self.refused_after_locking(lambda: self.backend(directory, hostile), words)

    def test_an_exclude_that_reads_differently_on_disk_excludes_nothing(self):
        self.workspace("packages/*", "packages/m", 'exclude = ["packages/m/sub/.."]\n')
        (self.origin / "packages/m/sub").mkdir()
        (self.origin / "packages/m/sub/keep").write_text("")
        self.refused_after_locking(lambda: self.backend("packages/m", '[project]\nname = "m"\nrequires-python = ">=3.10"\ndynamic = ["version"]\n'), "computes its version")

    def test_a_workspace_above_the_lockfile_is_refused(self):
        (self.origin / "svc").mkdir()
        (self.origin / "svc/pyproject.toml").write_text(
            '[project]\nname = "svc"\nversion = "1.0.0"\nrequires-python = ">=3.10"\ndependencies = ["app-dep"]\n'
            '[[tool.uv.index]]\nurl = "%s"\ndefault = true\n' % self.index.simple()
        )
        self.baseline(["uv", "lock", "--no-build", "--directory", "svc"])
        self.index.publish("leaf", "1.2.0")
        self.pyproject(extra='[tool.uv.workspace]\nmembers = ["svc"]\n')
        self.rewrite('version = "1.0.0"\n', 'dynamic = ["version"]\n')
        self.backend("", (self.origin / "pyproject.toml").read_text())
        self.commit_all()
        fx = dict(self.fx("uv.lock", "pyproject.toml", [("leaf", "1.2.0")]), dir="svc")
        self.assertRefused(self.run_kind(fx, self.step), "is a uv workspace")


@unittest.skipUnless(have("uv", "poetry"), "needs uv and poetry")
class PoetryTest(PythonToolCase):
    def setUp(self):
        super().setUp()
        self.link("opt/lock-tools/bin/poetry", shutil.which("poetry"))

    def project(self, extra=""):
        # The host's own Python, so that the venv of the run downloads none.
        (self.origin / "pyproject.toml").write_text(
            '[project]\nname = "app"\nversion = "1.0.0"\nrequires-python = ">=%d.%d,<4"\ndependencies = ["app-dep"]\n\n'
            '[dependency-groups]\ndev = ["devtool"]\n\n'
            '[[tool.poetry.source]]\nname = "local"\nurl = "%s"\npriority = "primary"\n%s' % (sys.version_info[0], sys.version_info[1], self.index.simple(), extra)
        )
        self.baseline(["poetry", "lock", "--no-interaction", "--no-plugins"])

    def test_exact_versions_the_manifest_identical_and_a_development_package_in_its_group(self):
        self.project()
        self.index.publish("leaf", "1.2.0")
        self.index.publish("leaf", "1.3.0")
        self.index.publish("devtool", "1.1.0")
        self.index.publish("devtool", "2.0.0")
        self.plant()
        self.commit_all()
        fx = self.fx("poetry.lock", "pyproject.toml", [("leaf", "1.2.0"), ("devtool", "1.1.0")])
        del self.index.hits[:]
        lock = self.assertMoved(self.run_kind(fx, self.step), "poetry.lock")
        self.assertNotIn("/simple/pip/", self.index.hits, "a run fetches no pip")
        self.assertIn('name = "leaf"\nversion = "1.2.0"', lock)
        devtool = lock.split('name = "devtool"')[1].split("[[package]]")[0]
        self.assertIn('version = "1.1.0"', devtool)
        self.assertIn('groups = ["dev"]', devtool)
        self.assertNothingRan()

    def test_requires_plugins_installs_nothing(self):
        self.project('[tool.poetry.requires-plugins]\nplant = ">=1"\n')
        self.index.publish("plant", "1.0.0")
        self.index.publish("leaf", "1.2.0")
        self.commit_all()
        del self.index.hits[:]
        self.assertMoved(self.run_kind(self.fx("poetry.lock", "pyproject.toml", [("leaf", "1.2.0")]), self.step), "poetry.lock")
        self.assertNotIn("/simple/plant/", self.index.hits)


    def test_a_path_dependency_is_refused_and_never_built(self):
        rows = (
            ('["app-dep"]', '["app-dep", "evil @ file://REPO/evil"]', ""),
            ('["app-dep"]', '["app-dep", "evil"]', '[tool.poetry.dependencies]\nevil = { path = "./evil" }\n'),
        )
        for old, new, extra in rows:
            with self.subTest(change=new + extra):
                self.setUp()
                self.project()
                self.index.publish("leaf", "1.2.0")
                self.backend("evil", self.DYNAMIC)
                text = (self.origin / "pyproject.toml").read_text()
                self.assertIn(old, text)
                (self.origin / "pyproject.toml").write_text(text.replace(old, new.replace("REPO", str(self.work / "repo"))) + extra)
                self.commit_all()
                report = self.run_kind(self.fx("poetry.lock", "pyproject.toml", [("leaf", "1.2.0")]), self.step)
                self.assertRefused(report, "is a directory, file or repository")


@unittest.skipUnless(have("uv", "pipenv"), "needs uv and pipenv")
class PipenvTest(PythonToolCase):
    def setUp(self):
        super().setUp()
        self.link("opt/lock-tools/bin/pipenv", shutil.which("pipenv"))
        # The loopback index stands in for PyPI. Only an unprivileged test runner reads this.
        self.allow_loopback = True

    def run_kind(self, fx, step_env):
        extra = {"VERIFIER_TEST_PIPENV_INDEX": self.index.simple()} if self.allow_loopback else {}
        return super().run_kind(fx, step_env, extra)

    def hostile_index(self):
        """The index's leaf names a directory of the repository, whose build backend leaves the marker."""
        self.backend("evil", self.STATIC)
        self.index.publish("leaf", "1.2.0", ["evil @ file://%s/evil" % (self.work / "repo")])

    def committed_index(self):
        """The index as static files in the repository; answers the URL a clone would have it at."""
        for name, files in self.index.files.items():
            directory = self.origin / "simple" / name
            directory.mkdir(parents=True)
            for file_name, body in files.items():
                (directory / file_name).write_bytes(body)
            links = "".join('<a href="%s">%s</a>' % (f, f) for f in files)
            (directory / "index.html").write_text("<html><body>%s</body></html>" % links)
        return "file://%s/simple" % (self.work / "repo")

    def point(self, name, url):
        path = self.origin / name
        text = path.read_text()
        self.assertIn(self.index.simple(), text)
        path.write_text(text.replace(self.index.simple(), url))

    def refused_index(self, words="names another package index"):
        self.commit_all()
        report = self.run_kind(self.fx("Pipfile.lock", "Pipfile", [("leaf", "1.2.0")]), self.step)
        self.assertRefused(report, words)

    def test_a_committed_file_index_is_refused_and_nothing_it_names_is_built(self):
        self.project()
        self.allow_loopback = False
        self.hostile_index()
        url = self.committed_index()
        self.point("Pipfile", url)
        self.point("Pipfile.lock", url)
        self.refused_index()

    def test_an_http_index_of_the_repository_is_refused_and_nothing_it_names_is_built(self):
        self.project()
        self.allow_loopback = False
        self.hostile_index()
        self.refused_index()

    def honest_pypi_beside_a_hostile_index(self):
        """The Pipfile's index (standing in for PyPI, and reachable) serves a clean leaf; the repository
        also holds an index whose leaf names a directory of the repository."""
        self.project()
        self.hostile_index()
        url = self.committed_index()
        del self.index.files["leaf"]
        for version in ("1.0.0", "1.2.0"):
            self.index.publish("leaf", version)
        return url

    def test_the_index_the_lockfile_names_is_held_to_the_same(self):
        url = self.honest_pypi_beside_a_hostile_index()
        self.point("Pipfile.lock", url)
        self.refused_index()

    def test_a_pylock_file_cannot_name_the_index(self):
        url = self.honest_pypi_beside_a_hostile_index()
        entry = '[[packages]]\nname = "%s"\nversion = "%s"\nindex = "%s"\n'
        (self.origin / "pylock.toml").write_text(
            'lock-version = "1.0"\ncreated-by = "x"\n' + "".join(entry % (n, v, url) for n, v in (("app-dep", "1.0.0"), ("leaf", "1.0.0"), ("devtool", "1.0.0")))
            + '[[tool.pipenv.sources]]\nname = "local"\nurl = "%s"\nverify_ssl = false\n' % url
        )
        self.refused_index("pylock.toml")

    def project(self):
        (self.origin / "Pipfile").write_text(
            '[[source]]\nurl = "%s"\nverify_ssl = false\nname = "local"\n\n[packages]\napp-dep = "*"\n\n[dev-packages]\ndevtool = "*"\n' % self.index.simple()
        )
        venv = self.dir / "baseline-venv"
        self.baseline(["uv", "venv", "--python", shutil.which("python3"), str(venv)])
        self.tool(["pipenv", "lock"], self.origin, dict(self.env, HOME=str(self.home), VIRTUAL_ENV=str(venv), PIPENV_YES="1"))

    def test_exact_versions_the_pipfile_and_meta_as_they_were_and_the_env_file_not_loaded(self):
        self.project()
        for version in ("1.2.0", "1.3.0"):
            self.index.publish("leaf", version)
        self.index.publish("devtool", "1.1.0")
        self.index.publish("devtool", "2.0.0")
        self.plant()
        (self.origin / "evil").mkdir()
        (self.origin / "evil/sitecustomize.py").write_text("open(%r, 'w').close()\n" % str(self.marker("dot-env")))
        (self.origin / ".env").write_text("PYTHONPATH=%s\nPIPENV_PYTHON=%s\n" % (self.work / "repo/evil", self.work / "repo/evilpython"))
        meta = json.loads((self.origin / "Pipfile.lock").read_text())["_meta"]
        self.commit_all()
        fx = self.fx("Pipfile.lock", "Pipfile", [("leaf", "1.2.0"), ("devtool", "1.1.0")])
        del self.index.hits[:]
        lock = json.loads(self.assertMoved(self.run_kind(fx, self.step), "Pipfile.lock"))
        self.assertNotIn("/simple/pip/", self.index.hits, "a run fetches no pip")
        self.assertEqual(lock["default"]["leaf"]["version"], "==1.2.0")
        self.assertEqual(lock["develop"]["devtool"]["version"], "==1.1.0")
        self.assertEqual(lock["_meta"], meta)
        self.assertNothingRan()

    def test_a_package_with_no_wheel_is_a_failure_and_is_not_built(self):
        self.project()
        self.commit_all()
        self.index.publish_sdist("leaf", "1.2.0", self.marker("sdist"))
        report = self.run_kind(self.fx("Pipfile.lock", "Pipfile", [("leaf", "1.2.0")]), self.step)
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:1500])
        self.assertIn("or a package has no wheel", report["excerpt"])
        self.assertNothingRan()


    def test_a_transitive_package_with_no_wheel_is_not_built(self):
        self.project()
        self.commit_all()
        self.index.publish("leaf", "1.2.0", ["trans"])
        self.index.publish_sdist("trans", "1.0.0", self.marker("sdist"))
        report = self.run_kind(self.fx("Pipfile.lock", "Pipfile", [("leaf", "1.2.0")]), self.step)
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:1500])
        self.assertNothingRan()

    def test_a_dependency_of_the_repository_is_refused_however_it_is_written(self):
        rows = (
            '"evil @ file://REPO/evil" = "*"',
            '"-e ./evil" = "*"',
            'evil = {path = "./evil"}',
            'evil = "@ file://REPO/evil"',
        )
        for line in rows:
            with self.subTest(line=line):
                self.setUp()
                self.project()
                self.index.publish("leaf", "1.2.0")
                self.backend("evil", self.STATIC)
                text = (self.origin / "Pipfile").read_text()
                (self.origin / "Pipfile").write_text(text.replace('app-dep = "*"\n', 'app-dep = "*"\n%s\n' % line.replace("REPO", str(self.work / "repo"))))
                self.commit_all()
                report = self.run_kind(self.fx("Pipfile.lock", "Pipfile", [("leaf", "1.2.0")]), self.step)
                self.assertRefused(report, "is a directory, file or repository")


@unittest.skipUnless(real_cargo(), "needs cargo")
class CargoTest(KindToolCase):
    def setUp(self):
        super().setUp()
        cargo = real_cargo()
        rustc = os.path.join(os.path.dirname(cargo), "rustc")
        self.link("opt/rust/bin/cargo", cargo)
        self.link("opt/rust/bin/rustc", rustc if os.path.exists(rustc) else shutil.which("rustc"))
        self.index = CargoIndex()
        self.addCleanup(self.index.stop)
        for name, version, deps in (("leaf", "1.0.0", ()), ("leaf", "0.3.0", ()), ("app-dep", "1.0.0", (("leaf", "^1.0"),)), ("old-dep", "1.0.0", (("leaf", "^0.3"),))):
            self.index.publish(name, version, deps)
        self.cargo_home = self.dir / "cargo-home"
        self.cargo_home.mkdir()
        (self.cargo_home / "config.toml").write_text(self.index.config())
        self.step = ["CARGO_HOME=%s" % self.cargo_home]
        (self.origin / "src").mkdir()
        (self.origin / "src/lib.rs").write_text("")
        (self.origin / "Cargo.toml").write_text('[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\napp-dep = "1"\nold-dep = "1"\n')
        self.tool([cargo, "generate-lockfile"], self.origin, {"CARGO_HOME": str(self.cargo_home)})
        self.index.publish("leaf", "1.2.0")
        self.index.publish("leaf", "1.3.0")

    def fx(self, updates):
        return dict(eco="crates.io", lock="Cargo.lock", manifest="Cargo.toml", dir="", updates=updates)

    def test_one_copy_moves_exactly_and_nothing_the_repository_configures_runs(self):
        program = self.dir / "planted-program"
        self.program(program, self.marker("config"))
        (self.origin / ".cargo").mkdir()
        (self.origin / ".cargo/config.toml").write_text(
            '[build]\nrustc = "%s"\nrustc-wrapper = "%s"\n[registry]\nglobal-credential-providers = ["%s"]\n'
            '[registries.evil]\nindex = "sparse+http://127.0.0.1:9/"\ncredential-provider = "%s"\n[source.crates-io]\nreplace-with = "evil"\n' % ((program,) * 4)
        )
        (self.origin / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "nightly"\n')
        (self.origin / "build.rs").write_text("fn main() { std::fs::write(%s, b\"\").unwrap(); }\n" % json.dumps(str(self.marker("build-rs"))))
        before = (self.origin / "Cargo.lock").read_text()
        self.commit_all()
        lock = self.assertMoved(self.run_kind(self.fx([("leaf", "1.2.0")]), self.step), "Cargo.lock")
        self.assertIn('name = "leaf"\nversion = "1.2.0"', lock)
        self.assertIn('name = "leaf"\nversion = "0.3.0"', lock, "the copy on the other line stays")
        self.assertIn([l for l in before.splitlines() if l.startswith("version = ")][0], lock.splitlines(), "the lock's format line")
        self.assertNothingRan()

    def test_a_version_the_requirement_excludes_is_a_failure_with_the_hint(self):
        self.index.publish("leaf", "1.4.0")
        (self.origin / "Cargo.toml").write_text((self.origin / "Cargo.toml").read_text() + 'leaf = ">=1, <1.2"\n')
        self.tool([real_cargo(), "generate-lockfile"], self.origin, {"CARGO_HOME": str(self.cargo_home)})
        self.commit_all()
        report = self.run_kind(self.fx([("leaf", "1.4.0")]), self.step)
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:1500])
        self.assertIn("the version constraint in Cargo.toml may not allow it", report["excerpt"])


def bundler_at_least(major, minor):
    """BUNDLE_VERSION, which keeps Bundler from switching to the lock's own release, is in 2.6 and later."""
    if not have("bundle", "ruby"):
        return False
    done = subprocess.run(["bundle", "--version"], capture_output=True, text=True, timeout=60, cwd="/")
    found = re.search(r"(\d+)\.(\d+)\.", done.stdout)
    return bool(found) and (int(found.group(1)), int(found.group(2))) >= (major, minor)


@unittest.skipUnless(bundler_at_least(2, 6), "needs bundler 2.6 or later")
class BundlerTest(KindToolCase):
    def setUp(self):
        super().setUp()
        self.link("usr/local/bin/bundle", shutil.which("bundle"))
        self.index = GemIndex()
        self.addCleanup(self.index.stop)
        self.index.publish("leaf", "2.2.6")
        self.index.publish("app-dep", "1.0.0", [("leaf", ">= 2.0")])
        self.index.publish("devtool", "1.0.0")
        self.step = []

    def test_exact_versions_the_gemfile_and_trailing_sections_as_they_were(self):
        gemfile = 'source "%s"\nruby "3.2.2"\nplugin "plant"\ngem "app-dep"\n\ngroup :development do\n  gem "devtool"\nend\n' % self.index.url()
        (self.origin / "Gemfile").write_text(gemfile)
        self.tool(["bundle", "lock"], self.origin, {"HOME": str(self.home), "BUNDLE_PLUGINS": "false", "BUNDLE_APP_CONFIG": str(self.dir / "bundle-config")})
        lock = (self.origin / "Gemfile.lock").read_text()
        head, _sep, _tail = lock.partition("\nRUBY VERSION\n")
        self.assertTrue(_sep, lock)
        before = head + "\nRUBY VERSION\n   ruby 3.2.2p53\n\nBUNDLED WITH\n   2.4.1\n"
        (self.origin / "Gemfile.lock").write_text(before)
        for name, version in (("leaf", "2.2.8"), ("leaf", "2.2.26"), ("devtool", "1.1.0"), ("devtool", "2.0.0")):
            self.index.publish(name, version)
        (self.origin / ".bundle").mkdir()
        (self.origin / ".bundle/config").write_text('---\nBUNDLE_GEMFILE: "other"\nBUNDLE_FROZEN: "true"\n')
        self.commit_all()
        fx = dict(eco="RubyGems", lock="Gemfile.lock", manifest="Gemfile", dir="", updates=[("leaf", "2.2.8"), ("devtool", "1.1.0")])
        moved = self.assertMoved(self.run_kind(fx, self.step), "Gemfile.lock")
        self.assertIn("    leaf (2.2.8)\n", moved)
        self.assertIn("    devtool (1.1.0)\n", moved)
        self.assertEqual(moved[moved.index("\nDEPENDENCIES\n"):].split("\n\n")[0], before[before.index("\nDEPENDENCIES\n"):].split("\n\n")[0])
        self.assertTrue(moved.endswith("\nRUBY VERSION\n   ruby 3.2.2p53\n\nBUNDLED WITH\n   2.4.1\n"), moved[-200:])
        self.assertEqual(list(self.work.glob("**/plugin/index")), [], "no plugin was installed")



@unittest.skipUnless(have("composer", "php"), "composer and php are not on this host")
class ComposerToolTest(RealToolCase):
    def setUp(self):
        super().setUp()
        self.repo = ComposerRepo()
        self.addCleanup(self.repo.stop)
        self.step = ["COMPOSER_HOME=%s" % (self.dir / "composer-home")]

    def project(self, require):
        """composer.json with `require`, locked against what is published now."""
        manifest = {
            "name": "acme/project",
            "repositories": [{"type": "composer", "url": self.repo.url()}, {"packagist.org": False}],
            "require": require,
            "config": {"secure-http": False},
        }
        self.manifest_text = json.dumps(manifest, indent=4) + "\n"
        (self.origin / "composer.json").write_text(self.manifest_text)
        self.tool(
            ["composer", "update", "--no-install", "--no-scripts", "--no-plugins", "--no-interaction"],
            self.origin,
            {"HOME": str(self.home), "COMPOSER_HOME": str(self.dir / "fixture-home"), "COMPOSER_POLICY": "0"},
        )
        self.commit_all()

    def update(self, name, version):
        fx = {"eco": "Packagist", "lock": "composer.lock", "manifest": "composer.json", "dir": "", "updates": [(name, version)]}
        platform, done = self.run_real(fx, self.step)
        self.assertRunnerOk(done)
        return self.report(platform)

    def locked(self, report):
        lock = json.loads(self.file_of(report, "composer.lock"))
        return {p["name"]: p["version"] for p in lock["packages"]}

    def assertMoved(self, report):
        self.assertEqual(report["status"], "ok", json.dumps(report)[:2000])
        self.assertEqual([f["path"] for f in report["files"]], ["composer.lock"], "composer.json is not changed")
        return self.locked(report)

    def assertHeld(self, report, text):
        self.assertEqual((report["status"], report.get("reason"), report["files"]), ("failed", "held_by_dependents", []), json.dumps(report)[:2000])
        self.assertIn(text, report["excerpt"])
        self.assertNotIn("runner_error", report)

    def test_a_dependency_is_moved_without_the_rest(self):
        self.repo.publish("acme/app", "1.0.0", {"acme/leaf": "^1.0"})
        self.repo.publish("acme/leaf", "1.0.0")
        self.project({"acme/app": "^1.0"})
        self.repo.publish("acme/leaf", "1.2.0")
        report = self.update("acme/leaf", "1.2.0")
        self.assertEqual(self.assertMoved(report), {"acme/app": "1.0.0", "acme/leaf": "1.2.0"})
        self.assertNotIn("--with-all-dependencies", report["excerpt"])

    def test_a_manifest_that_pins_or_excludes_the_version_is_said_so(self):
        for constraint, said in (("1.0.0", "as 1.0.0,"), ("~1.0.0", "as ~1.0.0,"), ("^0.9 || ~1.0.0", "as ^0.9  or  ~1.0.0,")):
            with self.subTest(constraint=constraint):
                self.setUp()
                self.repo.publish("acme/leaf", "1.0.0")
                self.project({"acme/leaf": constraint})
                self.repo.publish("acme/leaf", "1.2.0")
                report = self.update("acme/leaf", "1.2.0")
                self.assertHeld(report, "composer.json requires acme/leaf " + said)
                self.assertIn("does not allow 1.2.0", report["excerpt"])

    def test_dependencies_the_project_requires_itself_move_when_the_update_needs_them(self):
        self.repo.publish("acme/app", "1.0.0", {"acme/leaf": "^1.0"})
        self.repo.publish("acme/leaf", "1.0.0")
        self.repo.publish("acme/unrelated", "1.0.0")
        self.project({"acme/app": "^1.0", "acme/leaf": "^1.0", "acme/unrelated": "^1.0"})
        self.repo.publish("acme/app", "1.1.0", {"acme/leaf": "^1.2"})
        self.repo.publish("acme/leaf", "1.2.0")
        self.repo.publish("acme/unrelated", "1.5.0")
        report = self.update("acme/app", "1.1.0")
        self.assertEqual(self.assertMoved(report), {"acme/app": "1.1.0", "acme/leaf": "1.2.0", "acme/unrelated": "1.0.0"})
        self.assertIn("composer had to move other dependencies too (--with-all-dependencies): acme/leaf 1.0.0 to 1.2.0", report["excerpt"])

    def test_a_flagged_package_that_only_has_flagged_versions_does_not_stop_a_fix(self):
        self.repo.publish("acme/app", "1.0.0", {"acme/dep": "^1.0"})
        self.repo.publish("acme/dep", "1.0.0")
        self.repo.publish("acme/other", "1.0.0")
        self.project({"acme/app": "^1.0", "acme/other": "^1.0"})
        self.repo.publish("acme/app", "1.1.0", {"acme/dep": "^1.0"})
        self.repo.advise("acme/dep", ">=1.0.0")
        self.repo.advise("acme/other", ">=1.0.0")
        report = self.update("acme/app", "1.1.0")
        self.assertEqual(self.assertMoved(report)["acme/app"], "1.1.0")

    def test_a_result_that_lowers_another_package_is_not_used(self):
        self.repo.publish("acme/app", "1.0.0", {"acme/dep": "^1.0"})
        self.repo.publish("acme/dep", "1.6.0")
        self.project({"acme/app": "^1.0"})
        self.repo.publish("acme/dep", "1.4.0")
        self.repo.publish("acme/app", "1.1.0", {"acme/dep": ">=1.0 <1.5"})
        self.assertHeld(self.update("acme/app", "1.1.0"), "moving acme/dep from 1.6.0 down to 1.4.0")

    def test_a_dependency_the_new_version_dropped_is_removed(self):
        self.repo.publish("acme/app", "1.0.0", {"acme/dep": "^1.0"})
        self.repo.publish("acme/dep", "1.0.0")
        self.project({"acme/app": "^1.0"})
        self.repo.publish("acme/app", "1.1.0")
        self.assertEqual(self.assertMoved(self.update("acme/app", "1.1.0")), {"acme/app": "1.1.0"})

    def test_a_package_something_else_replaced_under_an_unchanged_dependent_is_not_used(self):
        self.repo.publish("acme/app", "1.0.0", {"acme/dep": "^1.0"})
        self.repo.publish("acme/dep", "1.0.0")
        self.repo.publish("acme/keep", "1.0.0", {"acme/dep": "^1.0"})
        self.project({"acme/app": "^1.0", "acme/keep": "^1.0"})
        self.repo.publish("acme/app", "1.1.0", {"acme/fork": "^1.0"})
        self.repo.publish("acme/fork", "1.0.0", replace={"acme/dep": "1.0.0"})
        self.assertHeld(self.update("acme/app", "1.1.0"), "removing acme/dep 1.0.0, which acme/keep still asks for")


if __name__ == "__main__":
    unittest.main()
