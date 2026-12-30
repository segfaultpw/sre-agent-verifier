"""Lockfile mode (runner version 5), driven through verifier/run.sh against a loopback platform.

The runner is the real one, started as an unprivileged process (VERIFIER_ALLOW_UNPRIVILEGED=1). The
package managers are one stand-in on PATH (tests/lockfile_support.py) that records how it was
started and rewrites the lockfile the way a real tool would, so what is pinned here is everything the
runner decides: what a bootstrap may carry, the pattern every name and version must match before
anything is cloned or run, the exact argument vectors of every row of the command table, what the tool
is and is not given, what it may leave in the tree, what is checked afterwards and what is reported
(gzip, the status words, the size bounds). tests/test_lockfile_real_tools.py runs the real npm and Go
against a local registry where the host has them. verifier/test/contract.sh runs the runner inside
every image. Standard library only."""

import base64
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from lockfile_support import LOCKFILE_PATH, LockfileCase, fixtures, go_mod, go_sum, npm_lock
from session_support import RUNNER as RUN_SCRIPT, SESSION_PATH, git, runner_tools

FIXTURES = fixtures()


class CommandTableTest(LockfileCase):
    def check_row(self, name):
        fx = FIXTURES[name]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual(sorted(report), ["excerpt", "files", "runner", "schema", "status"])
        self.assertEqual(report["schema"], 1)
        self.assertEqual(report["runner"], 7, "the platform's reader takes the number")
        changed = [self.path_of(fx, fx["lock"])] + ([self.path_of(fx, fx["manifest"])] if "manifest_after" in fx else [])
        self.assertEqual([f["path"] for f in report["files"]], changed, "only what changed")
        self.assertEqual(self.file_of(report, self.path_of(fx, fx["lock"])), fx["after"])
        if "manifest_after" in fx:
            self.assertEqual(self.file_of(report, self.path_of(fx, fx["manifest"])), fx["manifest_after"])
        self.assertIn("progress of %s" % fx["tool"], report["excerpt"])
        self.assertEqual(self.calls(fx["tool"]), fx["calls"])
        for n in range(1, len(fx["calls"]) + 1):
            cwd = self.seen("%s-%d.cwd" % (fx["tool"], n)).strip()
            self.assertEqual(cwd, str(self.work / "repo" / fx["dir"]) if fx["dir"] else str(self.work / "repo"))
            self.assertEqual(self.seen("%s-%d.after-setup-done" % (fx["tool"], n)).strip(), "yes", "the tool starts only after the clone is over")
        return platform

    def test_every_row_of_the_table_starts_exactly_its_argument_vector(self):
        for name in FIXTURES:
            with self.subTest(row=name):
                self.setUp()
                self.check_row(name)

    def test_the_bootstrap_asks_for_runner_6_and_the_result_goes_gzip_to_the_result_url(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual([e["query"] for e in platform.requests("GET", "/bootstrap")], ["runner=7"])
        (put,) = platform.requests("PUT", "/result")
        self.assertEqual(put["encoding"], "gzip")
        self.assertEqual(put["content_type"], "application/json")
        self.assertEqual([e["path"].rsplit("/", 1)[-1] for e in platform.requests("PUT")], ["setup_done", "result"])
        raw = (self.results / "result.json").read_text()
        self.assertEqual(raw.strip().count("\n"), 0, "compact JSON")

    def test_which_packages_are_the_manifests_own_is_read_from_every_table_that_names_a_dependency(self):
        install = ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
        named = [install + ["--", "leaf@1.2.0"]]
        pinned = [install, install]
        for text, calls in (
            ('{"dependencies": {"leaf": "^1.0.0"}}\n', named),
            ('{"devDependencies": {"leaf": "~1.0.0"}}\n', named),
            ('{"optionalDependencies": {"leaf": "^1.0.0"}}\n', named),
            ('{"peerDependencies": {"leaf": "*"}}\n', named),
            ('{"dependencies": {"leaf": "^2.0.0"}}\n', pinned),
            ('{"dependencies": {"leaf": "npm:other@^1.0.0"}}\n', pinned),
            ('{"dependencies": {"leaf-extra": "^1.0.0"}, "devDependencies": []}\n', pinned),
            ('{"dependencies": {"a leaf b": "^1.0.0", "x\\ny leaf": "^1"}}\n', pinned),
            ("this is not json\n", []),
        ):
            with self.subTest(manifest=text.strip()[:60]):
                self.setUp()
                fx = dict(FIXTURES["npm-transitive"], manifest_text=text)
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx)
                self.assertRunnerOk(done)
                self.assertEqual(self.calls("npm"), calls)

    def test_a_changed_manifest_comes_back_with_the_lockfile_and_a_changed_manifest_alone_is_enough(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, mode="edit_both")
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(sorted(f["path"] for f in report["files"]), ["package-lock.json", "package.json"])
        self.assertEqual(self.file_of(report, "package.json"), '{"edited": true}\n')
        self.setUp()
        fx = FIXTURES["composer"]
        self.commit_fixture(fx, before=fx["after"])
        platform, done = self.run_lockfile(fx, mode="manifest_only")
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "ok")
        self.assertEqual([f["path"] for f in report["files"]], ["composer.json"])

    def test_a_lockfile_that_already_lists_every_package_is_unchanged_and_sends_no_file(self):
        for name in FIXTURES:
            with self.subTest(row=name):
                self.setUp()
                fx = FIXTURES[name]
                self.commit_fixture(fx, already=True)
                platform, done = self.run_lockfile(fx, mode="none")
                self.assertRunnerOk(done)
                report = self.report(platform)
                self.assertEqual(report["status"], "unchanged", json.dumps(report)[:800])
                self.assertEqual(report["files"], [])
                self.assertNotIn("runner_error", report)


class VersionCheckTest(LockfileCase):
    """The tool's exit status is not believed: the lockfile must name every package at its version."""

    def test_a_tool_that_leaves_the_old_version_is_a_failure_in_every_row(self):
        for name in FIXTURES:
            with self.subTest(row=name):
                self.setUp()
                fx = FIXTURES[name]
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, mode="none")
                self.assertRunnerOk(done)
                report = self.report(platform)
                self.assertEqual(report["status"], "failed", json.dumps(report)[:800])
                self.assertEqual(report["files"], [])
                # npm, Yarn and pnpm say which old copy is left; the others that the version is missing.
                self.assertIn("is still at 1.0.0 after the command" if fx["tool"] in ("npm", "pnpm", "yarn") else "does not list", report["excerpt"])
                self.assertNotIn("runner_error", report, "the tool ran: this is not a runner problem")

    def test_a_tool_that_writes_another_version_is_a_failure_too(self):
        wrong = {
            "npm": dict(after=npm_lock("1.1.0")),
            "go": dict(manifest_after=go_sum("1.1.0")),
        }
        for name, change in wrong.items():
            with self.subTest(row=name):
                self.setUp()
                fx = FIXTURES[name]
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, **change)
                self.assertRunnerOk(done)
                report = self.report(platform)
                self.assertEqual(report["status"], "failed")
                self.assertEqual(report["files"], [])

    def test_a_package_the_lockfile_lists_only_inside_another_name_does_not_count(self):
        # `leaf` is asked for; the lock has `xleaf` and `leaf-extra` at that version, which are other packages.
        fx = FIXTURES["mix"]
        self.commit_fixture(fx)
        lock = '%{\n  "xleaf": {:hex, :xleaf, "1.2.0", "a", [:mix], [], "hexpm", "b"},\n  "leaf": {:hex, :leaf, "1.0.0", "a", [:mix], [], "hexpm", "b"},\n}\n'
        platform, done = self.run_lockfile(fx, after=lock)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "failed")
        self.assertIn("version constraint in mix.exs", report["excerpt"])

    def test_the_pnpm_lock_formats_of_every_generation_are_read(self):
        from lockfile_support import pnpm_lock

        for style in ("9", "6", "5"):
            with self.subTest(style=style):
                self.setUp()
                fx = dict(FIXTURES["pnpm"], before=pnpm_lock("1.0.0", style=style), after=pnpm_lock("1.2.0", style=style))
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx)
                self.assertRunnerOk(done)
                self.assertEqual(self.report(platform)["status"], "ok")
        self.setUp()
        fx = dict(FIXTURES["pnpm"], before=pnpm_lock("1.0.0", "@scope/leaf"), after=pnpm_lock("1.2.0", "@scope/leaf"), updates=[("@scope/leaf", "1.2.0")])
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")

    def test_older_npm_lockfiles_with_nested_dependencies_are_read(self):
        from lockfile_support import npm_lock_v1

        fx = dict(FIXTURES["npm"], before=npm_lock_v1("1.0.0"), after=npm_lock_v1("1.2.0"))
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")

    def test_a_go_module_that_go_sum_lists_only_by_its_go_mod_hash_is_named_all_the_same(self):  # the platform keys Go by go.mod
        fx = dict(FIXTURES["go"], manifest_after="example.com/leaf v1.2.0/go.mod h1:bbb=\nexample.com/other v1.0.0 h1:ccc=\n")
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")

    def test_a_go_version_with_a_leading_v_is_accepted_and_a_pseudo_version_is_too(self):
        for version, listed in (("v1.2.0", "1.2.0"), ("0.0.0-20200101000000-abcdefabcdef", "0.0.0-20200101000000-abcdefabcdef"), ("2.0.0+incompatible", "2.0.0+incompatible")):
            with self.subTest(version=version):
                self.setUp()
                fx = dict(FIXTURES["go"], updates=[("example.com/leaf", version)], after=go_mod(listed), manifest_after=go_sum(listed))
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx)
                self.assertRunnerOk(done)
                self.assertEqual(self.report(platform)["status"], "ok", json.dumps(self.report(platform))[:600])
                self.assertEqual(self.calls("go")[0], ["get", "--", "example.com/leaf@v%s" % listed])


def npm_packages(entries, root):
    """A package-lock.json whose `packages` are `entries` ({path: (version, dependencies)}) under a root project."""
    packages = {"": {"name": "app", "version": "1.0.0", "dependencies": root}}
    for path, (version, deps) in entries.items():
        packages[path] = dict({"version": version}, **({"dependencies": deps} if deps else {}))
    return json.dumps({"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": packages}, indent=2) + "\n"


class NodeVersionCheckTest(LockfileCase):
    """npm, Yarn and pnpm: a higher version on the same line is the fix all the same, and a copy of another major
    is only "moved" when a package that used it is still there and now uses another."""

    def run_npm(self, before, after, updates=(("leaf", "1.2.0"),), root=None):
        fx = dict(FIXTURES["npm"], before=before, after=after, updates=list(updates), manifest_text=json.dumps({"name": "app", "dependencies": root or {}}) + "\n")
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        return self.report(platform)

    def old(self, version="1.0.0"):
        return npm_packages({"node_modules/leaf": (version, None), "node_modules/dep": ("1.0.0", {"leaf": "^1.0.0"})}, {"dep": "^1.0.0"})

    def test_a_higher_version_on_the_same_line_is_accepted_and_named(self):
        report = self.run_npm(self.old(), self.old("1.3.0"), root={"dep": "^1.0.0"})
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual(report["resolved"], [{"name": "leaf", "asked": "1.2.0", "version": "1.3.0"}])
        self.assertTrue(report["excerpt"].startswith("leaf is at 1.3.0, above the 1.2.0 asked for"), report["excerpt"][:300])

    def test_a_version_on_another_line_is_refused_with_what_is_listed(self):
        report = self.run_npm(self.old("0.5.0"), self.old("0.7.0"), updates=[("leaf", "0.6.0")], root={"dep": "^1.0.0"})
        self.assertEqual(report["status"], "failed", json.dumps(report)[:1500])
        self.assertIn("does not list leaf at 0.6.0 or a higher version on the same line", report["excerpt"])
        self.assertIn("it lists 0.7.0, which is another line", report["excerpt"])

    def two_majors(self, leaf_old, seven, parent=("1.0.0", "^6.0.0")):
        entries = {"node_modules/leaf": (leaf_old, None), "node_modules/seven": ("1.0.0", {"leaf": "^7.0.0"}), "node_modules/seven/node_modules/leaf": (seven, None)}
        entries["node_modules/six"] = (parent[0], {"leaf": parent[1]})
        return npm_packages(entries, {"six": "^1.0.0", "seven": "^1.0.0"})

    def test_a_copy_that_left_with_the_package_that_used_it_moved_nothing(self):
        after = npm_packages({"node_modules/leaf": ("7.8.6", None), "node_modules/seven": ("1.0.0", {"leaf": "^7.0.0"}), "node_modules/six": ("1.1.0", {"leaf": "^7.0.0"})}, {"six": "^1.0.0", "seven": "^1.0.0"})
        report = self.run_npm(self.two_majors("6.3.1", "7.3.0"), after, updates=[("leaf", "7.8.6")])
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])

    def test_a_dependent_that_now_uses_another_major_is_named(self):
        after = npm_packages({"node_modules/leaf": ("7.8.6", None), "node_modules/seven": ("1.0.0", {"leaf": "^7.0.0"}), "node_modules/six": ("1.0.0", {"leaf": "^6.0.0"})}, {"six": "^1.0.0", "seven": "^1.0.0"})
        report = self.run_npm(self.two_majors("6.3.1", "7.3.0"), after, updates=[("leaf", "7.8.6")])
        self.assertEqual(report["status"], "failed", json.dumps(report)[:1500])
        self.assertIn("would also have moved its copy at 6.3.1, another major (six@1.0.0 would use 7.8.6 instead)", report["excerpt"])


class VersionCheckIsBoundedTest(LockfileCase):
    """What happens after the tool is held to the run's clock and is fast: the check reads a lockfile once, however
    many packages were asked for (a bash loop that read the whole file for each name took minutes)."""

    UPDATES = [("up%d" % n, "1.2.0") for n in range(50)]

    def after_the_clone(self, platform):
        """Seconds from the end-of-clone message to the result: the tool (a stand-in here) and everything after it."""
        end_of_clone = [e for e in platform.requests("PUT") if e["path"].endswith("/setup_done")][0]["t"]
        result = [e for e in platform.requests("PUT") if e["path"].endswith("/result")][0]["t"]
        return result - end_of_clone

    def big(self, row, build):
        from lockfile_support import BIG_FILLER_ENTRIES  # noqa: F401

        fx = dict(FIXTURES[row], updates=self.UPDATES, before=build(self.UPDATES, lambda name: "1.0.0"), after=build(self.UPDATES, lambda name: "1.2.0"))
        self.assertLess(len(fx["after"]), 16_000_000)
        self.assertGreater(len(fx["after"]), 14_000_000)
        return fx

    def test_a_15_megabyte_lockfile_with_fifty_updates_is_checked_in_seconds_for_every_format(self):
        from lockfile_support import big_package_lock, big_pnpm, big_yarn1

        for row, build in (("yarn-v1", big_yarn1), ("pnpm", big_pnpm), ("npm", big_package_lock)):
            with self.subTest(row=row):
                self.setUp()
                fx = self.big(row, build)
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, timeout=300)
                self.assertRunnerOk(done)
                report = self.report(platform)
                self.assertEqual(report["status"], "ok", json.dumps(report)[:600])
                self.assertLess(self.after_the_clone(platform), 20, "the check of %s took too long" % row)

    def test_a_lockfile_that_lists_none_of_fifty_names_is_a_failure_in_seconds_not_minutes(self):
        # 7.9 million one-letter lines: a line-by-line bash loop took 38 seconds for each name.
        fx = dict(FIXTURES["yarn-v1"], updates=self.UPDATES, before="# yarn lockfile v1\n" + "a\n" * 7_900_000, after="# yarn lockfile v1\n" + "a\n" * 7_900_000)
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, timeout=300)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "failed")
        self.assertIn("does not list up0 at 1.2.0", report["excerpt"])
        self.assertLess(self.after_the_clone(platform), 20)

    def test_a_check_that_outlasts_the_clock_is_a_failure_that_says_so(self):
        # A set builder that never returns: the run's clock (60 seconds, less 30 for the upload) ends it.
        fx = FIXTURES["yarn-v1"]
        self.commit_fixture(fx)
        stuck = self.dir / "stuck-bin"
        stuck.mkdir()
        awk = stuck / "awk"
        awk.write_text("#!/bin/sh\nexec sleep 300\n")
        awk.chmod(0o755)
        started = __import__("time").time()
        platform, done = self.run_lockfile(fx, extra={"VERIFIER_TEST_BIN": str(stuck)}, bootstrap=self.bootstrap(fx, wall_clock_seconds=60), timeout=200)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "failed", json.dumps(report)[:600])
        self.assertEqual(report["files"], [])
        self.assertIn("clock", report["excerpt"])
        self.assertLess(__import__("time").time() - started, 100)


BAD_NPM_NAMES = [
    "", "a b", "a;id", "$(id)", "`id`", "a\nb", "a\tb", "-rf", "--registry=https://x.example", "https://evil.example/x.tgz",
    "git+https://github.com/x/y", "github:x/y", "file:../x", "../x", "/abs/x", "./x", "@scope/../x", "@/x", "@scope", "a/b",
    "a:b", "a'b", 'a"b', "a|b", "a&b", "a>b", "a\\b", "a*b", "a?b", "~x", "a@1.0.0", "x" * 215, "@s/" + "x" * 215, ".hidden", "_x",
]
BAD_VERSIONS = [
    "", "latest", "^1.0.0", "~1.0.0", ">=1.0.0", "1.0", "1", "1.0.0 --foo", "1.0.0;id", "-1.0.0", "v1.0.0", "https://x.example/y.tgz",
    "git+https://x.example/y", "1.0.0\n", "1.x", "*", "1.0.0-", "1.0.0+", "1.0.0$(id)", "1.0.0`id`", "file:../x", "1.0.0 ", "9" * 70,
]


class RefusalTest(LockfileCase):
    """A name or a version that does not match is refused whole, before anything is cloned or run."""

    def assertRefused(self, platform, done, text=None):
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "failed", json.dumps(report)[:600])
        self.assertEqual(report["files"], [])
        self.assertIn("runner_error", report)
        if text:
            self.assertIn(text, report["runner_error"])
        self.assertEqual(report["excerpt"], report["runner_error"])
        self.assertEqual(platform.requests("PUT", "/setup_done"), [], "nothing is cloned for a bootstrap that is refused")
        self.assertFalse((self.work / "repo").exists())
        for tool in ("npm", "pnpm", "yarn", "go", "mix", "composer"):
            self.assertEqual(self.calls(tool), [], "%s must not have run" % tool)
        return report

    def refuse_update(self, row, name=None, version=None, text="so nothing was run"):
        fx = dict(FIXTURES[row])
        fx["updates"] = [(name if name is not None else fx["updates"][0][0], version if version is not None else fx["updates"][0][1])]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRefused(platform, done, text)

    def test_names_that_are_not_npm_names_are_refused_for_all_three_node_tools(self):
        for row in ("npm", "pnpm", "yarn-v1", "yarn-berry"):
            for bad in BAD_NPM_NAMES:
                with self.subTest(row=row, name=bad[:30]):
                    self.setUp()
                    self.refuse_update(row, name=bad)

    def test_versions_that_are_not_exact_versions_are_refused(self):
        for row in ("npm", "pnpm", "yarn-v1", "yarn-berry", "mix", "composer"):
            for bad in BAD_VERSIONS:
                if row == "composer" and bad == "1.0":
                    continue
                with self.subTest(row=row, version=bad[:30]):
                    self.setUp()
                    self.refuse_update(row, version=bad)

    def test_go_modules_and_versions_are_held_to_go_patterns(self):
        names = [
            "leaf", "-example.com/x", "--bad.example/x", "example.com/../x", "example.com//x", "example.com/x/", "example.com/x y",
            "example.com/x@v1.0.0", "https://example.com/x", "example.com/x;id", "$(id).example/x", "example.com/.hidden", "/example.com/x", "x" * 215,
            "example.com/x...", "example.com/...", "example.com/x/...", "example.com/x.", "example.com/a./b", "example.com/a..b", "example.com/x/..", "example.com./x",
        ]
        for bad in names:
            with self.subTest(name=bad[:30]):
                self.setUp()
                self.refuse_update("go", name=bad)
        for bad in ("latest", "v", "vv1.0.0", "1.0.0 -x", "master", "v1.0.0;id", "1.0.0-", "1.0.0+compatible"):
            with self.subTest(version=bad):
                self.setUp()
                self.refuse_update("go", version=bad)

    def test_mix_and_composer_names_are_held_to_their_patterns(self):
        for bad in ("Leaf", "leaf-x", "1leaf", "leaf;id", "-leaf", "--bad", "le af", "leaf/x", "", "$(id)"):
            with self.subTest(row="mix", name=bad):
                self.setUp()
                self.refuse_update("mix", name=bad)
        for bad in ("leaf", "Vendor/leaf", "vendor/leaf/x", "-v/x", "vendor/-x", "vendor/x;id", "vendor/x y", "vendor/x$(id)", "../x/y", "v/x@1.0.0"):
            with self.subTest(row="composer", name=bad):
                self.setUp()
                self.refuse_update("composer", name=bad)

    def test_a_list_with_one_bad_entry_is_refused_whole(self):
        fx = dict(FIXTURES["npm"], updates=[("leaf", "1.2.0"), ("good-one", "1.0.0"), ("--evil", "1.0.0")])
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRefused(platform, done)

    def test_a_package_named_twice_a_long_list_and_an_empty_one_are_refused(self):
        for updates in ([("leaf", "1.2.0"), ("leaf", "1.3.0")], [("p%d" % n, "1.0.0") for n in range(51)], []):
            with self.subTest(count=len(updates)):
                self.setUp()
                fx = dict(FIXTURES["npm"], updates=updates)
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx)
                self.assertRefused(platform, done)

    def test_fifty_packages_are_allowed(self):
        updates = [("p%d" % n, "1.1.0") for n in range(50)]
        fx = dict(FIXTURES["npm"], updates=updates)
        from lockfile_support import npm_lock_multi

        fx["before"] = npm_lock_multi([(name, "1.0.0") for name, _ in updates])
        fx["after"] = npm_lock_multi(updates)
        fx["manifest_text"] = json.dumps({"name": "app", "dependencies": {name: "^1.0.0" for name, _ in updates}}) + "\n"
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")
        self.assertEqual(len(self.calls("npm")), 1)
        self.assertEqual(len(self.calls("npm")[0]), 6 + 50, "install, four flags, --, fifty packages")

    def test_the_lockfile_must_be_one_the_ecosystem_has_and_its_manifest_must_sit_beside_it(self):
        base = FIXTURES["npm"]
        cases = [
            {"ecosystem": "PyPI"},
            {"ecosystem": "Go"},
            {"ecosystem": ""},
            {"lockfile_path": "poetry.lock"},
            {"lockfile_path": "Package-lock.json"},
            {"lockfile_path": "other.json"},
            {"manifest_path": "web/package.json"},
            {"manifest_path": "package-lock.json"},
            {"manifest_path": "Package.json"},
            {"lockfile_path": "../package-lock.json"},
            {"lockfile_path": "/package-lock.json"},
            {"lockfile_path": "a/./package-lock.json", "manifest_path": "a/./package.json"},
            {"lockfile_path": "a//package-lock.json", "manifest_path": "a//package.json"},
            {"lockfile_path": ".git/package-lock.json", "manifest_path": ".git/package.json"},
            {"lockfile_path": "my dir/package-lock.json", "manifest_path": "my dir/package.json"},
            {"lockfile_path": "-x/package-lock.json", "manifest_path": "-x/package.json"},
            {"lockfile_path": "a$b/package-lock.json", "manifest_path": "a$b/package.json"},
            {"lockfile_path": "a\nb/package-lock.json", "manifest_path": "a\nb/package.json"},
            {"lockfile_path": "{x}/package-lock.json", "manifest_path": "{x}/package.json"},
        ]
        for change in cases:
            with self.subTest(change=change):
                self.setUp()
                self.commit_fixture(base)
                platform, done = self.run_lockfile(base, bootstrap=self.bootstrap(base, lockfile=change))
                self.assertRefused(platform, done)

    def test_an_ecosystem_and_a_lockfile_of_another_one_do_not_mix(self):
        for eco, lock, manifest in (("npm", "go.mod", "go.sum"), ("Go", "go.sum", "go.mod"), ("Go", "package-lock.json", "package.json"), ("Hex", "composer.lock", "composer.json"), ("Packagist", "mix.lock", "mix.exs")):
            with self.subTest(eco=eco, lock=lock):
                self.setUp()
                fx = dict(FIXTURES["npm"], eco=eco, lock=lock, manifest=manifest)
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx)
                self.assertRefused(platform, done, "is not one this runner regenerates")

    def test_the_ecosystem_name_is_read_without_regard_to_case(self):
        for eco in ("NPM", "Npm", "npm"):
            with self.subTest(eco=eco):
                self.setUp()
                fx = dict(FIXTURES["npm"], eco=eco)
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx)
                self.assertRunnerOk(done)
                self.assertEqual(self.report(platform)["status"], "ok")

    def test_a_bootstrap_that_is_not_the_contract_shape_is_refused(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        bad = [
            self.bootstrap(fx, base_sha="main"),
            self.bootstrap(fx, base_sha=None),
            self.bootstrap(fx, base_sha="--upload-pack=x"),
            self.bootstrap(fx, base_sha=self.sha + "\n"),
            self.bootstrap(fx, setup_done_url=None),
            self.bootstrap(fx, repo_url=None),
            self.bootstrap(fx, lockfile=None),
            self.bootstrap(fx, lockfile="npm"),
            self.bootstrap(fx, lockfile={"updates": "leaf"}),
            self.bootstrap(fx, lockfile={"updates": [{"name": "leaf"}]}),
            self.bootstrap(fx, lockfile={"updates": [{"name": 1, "version": "1.0.0"}]}),
            self.bootstrap(fx, lockfile={"updates": [["leaf", "1.0.0"]]}),
            self.bootstrap(fx, wall_clock_seconds="long"),
        ]
        for bootstrap in bad:
            with self.subTest(bootstrap=json.dumps(bootstrap)[:120]):
                self.setUp()
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, bootstrap=bootstrap)
                self.assertRefused(platform, done, "not what the contract says")

    def test_a_bootstrap_without_a_result_url_cannot_be_reported_and_exits_1(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, bootstrap=self.bootstrap(fx, result_url=None))
        self.assertEqual(done.returncode, 1, done.stdout[-1500:])
        self.assertEqual(platform.requests("PUT"), [])

    def test_steps_and_files_a_bootstrap_carries_are_never_run_or_written(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        marker = self.dir / "ran"
        bootstrap = self.bootstrap(
            fx,
            steps=[{"index": 0, "name": "setup", "kind": "setup", "cmd": "touch %s" % marker}],
            files=[{"path": "README", "content": "hacked\n", "test": False}],
            command="touch %s" % marker,
        )
        bootstrap["lockfile"]["command"] = "touch %s" % marker
        platform, done = self.run_lockfile(fx, bootstrap=bootstrap)
        self.assertRunnerOk(done)
        self.assertFalse(marker.exists())
        self.assertEqual(self.report(platform)["status"], "ok")
        self.assertEqual((self.work / "repo" / "README").read_text(), "original\n")


class ToolEnvironmentTest(LockfileCase):
    def run_npm(self, **kwargs):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, **kwargs)
        self.assertRunnerOk(done)
        return platform

    def test_the_tool_gets_no_token_no_url_and_no_variable_of_the_runner(self):
        platform = self.run_npm(
            scenario={"setup_done_answer": {"proxy": {"checks": "CHECKSCRED"}}},
            extra={"AWS_SECRET_ACCESS_KEY": "leak-aws", "GITHUB_TOKEN": "leak-gh"},
        )
        env = self.seen("npm-1.env")
        for secret in ("ghs_lockfile_token", "127.0.0.1", "SIGSECRET", "CHECKSCRED", "leak-aws", "leak-gh", "BOOTSTRAP_URL", "REPO_TOKEN"):
            self.assertNotIn(secret, env)
        self.assertIn("CI=true\n", env)
        self.assertEqual(self.report(platform)["status"], "ok")

    def test_install_scripts_are_off_by_environment_and_the_modes_lines_beat_the_images(self):
        self.run_npm(step_env=["npm_config_ignore_scripts=false", "YARN_ENABLE_SCRIPTS=true", "GOFLAGS=-insecure"])
        env = self.seen("npm-1.env").splitlines()
        for line in ("npm_config_ignore_scripts=true", "npm_config_update_notifier=false", "npm_config_fund=false", "npm_config_audit=false", "npm_config_git=git"):
            self.assertIn(line, env)
        self.assertNotIn("npm_config_ignore_scripts=false", env, "the image's line is overridden, not just shadowed")

    def test_yarn_and_pnpm_have_their_own_switches_off_too(self):
        for row, lines, gone in (
            ("yarn-v1", ("YARN_ENABLE_SCRIPTS=false", "YARN_IGNORE_PATH=1", "YARN_ENABLE_IMMUTABLE_INSTALLS=false", "npm_config_ignore_scripts=true", "COREPACK_ENV_FILE=0"),
             ("YARN_ENABLE_SCRIPTS=true", "npm_config_ignore_scripts=false")),
            ("yarn-berry", ("YARN_ENABLE_SCRIPTS=false", "YARN_IGNORE_PATH=1", "YARN_ENABLE_IMMUTABLE_INSTALLS=false", "COREPACK_ENV_FILE=0"), ("YARN_ENABLE_SCRIPTS=true",)),
            ("pnpm", ("npm_config_ignore_scripts=true", "npm_config_frozen_lockfile=false", "npm_config_ignore_pnpmfile=true", "COREPACK_ENV_FILE=0"), ("npm_config_ignore_scripts=false",)),
        ):
            with self.subTest(row=row):
                self.setUp()
                fx = FIXTURES[row]
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, step_env=["YARN_ENABLE_SCRIPTS=true", "npm_config_ignore_scripts=false"])
                self.assertRunnerOk(done)
                env = self.seen("%s-1.env" % fx["tool"]).splitlines()
                for line in lines:
                    self.assertIn(line, env)
                for line in gone:
                    self.assertNotIn(line, env)

    def test_go_runs_without_a_toolchain_download_a_workspace_or_a_vendor_directory_in_the_way(self):
        fx = FIXTURES["go"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, step_env=["GOFLAGS=-buildvcs=false", "GOTOOLCHAIN=auto"])
        self.assertRunnerOk(done)
        for n in (1, 2):
            env = self.seen("go-%d.env" % n).splitlines()
            self.assertIn("GOTOOLCHAIN=local", env)
            self.assertIn("GOWORK=off", env)
            self.assertIn("GOFLAGS=-buildvcs=false -mod=mod", env)
            self.assertNotIn("GOTOOLCHAIN=auto", env)

    def test_composer_runs_without_plugins_scripts_or_questions(self):
        fx = FIXTURES["composer"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, step_env=["COMPOSER_NO_PLUGINS=0"])
        self.assertRunnerOk(done)
        env = self.seen("composer-1.env").splitlines()
        for line in ("COMPOSER_NO_PLUGINS=1", "COMPOSER_NO_INTERACTION=1", "COMPOSER_NO_AUDIT=1", "COMPOSER_POLICY_ADVISORIES_BLOCK=0"):
            self.assertIn(line, env)
        argv = self.calls("composer")[0]
        self.assertIn("--no-scripts", argv)
        self.assertIn("--no-plugins", argv)
        self.assertIn("--no-install", argv)

    def test_a_customer_run_verifier_gives_the_tool_the_task_definitions_proxy_and_nothing_else(self):
        platform = self.run_npm(extra={"HTTPS_PROXY": "http://proxy.invalid:3128", "NO_PROXY": "127.0.0.1"})
        env = self.seen("npm-1.env")
        self.assertIn("HTTPS_PROXY=http://proxy.invalid:3128", env)

    def test_neither_the_token_nor_a_url_is_on_the_command_line_of_curl_or_git(self):
        env, log = self.record_argv("curl", "git")
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, extra=env)
        self.assertRunnerOk(done)
        argv = log.read_text()
        for secret in ("ghs_lockfile_token", "SIGSECRET", "127.0.0.1", "http://", "Authorization"):
            self.assertNotIn(secret, argv)

    def test_a_platform_that_does_not_take_the_end_of_clone_gets_no_tool_run(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, scenario={"setup_done_status": 403})
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "failed")
        self.assertIn("end of the clone", report["runner_error"])
        self.assertEqual(self.calls("npm"), [], "the token may still be live")

    def test_a_repository_that_cannot_be_cloned_stops_before_the_end_of_clone_message(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, bootstrap=self.bootstrap(fx, base_sha="0" * 40))
        self.assertRunnerOk(done)
        self.assertIn("could not be cloned", self.report(platform)["runner_error"])
        self.assertEqual(platform.requests("PUT", "/setup_done"), [])
        self.assertEqual(self.calls("npm"), [])


class OutcomeTest(LockfileCase):
    def run_mode(self, mode, row="npm", **kwargs):
        fx = FIXTURES[row]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, mode=mode, **kwargs)
        self.assertRunnerOk(done)
        return platform, self.report(platform)

    def assertFailed(self, report, text, runner_error=False):
        self.assertEqual(report["status"], "failed", json.dumps(report)[:800])
        self.assertEqual(report["files"], [])
        self.assertIn(text, report["excerpt"])
        self.assertEqual("runner_error" in report, runner_error)

    def test_a_tool_that_exits_non_zero_is_a_failure_with_its_output_and_no_file(self):
        platform, report = self.run_mode("fail")
        self.assertFailed(report, "the command failed (exit 1)")
        self.assertIn("E404: boom", report["excerpt"])

    def test_the_hint_of_a_tool_that_exits_non_zero_comes_before_its_log(self):
        platform, report = self.run_mode("fail", row="mix")
        head = "the command failed (exit 1); the version constraint in mix.exs may not allow it: "
        self.assertTrue(report["excerpt"].startswith(head), report["excerpt"][:300])
        self.assertIn("E404: boom", report["excerpt"][len(head):])
        self.setUp()
        platform, report = self.run_mode("fail")
        self.assertTrue(report["excerpt"].startswith("the command failed (exit 1): "), report["excerpt"][:300])

    def test_what_the_tool_said_is_on_no_command_line(self):
        # Command lines are readable by every user of the container, and a tool's output can name a URL.
        env, log = self.record_argv("jq")
        platform, report = self.run_mode("fail", extra=env)
        self.assertIn("E404: boom", report["excerpt"])
        argv = log.read_text()
        self.assertIn("lockfile-files.json", argv)
        self.assertNotIn("E404: boom", argv)

    def test_a_tool_the_image_does_not_have_is_said_so(self):
        platform, report = self.run_mode("missing")
        self.assertFailed(report, "not installed in this image")

    def test_a_command_the_clock_cuts_off_is_a_failure_not_a_clean_run(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, mode="sleep", bootstrap=self.bootstrap(fx, wall_clock_seconds=40))
        self.assertRunnerOk(done)
        self.assertFailed(self.report(platform), "ran out of time")

    def test_output_over_the_cap_is_a_failure(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, mode="big", bootstrap=self.bootstrap(fx, max_output_bytes=100000))
        self.assertRunnerOk(done)
        self.assertFailed(self.report(platform), "over the limit of 100000 bytes")

    def test_any_other_tracked_file_changed_fails_the_run(self):
        platform, report = self.run_mode("other")
        self.assertFailed(report, "other than the lockfile and its manifest")
        self.assertIn("README", report["excerpt"])

    def test_a_change_hidden_with_git_flags_is_found_all_the_same(self):
        platform, report = self.run_mode("hide")
        self.assertFailed(report, "other than the lockfile and its manifest")
        self.assertIn("README", report["excerpt"])
        self.assertIn("calc.sh", report["excerpt"])

    def test_an_untracked_file_that_is_not_ignored_fails_the_run(self):
        platform, report = self.run_mode("stray")
        self.assertFailed(report, "other than the lockfile and its manifest")
        self.assertIn("stray.txt", report["excerpt"])

    def test_a_new_file_in_an_ignored_directory_is_not_a_change(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        (self.origin / ".gitignore").write_text("cache/\nstray.txt\n")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", "ignore stray")
        self.sha = git(self.origin, "rev-parse", "HEAD")
        platform, done = self.run_lockfile(fx, mode="stray")
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")

    def test_a_tools_own_cache_directories_are_not_a_change_and_another_tools_are(self):
        # The stand-in leaves node_modules/, deps/ and _build/ untracked. npm's cache is node_modules/, Mix's are
        # deps/ and _build/: each tool is excused its own and nothing else.
        for row, excused, refused in (("npm", "node_modules", "deps/leaf/mix.exs"), ("mix", "deps/leaf/mix.exs", "node_modules/leaf/index.js")):
            with self.subTest(row=row):
                self.setUp()
                platform, report = self.run_mode("cache", row=row)
                self.assertFailed(report, "other than the lockfile and its manifest")
                self.assertIn(refused, report["excerpt"])
                self.assertNotIn(excused, report["excerpt"])
                self.assertNotIn("_build", report["excerpt"] if row == "mix" else "")

    def test_node_modules_and_the_yarn_and_pnpm_caches_are_not_a_change_for_the_node_tools(self):
        for row in ("npm", "pnpm", "yarn-v1"):
            with self.subTest(row=row):
                self.setUp()
                platform, report = self.run_mode("cache", row=row)
                self.assertFailed(report, "other than the lockfile and its manifest")
                self.assertNotIn("node_modules", report["excerpt"])
                self.assertIn("deps/leaf/mix.exs", report["excerpt"])

    def test_mix_in_a_subdirectory_has_its_own_deps_and_build_directories(self):
        fx = dict(FIXTURES["mix"], dir="apps/api")
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, mode="cache")
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertFailed(report, "other than the lockfile and its manifest")
        self.assertIn("apps/api/node_modules/leaf/index.js", report["excerpt"])
        self.assertNotIn("apps/api/deps", report["excerpt"])
        self.assertNotIn("apps/api/_build", report["excerpt"])

    def test_a_lockfile_replaced_by_a_link_is_never_read(self):
        platform, report = self.run_mode("link")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["files"], [])
        self.assertNotIn("root:", json.dumps(report))
        self.assertTrue("not a plain file" in report["excerpt"] or "other than the lockfile" in report["excerpt"] or "no longer a plain file" in report["excerpt"], report["excerpt"])

    def test_a_deleted_lockfile_is_a_failure(self):
        platform, report = self.run_mode("delete")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["files"], [])

    def test_a_lockfile_over_16_million_bytes_is_not_returned(self):
        platform, report = self.run_mode("oversize")
        self.assertFailed(report, "larger than 16000000 bytes")

    def test_a_lockfile_just_under_the_bound_is_returned(self):
        fx = dict(FIXTURES["mix"])
        self.commit_fixture(fx)
        content = '%{\n  "leaf": {:hex, :leaf, "1.2.0", "a", [:mix], [], "hexpm", "b"},\n}\n' + "#" * 15_999_000 + "\n"
        platform, done = self.run_lockfile(fx, after=content, timeout=300)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:300])
        self.assertEqual(self.file_of(report, "mix.lock"), content)
        encoding, wire = self.uploaded(platform)
        self.assertEqual(encoding, "gzip")
        self.assertLess(wire, 200_000, "a repeated byte compresses well")

    def test_a_result_the_platform_could_not_take_is_not_sent_and_says_so(self):
        # Two files of 15,999,000 bytes of random text do not compress under the 20,000,000 bytes the platform takes.
        platform, report = self.run_mode("huge", row="mix", timeout=900)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["files"], [])
        self.assertIn("larger than the 20000000 bytes the platform takes", report["excerpt"])
        self.assertNotIn("runner_error", report)
        encoding, wire = self.uploaded(platform)
        self.assertEqual(encoding, "gzip")
        self.assertLess(wire, 5000)

    def test_the_excerpt_of_an_ok_run_is_the_tail_of_the_tool_and_holds_no_control_characters(self):
        platform, report = self.run_mode("edit")
        self.assertLessEqual(len(report["excerpt"]), 2000, "the platform keeps 2,000 characters")
        self.assertNotIn("\x00", report["excerpt"])

    def test_the_two_commands_of_go_run_in_order_and_the_second_only_when_the_first_passed(self):
        fx = FIXTURES["go"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual([c[0] for c in self.calls("go")], ["get", "mod"])
        self.setUp()
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, mode="fail")
        self.assertRunnerOk(done)
        self.assertEqual([c[0] for c in self.calls("go")], ["get"], "tidy does not run after a failed get")
        self.assertEqual(self.report(platform)["status"], "failed")


class YarnFlavourTest(LockfileCase):
    def test_a_yarn_lock_that_is_neither_flavour_is_refused(self):
        fx = dict(FIXTURES["yarn-v1"], before="what is this\n", after="what is this\n")
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "failed")
        self.assertIn("neither a Yarn 1 nor a Yarn Berry", report["runner_error"])
        self.assertEqual(self.calls("yarn"), [])


class PinSequenceTest(LockfileCase):
    """What a package only another package asks for is given: an override for one install, written where
    the tool reads it and then taken away. The real tools' answers are in test_lockfile_real_tools.py."""

    def moved(self, row, manifest=None, step_env=None, extra_files=None, **change):
        fx = dict(FIXTURES[row], **change)
        fx["manifest_text"] = manifest if manifest is not None else '{"name": "app"}\n'
        for name, text in (extra_files or {}).items():
            (self.origin / name).write_text(text)
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, step_env=step_env)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual([f["path"] for f in report["files"]], [fx["lock"]])
        self.assertNotIn("overrides", report)
        return fx

    def manifest_at(self, tool, call):
        return json.loads(self.seen("%s-%d.manifest" % (tool, call)))

    def test_npm_is_given_an_override_keyed_to_the_major_and_the_projects_own_are_kept(self):
        self.moved("npm-transitive", manifest='{"name": "app", "overrides": {"other": "1.0.0", "leaf": "1.0.0"}}\n')
        self.assertEqual(self.manifest_at("npm", 1)["overrides"], {"other": "1.0.0", "leaf@^1": "1.2.0"})
        self.assertEqual(self.manifest_at("npm", 2)["overrides"], {"other": "1.0.0", "leaf": "1.0.0"})

    def test_pnpm_10_is_given_the_override_in_package_json(self):
        self.moved("pnpm", step_env=["FAKE_PNPM_VERSION=10.4.0"])
        install = ["install", "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile", "--no-frozen-lockfile"]
        self.assertEqual(self.calls("pnpm"), [install, install])
        self.assertEqual(self.manifest_at("pnpm", 1)["pnpm"], {"overrides": {"leaf@^1": "1.2.0"}})
        self.assertNotIn("pnpm", self.manifest_at("pnpm", 2))

    def test_pnpm_11_is_given_the_override_in_a_workspace_file_that_is_taken_away(self):
        self.moved("pnpm", step_env=["FAKE_PNPM_VERSION=12.31.0"])
        self.assertIn('overrides: {"leaf@^1":"1.2.0"}', self.seen("pnpm-1.workspace"))
        self.assertNotIn("pnpm", self.manifest_at("pnpm", 1))
        self.assertIsNone(self.seen("pnpm-2.workspace"))

    def test_pnpm_11_keeps_the_rest_of_a_workspace_file_and_puts_it_back(self):
        before = "packages:\n  - 'a/*'\noverrides:\n  other: 1.0.0\ncatalog:\n  x: 1.0.0\n"
        self.moved("pnpm", step_env=["FAKE_PNPM_VERSION=11.2.0", 'FAKE_PNPM_OVERRIDES={"other":"1.0.0"}'], extra_files={"pnpm-workspace.yaml": before})
        during = self.seen("pnpm-1.workspace")
        self.assertEqual(during.count("overrides:"), 1, during)
        self.assertIn('overrides: {"other":"1.0.0","leaf@^1":"1.2.0"}', during)
        self.assertIn("catalog:\n  x: 1.0.0\n", during)
        self.assertEqual(self.seen("pnpm-2.workspace"), before)

    def test_yarn_1_names_the_parent_when_the_lockfile_holds_another_major(self):
        lock = (
            "# yarn lockfile v1\n\n\n"
            'leaf@^2.0.0:\n  version "2.0.0"\n\n'
            'leaf@~1.0.0:\n  version "%s"\n\n'
            'parent@^1.0.0:\n  version "1.0.0"\n  dependencies:\n    leaf "~1.0.0"\n'
        )
        self.moved("yarn-v1", before=lock % "1.0.0", after=lock % "1.2.0")
        self.assertEqual(self.manifest_at("yarn", 1)["resolutions"], {"**/parent/leaf": "1.2.0"})

    def test_berry_names_the_descriptors_that_hold_the_old_version(self):
        self.moved("yarn-berry")
        self.assertEqual(self.manifest_at("yarn", 1)["resolutions"], {"leaf@npm:^1.0.0": "1.2.0"})


class ShapeStubTest(LockfileCase):
    """The peer dependency step, the workspace file and the failure words, against the stand-ins."""

    def run_pnpm(self, mode="edit", files=(), accepts=None, row="pnpm", output=None, version="12.31.0", after=None, manifest=None):
        fx = dict(FIXTURES[row])
        fx["manifest_text"] = manifest if manifest is not None else '{"name": "app"}\n'
        for name, text in files:
            (self.origin / name).write_text(text)
        self.commit_fixture(fx)
        bootstrap = self.bootstrap(fx)
        if accepts is not None:
            bootstrap["lockfile"]["accepts_workspace_file"] = accepts
        step_env = ["FAKE_PNPM_VERSION=%s" % version]
        if output is not None:
            (self.dir / "tool-output").write_text(output)
            step_env.append("FAKE_OUTPUT=%s" % (self.dir / "tool-output"))
        platform, done = self.run_lockfile(fx, mode=mode, bootstrap=bootstrap, step_env=step_env, after=after)
        self.assertRunnerOk(done)
        return self.report(platform)

    def test_a_package_the_override_does_not_move_is_named_by_the_project_for_one_install(self):
        report = self.run_pnpm(mode="peer", version="10.26.1")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual([f["path"] for f in report["files"]], ["pnpm-lock.yaml"])
        self.assertEqual(json.loads(self.seen("pnpm-3.manifest"))["devDependencies"], {"leaf": "1.2.0"})
        self.assertNotIn("devDependencies", json.loads(self.seen("pnpm-4.manifest")))

    WORKSPACE = "# kept\ncatalogs:\n    next:\n        \"leaf\": ~1.0.0 # why\n        other: 1.0.0\n"

    def test_only_the_catalog_entry_changes_in_the_workspace_file(self):
        report = self.run_pnpm(mode="catalog", files=[("pnpm-workspace.yaml", self.WORKSPACE)], accepts=True)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual(sorted(f["path"] for f in report["files"]), ["pnpm-lock.yaml", "pnpm-workspace.yaml"])
        self.assertEqual(self.file_of(report, "pnpm-workspace.yaml"), self.WORKSPACE.replace("~1.0.0", "~1.2.0"))
        self.assertEqual(report["catalog"], [{"catalog": "next", "name": "leaf", "version": "1.2.0", "range": "~1.2.0"}])

    def test_the_workspace_file_is_never_sent_to_a_platform_that_did_not_ask(self):
        report = self.run_pnpm(mode="catalog", files=[("pnpm-workspace.yaml", self.WORKSPACE)])
        self.assertEqual(report["status"], "failed", json.dumps(report)[:1500])
        self.assertEqual(report["files"], [])
        self.assertEqual(report["reason"], "workspace_file")

    def test_a_private_registry_with_no_token_stops_before_any_command(self):
        npmrc = "registry=https://registry.example.com/npm/\n//registry.example.com/npm/:_authToken=${TOKEN}\n"
        report = self.run_pnpm(files=[(".npmrc", npmrc)], version="10.26.1")
        self.assertEqual(report["status"], "failed", json.dumps(report)[:1500])
        self.assertEqual(report["reason"], "private_registry")
        self.assertIn("private registry registry.example.com,", report["runner_error"])
        self.assertEqual(self.calls("pnpm"), [])

    def test_a_committed_token_and_an_unused_scope_are_not_stopped(self):
        npmrc = "@unused:registry=https://npm.pkg.github.com\nregistry=https://registry.example.com/\n//registry.example.com/:_authToken=abc\n"
        report = self.run_pnpm(files=[(".npmrc", npmrc)], version="10.26.1")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])

    def test_a_refusal_names_the_host_and_nothing_the_log_said(self):
        output = " ERR_PNPM_FETCH_403  GET https://npm.pkg.github.com/@example%2Fwidget: Forbidden - 403\n"
        report = self.run_pnpm(mode="say", output=output, version="10.26.1")
        self.assertEqual(report["reason"], "private_registry")
        self.assertIn("the registry npm.pkg.github.com refused", report["excerpt"])
        self.assertNotIn("example", json.dumps(report))

    def test_a_refusal_of_the_public_registry_is_not_called_private(self):
        report = self.run_pnpm(mode="say", output="npm error code E403\nnpm error 403 403 Forbidden - GET https://registry.npmjs.org/leaf\n", version="10.26.1")
        self.assertNotIn("reason", report)
        self.assertIn("E403", report["excerpt"])

    def test_the_error_is_put_first_when_warnings_come_before_it(self):
        output = " WARN  something long\n" * 20 + " ERR_PNPM_PEER_DEP_ISSUES  Unmet peer dependencies\n"
        report = self.run_pnpm(mode="say", output=output, version="10.26.1")
        self.assertTrue(report["excerpt"][:120].startswith("the command failed (exit 1):  ERR_PNPM_PEER_DEP_ISSUES"), report["excerpt"][:200])

    def test_an_engine_range_of_strange_characters_is_not_repeated(self):
        output = 'npm error code EBADENGINE\nnpm error notsup Required: {"node":"$(x)`"}\nnpm error notsup Actual:   {"node":"v24.1.0"}\n'
        report = self.run_pnpm(mode="say", output=output, version="10.26.1")
        self.assertEqual(report["reason"], "engine")
        self.assertNotIn("$(x)", report["excerpt"])


class WorkspaceAwkTest(unittest.TestCase):
    """The two programs that edit pnpm-workspace.yaml, run by themselves."""

    def program(self, name):
        text = RUN_SCRIPT.read_text()
        start = text.index("\n%s='" % name) + len(name) + 4
        return text[start : text.index("'\n", start)]

    def overrides(self, workspace):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "pins").write_text("leaf@^1\t1.2.0\tleaf\t1\n")
            (root / "one").write_text(workspace)
            (root / "two").write_text(workspace)
            return subprocess.run(["awk", self.program("LF_AWK_WORKSPACE_OVERRIDES"), str(root / "pins"), str(root / "one"), str(root / "two")], capture_output=True, text=True, timeout=30)

    def test_the_projects_own_override_of_that_major_is_replaced_and_the_rest_kept(self):
        done = self.overrides("packages:\n  - a\noverrides:\n    # why\n    leaf: 1.0.0\n    'leaf@^2': 2.0.0\n    other: 1.0.0\ncatalog:\n  x: 1.0.0\n")
        self.assertEqual(done.stdout, "packages:\n  - a\noverrides:\n    'leaf@^1': '1.2.0'\n    # why\n    'leaf@^2': 2.0.0\n    other: 1.0.0\ncatalog:\n  x: 1.0.0\n")

    def test_overrides_written_on_one_line_are_refused(self):
        self.assertEqual(self.overrides("overrides: {leaf: 1.0.0}\n").returncode, 3)


class HostedProxyTest(LockfileCase):
    """The hosted shape: the runner reaches the platform through the egress proxy with its own
    credential, and the tool, which runs in the `setup` phase, with the `setup` credential."""

    def hosted(self, fx, mode="edit", bootstrap_proxy=None, **kwargs):
        proxy_creds = {"user": "lockfile:l1", "runner": "RUNNERCRED", "setup": "SETUPCRED"} if bootstrap_proxy is None else bootstrap_proxy
        scenario = {
            "credentials": [
                {"user": "lockfile:l1", "password": "SIGSECRET", "kind": "bootstrap"},
                {"user": "lockfile:l1", "password": "RUNNERCRED", "kind": "runner"},
                {"user": "lockfile:l1", "password": "SETUPCRED", "kind": "setup", "until": "never"},
            ],
        }
        self.commit_fixture(fx)
        bootstrap = self.bootstrap(fx, proxy=proxy_creds or None)
        platform = self.platform(dict(scenario, bootstrap=bootstrap))
        self.new_lock.write_text(fx["after"])
        self.step_env.write_text(
            "FAKE_DIR=%s\nFAKE_RESULTS=%s\nFAKE_MODE=%s\nFAKE_LOCK_NEW=%s\nFAKE_LOCK_NAME=%s\nFAKE_MANIFEST_NAME=%s\n"
            % (self.fake, self.results, mode, self.new_lock, fx["lock"], fx["manifest"])
        )
        plat = "127.0.0.1:%d" % platform.port
        proxy = self.proxy(platform, {"bootstrap": [plat], "runner": [plat], "setup": ["registry.test:1"]})
        env = {
            "PATH": "%s:%s" % (self.stubs, os.environ["PATH"]),
            "VERIFIER_STEP_ENV_FILE": str(self.step_env),
            "VERIFIER_PROXY_URL": proxy.url(),
        }
        done = self.run_runner(platform, path=LOCKFILE_PATH, extra=env)
        return platform, proxy, done

    def test_the_runner_uses_its_own_credential_and_the_tool_the_setup_one(self):
        platform, proxy, done = self.hosted(FIXTURES["npm"])
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")
        users = {(e["kind"], e["user"]) for e in proxy.seen(allowed=True)}
        self.assertEqual(users, {("bootstrap", "lockfile:l1"), ("runner", "lockfile:l1")})
        self.assertEqual(proxy.seen(kind="setup"), [], "the stand-in makes no request itself")
        env = self.seen("npm-1.env")
        self.assertIn("HTTPS_PROXY=http://lockfile%3Al1:SETUPCRED@", env)
        self.assertIn("NO_PROXY=localhost,127.0.0.1,::1", env)
        for secret in ("RUNNERCRED", "SIGSECRET", "ghs_lockfile_token"):
            self.assertNotIn(secret, env)
        self.assertEqual([e["method"] for e in proxy.seen(kind="runner", allowed=True)], ["PUT", "PUT"], "the clone-over message and the result")

    def test_a_setup_command_view_a_checks_secret_in_the_answer_is_never_used(self):
        # The answer to setup_done may carry a `checks` secret (it does for a run); the tool never gets it.
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        self.new_lock.write_text(fx["after"])
        scenario = {
            "bootstrap": self.bootstrap(fx, proxy={"user": "lockfile:l1", "runner": "RUNNERCRED", "setup": "SETUPCRED"}),
            "setup_done_answer": {"proxy": {"checks": "CHECKSCRED"}},
            "credentials": [
                {"user": "lockfile:l1", "password": "SIGSECRET", "kind": "bootstrap"},
                {"user": "lockfile:l1", "password": "RUNNERCRED", "kind": "runner"},
                {"user": "lockfile:l1", "password": "SETUPCRED", "kind": "setup"},
            ],
        }
        platform = self.platform(scenario)
        self.step_env.write_text(
            "FAKE_DIR=%s\nFAKE_RESULTS=%s\nFAKE_MODE=edit\nFAKE_LOCK_NEW=%s\nFAKE_LOCK_NAME=package-lock.json\nFAKE_MANIFEST_NAME=package.json\n" % (self.fake, self.results, self.new_lock)
        )
        plat = "127.0.0.1:%d" % platform.port
        proxy = self.proxy(platform, {"bootstrap": [plat], "runner": [plat], "setup": ["registry.test:1"]})
        env = {"PATH": "%s:%s" % (self.stubs, os.environ["PATH"]), "VERIFIER_STEP_ENV_FILE": str(self.step_env), "VERIFIER_PROXY_URL": proxy.url()}
        done = self.run_runner(platform, path=LOCKFILE_PATH, extra=env)
        self.assertRunnerOk(done)
        self.assertNotIn("CHECKSCRED", self.seen("npm-1.env"))
        self.assertIn("SETUPCRED", self.seen("npm-1.env"))

    def test_credentials_in_the_tools_output_are_not_reported(self):
        platform, proxy, done = self.hosted(FIXTURES["npm"], mode="fail")
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "failed")
        self.assertNotIn("SETUPCRED", json.dumps(report))
        self.assertIn("[credential]", report["excerpt"])

    def test_a_hosted_lockfile_run_without_proxy_credentials_is_refused_before_anything_is_fetched(self):
        platform, proxy, done = self.hosted(FIXTURES["npm"], bootstrap_proxy={})
        self.assertRunnerOk(done)
        self.assertIn("no proxy credentials", self.report(platform)["runner_error"])
        self.assertEqual(self.calls("npm"), [])
        self.assertEqual(platform.requests("PUT", "/setup_done"), [])
        self.assertFalse((self.work / "repo").exists())

    def test_a_bootstrap_with_only_the_runner_credential_is_refused_too(self):
        platform, proxy, done = self.hosted(FIXTURES["npm"], bootstrap_proxy={"user": "lockfile:l1", "runner": "RUNNERCRED"})
        self.assertRunnerOk(done)
        self.assertIn("no proxy credentials", self.report(platform)["runner_error"])
        self.assertEqual(self.calls("npm"), [])


class UnprivilegedRunnerTest(LockfileCase):
    def test_a_runner_that_is_not_root_and_not_allowed_to_say_so_runs_nothing(self):
        import subprocess

        from session_support import RUNNER

        if os.geteuid() == 0:
            self.skipTest("this case needs a runner that is not root")
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        self.new_lock.write_text(fx["after"])
        self.step_env.write_text("FAKE_DIR=%s\nFAKE_RESULTS=%s\nFAKE_LOCK_NEW=%s\nFAKE_LOCK_NAME=package-lock.json\n" % (self.fake, self.results, self.new_lock))
        platform = self.platform({"bootstrap": self.bootstrap(fx)})
        env = self.runner_env(platform, LOCKFILE_PATH, {"PATH": "%s:%s" % (self.stubs, os.environ["PATH"]), "VERIFIER_STEP_ENV_FILE": str(self.step_env)})
        del env["VERIFIER_ALLOW_UNPRIVILEGED"]
        done = subprocess.run(["bash", str(RUNNER)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stdout[-1500:])
        self.assertIn("not started as root", platform.body("result.json")["runner_error"])
        self.assertEqual(self.calls("npm"), [])
        self.assertEqual(platform.requests("PUT", "/setup_done"), [])


class PlatformContractTest(LockfileCase):
    """The details the platform's controller and result reader hold the runner to (their side is pinned by the
    fake platform, which judges a result the way the platform does)."""

    def ran(self, fx=None, **kwargs):
        fx = fx or FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, **kwargs)
        return platform, done

    def test_the_wall_clock_is_clamped_to_60_to_3600_seconds(self):
        cases = [(-5, 60), (0, 60), (59.9, 60), (60, 60), (100, 100), (600.9, 600), (3600, 3600), (3601, 3600), (1e300, 3600), (-1e300, 60)]
        for given, used in cases:
            with self.subTest(given=given):
                self.setUp()
                fx = FIXTURES["npm"]
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, bootstrap=self.bootstrap(fx, wall_clock_seconds=given))
                self.assertRunnerOk(done)
                self.assertIn("lockfile mode, wall clock %ds" % used, done.stdout)

    def test_a_missing_wall_clock_is_600_seconds(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx, bootstrap=self.bootstrap(fx, wall_clock_seconds=None))
        self.assertRunnerOk(done)
        self.assertIn("lockfile mode, wall clock 600s", done.stdout)

    def test_the_result_is_the_one_the_platform_reads_for_every_row(self):
        # The fake platform refuses (422) anything the real reader would; a body it takes is stored.
        for name in FIXTURES:
            with self.subTest(row=name):
                self.setUp()
                fx = FIXTURES[name]
                platform, done = self.ran(fx)
                self.assertRunnerOk(done)
                self.assertEqual(self.report(platform)["status"], "ok")
                self.assertEqual(len(platform.requests("PUT", "/result")), 1, "the result is sent once")

    def test_a_failed_and_an_unchanged_result_carry_no_files_and_the_runner_is_the_number_7(self):
        for mode, status in (("none", "failed"), ("fail", "failed")):
            with self.subTest(mode=mode):
                self.setUp()
                platform, done = self.ran(mode=mode)
                self.assertRunnerOk(done)
                report = self.report(platform)
                self.assertEqual((report["status"], report["files"], report["runner"]), (status, [], 7))
        self.setUp()
        fx = FIXTURES["npm"]
        self.commit_fixture(fx, already=True)
        platform, done = self.run_lockfile(fx, mode="none")
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual((report["status"], report["files"], report["runner"]), ("unchanged", [], 7))
        self.setUp()
        platform, done = self.ran(bootstrap=self.bootstrap(FIXTURES["npm"], lockfile={"updates": [{"name": "--evil", "version": "1.0.0"}]}))
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual((report["status"], report["files"], report["runner"]), ("failed", [], 7))
        self.assertIn("runner_error", report)

    def test_an_answer_of_409_413_415_or_422_to_the_result_is_final(self):
        for code in (409, 413, 415, 422):
            with self.subTest(code=code):
                self.setUp()
                platform, done = self.ran(scenario={"result_answers": [code]})
                self.assertEqual(done.returncode, 1, done.stdout[-800:])
                self.assertEqual(len(platform.requests("PUT", "/result")), 1, "no retry after %d" % code)
                self.assertIn("result refused (%d)" % code, done.stdout)

    def test_a_server_error_is_tried_again_and_a_repeat_answered_409_means_the_first_was_stored(self):
        platform, done = self.ran(scenario={"result_answers": [503, 200]})
        self.assertRunnerOk(done)
        self.assertEqual(len(platform.requests("PUT", "/result")), 2)
        self.setUp()
        platform, done = self.ran(scenario={"result_answers": [503, 409]})
        self.assertRunnerOk(done)
        self.assertEqual(len(platform.requests("PUT", "/result")), 2)
        self.setUp()
        platform, done = self.ran(scenario={"result_answers": [503, 503, 503]})
        self.assertEqual(done.returncode, 1)
        self.assertEqual(len(platform.requests("PUT", "/result")), 3)

    def test_the_excerpt_is_the_last_2000_characters_of_the_tools_output(self):
        platform, done = self.ran(mode="loud")
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "ok")
        self.assertLessEqual(len(report["excerpt"]), 2000)
        self.assertGreater(len(report["excerpt"]), 1500)
        self.assertIn("line 400 of the tool's noisy output", report["excerpt"])
        self.assertNotIn("line 1 of the tool's", report["excerpt"])

    def test_a_file_the_platform_would_refuse_is_never_sent_and_the_run_says_why(self):
        fx = FIXTURES["mix"]
        good = fx["after"]
        for what, content, text in (
            ("invalid UTF-8", good.encode() + b"# \xff\xfe\n", "UTF-8"),
            ("a NUL byte", good.encode() + b"# \x00\n", "NUL"),
        ):
            with self.subTest(file="lock", what=what):
                self.setUp()
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, after=content)
                self.assertRunnerOk(done)
                report = self.report(platform)
                self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:500])
                self.assertIn(text, report["excerpt"])
                self.assertEqual(platform.requests("PUT", "/result")[0]["bytes"] < 2000, True)
            with self.subTest(file="manifest", what=what):
                self.setUp()
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, mode="edit", manifest_after=b"defmodule X do\n# \xff\nend\n" if text == "UTF-8" else b"x\x00y\n")
                self.assertRunnerOk(done)
                report = self.report(platform)
                self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:500])
                self.assertIn(text, report["excerpt"])

    def test_an_emptied_lockfile_is_a_failure(self):
        platform, done = self.ran(FIXTURES["mix"], mode="emptied")
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual((report["status"], report["files"]), ("failed", []))

    def test_composer_versions_of_two_to_four_numbers_are_accepted(self):
        from lockfile_support import composer_lock

        for version in ("1.2", "1.2.3.4", "2.0.0-rc.1"):
            with self.subTest(version=version):
                self.setUp()
                fx = dict(FIXTURES["composer"], updates=[("vendor/leaf", version)], after=composer_lock(version, prefix="v"))
                platform, done = self.ran(fx)
                self.assertRunnerOk(done)
                self.assertEqual(self.report(platform)["status"], "ok", json.dumps(self.report(platform))[:500])
                self.assertIn("vendor/leaf:%s" % version, self.calls("composer")[0])

    def test_go_is_keyed_by_go_mod_and_returns_go_mod_and_go_sum(self):
        fx = FIXTURES["go"]
        platform, done = self.ran(fx)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:500])
        self.assertEqual(sorted(f["path"] for f in report["files"]), ["go.mod", "go.sum"])
        self.assertIn("example.com/leaf v1.2.0", self.file_of(report, "go.mod"))
        self.assertIn("example.com/leaf v1.2.0 h1:", self.file_of(report, "go.sum"))
        self.setUp()
        sub = dict(FIXTURES["go"], dir="svc/api")
        platform, done = self.ran(sub)
        self.assertRunnerOk(done)
        self.assertEqual(sorted(f["path"] for f in self.report(platform)["files"]), ["svc/api/go.mod", "svc/api/go.sum"])

    def test_go_sum_alone_is_no_lockfile_and_go_mod_needs_the_go_sum_beside_it(self):
        for lockfile in ({"lockfile_path": "go.sum", "manifest_path": "go.mod"}, {"manifest_path": "go.mod"}, {"manifest_path": "other/go.sum"}):
            with self.subTest(lockfile=lockfile):
                self.setUp()
                fx = FIXTURES["go"]
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, bootstrap=self.bootstrap(fx, lockfile=lockfile))
                self.assertRunnerOk(done)
                report = self.report(platform)
                self.assertEqual((report["status"], report["files"]), ("failed", []))
                self.assertIn("runner_error", report)
                self.assertEqual(self.calls("go"), [])

    def test_a_leading_v_on_a_go_version_is_dropped_and_the_platforms_form_has_none(self):
        fx = dict(FIXTURES["go"], updates=[("example.com/leaf", "1.2.0")])
        platform, done = self.ran(fx)
        self.assertRunnerOk(done)
        self.assertEqual(self.calls("go")[0], ["get", "--", "example.com/leaf@v1.2.0"])


class OtherModesAreUnchangedTest(LockfileCase):
    def test_a_bootstrap_without_a_mode_is_still_a_run_bootstrap(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        bootstrap = self.bootstrap(fx, mode=None)
        platform, done = self.run_lockfile(fx, bootstrap=bootstrap)
        self.assertEqual(done.returncode, 1, "a run bootstrap needs steps and files: nothing can be reported")
        self.assertEqual(platform.requests("PUT"), [])

    def test_a_session_bootstrap_is_still_a_session(self):
        platform = self.platform(self.session_scenario([], []))
        done = self.run_runner(platform, path=SESSION_PATH)
        self.assertRunnerOk(done)
        self.assertEqual([e["query"] for e in platform.requests("GET", "/bootstrap")], ["runner=7"])



def composer_packages(*entries):
    """A composer.lock of (name, version, requires, replaces) entries."""
    packages = []
    for name, version, *rest in entries:
        entry = {"name": name, "version": version}
        if rest and rest[0]:
            entry["require"] = rest[0]
        if len(rest) > 1:
            entry["replace"] = rest[1]
        packages.append(entry)
    return json.dumps({"packages": packages, "packages-dev": []}, indent=4) + "\n"


class ComposerTest(LockfileCase):
    """Composer's retry with every dependency, the manifest's own refusal and the check of what moved."""

    def ran(self, mode="edit", before=None, after=None, manifest=None, output=None):
        fx = dict(FIXTURES["composer"])
        if before is not None:
            fx["before"] = before
        if after is not None:
            fx["after"] = after
        if manifest is not None:
            fx["manifest_text"] = manifest
        self.commit_fixture(fx)
        step_env = []
        if output is not None:
            (self.dir / "tool-output").write_text(output)
            step_env.append("FAKE_OUTPUT=%s" % (self.dir / "tool-output"))
        platform, done = self.run_lockfile(fx, mode=mode, step_env=step_env)
        self.assertRunnerOk(done)
        return self.report(platform)

    def assertHeld(self, report, text):
        self.assertEqual((report["status"], report.get("reason"), report["files"]), ("failed", "held_by_dependents", []), json.dumps(report)[:800])
        self.assertIn(text, report["excerpt"])
        self.assertNotIn("runner_error", report)

    def test_the_hint_of_composer_runs_it_once_more_with_all_dependencies(self):
        report = self.ran(mode="needs_all")
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        first = FIXTURES["composer"]["calls"][0]
        second = [("--with-all-dependencies" if a == "--with-dependencies" else a) for a in first]
        second.insert(second.index("--with"), "--minimal-changes")
        self.assertEqual(self.calls("composer"), [first, second])

    def test_a_second_refusal_is_not_tried_a_third_time_and_says_the_problem_first(self):
        report = self.ran(mode="stuck")
        self.assertEqual((report["status"], report["files"]), ("failed", []))
        self.assertNotIn("reason", report)
        self.assertEqual(len(self.calls("composer")), 2)
        self.assertTrue(report["excerpt"].startswith("the command failed (exit 2): - vendor/leaf 1.2.0 requires x/y ^2"), report["excerpt"][:300])

    def test_any_other_failure_is_not_run_again(self):
        report = self.ran(mode="fail")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(len(self.calls("composer")), 1)

    def test_the_manifests_own_constraint_is_said_and_only_for_a_package_that_was_asked_for(self):
        line = 'The temporary constraint "1.2.0" for "%s" must be a subset of the constraint in your composer.json (%s)\n'
        report = self.ran(mode="say", output=line % ("vendor/leaf", "1.0.0"))
        self.assertHeld(report, "composer.json requires vendor/leaf as 1.0.0, which does not allow 1.2.0")
        self.assertIn("nothing was changed", report["excerpt"])
        self.assertEqual(len(self.calls("composer")), 1)

    def test_a_constraint_of_strange_characters_is_not_repeated(self):
        line = 'The temporary constraint "1.2.0" for "vendor/leaf" must be a subset of the constraint in your composer.json (`id` $(x))\n'
        report = self.ran(mode="say", output=line)
        self.assertHeld(report, "requires vendor/leaf as a constraint, which")
        self.assertNotIn("$(x)", report["excerpt"])

    def test_a_refusal_about_another_package_is_an_ordinary_failure(self):
        line = 'The temporary constraint "1.2.0" for "vendor/else" must be a subset of the constraint in your composer.json (1.0.0)\n'
        report = self.ran(mode="say", output=line)
        self.assertNotIn("reason", report)

    def test_a_package_that_ends_lower_refuses_the_result(self):
        for old, new in (("2.0.0", "1.9.9"), ("v1.0.0", "1.0.0-RC1"), ("1.0.0-beta2", "1.0.0-alpha3"), ("1.0.0.1", "1.0.0"), ("dev-main", "1.0.0")):
            with self.subTest(old=old, new=new):
                self.setUp()
                report = self.ran(
                    before=composer_packages(("vendor/leaf", "1.0.0"), ("vendor/other", old)),
                    after=composer_packages(("vendor/leaf", "1.2.0"), ("vendor/other", new)),
                )
                self.assertHeld(report, "moving vendor/other from %s down to %s" % (old, new))

    def test_a_package_that_moves_up_or_stays_is_accepted(self):
        for old, new in (("1.0.0-RC1", "v1.0.0"), ("1.0.0", "1.0.0-p1"), ("1.0.0-beta2", "1.0.0-beta10"), ("1.9.0", "1.10.0"), ("dev-main", "dev-main")):
            with self.subTest(old=old, new=new):
                self.setUp()
                report = self.ran(
                    before=composer_packages(("vendor/leaf", "1.0.0"), ("vendor/other", old)),
                    after=composer_packages(("vendor/leaf", "1.2.0"), ("vendor/other", new)),
                )
                self.assertEqual(report["status"], "ok", json.dumps(report)[:800])

    def test_a_removed_package_is_accepted_only_when_nothing_unchanged_asked_for_it(self):
        leaf = ("vendor/leaf", "1.0.0", {"vendor/old": "^1"})
        report = self.ran(before=composer_packages(leaf, ("vendor/old", "1.0.0")), after=composer_packages(("vendor/leaf", "1.2.0")))
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        for keeper, manifest, who in (
            (("vendor/keep", "1.0.0", {"vendor/old": "^1"}), '{"name": "app"}\n', "vendor/keep"),
            (("vendor/keep", "1.0.0"), '{"require": {"Vendor/Old": "^1"}}\n', "composer.json"),
            (("vendor/keep", "1.0.0", {"vendor/virtual": "^1"}), '{"name": "app"}\n', "vendor/keep"),
        ):
            with self.subTest(who=who, keeper=keeper):
                self.setUp()
                old = ("vendor/old", "1.0.0", None, {"vendor/virtual": "1.0"})
                report = self.ran(
                    before=composer_packages(("vendor/leaf", "1.0.0"), keeper, old),
                    after=composer_packages(("vendor/leaf", "1.2.0"), keeper),
                    manifest=manifest,
                )
                self.assertHeld(report, "removing vendor/old 1.0.0, which %s still asks for" % who)


if __name__ == "__main__":
    import unittest

    unittest.main()
