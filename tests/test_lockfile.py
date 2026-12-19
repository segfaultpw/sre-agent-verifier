"""Lockfile mode (runner version 5), driven through verifier/run.sh against a loopback platform.

The runner is the real one, started as an unprivileged process (VERIFIER_ALLOW_UNPRIVILEGED=1). The
package managers are one stand-in on PATH (tests/lockfile_support.py) that records how it was
started and rewrites the lockfile the way a real tool would, so what is pinned here is everything the
runner decides: what a bootstrap may carry, the pattern every name and version must match before
anything is cloned or run, the exact argument vector of every row of the command table, what the tool
is and is not given, what it may leave in the tree, what is checked afterwards and what is reported
(gzip, the status words, the size bounds). tests/test_lockfile_real_tools.py runs the real npm and Go
against a local registry where the host has them. verifier/test/contract.sh runs the runner inside
every image. Standard library only."""

import base64
import json
import os

from lockfile_support import LOCKFILE_PATH, LockfileCase, fixtures, go_sum, npm_lock
from session_support import SESSION_PATH, git, runner_tools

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
        self.assertEqual(report["runner"], {"runtime": "node", "version": 5})
        self.assertEqual([f["path"] for f in report["files"]], [self.path_of(fx, fx["lock"])], "only what changed, only the lockfile here")
        self.assertEqual(self.file_of(report, self.path_of(fx, fx["lock"])), fx["after"])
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

    def test_the_bootstrap_asks_for_runner_5_and_the_result_goes_gzip_to_the_result_url(self):
        fx = FIXTURES["npm"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual([e["query"] for e in platform.requests("GET", "/bootstrap")], ["runner=5"])
        (put,) = platform.requests("PUT", "/result")
        self.assertEqual(put["encoding"], "gzip")
        self.assertEqual(put["content_type"], "application/json")
        self.assertEqual([e["path"].rsplit("/", 1)[-1] for e in platform.requests("PUT")], ["setup_done", "result"])
        raw = (self.results / "result.json").read_text()
        self.assertEqual(raw.strip().count("\n"), 0, "compact JSON")

    def test_which_packages_are_the_manifests_own_is_read_from_all_three_dependency_tables(self):
        install = ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--", "leaf@1.2.0"]
        uninstall = ["uninstall", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--", "leaf"]
        for text, calls in (
            ('{"dependencies": {"leaf": "^1.0.0"}}\n', [install]),
            ('{"devDependencies": {"leaf": "^1.0.0"}}\n', [install]),
            ('{"optionalDependencies": {"leaf": "^1.0.0"}}\n', [install]),
            ('{"peerDependencies": {"leaf": "^1.0.0"}}\n', [install, uninstall]),
            ('{"dependencies": {"leaf-extra": "^1.0.0"}, "devDependencies": []}\n', [install, uninstall]),
            ('{"dependencies": {"a leaf b": "^1.0.0", "x\\ny leaf": "^1"}}\n', [install, uninstall]),
            ("this is not json\n", [install]),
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
        fx = FIXTURES["npm"]
        self.commit_fixture(fx, before=fx["after"])
        platform, done = self.run_lockfile(fx, mode="manifest_only")
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "ok")
        self.assertEqual([f["path"] for f in report["files"]], ["package.json"])

    def test_a_lockfile_that_already_lists_every_package_is_unchanged_and_sends_no_file(self):
        for name in FIXTURES:
            with self.subTest(row=name):
                self.setUp()
                fx = FIXTURES[name]
                self.commit_fixture(fx, before=fx["after"])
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
                self.assertIn("does not list", report["excerpt"])
                self.assertNotIn("runner_error", report, "the tool ran: this is not a runner problem")

    def test_a_tool_that_writes_another_version_is_a_failure_too(self):
        wrong = {
            "npm": npm_lock("1.1.0"),
            "go": go_sum("1.1.0"),
        }
        for name, content in wrong.items():
            with self.subTest(row=name):
                self.setUp()
                fx = FIXTURES[name]
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx, after=content)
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

    def test_a_go_module_that_go_sum_lists_only_by_its_go_mod_hash_is_named_all_the_same(self):
        fx = dict(FIXTURES["go"], after="example.com/leaf v1.2.0/go.mod h1:bbb=\nexample.com/other v1.0.0 h1:ccc=\n")
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")

    def test_a_go_version_with_a_leading_v_is_accepted_and_a_pseudo_version_is_too(self):
        for version, listed in (("v1.2.0", "1.2.0"), ("0.0.0-20200101000000-abcdefabcdef", "0.0.0-20200101000000-abcdefabcdef"), ("2.0.0+incompatible", "2.0.0+incompatible")):
            with self.subTest(version=version):
                self.setUp()
                fx = dict(FIXTURES["go"], updates=[("example.com/leaf", version)], after=go_sum(listed))
                self.commit_fixture(fx)
                platform, done = self.run_lockfile(fx)
                self.assertRunnerOk(done)
                self.assertEqual(self.report(platform)["status"], "ok", json.dumps(self.report(platform))[:600])
                self.assertEqual(self.calls("go")[0], ["get", "--", "example.com/leaf@v%s" % listed])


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
                with self.subTest(row=row, version=bad[:30]):
                    self.setUp()
                    self.refuse_update(row, version=bad)

    def test_go_modules_and_versions_are_held_to_go_patterns(self):
        names = [
            "leaf", "-example.com/x", "--bad.example/x", "example.com/../x", "example.com//x", "example.com/x/", "example.com/x y",
            "example.com/x@v1.0.0", "https://example.com/x", "example.com/x;id", "$(id).example/x", "example.com/.hidden", "/example.com/x", "x" * 215,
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
        updates = [("p%d" % n, "1.0.0") for n in range(50)]
        fx = dict(FIXTURES["npm"], updates=updates)
        from lockfile_support import npm_lock_multi

        fx["after"] = npm_lock_multi(updates)
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")
        self.assertEqual(len(self.calls("npm")[0]), 7 + 49, "install, four flags, --, fifty packages")
        self.assertEqual(len(self.calls("npm")[1]), 7 + 49, "uninstall, four flags, --, the fifty packages the manifest does not name")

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
        for eco, lock, manifest in (("npm", "go.sum", "go.mod"), ("Go", "package-lock.json", "package.json"), ("Hex", "composer.lock", "composer.json"), ("Packagist", "mix.lock", "mix.exs")):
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
        for line in ("npm_config_ignore_scripts=true", "npm_config_update_notifier=false", "npm_config_fund=false", "npm_config_audit=false"):
            self.assertIn(line, env)
        self.assertNotIn("npm_config_ignore_scripts=false", env, "the image's line is overridden, not just shadowed")

    def test_yarn_and_pnpm_have_their_own_switches_off_too(self):
        for row, lines, gone in (
            ("yarn-v1", ("YARN_ENABLE_SCRIPTS=false", "YARN_IGNORE_PATH=1", "YARN_ENABLE_IMMUTABLE_INSTALLS=false", "npm_config_ignore_scripts=true"),
             ("YARN_ENABLE_SCRIPTS=true", "npm_config_ignore_scripts=false")),
            ("yarn-berry", ("YARN_ENABLE_SCRIPTS=false", "YARN_IGNORE_PATH=1", "YARN_ENABLE_IMMUTABLE_INSTALLS=false"), ("YARN_ENABLE_SCRIPTS=true",)),
            ("pnpm", ("npm_config_ignore_scripts=true", "npm_config_frozen_lockfile=false"), ("npm_config_ignore_scripts=false",)),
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
        for line in ("COMPOSER_NO_PLUGINS=1", "COMPOSER_NO_INTERACTION=1", "COMPOSER_NO_AUDIT=1"):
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
        self.assertLessEqual(len(report["excerpt"]), 3500)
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
        self.assertEqual([e["query"] for e in platform.requests("GET", "/bootstrap")], ["runner=5"])


if __name__ == "__main__":
    import unittest

    unittest.main()
