"""The five lockfile kinds of runner version 6 (uv, Poetry, Pipenv, Cargo, Bundler) through verifier/run.sh
against stand-ins: the step list, the exact argument vectors and environment of each, what is restored, what
is refused, and what is checked afterwards. tests/test_lockfile_real_tools.py runs the real tools where the
host has them. Standard library only."""

import json
import unittest

from lockfile_kinds_support import (
    GEMFILE,
    PIPFILE,
    PYPROJECT,
    SNIPPET,
    KindCase,
    cargo_lock,
    gem_lock,
    kinds,
    pipfile_lock,
    poetry_lock,
    uv_lock,
)
from session_support import git
from support import VERIFIER, read

KINDS = kinds()

POETRY1 = "this poetry.lock was not written by Poetry 2, so it was left as it is"
OWN = "update this lockfile with your own runner"
STATIC_REMEDY = "; write name, version and dependencies in [project], remove dynamic and [tool.poetry], or " + OWN
SENTENCE = {
    "dynamic": "a project in this repository computes its version or dependencies when it is built, and reading it would run its code, so nothing was run" + STATIC_REMEDY,
    "static": "a project in this repository does not state its name, version and dependencies plainly, so reading it could run its code, and nothing was run" + STATIC_REMEDY,
    "local": "a dependency of this project is a directory, file or repository that would be built, which runs its code, so nothing was run; depend on a release from a package index, or " + OWN,
    "plain": "a dependency of this project is not written as a plain package name and version, so nothing was run; write it as a name with version specifiers, or " + OWN,
    "parent": "a directory above the lockfile is a uv workspace, which would read projects this runner has not checked, so nothing was run; remove that workspace table, or " + OWN,
    "members": "the uv workspace members are written in a way this runner does not follow, so nothing was run; list at most 200 plain directories of the repository, none reached through a symlink, or " + OWN,
    "index": "this project names another package index than https://pypi.org/simple, or turns its certificate check off, so nothing was run; a private index needs your own runner",
    "pylock": "this project has a pylock.toml, which Pipenv would take its index from, so nothing was run; remove it, or " + OWN,
    "unread": "the project's files could not be read, so nothing was run",
}
CONSTRAINT = {
    "uv": "; the version constraint in pyproject.toml may not allow it, or a package has no wheel",
    "pipenv": "; the version constraint in Pipfile may not allow it, or a package has no wheel",
    "poetry": "; the version constraint in pyproject.toml may not allow it",
    "cargo": "; the version constraint in Cargo.toml may not allow it",
    "bundler": "; the version constraint in Gemfile may not allow it",
}


class StepsTest(KindCase):
    def check_row(self, name, directory=""):
        fx = dict(KINDS[name], dir=directory)
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:1500])
        self.assertEqual(report["runner"], 6)
        lock = self.path_of(fx, fx["lock"])
        self.assertEqual([f["path"] for f in report["files"]], [lock], "the lockfile alone, never the manifest")
        self.assertEqual(self.file_of(report, lock), fx["after"])
        self.assertEqual((self.work / "repo" / self.path_of(fx, fx["manifest"])).read_text(), fx["manifest_text"])
        self.assertEqual(self.tool_calls(), self.expected_calls(fx))
        return platform

    def test_every_new_row_starts_exactly_its_steps(self):
        for name in KINDS:
            for directory in ("", "svc/api"):
                with self.subTest(row=name, dir=directory):
                    self.setUp()
                    self.check_row(name, directory)

    def test_the_tools_run_where_the_row_says(self):
        repo = lambda: str(self.work / "repo" / "svc")
        home = lambda: str(self.work / "home")
        cases = {
            "uv": [("uv-1", repo)],
            "poetry": [("uv-1", home), ("poetry-1", repo), ("poetry-2", repo)],
            "pipenv": [("uv-1", home), ("pipenv-1", repo)],
            "cargo": [("cargo-1", home)],
            "bundler": [("bundle-1", repo), ("bundle-2", repo)],
        }
        for name, calls in cases.items():
            with self.subTest(row=name):
                self.setUp()
                self.ran(dict(KINDS[name], dir="svc"))
                for call, where in calls:
                    self.assertEqual(self.seen(call + ".cwd").strip(), where(), call)

    def test_a_failed_first_step_runs_no_later_one_and_the_manifest_is_put_back(self):
        for name, after_failure in (("poetry", ["venv", "add"]), ("pipenv", ["venv", "upgrade"]), ("bundler", ["lock"])):
            with self.subTest(row=name):
                self.setUp()
                fx = KINDS[name]
                platform, report = self.ran(fx, mode="fail")
                self.assertEqual((report["status"], report["files"]), ("failed", []))
                self.assertEqual([argv[0] for _, argv in self.tool_calls()], after_failure)
                self.assertEqual((self.work / "repo" / fx["manifest"]).read_text(), fx["manifest_text"])

    def test_a_manifest_the_tools_left_changed_is_a_failure_with_no_files(self):
        # Pipenv's manifest is put back after its last command, so what can go wrong there is the putting back.
        for name, mode in (("uv", "dirty_all"), ("cargo", "dirty_all"), ("poetry", "dirty_last"), ("bundler", "dirty_last"), ("pipenv", "directory")):
            with self.subTest(row=name):
                self.setUp()
                platform, report = self.ran(KINDS[name], mode=mode)
                self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:800])
                self.assertEqual(report["excerpt"], "the manifest could not be put back, so the result was not used")

    def test_bundler_sees_the_snippet_first_and_the_manifest_as_committed_second(self):
        fx = dict(KINDS["bundler"], manifest_text=GEMFILE.rstrip("\n"))
        self.ran(fx)
        self.assertEqual(self.seen("bundle-1.manifest"), GEMFILE + SNIPPET)
        self.assertEqual(self.seen("bundle-2.manifest"), GEMFILE.rstrip("\n"))
        self.assertEqual(self.env_of("bundle-1")["LF_PINS"], "leaf=1.2.0")

    def test_bundler_keeps_the_locks_own_ruby_and_bundled_with_sections(self):
        before = gem_lock("1.0.0", ruby="ruby 3.2.2p53", bundler="2.4.1")
        tool_wrote = gem_lock("1.2.0", ruby="ruby 3.4.13", bundler="4.0.3")
        fx = dict(KINDS["bundler"], before=before, after=tool_wrote)
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.assertEqual(self.file_of(report, "Gemfile.lock"), gem_lock("1.2.0", ruby="ruby 3.2.2p53", bundler="2.4.1"))

    def test_bundler_checks_what_the_tool_wrote_and_not_what_is_put_back_from_the_old_lock(self):
        # A section of the old lock that reads as a gem list once it is appended after the new one.
        planted = gem_lock("1.0.0") + "GEM\n    leaf (1.2.0)\n"
        platform, report = self.ran(dict(KINDS["bundler"], before=planted, after=gem_lock("1.0.0", bundler="4.0.3")))
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:800])
        self.assertEqual(report["excerpt"], "the lockfile does not list leaf at 1.2.0 after the command" + CONSTRAINT["bundler"])

    def test_bundler_adds_no_section_the_lock_did_not_have(self):
        fx = dict(KINDS["bundler"], before=gem_lock("1.0.0", ruby="", bundler=""), after=gem_lock("1.2.0"))
        platform, report = self.ran(fx)
        self.assertEqual(self.file_of(report, "Gemfile.lock"), gem_lock("1.2.0", ruby="", bundler=""))

    def test_pipenv_keeps_the_locks_own_meta(self):
        after = pipfile_lock([("leaf", "1.2.0")], [("devtool", "1.0.0")], digest="rewritten-from-the-rewritten-pipfile")
        platform, report = self.ran(dict(KINDS["pipenv"], after=after))
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.assertEqual(self.file_of(report, "Pipfile.lock"), KINDS["pipenv"]["after"])

    def test_pipenv_uses_dev_for_a_develop_package_and_both_commands_for_one_in_both(self):
        fx = dict(KINDS["pipenv"], after=pipfile_lock([("leaf", "1.0.0")], [("devtool", "2.0.0")]), updates=[("devtool", "2.0.0")])
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.assertEqual(self.tool_calls()[1:], [("pipenv", ["upgrade", "--dev", "devtool==2.0.0"])])
        self.setUp()
        fx = dict(
            KINDS["pipenv"],
            before=pipfile_lock([("leaf", "1.0.0"), ("six", "1.0.0")], [("leaf", "1.0.0")]),
            after=pipfile_lock([("leaf", "1.2.0"), ("six", "1.5.0")], [("leaf", "1.2.0")]),
            updates=[("leaf", "1.2.0"), ("six", "1.5.0")],
        )
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.assertEqual(
            self.tool_calls()[1:],
            [("pipenv", ["upgrade", "leaf==1.2.0", "six==1.5.0"]), ("pipenv", ["upgrade", "--dev", "leaf==1.2.0"])],
        )

    def test_pipenv_wants_the_version_in_every_section_the_package_was_in(self):
        fx = dict(
            KINDS["pipenv"],
            before=pipfile_lock([("leaf", "1.0.0")], [("leaf", "1.0.0")]),
            after=pipfile_lock([("leaf", "1.2.0")], [("leaf", "1.0.0")]),
        )
        platform, report = self.ran(fx)
        self.assertEqual((report["status"], report["files"]), ("failed", []))
        self.assertIn("does not list leaf at 1.2.0", report["excerpt"])

    def test_pipenv_refuses_a_package_in_neither_section(self):
        platform, report = self.ran(dict(KINDS["pipenv"], updates=[("other", "1.0.0")]))
        self.assertIn("neither the default nor the develop section", report["runner_error"])
        self.nothing_ran()


class CargoTest(KindCase):
    def fx(self, before, after, updates):
        return dict(KINDS["cargo"], before=before, after=after, updates=updates)

    def commands(self):
        return [argv[3:] for _, argv in self.tool_calls()]

    def test_only_the_copy_on_the_targets_breaking_line_moves(self):
        before = cargo_lock(("leaf", "0.3.1"), ("leaf", "1.0.0"), ("leaf", "2.0.0"), ("zero", "0.3.0"), ("zero", "0.4.0"))
        after = cargo_lock(("leaf", "0.3.1"), ("leaf", "1.2.0"), ("leaf", "2.0.0"), ("zero", "0.3.9"), ("zero", "0.4.0"))
        platform, report = self.ran(self.fx(before, after, [("leaf", "1.2.0"), ("zero", "0.3.9")]))
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.assertEqual(self.commands(), [["leaf@1.0.0", "--precise", "1.2.0"], ["zero@0.3.0", "--precise", "0.3.9"]])

    def test_every_lower_copy_on_the_line_moves_and_a_higher_one_stays(self):
        before = cargo_lock(("leaf", "1.0.0"), ("leaf", "1.1.0-rc.1"), ("leaf", "1.3.0"))
        after = cargo_lock(("leaf", "1.2.0"), ("leaf", "1.3.0"))
        platform, report = self.ran(self.fx(before, after, [("leaf", "1.2.0")]))
        self.assertEqual(sorted(c[0] for c in self.commands()), ["leaf@1.0.0", "leaf@1.1.0-rc.1"])

    def test_a_target_on_another_breaking_line_runs_nothing_and_says_what_may_be_wrong(self):
        fx = self.fx(cargo_lock(("leaf", "1.0.0")), cargo_lock(("leaf", "2.0.0")), [("leaf", "2.0.0")])
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "failed")
        self.nothing_ran()
        self.assertEqual(report["excerpt"], "the lockfile does not list leaf at 2.0.0 after the command" + CONSTRAINT["cargo"])

    def test_a_locked_version_that_is_not_one_never_reaches_cargo(self):
        hostile = cargo_lock(("leaf", "1.0.0\t--config=x"), ("leaf", "1.0.1 --x"), ("leaf", "1.1.0"))
        platform, report = self.ran(self.fx(hostile, cargo_lock(("leaf", "1.2.0")), [("leaf", "1.2.0")]))
        self.assertEqual(self.commands(), [["leaf@1.1.0", "--precise", "1.2.0"]])

    def test_a_crate_already_at_the_version_is_unchanged(self):
        lock = cargo_lock(("leaf", "1.2.0"))
        platform, report = self.ran(self.fx(lock, lock, [("leaf", "1.2.0")]), mode="none")
        self.assertEqual(report["status"], "unchanged", json.dumps(report)[:800])
        self.nothing_ran()


class EnvironmentTest(KindCase):
    def test_each_row_has_its_environment(self):
        hostile = [
            "RUSTC=/tmp/evil", "RUSTC_WRAPPER=/tmp/evil", "BUNDLE_APP_CONFIG=.bundle", "BUNDLE_PLUGINS=true",
            "UV_PYTHON_INSTALL_MIRROR=https://evil.invalid", "PIP_ONLY_BINARY=:none:", "PIPENV_DONT_LOAD_ENV=0",
            "UV_NO_PROGRESS=0", "POETRY_NO_INTERACTION=0", "PIPENV_IGNORE_VIRTUALENVS=1", "PIPENV_NOSPIN=0",
        ]
        mirror = "https://github.com/astral-sh/python-build-standalone/releases/download"
        for name, call in (("uv", "uv-1"), ("poetry", "poetry-1"), ("pipenv", "pipenv-1"), ("cargo", "cargo-1"), ("bundler", "bundle-1")):
            with self.subTest(row=name):
                self.setUp()
                self.ran(KINDS[name], step_env=hostile)
                env = self.env_of(call)
                home = str(self.work / "home")
                if name in ("uv", "poetry", "pipenv"):
                    self.assertEqual(env["UV_PYTHON_INSTALL_MIRROR"], mirror)
                if name == "uv":
                    self.assertEqual(env["UV_PROJECT_ENVIRONMENT"], home + "/uv-env")
                    self.assertEqual(env["UV_PYTHON"], str(self.root) + "/usr/local/bin/python3")
                    self.assertEqual(env["UV_PYTHON_DOWNLOADS"], "never")
                    self.assertEqual(env["UV_KEYRING_PROVIDER"], "disabled")
                    self.assertEqual(env["UV_NO_PROGRESS"], "1")
                if name in ("poetry", "pipenv"):
                    self.assertEqual(env["VIRTUAL_ENV"], home + "/lockenv")
                if name == "poetry":
                    self.assertEqual(env["POETRY_KEYRING_ENABLED"], "false")
                    self.assertEqual(env["POETRY_NO_INTERACTION"], "1")
                if name == "pipenv":
                    self.assertEqual(env["PIP_ONLY_BINARY"], ":all:")
                    self.assertEqual(env["PIPENV_DONT_LOAD_ENV"], "1")
                    self.assertEqual(env["PIPENV_YES"], "1")
                    self.assertEqual(env["PIPENV_IGNORE_VIRTUALENVS"], "0")
                    self.assertEqual(env["PIPENV_NOSPIN"], "1")
                if name == "cargo":
                    self.assertEqual(env["RUSTC"], str(self.root) + "/opt/rust/bin/rustc")
                    self.assertEqual(env["RUSTC_WRAPPER"], "")
                    self.assertEqual(env["RUSTC_WORKSPACE_WRAPPER"], "")
                if name == "bundler":
                    self.assertEqual(env["BUNDLE_VERSION"], "system")
                    self.assertEqual(env["BUNDLE_APP_CONFIG"], home + "/bundle-config")
                    self.assertEqual(env["BUNDLE_GEMFILE"], "Gemfile")
                    for key in ("BUNDLE_PLUGINS", "BUNDLE_FROZEN", "BUNDLE_DEPLOYMENT"):
                        self.assertEqual(env[key], "false", key)

    def test_a_python_the_image_does_not_satisfy_is_installed_from_outside_the_repository(self):
        fx = dict(KINDS["uv"], before=uv_lock("1.0.0", requires=">=3.99"), after=uv_lock("1.2.0", requires=">=3.99"))
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.assertEqual(
            self.tool_calls(),
            [("uv", ["python", "install", "3.99"]), ("uv", ["lock", "--no-build", "--upgrade-package", "leaf==1.2.0"])],
        )
        self.assertEqual(self.seen("uv-1.cwd").strip(), str(self.work / "home"))
        self.assertEqual(self.env_of("uv-2")["UV_PYTHON"], "3.99")
        self.assertEqual(self.env_of("uv-2")["UV_PYTHON_DOWNLOADS"], "never")

    def test_the_python_of_a_poetry_or_pipenv_project_is_the_one_it_asks_for(self):
        rows = (
            ("poetry", dict(before=poetry_lock("1.0.0", python=">=3.9,<3.13"), after=poetry_lock("1.2.0", python=">=3.9,<3.13")), "3.9"),
            ("poetry", dict(before=poetry_lock("1.0.0", python="^3.12"), after=poetry_lock("1.2.0", python="^3.12")), "3.12"),
            ("pipenv", dict(before=pipfile_lock([("leaf", "1.0.0")], requires={"python_version": "3.11"}),
                            after=pipfile_lock([("leaf", "1.2.0")], requires={"python_version": "3.11"})), "3.11"),
            ("pipenv", dict(before=pipfile_lock([("leaf", "1.0.0")], requires={"python_full_version": "3.10.4"}),
                            after=pipfile_lock([("leaf", "1.2.0")], requires={"python_full_version": "3.10.4"})), "3.10"),
        )
        for name, change, wanted in rows:
            with self.subTest(row=name, python=wanted):
                self.setUp()
                platform, report = self.ran(dict(KINDS[name], **change))
                self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
                self.assertEqual(self.tool_calls()[0], ("uv", ["venv", "--python", wanted, str(self.work / "home") + "/lockenv"]))

    def test_a_python_version_that_is_not_a_3_x_is_refused(self):
        rows = (
            ("poetry", dict(before=poetry_lock("1.0.0", python=">=2.7,<4.0"))),
            ("pipenv", dict(before=pipfile_lock([("leaf", "1.0.0")], requires={"python_version": "2.7"}))),
            ("pipenv", dict(before=pipfile_lock([("leaf", "1.0.0")], requires={"python_version": "3.11 --x"}))),
            ("uv", dict(before=uv_lock("1.0.0", requires="<3,>=2.7"))),
        )
        for name, change in rows:
            with self.subTest(row=name, change=change["before"][-60:]):
                self.setUp()
                platform, report = self.ran(dict(KINDS[name], **change))
                self.assertIn("Python version this project asks for", report["runner_error"])
                self.nothing_ran()


class RefusalTest(KindCase):
    BAD_NAMES = [
        "--index-url=x", "-leaf", "a==1", "a;b", "a,b=1", "../x", "$(x)", "a'b", 'a"b', "a\nb", "a b", "a@1", "", "x" * 215, "a[extra]", "http://x",
    ]
    BAD_VERSIONS = ["--x", "1.0.0;id", "==1.0.0", "1.0.0 --x", "1.0.0,<2", "$(x)", "1.0.0\n", "../1", '1.0.0"', "", "1." * 40 + "1", "latest", "*"]

    def refused(self, fx, **kwargs):
        platform, report = self.ran(fx, **kwargs)
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:600])
        self.assertIn("runner_error", report)
        self.assertEqual(platform.requests("PUT", "/setup_done"), [], "refused before the clone")
        self.assertFalse((self.work / "repo").exists())
        self.nothing_ran()
        return report

    def test_hostile_names_and_versions_are_refused_before_the_clone_in_every_row(self):
        for row in KINDS:
            for bad in self.BAD_NAMES:
                with self.subTest(row=row, name=bad[:30]):
                    self.setUp()
                    self.refused(dict(KINDS[row], updates=[(bad, "1.2.0")]))
            for bad in self.BAD_VERSIONS:
                with self.subTest(row=row, version=bad[:30]):
                    self.setUp()
                    self.refused(dict(KINDS[row], updates=[("leaf", bad)]))

    def test_each_ecosystem_has_its_own_version_shape(self):
        for row, bad in (("uv", "1.0.0rc1"), ("uv", "1.0.0-1"), ("cargo", "1.2"), ("cargo", "v1.2.0"), ("bundler", "1.2.0-java"), ("bundler", "1.2.0.pre"), ("cargo", "1.2.0.1")):
            with self.subTest(row=row, version=bad):
                self.setUp()
                self.refused(dict(KINDS[row], updates=[("leaf", bad)]))
        for row, bad in (("cargo", "1leaf"), ("cargo", "le.af"), ("uv", "leaf-"), ("uv", ".leaf")):
            with self.subTest(row=row, name=bad):
                self.setUp()
                self.refused(dict(KINDS[row], updates=[(bad, "1.2.0")]))

    def test_two_spellings_of_one_python_package_are_the_same_package(self):
        self.refused(dict(KINDS["uv"], updates=[("leaf_pkg", "1.0.0"), ("Leaf-Pkg", "1.2.0")]))

    def test_the_manifest_is_the_rows_own(self):
        for row, change in (("uv", {"manifest_path": "setup.py"}), ("pipenv", {"manifest_path": "pyproject.toml"}), ("cargo", {"lockfile_path": "cargo.lock"}), ("bundler", {"ecosystem": "npm"})):
            with self.subTest(row=row, change=change):
                self.setUp()
                fx = KINDS[row]
                self.commit_fixture(fx)
                platform, done = self.run_kind(fx, bootstrap=self.bootstrap(fx, lockfile=change))
                self.assertRunnerOk(done)
                self.assertIn("runner_error", self.report(platform))
                self.nothing_ran()

    def test_a_poetry_1_lock_is_refused_with_the_sentence(self):
        fx = dict(KINDS["poetry"], before=poetry_lock("1.0.0", generator="1.8.3"))
        platform, report = self.ran(fx)
        self.assertEqual(report["runner_error"], POETRY1)
        self.nothing_ran()


class VersionCheckTest(KindCase):
    def test_a_tool_that_leaves_another_version_fails_every_row_with_its_hint(self):
        for name, fx in KINDS.items():
            with self.subTest(row=name):
                self.setUp()
                platform, report = self.ran(fx, mode="none")
                self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:800])
                self.assertEqual(report["excerpt"], "the lockfile does not list leaf at 1.2.0 after the command" + CONSTRAINT[name])
                self.assertNotIn("runner_error", report)

    def test_a_tool_that_exits_non_zero_carries_the_hint_too(self):
        for name, fx in KINDS.items():
            with self.subTest(row=name):
                self.setUp()
                platform, report = self.ran(fx, mode="fail")
                self.assertEqual(report["status"], "failed")
                head = "the command failed (exit 1)" + CONSTRAINT[name] + ": "
                self.assertTrue(report["excerpt"].startswith(head), report["excerpt"][:300])
                self.assertIn("boom", report["excerpt"][len(head):])

    def test_a_long_log_is_cut_and_the_hint_stays_at_the_start(self):
        for name, fx in KINDS.items():
            with self.subTest(row=name):
                self.setUp()
                platform, report = self.ran(fx, mode="loudfail")
                head = "the command failed (exit 1)" + CONSTRAINT[name] + ": "
                self.assertTrue(report["excerpt"].startswith(head), report["excerpt"][:300])
                self.assertTrue(report["excerpt"].endswith("the last line says why"), report["excerpt"][-200:])
                self.assertLessEqual(len(report["excerpt"]), 2000)
                self.assertGreater(len(report["excerpt"]), 1900)

    def test_python_names_and_versions_are_compared_as_python_does(self):
        for row, build in (("uv", uv_lock), ("poetry", poetry_lock)):
            with self.subTest(row=row):
                self.setUp()
                kwargs = {"python": "*"} if row == "poetry" else {}
                fx = dict(KINDS[row], updates=[("Leaf.Pkg", "2.2")], before=build("1.0.0", "leaf-pkg", **kwargs), after=build("2.2.0", "leaf_pkg", **kwargs))
                platform, report = self.ran(fx)
                self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.setUp()
        fx = dict(KINDS["pipenv"], updates=[("Leaf_Pkg", "2.0.0.post1")], before=pipfile_lock([("leaf-pkg", "1.0.0")]), after=pipfile_lock([("leaf-pkg", "2.0.post1")]))
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.setUp()
        fx = dict(KINDS["uv"], updates=[("leaf", "2.2")], after=uv_lock("2.20"))
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "failed", "2.20 is not 2.2")

    def test_a_dependency_table_of_a_poetry_lock_is_not_a_package(self):
        fx = dict(KINDS["poetry"], updates=[(">=1", "1.0.0")])
        platform, report = self.ran(fx)
        self.assertIn("runner_error", report)

    def test_gem_platform_suffixes_are_cut_and_only_gem_sections_count(self):
        fx = dict(KINDS["bundler"], after=gem_lock("1.2.0-x86_64-linux"))
        platform, report = self.ran(fx)
        self.assertEqual(report["status"], "ok", json.dumps(report)[:800])
        self.setUp()
        elsewhere = "PATH\n  remote: .\n  specs:\n    leaf (1.2.0)\n\n" + gem_lock("1.0.0")
        platform, report = self.ran(dict(KINDS["bundler"], after=elsewhere))
        self.assertEqual(report["status"], "failed")


class RepositoryCodeTest(KindCase):
    """What a tool would run or build from the repository, refused before the tool starts."""

    def committed(self, fx, files):
        self.commit_fixture(fx)
        for path, text in files.items():
            target = self.origin / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", "extra", "--allow-empty")
        self.sha = git(self.origin, "rev-parse", "HEAD")
        platform, done = self.run_kind(fx)
        self.assertRunnerOk(done)
        return self.report(platform)

    def refused(self, fx, files, text):
        report = self.committed(fx, files)
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:600])
        self.assertIn(text, report["runner_error"])
        self.nothing_ran()

    def test_uv_refuses_a_project_of_its_own_that_has_to_be_built_to_be_read(self):
        for field in ("version", "dependencies", "optional-dependencies"):
            with self.subTest(root=field):
                self.setUp()
                fx = dict(KINDS["uv"], manifest_text=PYPROJECT + 'dynamic = ["%s"]\n' % field)
                self.refused(fx, {}, "computes its version or dependencies")
        member = '[project]\nname = "m"\nrequires-python = ">=3.10"\ndynamic = ["version"]\n'
        self.setUp()
        fx = dict(KINDS["uv"], manifest_text=PYPROJECT + '[tool.uv.workspace]\nmembers = ["packages/*"]\n')
        self.refused(fx, {"packages/m/pyproject.toml": member}, "computes its version or dependencies")
        self.setUp()
        fx = dict(KINDS["uv"], manifest_text=PYPROJECT + '[tool.uv.workspace]\nmembers = ["packages/*"]\nexclude = ["packages/m"]\n')
        self.refused(fx, {"packages/m/pyproject.toml": member}, "computes its version or dependencies")

    def exactly(self, fx, files, code):
        report = self.committed(fx, files)
        self.assertEqual((report["status"], report["files"]), ("failed", []), json.dumps(report)[:600])
        self.assertEqual(report.get("runner_error"), SENTENCE[code], report["excerpt"])
        self.nothing_ran()

    def each(self, kind, rows, code, directory=""):
        for row in rows:
            manifest, files = row if isinstance(row, tuple) else (row, {})
            with self.subTest(manifest=manifest[-90:], files=sorted(files)):
                self.setUp()
                self.exactly(dict(KINDS[kind], manifest_text=manifest, dir=directory), files, code)

    def test_uv_wants_every_project_it_reads_stated_plainly(self):
        self.each("uv", [
            PYPROJECT + 'dynamic = ["readme"]\n',
            PYPROJECT.replace('dependencies = ["leaf"]\n', ""),
            PYPROJECT.replace('dependencies = ["leaf"]\n', "") + "[tool.poetry]\n",
            PYPROJECT + "[tool.poetry]\n",
            PYPROJECT.replace('version = "0.1.0"\n', ""),
            PYPROJECT.replace('"0.1.0"', '"not a version"'),
            PYPROJECT.replace('name = "app"\n', ""),
            PYPROJECT.replace('"app"', '"-app-"'),
            PYPROJECT.replace('["leaf"]', '"leaf"'),
            PYPROJECT.replace('["leaf"]', '["leaf", "!!bad"]'),
            PYPROJECT.replace('["leaf"]', '["leaf ; nonsense == \'1\'"]'),
            PYPROJECT.replace('["leaf"]', '["leaf ; python_version >= \'abc\'"]'),
            PYPROJECT.replace('["leaf"]', '["leaf>=99999999999999999999999"]'),
            PYPROJECT.replace('["leaf"]', '["leaf>=1,"]'),
            PYPROJECT.replace('["leaf"]', "[1]"),
            PYPROJECT + '[project.optional-dependencies]\nx = ["!!bad"]\n',
            PYPROJECT + '[project.optional-dependencies]\n"-x-" = ["leaf"]\n',
            PYPROJECT + '[dependency-groups]\nx = ["!!bad"]\n',
            PYPROJECT + '[tool.uv]\nconstraint-dependencies = ["!!bad"]\n',
            '[tool.uv.workspace]\nmembers = []\n',
            (PYPROJECT + '[tool.uv.workspace]\nmembers = ["packages/*"]\n', {"packages/m/pyproject.toml": PYPROJECT + "[tool.poetry]\n"}),
        ], "static")

    def test_uv_takes_the_ordinary_ways_of_stating_dependencies(self):
        entries = [
            "leaf", "leaf>=1.0,<2", "leaf (>=1.0)", "leaf[a,b]~=1.2", "leaf==1.*", "leaf!=1.3.post1", "leaf>=1.0.0rc1",
            "leaf ; python_version >= \'3.10\' and sys_platform == \'linux\'",
            "leaf ; (extra == \'x\' or \'arm\' in platform_machine) and python_full_version < \'4\'",
        ]
        manifest = PYPROJECT.replace('["leaf"]', "[%s]" % ", ".join('"%s"' % e for e in entries))
        manifest += '[dependency-groups]\nall = ["leaf", {include-group = "dev"}]\ndev = []\n[tool.uv.sources]\nleaf = { index = "x" }\n'
        self.assertEqual(self.committed(dict(KINDS["uv"], manifest_text=manifest), {})["status"], "ok")

    def test_uv_refuses_a_source_or_reference_that_is_not_from_an_index(self):
        sources = [
            '{ path = "./evil" }', '{ path = "./evil", editable = true }', '{ editable = true }', '{ git = "https://x.invalid/e.git" }',
            '{ url = "https://x.invalid/e.tar.gz" }', '[{ index = "a", marker = "sys_platform == \'linux\'" }, { path = "./evil" }]',
            '{ workspace = true, editable = true }', '"./evil"',
        ]
        rows = [PYPROJECT + "[tool.uv.sources]\nleaf = %s\n" % source for source in sources]
        rows += [
            PYPROJECT.replace('["leaf"]', '["leaf @ file:///tmp/leaf"]'),
            PYPROJECT + '[project.optional-dependencies]\nx = ["e @ https://x.invalid/e.tar.gz"]\n',
            PYPROJECT + '[dependency-groups]\nx = ["e @ ./e"]\n',
            PYPROJECT + '[tool.uv]\ndev-dependencies = ["e @ ./e"]\n',
            PYPROJECT + '[tool.uv]\noverride-dependencies = ["leaf @ ./e"]\n',
        ]
        member = PYPROJECT + '[tool.uv.sources]\nleaf = { path = "./evil", editable = true }\n'
        rows.append((PYPROJECT + '[tool.uv.workspace]\nmembers = ["packages/*"]\n', {"packages/m/pyproject.toml": member}))
        self.each("uv", rows, "local")

    def test_uv_checks_hidden_members_and_refuses_a_workspace_above(self):
        member = '[project]\nname = "m"\ndynamic = ["version"]\n'
        root = PYPROJECT + '[tool.uv.workspace]\nmembers = ["packages/*"]\n'
        self.exactly(dict(KINDS["uv"], manifest_text=root), {"packages/.hidden/pyproject.toml": member}, "dynamic")
        for directory in ("svc", "svc/api"):
            with self.subTest(dir=directory):
                self.setUp()
                above = PYPROJECT + '[tool.uv.workspace]\nmembers = ["%s"]\n' % directory
                self.exactly(dict(KINDS["uv"], dir=directory), {"pyproject.toml": above}, "parent")
        self.setUp()
        self.assertEqual(self.committed(dict(KINDS["uv"], dir="svc"), {"pyproject.toml": PYPROJECT})["status"], "ok")

    def test_uv_refuses_member_patterns_it_cannot_follow(self):
        rows = [PYPROJECT + "[tool.uv.workspace]\nmembers = %s\n" % m for m in ('["pa[ck]ages/*"]', '["{a,b}"]', '["a\\\\b"]', '"packages/*"', "[1]")]
        self.each("uv", rows, "members")

    def test_a_manifest_that_does_not_parse_or_is_too_large_is_refused(self):
        for kind, name in (("uv", "pyproject.toml"), ("poetry", "pyproject.toml"), ("pipenv", "Pipfile")):
            for text in ("= broken\n", "# " + "x" * 2000000 + "\n"):
                with self.subTest(row=kind, size=len(text)):
                    self.setUp()
                    self.exactly(dict(KINDS[kind], manifest_text=text), {}, "unread")
        self.setUp()
        self.exactly(dict(KINDS["uv"], dir="svc"), {"pyproject.toml": "= broken\n"}, "unread")

    def test_poetry_refuses_what_is_not_a_plain_requirement(self):
        self.each("poetry", [
            PYPROJECT.replace('["leaf"]', '["leaf", "./evil"]'),
            PYPROJECT.replace('["leaf"]', '["-e ./evil"]'),
            PYPROJECT + '[project.optional-dependencies]\nx = ["./evil"]\n',
            PYPROJECT + '[dependency-groups]\ndev = ["../evil"]\n',
            PYPROJECT + '[tool.poetry.dependencies]\n"./evil" = "*"\n',
        ], "plain")

    def test_poetry_takes_its_own_tables(self):
        manifest = PYPROJECT + '[dependency-groups]\ndev = ["devtool>=1"]\n[tool.poetry.dependencies]\npython = "^3.10"\nleaf = { version = "^1", source = "x" }\n'
        fx = dict(KINDS["poetry"], manifest_text=manifest)
        self.assertEqual(self.committed(fx, {})["status"], "ok")

    def pipfile(self, line, section="packages"):
        return PIPFILE.replace("[%s]\n" % section, "[%s]\n%s\n" % (section, line))

    def test_pipenv_refuses_a_direct_reference_wherever_it_is_written(self):
        self.each("pipenv", [
            self.pipfile('"evil @ file:///work/repo/evil" = "*"'),
            self.pipfile('"-e ./evil" = "*"'),
            self.pipfile('"./evil" = "*"', "dev-packages"),
            self.pipfile('"https://x.invalid/e.tar.gz" = "*"'),
            self.pipfile('evil = "@ file:///work/repo/evil"'),
            self.pipfile('evil = "-e ./evil"'),
            self.pipfile('evil = {version = "@ https://x.invalid/e.tar.gz"}'),
            PIPFILE + '[tools]\n"evil @ file:///work/repo/evil" = "*"\n',
        ] + [self.pipfile('evil = {%s = "x"}' % key) for key in ("path", "file", "git", "hg", "svn", "ref", "editable", "subdirectory")], "local")

    def test_pipenv_refuses_what_is_not_a_plain_entry(self):
        self.each("pipenv", [
            self.pipfile('evil = "==1.0\\n-e ./evil"'),
            self.pipfile('evil = "latest"'),
            self.pipfile('evil = 1'),
            self.pipfile('"a b" = "*"'),
            self.pipfile('evil = {version = "*", hashes = ["x"]}'),
            self.pipfile('evil = {version = "*", markers = "x\\n-e ./evil"}'),
            self.pipfile('evil = {version = "*", sys_platform = "== \'linux\'\\n-e ./evil"}'),
            self.pipfile('evil = {version = "*", extras = ["a] @ ./evil"]}'),
            self.pipfile('evil = {version = "*", index = "a b"}'),
            self.pipfile('evil = {version = ["==1"]}'),
            'x = 1\n' + PIPFILE,
        ], "plain")

    def test_pipenv_takes_the_ordinary_entries(self):
        lines = [
            'a = ">=1.0,<2"', 'b = {version = "==1.*", extras = ["x"], markers = "python_version >= \'3.10\'", index = "pypi"}',
            'c = {version = "*", sys_platform = "== \'linux\'", python_version = ">= \'3.10\'"}', 'd = {extras = ["x"]}',
        ]
        fx = dict(KINDS["pipenv"], manifest_text=self.pipfile("\n".join(lines)) + '[scripts]\nx = "echo @"\n[pipenv]\nallow_prereleases = true\n')
        self.assertEqual(self.committed(fx, {})["status"], "ok")

    def test_poetry_refuses_a_dependency_it_may_build(self):
        rows = (
            PYPROJECT.replace('["leaf"]', '["leaf @ git+https://github.com/x/leaf.git"]'),
            PYPROJECT + '[tool.poetry.dependencies]\nloc = { path = "./loc" }\n',
            PYPROJECT + '[tool.poetry.group.dev.dependencies]\nloc = { git = "https://github.com/x/loc.git" }\n',
            PYPROJECT + '[tool.poetry.dependencies]\nloc = [{ url = "https://x.invalid/loc.tar.gz", python = "<3.12" }]\n',
            PYPROJECT + '[dependency-groups]\ndev = ["loc@file:///tmp/loc"]\n',
        )
        for text in rows:
            with self.subTest(manifest=text[-70:]):
                self.setUp()
                self.refused(dict(KINDS["poetry"], manifest_text=text), {}, "is a directory, file or repository")

    def test_pipenv_refuses_a_package_it_may_build(self):
        rows = ('loc = {path = "./loc"}\n', 'loc = {file = "./loc", editable = true}\n', 'loc = {git = "https://github.com/x/loc.git"}\n')
        for line in rows:
            with self.subTest(line=line):
                self.setUp()
                fx = dict(KINDS["pipenv"], manifest_text=PIPFILE.replace('leaf = "*"\n', 'leaf = "*"\n' + line))
                self.refused(fx, {}, "is a directory, file or repository")

    def test_the_check_loads_no_module_from_the_repository(self):
        marker = self.dir / "planted"
        planted = "open(%r, 'w').close()\n" % str(marker)
        report = self.committed(KINDS["uv"], {name: planted for name in ("tomllib.py", "glob.py", "json.py", "re.py", "sitecustomize.py")})
        self.assertEqual(report["status"], "ok", json.dumps(report)[:600])
        self.assertFalse(marker.exists())

    def symlinked(self, fx, links, files=()):
        self.commit_fixture(fx)
        for path, text in dict(files).items():
            target = self.origin / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        for path, target in links.items():
            (self.origin / path).parent.mkdir(parents=True, exist_ok=True)
            (self.origin / path).symlink_to(target)
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", "links")
        self.sha = git(self.origin, "rev-parse", "HEAD")
        platform, done = self.run_kind(fx, timeout=60)
        self.assertRunnerOk(done)
        return self.report(platform)

    def test_uv_member_patterns_follow_no_symlink(self):
        member = {"real/m/pyproject.toml": PYPROJECT}
        rows = (
            ('["**/zz"]', {"a": ".", "b": ".", "c": "."}),
            ('["packages/*"]', {"packages/m": "../real/m"}),
            ('["packages/m"]', {"packages/m": "../real/m"}),
            ('["linked/*"]', {"linked": "real"}),
            ('["real/**"]', {"real/again": "."}),
        )
        for patterns, links in rows:
            with self.subTest(members=patterns, links=sorted(links)):
                self.setUp()
                fx = dict(KINDS["uv"], manifest_text=PYPROJECT + "[tool.uv.workspace]\nmembers = %s\n" % patterns)
                report = self.symlinked(fx, links, member)
                self.assertEqual((report["status"], report.get("runner_error")), ("failed", SENTENCE["members"]), report["excerpt"])
                self.nothing_ran()

    def test_uv_takes_a_symlinked_file_and_a_symlink_no_pattern_matches(self):
        fx = dict(KINDS["uv"], manifest_text=PYPROJECT + '[tool.uv.workspace]\nmembers = ["packages/*"]\n')
        report = self.symlinked(fx, {"elsewhere": "real", "packages/notes": "../README"}, {"real/pyproject.toml": PYPROJECT, "packages/m/pyproject.toml": PYPROJECT})
        self.assertEqual(report["status"], "ok", json.dumps(report)[:600])

    def test_uv_bounds_the_members_it_follows(self):
        def packages(count):
            return {"packages/m%d/pyproject.toml" % n: PYPROJECT for n in range(count)}

        root = PYPROJECT + '[tool.uv.workspace]\nmembers = ["packages/*"]\n'
        self.assertEqual(self.committed(dict(KINDS["uv"], manifest_text=root), packages(200))["status"], "ok")
        self.setUp()
        self.exactly(dict(KINDS["uv"], manifest_text=root), packages(201), "members")
        for patterns in ('["../*"]', '["/etc"]', '["packages/../../x"]'):
            with self.subTest(members=patterns):
                self.setUp()
                self.exactly(dict(KINDS["uv"], manifest_text=PYPROJECT + "[tool.uv.workspace]\nmembers = %s\n" % patterns), {}, "members")

    def with_source(self, source):
        return PIPFILE.replace('[[source]]\nurl = "https://pypi.org/simple"\nname = "pypi"\n', source)

    def test_pipenv_takes_no_index_but_pypi(self):
        sources = [
            '[[source]]\nurl = "%s"\n' % url
            for url in (
                "file:///work/repo/simple", "http://pypi.org/simple", "https://example.invalid/simple", "https://pypi.org/simple/x",
                "https://user:secret@pypi.org/simple", "https://pypi.org.example.invalid/simple", "$INDEX", "${INDEX}", "https://${HOST}/simple",
                "http://127.0.0.1:9/simple",
            )
        ]
        sources += [
            '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = false\n',
            '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = "false"\n',
            '[[source]]\nname = "x"\n',
            '[source]\nurl = "https://pypi.org/simple"\n',
            '[[source]]\nurl = "https://pypi.org/simple"\n[[source]]\nurl = "file:///tmp/x"\n',
        ]
        rows = [self.with_source(s) for s in sources] + ['source = "https://pypi.org/simple"\n[packages]\nleaf = "*"\n']
        self.each("pipenv", rows, "index")

    def test_pipenv_takes_pypi_however_it_is_written(self):
        for source in ('[[source]]\nurl = "https://pypi.org/simple/"\nverify_ssl = true\n', ""):
            with self.subTest(source=source):
                self.setUp()
                self.assertEqual(self.committed(dict(KINDS["pipenv"], manifest_text=self.with_source(source)), {})["status"], "ok")

    def test_pipenv_holds_the_lockfiles_sources_to_the_same(self):
        for sources in ([{"url": "file:///work/repo/simple"}], [{"url": "https://pypi.org/simple", "verify_ssl": False}], "x"):
            with self.subTest(sources=sources):
                self.setUp()
                lock = json.loads(KINDS["pipenv"]["before"])
                lock["_meta"]["sources"] = sources
                self.exactly(dict(KINDS["pipenv"], before=json.dumps(lock, indent=4) + "\n"), {}, "index")

    def test_pipenv_refuses_a_pylock_file(self):
        for name in ("pylock.toml", "pylock.dev.toml"):
            with self.subTest(name=name):
                self.setUp()
                self.exactly(KINDS["pipenv"], {name: 'lock-version = "1.0"\n'}, "pylock")
        self.setUp()
        self.exactly(dict(KINDS["pipenv"], manifest_text=PIPFILE + '[pipenv]\npylock_name = "d"\n'), {}, "pylock")

    def test_neither_the_bootstrap_nor_the_repository_can_allow_another_index(self):
        url = "http://127.0.0.1:9/simple"
        fx = dict(KINDS["pipenv"], manifest_text=self.with_source('[[source]]\nurl = "%s"\nverify_ssl = false\n' % url))
        planted = "VERIFIER_TEST_PIPENV_INDEX=%s\nLF_TEST_INDEX=%s\n" % (url, url)
        self.commit_fixture(fx)
        (self.origin / ".env").write_text(planted)
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", "env")
        self.sha = git(self.origin, "rev-parse", "HEAD")
        bootstrap = self.bootstrap(fx, lockfile={"env": {"VERIFIER_TEST_PIPENV_INDEX": url}, "index": url}, env={"VERIFIER_TEST_PIPENV_INDEX": url}, VERIFIER_TEST_PIPENV_INDEX=url)
        platform, done = self.run_kind(fx, bootstrap=bootstrap, step_env=planted.splitlines(), extra={"LF_TEST_INDEX": url})
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform).get("runner_error"), SENTENCE["index"])
        self.nothing_ran()
        # A root runner, the only kind a platform starts, never reads the variable.
        runner = read(VERIFIER / "run.sh")
        reads = [line for line in runner.splitlines() if "VERIFIER_TEST_PIPENV_INDEX" in line]
        self.assertEqual(len(reads), 1)
        self.assertTrue(reads[0].startswith('if [ "$EUID" -ne 0 ] && [ "${VERIFIER_ALLOW_UNPRIVILEGED:-0}" = 1 ] && '), reads[0])
        self.assertIn('\nLF_TEST_INDEX=""\n', runner)


class OldRowsStayTest(KindCase):
    def test_a_runner_without_the_test_root_calls_the_images_paths(self):
        fx = KINDS["uv"]
        self.commit_fixture(fx)
        platform, done = self.run_lockfile(fx)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(report["status"], "failed")
        self.nothing_ran()


if __name__ == "__main__":
    unittest.main()
