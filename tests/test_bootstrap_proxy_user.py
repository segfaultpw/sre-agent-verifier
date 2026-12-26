"""Before the bootstrap is claimed, the runner authenticates to the egress proxy as `<kind>:<id>` with the
URL's signature segment as the secret, both read from its own bootstrap URL. The URL is the one the
platform signs: `/webhooks/verifier/<id>/<signature>/bootstrap` for a run and the same with `sessions/`,
`scans/`, `lockfiles/` or `images/` before the id for a session, a scan, a lockfile run and an image scan. These
tests use those real shapes (the router of the platform has exactly these five) and a proxy that admits only the credential
the platform lists, so a runner that derives the wrong user is refused at the bootstrap and never gets
as far as a result. Standard library only."""

import json
import os
import stat

from session_support import SessionCase, runner_tools
from test_scan import RULE, STUB as SEMGREP_STUB, semgrep_json

SHAPES = [
    ("run", "/webhooks/verifier/r1/SIGSECRET/bootstrap", "run:r1"),
    ("session", "/webhooks/verifier/sessions/s1/SIGSECRET/bootstrap", "session:s1"),
    ("scan", "/webhooks/verifier/scans/c1/SIGSECRET/bootstrap", "scan:c1"),
    ("lockfile", "/webhooks/verifier/lockfiles/l1/SIGSECRET/bootstrap", "lockfile:l1"),
    ("image", "/webhooks/verifier/images/i1/SIGSECRET/bootstrap", "image:i1"),
]


@runner_tools
class PreBootstrapProxyUserTest(SessionCase):
    def reach_bootstrap(self, path, user, bootstrap=None, extra=None):
        scenario = {
            "bootstrap": bootstrap if bootstrap is not None else {},
            "credentials": [{"user": user, "password": "SIGSECRET", "kind": "bootstrap"}],
        }
        platform = self.platform(scenario)
        plat = "127.0.0.1:%d" % platform.port
        proxy = self.proxy(platform, {"bootstrap": [plat]})
        env = {"VERIFIER_PROXY_URL": proxy.url()}
        env.update(extra or {})
        done = self.run_runner(platform, path=path, extra=env)
        return platform, proxy, done

    def test_each_url_shape_is_authenticated_as_its_own_kind_and_id(self):
        for kind, path, user in SHAPES:
            with self.subTest(kind=kind):
                self.setUp()
                platform, proxy, done = self.reach_bootstrap(path, user)
                admitted = proxy.seen(kind="bootstrap", allowed=True)
                self.assertEqual([(e["user"], e["host"]) for e in admitted], [(user, "127.0.0.1:%d" % platform.port)], done.stdout[-800:])
                self.assertEqual(len(platform.requests("GET", "/bootstrap")), 1, "the proxy let the bootstrap through")
                self.assertNotIn("names no run", done.stdout)

    def test_a_user_of_another_kind_is_refused_at_the_bootstrap(self):
        # The proxy lists `lockfile:l1`; a runner that took the lockfile URL for a run would send `run:l1`.
        platform, proxy, done = self.reach_bootstrap("/webhooks/verifier/lockfiles/l1/SIGSECRET/bootstrap", "run:l1")
        self.assertEqual(platform.requests("GET", "/bootstrap"), [])
        self.assertEqual(done.returncode, 1)

    def test_the_query_and_a_fragment_after_bootstrap_do_not_change_the_user(self):
        for kind, path, user in SHAPES:
            with self.subTest(kind=kind):
                self.setUp()
                platform, proxy, done = self.reach_bootstrap(path + "?extra=1", user)
                self.assertEqual([e["user"] for e in proxy.seen(kind="bootstrap", allowed=True)], [user])

    def test_a_path_that_names_nothing_is_refused_before_anything_is_sent(self):
        for path in ("/webhooks/verifier/bootstrap", "/webhooks/verifier/lockfiles/bootstrap", "/webhooks/verifier/scans//SIGSECRET/bootstrap", "/webhooks/verifier/images/bootstrap", "/something/else"):
            with self.subTest(path=path):
                self.setUp()
                platform, proxy, done = self.reach_bootstrap(path, "run:r1")
                self.assertEqual(done.returncode, 1)
                self.assertIn("names no run, session, scan, lockfile run or image scan", done.stdout)
                self.assertEqual(platform.requests(), [])

    def test_a_run_whose_id_is_a_kind_word_is_still_a_run(self):
        platform, proxy, done = self.reach_bootstrap("/webhooks/verifier/scans/SIGSECRET/bootstrap", "run:scans")
        self.assertEqual([e["user"] for e in proxy.seen(kind="bootstrap", allowed=True)], ["run:scans"])


@runner_tools
class HostedScanOnTheRealUrlTest(SessionCase):
    """The case that was broken: a hosted scan, whose bootstrap URL has `scans/` in it, with the egress proxy set."""

    def test_a_hosted_scan_reaches_its_bootstrap_and_reports(self):
        origin = self.origin
        (origin / "src").mkdir()
        (origin / "src" / "app.py").write_text("f()\n")
        from session_support import git

        git(origin, "add", "-A")
        git(origin, "commit", "-q", "-m", "app")
        sha = git(origin, "rev-parse", "HEAD")
        fake = self.dir / "fake"
        fake.mkdir()
        stubs = self.dir / "semgrep-bin"
        stubs.mkdir()
        stub = stubs / "semgrep"
        stub.write_text(SEMGREP_STUB)
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        json_file = self.dir / "semgrep.json"
        json_file.write_text(json.dumps(semgrep_json([("r", "src/app.py", 1, 1, "m")])))
        step_env = self.dir / "step.env"
        step_env.write_text("FAKE_DIR=%s\nFAKE_RESULTS=%s\nFAKE_JSON=%s\nFAKE_MODE=json\n" % (fake, self.results, json_file))
        bootstrap = {
            "mode": "scan",
            "repo_url": self.repo_url(),
            "repo_token": "ghs_scan_token",
            "base_sha": sha,
            "result_url": "http://127.0.0.1:@PORT@/result",
            "setup_done_url": "http://127.0.0.1:@PORT@/setup_done",
            "wall_clock_seconds": 120,
            "analysis": {"rule_pack": "v1-scan", "files": {"timeouts.yml": RULE}},
            "proxy": {"user": "scan:c1", "runner": "RUNNERCRED"},
        }
        platform = self.platform(
            {
                "bootstrap": bootstrap,
                "credentials": [
                    {"user": "scan:c1", "password": "SIGSECRET", "kind": "bootstrap"},
                    {"user": "scan:c1", "password": "RUNNERCRED", "kind": "runner"},
                ],
            }
        )
        plat = "127.0.0.1:%d" % platform.port
        proxy = self.proxy(platform, {"bootstrap": [plat], "runner": [plat]})
        env = {
            "PATH": "%s:%s" % (stubs, os.environ["PATH"]),
            "VERIFIER_STEP_ENV_FILE": str(step_env),
            "VERIFIER_PROXY_URL": proxy.url(),
        }
        done = self.run_runner(platform, path="/webhooks/verifier/scans/c1/SIGSECRET/bootstrap", extra=env)
        self.assertRunnerOk(done)
        result = platform.body("result.json")
        self.assertNotIn("runner_error", result)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual({(e["kind"], e["user"]) for e in proxy.seen(allowed=True)}, {("bootstrap", "scan:c1"), ("runner", "scan:c1")})


if __name__ == "__main__":
    import unittest

    unittest.main()

