"""Image mode (runner version 7), driven through verifier/run.sh against a loopback platform.

The runner is the real one, started as an unprivileged process (VERIFIER_ALLOW_UNPRIVILEGED=1); Trivy
is a stand-in under VERIFIER_TEST_TOOL_ROOT that records how it was started and answers with the
CycloneDX fixture or with the error texts Trivy 0.77.0 printed against a loopback registry. What is
pinned here is what the runner decides: what a bootstrap must hold, what Trivy is given and where the
registry password goes, what is reported, and the word for each way it can fail. Standard library only."""

import base64
import json
import os
import re
import stat
import urllib.parse
from pathlib import Path

from session_support import RUN_PATH, SessionCase, runner_tools
from support import VERIFIER

FIXTURES = Path(__file__).resolve().parent / "fixtures"
FIXTURE = json.loads((FIXTURES / "image_runner_report.json").read_text())
IMAGE_PATH = "/webhooks/verifier/images/i1/SIGSECRET/bootstrap"
DIGEST = "sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
REF = "index.docker.io/library/python@" + DIGEST
AUTH = {"username": "AWS", "password": "ecr-s3cret"}

STUB = r"""#!/usr/bin/env bash
mkdir -p "$FAKE_DIR"
printf '%s\n' "$@" >"$FAKE_DIR/argv"
env >"$FAKE_DIR/env"
output= platform= cache=
prev=
for arg in "$@"; do
  case "$prev" in
    --output) output=$arg ;;
    --platform) platform=$arg ;;
    --cache-dir) cache=$arg ;;
  esac
  prev=$arg
done
printf '%s\n' "$platform" >>"$FAKE_DIR/platforms"
ls "$cache/java-db" >"$FAKE_DIR/java-db" 2>/dev/null
echo "a line on standard output"
fail() { cat "$FAKE_STDERR" >&2; exit 1; }
case "${FAKE_MODE:-python}" in
  python) cat "$FAKE_DOCUMENT" >"$output" ;;
  fail) fail ;;
  only_arm64)
    if [ "$platform" != linux/arm64 ]; then
      echo "  * remote error: no child with platform $platform in index x" >&2
      exit 1
    fi
    cat "$FAKE_DOCUMENT" >"$output" ;;
  never) echo started >"$FAKE_DIR/started"; sleep 60 ;;
  killed) kill -KILL $$ ;;
  missing) exit 127 ;;
  silent) exit 0 ;;
  garbage) echo 'not json' >"$output" ;;
  link) ln -s "$FAKE_DOCUMENT" "$output" ;;
  huge) truncate -s 100000001 "$output" ;;
  chatty) head -c 200000 /dev/zero | tr '\0' 'e' >&2; exit 1 ;;
esac
"""


@runner_tools
class ImageCase(SessionCase):
    def setUp(self):
        super().setUp()
        self.fake = self.dir / "fake"
        self.fake.mkdir()
        self.tools = self.dir / "tool-root"
        trivy = self.tools / "opt" / "trivy"
        (trivy / "bin").mkdir(parents=True)
        (trivy / "java-db").mkdir()
        (trivy / "java-db" / "trivy-java.db").write_text("index")
        (trivy / "java-db" / "metadata.json").write_text("{}")
        (trivy / "packages.jq").write_text((VERIFIER / "trivy" / "packages.jq").read_text())
        stub = trivy / "bin" / "trivy"
        stub.write_text(STUB)
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        self.document = self.dir / "document.json"
        self.stderr = self.dir / "stderr.txt"
        self.step_env = self.dir / "step.env"

    def bootstrap(self, ref=REF, auth=None, **overrides):
        bootstrap = {
            "mode": "image",
            "result_url": "http://127.0.0.1:@PORT@/result",
            "wall_clock_seconds": 600,
            "image": {
                "ref": ref,
                "platforms": ["linux/amd64", "linux/arm64"],
                "max_image_size": "10GB",
                "max_packages": 20000,
            },
            "registry_auth": auth,
        }
        bootstrap.update(overrides)
        return bootstrap

    def image(self, mode="python", ref=REF, auth=None, stderr="", document=None, bootstrap=None, scenario=None, extra=None):
        self.document.write_text(json.dumps(document) if document is not None else (FIXTURES / "image_trivy_cyclonedx.json").read_text())
        self.stderr.write_text(stderr)
        self.step_env.write_text(
            "FAKE_DIR=%s\nFAKE_DOCUMENT=%s\nFAKE_STDERR=%s\nFAKE_MODE=%s\n" % (self.fake, self.document, self.stderr, mode)
        )
        scenario = dict(scenario or {})
        scenario["bootstrap"] = bootstrap if bootstrap is not None else self.bootstrap(ref=ref, auth=auth)
        platform = self.platform(scenario)
        env = {"VERIFIER_TEST_TOOL_ROOT": str(self.tools), "VERIFIER_STEP_ENV_FILE": str(self.step_env)}
        env.update(extra or {})
        done = self.run_runner(platform, path=IMAGE_PATH, extra=env)
        return platform, done

    def report(self, platform):
        return platform.body("result.json")

    def seen(self, name):
        path = self.fake / name
        return path.read_text() if path.exists() else None

    def started(self):
        return (self.fake / "argv").exists()

    def left_on_disk(self):
        found = b""
        for root, _, files in os.walk(self.work):
            for name in files:
                path = os.path.join(root, name)
                if os.path.isfile(path) and not os.path.islink(path):
                    with open(path, "rb") as handle:
                        found += handle.read()
        return found.decode("utf-8", "replace")

    def assertFailed(self, platform, done, reason):
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual(sorted(report), ["reason", "runner", "runner_error", "scanner", "schema", "status"], report)
        self.assertEqual((report["schema"], report["status"], report["reason"]), (1, "failed", reason), report)
        self.assertEqual((report["runner"], report["scanner"]), (7, "trivy 0.77.0"))
        self.assertLessEqual(len(report["runner_error"]), 500)
        self.assertEqual(len(platform.requests("PUT", "/result")), 1)
        return report


class ImageReportTest(ImageCase):
    def test_it_reports_the_reduced_list_gzipped_and_nothing_of_the_image_configuration(self):
        platform, done = self.image()
        self.assertRunnerOk(done)
        self.assertEqual([e["query"] for e in platform.requests("GET", "/bootstrap")], ["runner=7"])
        self.assertEqual(self.report(platform), dict(FIXTURE, runner=7, scanner="trivy 0.77.0"))
        self.assertEqual([e["encoding"] for e in platform.requests("PUT", "/result")], ["gzip"])
        self.assertNotIn("SECRET_ENV", json.dumps(self.report(platform)))

    def test_the_scanner_gets_the_pinned_flags_and_no_secret_on_its_command_line(self):
        recording, log = self.record_argv("jq", "curl", "base64", "gzip", "env", "head", "tail", "tr", "wc", "cp", "sort")
        platform, done = self.image(auth={"username": "AWS", "password": "ecr-s3cret"}, extra=recording)
        self.assertRunnerOk(done)
        argv = self.seen("argv").split("\n")[:-1]
        self.assertEqual(
            argv[:12],
            [
                "image", "--image-src", "remote", "--format", "cyclonedx", "--offline-scan", "--skip-java-db-update",
                "--disable-telemetry", "--skip-version-check", "--timeout", "570s", "--max-image-size",
            ],
        )
        self.assertEqual(argv[12:15], ["10GB", "--platform", "linux/amd64"])
        self.assertEqual((argv[15], argv[17], argv[19], argv[20], len(argv)), ("--cache-dir", "--output", "--", REF, 21))
        self.assertTrue(argv[16].startswith(str(self.work)), argv)
        self.assertEqual(self.seen("java-db").split(), ["metadata.json", "trivy-java.db"])
        env = self.seen("env")
        self.assertIn("TRIVY_USERNAME=AWS\n", env)
        self.assertIn("TRIVY_PASSWORD=ecr-s3cret\n", env)
        self.assertIn("HOME=%s" % self.work, env)
        self.assertIn("TMPDIR=%s" % self.work, env)
        for where in (self.seen("argv"), log.read_text(), done.stdout, json.dumps(self.report(platform)), self.left_on_disk()):
            self.assertNotIn("ecr-s3cret", where)

    def test_an_anonymous_pull_sets_no_registry_variable(self):
        platform, done = self.image()
        self.assertRunnerOk(done)
        self.assertNotIn("TRIVY_USERNAME", self.seen("env"))
        self.assertNotIn("TRIVY_PASSWORD", self.seen("env"))

    def test_an_image_with_nothing_recognisable_is_ok_with_no_packages_and_no_system(self):
        platform, done = self.image(document={"bomFormat": "CycloneDX", "components": []})
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual((report["status"], report["packages"], report["os"], report["digest"]), ("ok", [], None, None))

    def test_the_bootstrap_bounds_the_number_of_packages(self):
        bootstrap = self.bootstrap()
        bootstrap["image"]["max_packages"] = 2
        platform, done = self.image(bootstrap=bootstrap)
        self.assertRunnerOk(done)
        report = self.report(platform)
        self.assertEqual((len(report["packages"]), report["package_total"], report["truncated"]), (2, 7, True))


    def test_a_document_that_is_not_the_scanners_list_is_never_an_empty_image(self):
        for document in ({}, {"components": []}, []):
            with self.subTest(document=document):
                self.setUp()
                platform, done = self.image(document=document)
                self.assertFailed(platform, done, "scanner")

    def test_the_runner_names_the_version_the_image_carries(self):
        lock = (VERIFIER / "trivy" / "trivy.lock").read_text()
        version = re.search(r"trivy_([0-9.]+)_Linux", lock).group(1)
        self.assertIn('IMAGE_SCANNER="trivy %s"' % version, (VERIFIER / "run.sh").read_text())


class ImagePlatformTest(ImageCase):
    def test_the_second_platform_is_tried_when_the_first_is_missing_and_only_then(self):
        platform, done = self.image(mode="only_arm64")
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")
        self.assertEqual(self.seen("platforms").split(), ["linux/amd64", "linux/arm64"])

    def test_another_failure_is_not_tried_on_the_second_platform(self):
        platform, done = self.image(mode="fail", stderr="* remote error: GET https://x: UNAUTHORIZED: authentication required")
        self.assertFailed(platform, done, "denied")
        self.assertEqual(self.seen("platforms").split(), ["linux/amd64"])

    def test_an_image_for_neither_platform_is_no_platform(self):
        platform, done = self.image(mode="fail", stderr="* remote error: no child with platform linux/arm64 in index x")
        self.assertFailed(platform, done, "no_platform")
        self.assertEqual(self.seen("platforms").split(), ["linux/amd64", "linux/arm64"])


class ImageFailureTest(ImageCase):
    # What Trivy 0.77.0 printed for each case against a loopback registry and proxy.
    TEXTS = [
        ("denied", "* remote error: GET http://h/v2/private/x/manifests/latest: UNAUTHORIZED: authentication required"),
        ("denied", "* remote error: GET http://h/v2/forbidden/x/manifests/latest: DENIED: requested access to the resource is denied"),
        ("denied", "* remote error: GET https://h/v2/a/blobs/sha256:x: unexpected status code 403 Forbidden"),
        ("not_found", "* remote error: GET http://h/v2/missing/x/manifests/latest: MANIFEST_UNKNOWN: manifest unknown"),
        ("not_found", "* remote error: GET http://h/v2/noname/x/manifests/latest: NAME_UNKNOWN: repository name not known to registry"),
        ("rate_limited", "* remote error: GET http://h/v2/limited/x/manifests/latest: TOOMANYREQUESTS: You have reached your pull rate limit"),
        ("too_large", "FATAL\tError\tcompressed image size 504B exceeds maximum allowed size 100B"),
        ("timeout", "WARN\tProvide a higher timeout value, see https://trivy.dev/docs\n* remote error: Get \"https://h/v2/\": dial tcp: i/o timeout"),
        ("timeout", "FATAL\tFatal error\tcontext deadline exceeded"),
        ("memory", "fatal error: runtime: out of memory"),
        ("registry", "* remote error: GET http://h/v2/broken/x/manifests/latest: UNKNOWN: internal error"),
        ("registry", "* remote error: Get \"https://h/v2/\": Forbidden"),
        ("registry", "* remote error: Get \"https://h/v2/\": Proxy Authentication Required"),
        ("registry", "* remote error: Get \"https://h/v2/\": proxyconnect tcp: dial tcp 127.0.0.1:1: connect: connection refused"),
        ("scanner", "FATAL\tFatal error\tanalyze error: something broke"),
    ]

    def test_each_text_of_the_scanner_has_its_word(self):
        for reason, text in self.TEXTS:
            with self.subTest(text=text):
                self.setUp()
                platform, done = self.image(mode="fail", stderr=text + "\n")
                self.assertFailed(platform, done, reason)

    def test_an_exit_of_137_is_memory_and_the_clock_is_timeout(self):
        platform, done = self.image(mode="killed")
        self.assertFailed(platform, done, "memory")
        self.setUp()
        platform, done = self.image(mode="never", bootstrap=self.bootstrap(wall_clock_seconds=35))
        self.assertFailed(platform, done, "timeout")
        self.assertEqual(self.seen("started"), "started\n")

    def test_a_scanner_that_leaves_no_readable_list_is_a_scanner_failure(self):
        for mode in ("missing", "silent", "garbage", "link", "chatty"):
            with self.subTest(mode=mode):
                self.setUp()
                platform, done = self.image(mode=mode)
                self.assertFailed(platform, done, "scanner")

    def test_a_list_over_any_bound_is_too_large_and_nothing_of_it_is_sent(self):
        def components(size, count=20000):
            return {"bomFormat": "CycloneDX", "components": [{"type": "library", "purl": "pkg:npm/p%d@%s" % (n, base64.b64encode(os.urandom(size)).decode())} for n in range(count)]}

        cases = {
            "the scanner's own file": ("huge", None),
            "8,000,000 bytes inflated": ("python", {"bomFormat": "CycloneDX", "components": [{"type": "library", "purl": "pkg:npm/p%d@%s" % (n, "1" * 450)} for n in range(20000)]}),
            "2,000,000 bytes on the wire": ("python", components(200)),
        }
        for name, (mode, document) in cases.items():
            with self.subTest(name):
                self.setUp()
                platform, done = self.image(mode=mode, document=document)
                report = self.assertFailed(platform, done, "too_large")
                self.assertNotIn("pkg:", json.dumps(report))


class ImageSecretTest(ImageCase):
    def test_a_password_in_the_scanner_error_is_masked(self):
        platform, done = self.image(mode="fail", stderr="GET https://AWS:ecr-s3cret@1.dkr.ecr... 401 ecr-s3cret", auth=AUTH)
        report = self.assertFailed(platform, done, "denied")
        self.assertNotIn("ecr-s3cret", report["runner_error"] + done.stdout)
        self.assertIn("[masked]", report["runner_error"])
        self.assertNotIn("ecr-s3cret", self.left_on_disk())

    def test_every_spelling_of_a_credential_is_masked(self):
        password = "p+/w=d s3cret&z"
        forms = [
            password,
            base64.b64encode(password.encode()).decode(),
            base64.b64encode(("AWS:" + password).encode()).decode(),
            urllib.parse.quote(password, safe=""),
        ]
        platform, done = self.image(mode="fail", stderr="refused %s\n" % " | ".join(forms), auth={"username": "AWS", "password": password})
        report = self.assertFailed(platform, done, "scanner")
        for form in forms:
            self.assertNotIn(form, report["runner_error"] + done.stdout)

    def test_a_secret_cut_off_where_the_error_is_capped_does_not_survive(self):
        text = "x" * (100000 - 6) + "ecr-s3cret"
        platform, done = self.image(mode="fail", stderr=text, auth=AUTH)
        report = self.assertFailed(platform, done, "scanner")
        self.assertNotIn("ecr-s", report["runner_error"])


class ImageBootstrapTest(ImageCase):
    def assertRefused(self, bootstrap):
        platform, done = self.image(bootstrap=bootstrap)
        self.assertFailed(platform, done, "bootstrap")
        self.assertFalse(self.started(), "nothing runs for a bootstrap that is refused")

    def test_a_reference_that_is_not_a_plain_reference_is_refused_before_anything_runs(self):
        for ref in [
            "-o/etc/x", "a b", "x@sha256:zz", "http://h/x", "x\n--insecure", "x\n", "",
            "x@" + DIGEST + "@" + DIGEST, "x@sha512:" + "a" * 64, "Upper/x", "a" * 513, 7, None,
        ]:
            with self.subTest(ref=ref):
                self.setUp()
                self.assertRefused(self.bootstrap(ref=ref))

    def test_a_plain_reference_of_each_shape_is_accepted(self):
        for ref in [REF, "ghcr.io/o/r:v1.2_3", "registry.acme.io:5000/team/api:1", "123456789012.dkr.ecr.eu-west-1.amazonaws.com/acme/api@" + DIGEST]:
            with self.subTest(ref=ref):
                self.setUp()
                platform, done = self.image(ref=ref)
                self.assertRunnerOk(done)
                self.assertEqual(self.seen("argv").split("\n")[-2], ref)

    def test_a_field_that_is_not_what_the_contract_says_is_refused(self):
        def with_image(**fields):
            bootstrap = self.bootstrap()
            bootstrap["image"].update(fields)
            return bootstrap

        for bootstrap in [
            with_image(platforms=[]),
            with_image(platforms=["--insecure"]),
            with_image(platforms=["linux/amd64", "linux/arm64", "linux/386"]),
            with_image(max_image_size="10GB --insecure"),
            with_image(max_packages=20001),
            with_image(max_packages="all"),
            self.bootstrap(image="x"),
            self.bootstrap(auth={"username": "AWS"}),
            self.bootstrap(auth={"username": "AWS", "password": ""}),
            self.bootstrap(auth={"username": "AWS", "password": "a\nb"}),
            self.bootstrap(auth="AWS:pw"),
            self.bootstrap(wall_clock_seconds="long"),
        ]:
            with self.subTest(bootstrap=bootstrap):
                self.setUp()
                self.assertRefused(bootstrap)

    def test_a_bootstrap_with_no_result_url_reports_nothing_and_runs_nothing(self):
        bootstrap = self.bootstrap()
        del bootstrap["result_url"]
        platform, done = self.image(bootstrap=bootstrap)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(platform.requests("PUT"), [])
        self.assertFalse(self.started())


class ImageProxyTest(ImageCase):
    def hosted(self, proxy_block, mode="python", stderr=""):
        scenario = {
            "credentials": [
                {"user": "image:i1", "password": "SIGSECRET", "kind": "bootstrap"},
                {"user": "image:i1", "password": "RUNNERCRED", "kind": "runner"},
                {"user": "image:i1", "password": "PULLCRED", "kind": "pull"},
            ]
        }
        bootstrap = self.bootstrap(proxy=proxy_block)
        self.document.write_text((FIXTURES / "image_trivy_cyclonedx.json").read_text())
        self.stderr.write_text(stderr)
        self.step_env.write_text("FAKE_DIR=%s\nFAKE_DOCUMENT=%s\nFAKE_STDERR=%s\nFAKE_MODE=%s\n" % (self.fake, self.document, self.stderr, mode))
        scenario["bootstrap"] = bootstrap
        platform = self.platform(scenario)
        plat = "127.0.0.1:%d" % platform.port
        proxy = self.proxy(platform, {"bootstrap": [plat], "runner": [plat]})
        env = {
            "VERIFIER_TEST_TOOL_ROOT": str(self.tools),
            "VERIFIER_STEP_ENV_FILE": str(self.step_env),
            "VERIFIER_PROXY_URL": proxy.url(),
        }
        done = self.run_runner(platform, path=IMAGE_PATH, extra=env)
        return platform, proxy, done

    def test_the_proxy_user_before_the_bootstrap_is_image_and_the_scanner_uses_the_pull_credential(self):
        platform, proxy, done = self.hosted({"user": "image:i1", "runner": "RUNNERCRED", "pull": "PULLCRED"})
        self.assertRunnerOk(done)
        self.assertEqual(self.report(platform)["status"], "ok")
        self.assertEqual({(e["kind"], e["user"]) for e in proxy.seen(allowed=True)}, {("bootstrap", "image:i1"), ("runner", "image:i1")})
        env = self.seen("env")
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            self.assertIn("\n%s=http://image%%3Ai1:PULLCRED@" % name, "\n" + env)
        self.assertNotIn("RUNNERCRED", env)
        self.assertNotIn("SIGSECRET", env)
        self.assertNotIn("PULLCRED", done.stdout)

    def test_a_proxy_credential_in_the_scanner_error_is_masked(self):
        platform, proxy, done = self.hosted(
            {"user": "image:i1", "runner": "RUNNERCRED", "pull": "PULLCRED"}, mode="fail", stderr="proxyconnect http://image%3Ai1:PULLCRED@p RUNNERCRED"
        )
        report = self.assertFailed(platform, done, "registry")
        for secret in ("PULLCRED", "RUNNERCRED"):
            self.assertNotIn(secret, report["runner_error"] + done.stdout)

    def test_a_hosted_bootstrap_without_both_credentials_runs_nothing(self):
        platform, proxy, done = self.hosted({"user": "image:i1", "runner": "RUNNERCRED"})
        self.assertFalse(self.started())
        self.assertFailed(platform, done, "bootstrap")

    def test_without_the_hosted_proxy_the_scanner_has_the_task_definitions_proxy(self):
        platform, done = self.image(extra={"HTTPS_PROXY": "http://corp:3128", "NO_PROXY": "127.0.0.1"})
        self.assertRunnerOk(done)
        self.assertIn("HTTPS_PROXY=http://corp:3128\n", self.seen("env"))


class EarlierModesTest(ImageCase):
    def test_a_run_still_answers_as_before_with_version_7(self):
        scenario = {
            "bootstrap": {
                "repo_url": self.repo_url(),
                "base_sha": self.sha,
                "result_url": "http://127.0.0.1:@PORT@/result",
                "steps": [{"index": 0, "name": "tests", "kind": "test", "cmd": "sh test_old.sh"}],
                "files": [{"path": "calc.sh", "content": "echo 4\n", "test": False}],
            }
        }
        platform = self.platform(scenario)
        done = self.run_runner(platform, path=RUN_PATH)
        self.assertRunnerOk(done)
        result = platform.body("result.json")
        self.assertEqual(result["runner"], {"runtime": "node", "version": 7})
        self.assertEqual(self.status_of(result, name="tests"), ["pass"])


if __name__ == "__main__":
    import unittest

    unittest.main()
