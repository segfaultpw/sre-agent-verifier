"""The scanner image's pinned Trivy, the filter that turns its CycloneDX into the result document and
the empty Java index it runs with. The fixtures are cut from what Trivy 0.77.0 wrote for
python:3.13-slim and for one JAR, listed offline. Standard library only."""

import json
import re
import sqlite3
import subprocess
import unittest
from pathlib import Path

from support import IMAGES, VERIFIER, TempDirCase, dockerfile, read, requires_tools

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TRIVY = VERIFIER / "trivy"
LOCK = TRIVY / "trivy.lock"
TRIVY_VERSION = "0.77.0"
ARCHIVES = ["trivy_%s_Linux-64bit.tar.gz" % TRIVY_VERSION, "trivy_%s_Linux-ARM64.tar.gz" % TRIVY_VERSION]


def fixture(name):
    return (FIXTURES / name).read_text()


def lock_lines():
    return [line.split("  ", 1) for line in read(LOCK).split("\n") if line and not line.startswith("#")]


def reduce(document, *args):
    done = subprocess.run(
        ["jq", "-c", *args, "-f", str(TRIVY / "packages.jq")],
        input=json.dumps(document),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(done.stdout)


def library(number, **extra):
    component = {"type": "library", "name": "p%d" % number, "purl": "pkg:npm/p%d@1.0.0" % number}
    component.update(extra)
    return component


@requires_tools("jq")
class FilterTest(unittest.TestCase):
    def setUp(self):
        self.cyclonedx = json.loads(fixture("image_trivy_cyclonedx.json"))
        self.report = reduce(self.cyclonedx)

    def test_the_filter_keeps_names_versions_and_nothing_else(self):
        self.assertEqual(self.report, json.loads(fixture("image_runner_report.json")))
        self.assertEqual(sorted(self.report), ["digest", "os", "package_total", "packages", "schema", "status", "truncated"])
        self.assertEqual({k for p in self.report["packages"] for k in p}, {"purl", "name", "source", "source_version"})
        self.assertEqual(
            self.report["packages"][0],
            {
                "name": "bsdutils",
                "purl": "pkg:deb/debian/bsdutils@2.41.5-0%2Bdeb13u1?arch=amd64&distro=debian-13.8&epoch=1",
                "source": "util-linux",
                "source_version": "2.41.5-0+deb13u1",
            },
        )
        self.assertEqual(self.report["os"], {"family": "debian", "version": "13.8"})
        self.assertIn("SECRET_ENV", json.dumps(self.cyclonedx), "the fixture holds something that must not pass")
        self.assertNotIn("SECRET_ENV", json.dumps(self.report))

    def test_an_epoch_is_part_of_the_source_version(self):
        self.assertIn("1:4.0.2-2+deb13u1", [p.get("source_version") for p in self.report["packages"]])

    def test_a_module_stream_is_kept(self):
        report = reduce({"components": [library(1, properties=[{"name": "aquasecurity:trivy:Modularitylabel", "value": "nodejs:20"}])]})
        self.assertEqual(report["packages"], [{"purl": "pkg:npm/p1@1.0.0", "name": "p1", "module": "nodejs:20"}])

    def test_names_pass_through_exactly_as_the_scanner_read_them(self):
        # The shapes Trivy 0.77.0 writes: a purl lowercases Go and npm names, the PkgID and the name do not.
        def component(purl, name, version, group=None, package_id=None):
            found = {"type": "library", "name": name, "purl": purl, "version": version}
            if group:
                found["group"] = group
            if package_id:
                found["properties"] = [{"name": "aquasecurity:trivy:PkgID", "value": package_id}]
            return found

        module = "github.com/Azure/azure-sdk-for-go/sdk/azidentity"
        report = reduce(
            {
                "components": [
                    component("pkg:golang/%s@v1.5.0" % module.lower(), module, "v1.5.0", package_id=module + "@v1.5.0"),
                    component("pkg:npm/jsonstream@1.3.5", "jsonstream", "1.3.5", package_id="JSONStream@1.3.5"),
                    component("pkg:npm/%40babel-probe/core@1.0.0", "core", "1.0.0", group="@babel-probe", package_id="@Babel-Probe/Core@1.0.0"),
                    component("pkg:pypi/django-rest@1.0.0", "Django_Rest", "1.0.0"),
                    component("pkg:nuget/Newtonsoft.Json@12.0.1", "Newtonsoft.Json", "12.0.1"),
                    component("pkg:maven/com.google.code.gson/gson@2.15.0", "gson", "2.15.0", group="com.google.code.gson"),
                ]
            }
        )
        self.assertEqual(
            [package["name"] for package in report["packages"]],
            [module, "JSONStream", "@Babel-Probe/Core", "Django_Rest", "Newtonsoft.Json", "com.google.code.gson:gson"],
        )

    def test_twenty_thousand_and_one_packages_are_cut_and_said_so(self):
        report = reduce({"components": [library(n) for n in range(20001)]})
        self.assertEqual((len(report["packages"]), report["package_total"], report["truncated"]), (20000, 20001, True))
        report = reduce({"components": [library(n) for n in range(20000)]})
        self.assertEqual((len(report["packages"]), report["truncated"]), (20000, False))
        report = reduce({"components": [library(n) for n in range(3)]}, "--argjson", "max", "2")
        self.assertEqual((len(report["packages"]), report["package_total"], report["truncated"]), (2, 3, True))

    def test_an_image_with_nothing_in_it_is_ok_with_no_packages_no_system_and_no_digest(self):
        report = reduce({"metadata": {"component": {"properties": [{"name": "aquasecurity:trivy:RepoDigest", "value": "x@sha256:zz"}]}}})
        self.assertEqual(report, {"schema": 1, "status": "ok", "digest": None, "os": None, "package_total": 0, "truncated": False, "packages": []})


@requires_tools("bash", "sqlite3")
class EmptyJavaIndexTest(TempDirCase):
    def setUp(self):
        super().setUp()
        subprocess.run(["bash", str(TRIVY / "empty-java-db.sh"), str(self.dir / "java-db")], check=True)

    def test_the_empty_java_index_has_the_schema_and_never_expires(self):
        database = sqlite3.connect(str(self.dir / "java-db" / "trivy-java.db"))
        self.addCleanup(database.close)
        tables = [row[0] for row in database.execute("select name from sqlite_master where type = 'table' order by name")]
        self.assertEqual(tables, ["artifacts", "indices"])
        indexes = [row[0] for row in database.execute("select name from sqlite_master where type = 'index' order by name")]
        self.assertEqual(indexes, ["artifacts_idx", "indices_artifact_idx", "indices_sha1_idx"])
        for table in tables:
            self.assertEqual(database.execute("select count(*) from %s" % table).fetchone()[0], 0)
        metadata = json.loads((self.dir / "java-db" / "metadata.json").read_text())
        self.assertEqual(metadata["Version"], 1)
        self.assertEqual(metadata["NextUpdate"], "2099-01-01T00:00:00Z")


class PinnedTrivyTest(unittest.TestCase):
    def test_the_lock_names_the_two_archives_and_the_dockerfile_reads_the_lock(self):
        self.assertEqual([name for _, name in lock_lines()], ARCHIVES)
        for digest, name in lock_lines():
            self.assertRegex(digest, r"\A([0-9a-f]{64}|UNPINNED)\Z", name)
        text = dockerfile("scanner")
        for needle in ("trivy/trivy.lock", "sha256sum -c", "TARGETARCH", "Linux-64bit", "Linux-ARM64", "releases/download/v%s/" % TRIVY_VERSION):
            self.assertIn(needle, text)

    def test_both_architectures_are_pinned(self):
        digests = [digest for digest, _ in lock_lines()]
        for digest in digests:
            self.assertRegex(digest, r"\A[0-9a-f]{64}\Z")
        self.assertEqual(len(set(digests)), 2)

    def test_the_lock_says_where_its_checksums_came_from(self):
        comments = [line for line in read(LOCK).split("\n") if line.startswith("#")]
        url = "https://github.com/aquasecurity/trivy/releases/download/v%s/trivy_%s_checksums.txt" % (TRIVY_VERSION, TRIVY_VERSION)
        self.assertTrue(any(url in line for line in comments), comments)

    def test_the_unpacked_scanner_is_owned_by_root_whatever_the_archive_says(self):
        # The release archive names another uid as its owner, and COPY --from keeps it.
        self.assertIn('tar -xzf "$archive" --no-same-owner -C /out/bin trivy', dockerfile("scanner"))

    def test_the_scanner_image_carries_no_semgrep_and_no_compiler(self):
        text = "\n".join(l for l in dockerfile("scanner").split("\n") if not l.startswith("#"))
        for needle in ("semgrep", "build-essential", " gcc"):
            self.assertNotIn(needle, text)
        self.assertNotIn("sqlite3", text.split("\nFROM ")[-1])
        # The fetch stage leaves bin/trivy and java-db/ under /out, which lands at /opt/trivy.
        for needle in ("-C /out/bin trivy", "empty-java-db.sh /out/java-db", "COPY --from=fetch /out /opt/trivy",
                       "COPY trivy/packages.jq /opt/trivy/packages.jq", "chmod -R u=rwX,go=rX /opt/trivy"):
            self.assertIn(needle, text)
        self.assertEqual(sorted(p.name for p in (IMAGES / "scanner").iterdir()), ["Dockerfile", "step.env", "trivy-modules.openvex.json"])


if __name__ == "__main__":
    unittest.main()
