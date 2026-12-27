"""verifier/check-vex.sh, which the publishing workflow runs before it passes an OpenVEX
document to Trivy: the workflow that publishes an image decides for itself what a scan may
suppress, so a broader exception is refused here."""

import copy
import json
import unittest

from support import IMAGES, RUNTIMES, VERIFIER, TempDirCase, requires_tools, run

CHECK_VEX = VERIFIER / "check-vex.sh"
VEX = IMAGES / "python" / "pip-pkg-resources.openvex.json"
NODE_VEX = IMAGES / "node" / "npm-bundled-tar.openvex.json"

# The one exception of the node image, written out here on its own so that widening the list in check-vex.sh
# and in the document together still fails this file: npm's bundled node-tar, these 21 ids, until 2027-01-18.
NODE_CVES = [
    "CVE-2026-140118", "CVE-2026-140119", "CVE-2026-140229", "CVE-2026-140230", "CVE-2026-140231", "CVE-2026-140234",
    "CVE-2026-140235", "CVE-2026-140236", "CVE-2026-140238", "CVE-2026-140239", "CVE-2026-140240", "CVE-2026-140241",
    "CVE-2026-140244", "CVE-2026-140245", "CVE-2026-140246", "CVE-2026-140247", "CVE-2026-140248", "CVE-2026-140249",
    "CVE-2026-140250", "CVE-2026-140251", "CVE-2026-140252",
]
NODE_PURL = "pkg:npm/tar@7.5.24"
NODE_UNTIL = "2027-01-18"
SCANNER_VEX = IMAGES / "scanner" / "trivy-modules.openvex.json"
# The scanner image's: the Go modules compiled into Trivy, until 2027-01-26.
STDLIB_PURL = "pkg:golang/stdlib@v1.27.4"
NET_PURL = "pkg:golang/golang.org/x/net@v0.62.0"
SCANNER_PRODUCTS = {
    "CVE-2026-97044": [STDLIB_PURL, NET_PURL],
    "CVE-2026-97048": [STDLIB_PURL],
    "CVE-2026-97049": [STDLIB_PURL],
    "CVE-2026-97050": [STDLIB_PURL],
    "CVE-2026-97053": [STDLIB_PURL],
}
SCANNER_UNTIL = "2027-01-26"
RUNTIMES_WITH_AN_EXCEPTION = ("python", "node", "scanner")


def real_vex():
    return json.loads(VEX.read_text())


def real_node_vex():
    return json.loads(NODE_VEX.read_text())


def widen(vex, fn):
    vex = copy.deepcopy(vex)
    fn(vex["statements"][0])
    return vex


class VexHelpers(TempDirCase):
    def check(self, runtime, images=None, today=None):
        args = ["bash", CHECK_VEX, runtime] + ([images] if images else [])
        return run(args, env={"CHECK_VEX_TODAY": today} if today else None)

    def images_with(self, runtime, doc, name="images"):
        images = self.dir / name
        (images / runtime).mkdir(parents=True, exist_ok=True)
        text = doc if isinstance(doc, str) else json.dumps(doc)
        (images / runtime / "x.openvex.json").write_text(text)
        return images


@requires_tools("bash", "jq")
class CheckVexTest(VexHelpers):
    def test_accepts_the_committed_documents_and_every_runtime_that_has_none(self):
        self.assertEqual(self.check("python")[1], 0)
        self.assertEqual(self.check("node", today="2026-12-19")[1], 0)
        self.assertEqual(self.check("scanner", today="2026-12-27")[1], 0)
        for runtime in RUNTIMES:
            with self.subTest(runtime=runtime):
                if runtime not in RUNTIMES_WITH_AN_EXCEPTION:
                    self.assertEqual(self.check(runtime)[1], 0)
                self.assertTrue(list((IMAGES / runtime).glob("*.openvex.json")) == [] or runtime in RUNTIMES_WITH_AN_EXCEPTION)

    def test_accepts_a_copy_of_the_committed_document(self):
        self.assertEqual(self.check("python", self.images_with("python", real_vex()))[1], 0)

    def test_refuses_every_way_of_widening_the_exception(self):
        statement = real_vex()["statements"][0]

        def put(key, value):
            return lambda st: st.__setitem__(key, value)

        def second_statement():
            vex = real_vex()
            vex["statements"].append(statement)
            return vex

        def extra_document_field():
            vex = real_vex()
            vex["products"] = []
            return vex

        def no_statement():
            vex = real_vex()
            vex["statements"] = []
            return vex

        def subcomponents(st):
            st["products"][0]["subcomponents"] = [{"@id": "pkg:pypi/urllib3@2.7.0"}]

        def second_product(st):
            st["products"].append({"@id": "pkg:pypi/urllib3@2.7.0"})

        widened = {
            "a second statement": second_statement(),
            "another CVE": widen(real_vex(), lambda st: st["vulnerability"].__setitem__("name", "CVE-2026-1")),
            "an alias on the vulnerability": widen(
                real_vex(), lambda st: st["vulnerability"].__setitem__("aliases", ["CVE-2026-1"])
            ),
            "another version of the package": widen(
                real_vex(), put("products", [{"@id": "pkg:pypi/setuptools@71.0.0"}])
            ),
            "the package without a version": widen(
                real_vex(), put("products", [{"@id": "pkg:pypi/setuptools"}])
            ),
            "another package": widen(real_vex(), put("products", [{"@id": "pkg:pypi/urllib3@2.7.0"}])),
            "a second product": widen(real_vex(), second_product),
            "subcomponents": widen(real_vex(), subcomponents),
            "another status": widen(real_vex(), put("status", "fixed")),
            "another justification": widen(real_vex(), put("justification", "component_not_present")),
            "an extra field on the statement": widen(real_vex(), put("scope", "*")),
            "an extra field on the document": extra_document_field(),
            "no statement": no_statement(),
            "text that is not JSON": "{not json",
        }

        for label, doc in widened.items():
            with self.subTest(label=label):
                images = self.images_with("python", doc, name=label.replace(" ", "-"))
                output, status = self.check("python", images)
                self.assertEqual(status, 1, "%s was accepted" % label)
                self.assertIn("not the one exception the python image is allowed", output)
                self.assertIn("CVE-2025-47273 on pkg:pypi/setuptools@70.3.0", output)

    def test_refuses_any_document_in_the_directory_of_a_runtime_that_is_allowed_none(self):
        images = self.images_with("go", real_vex())
        output, status = self.check("go", images)
        self.assertEqual(status, 1)
        self.assertIn("no scanner exception is allowed for the go image", output)

        # the same document is fine in the python image's own directory, and the script looks
        # only at the directory of the runtime it is asked about
        (images / "python").mkdir()
        (images / "python" / "x.openvex.json").write_text(json.dumps(real_vex()))
        self.assertEqual(self.check("python", images)[1], 0)

    def test_the_python_document_is_not_the_node_exception_and_the_other_way_round(self):
        self.assertEqual(self.check("node", self.images_with("node", real_vex()), today="2026-12-19")[1], 1)
        self.assertEqual(self.check("python", self.images_with("python", real_node_vex(), name="other"))[1], 1)


@requires_tools("bash", "jq")
class NodeTarExceptionTest(VexHelpers):
    """The one exception the node image has: npm's bundled node-tar, exactly these CVE ids, until a date."""

    def node_check(self, doc, name="images", today="2026-12-19"):
        return self.check("node", self.images_with("node", doc, name=name), today=today)

    def test_the_committed_document_is_exactly_the_21_ids_on_the_one_component_with_its_reasons_written_out(self):
        vex = real_node_vex()
        self.assertEqual(sorted(st["vulnerability"]["name"] for st in vex["statements"]), NODE_CVES)
        self.assertEqual(len(vex["statements"]), 21)
        for st in vex["statements"]:
            self.assertEqual(st["products"], [{"@id": NODE_PURL}])
            self.assertEqual((st["status"], st["justification"]), ("not_affected", "inline_mitigations_already_exist"))
            text = " ".join(st["impact_statement"].split())
            for needle in ("fixed only in node-tar 8", "no npm release bundles or accepts node-tar 8", "unprivileged sandbox user", NODE_UNTIL, "30 days after 2026-12-19"):
                self.assertIn(needle, text)
        self.assertEqual(sorted(p.name for p in (IMAGES / "node").glob("*.openvex.json")), ["npm-bundled-tar.openvex.json"], "one document")

    def test_accepts_a_copy_and_the_last_day_and_refuses_the_next(self):
        self.assertEqual(self.node_check(real_node_vex())[1], 0)
        self.assertEqual(self.node_check(real_node_vex(), today=NODE_UNTIL)[1], 0)
        output, status = self.node_check(real_node_vex(), today="2027-01-19")
        self.assertEqual(status, 1)
        self.assertIn("ended on %s" % NODE_UNTIL, output)
        self.assertEqual(self.node_check(real_node_vex(), today="2028-01-01")[1], 1)
        self.assertEqual(self.node_check(real_node_vex(), today="2026-12-19")[1], 0)

    def test_refuses_every_way_of_widening_the_exception(self):
        def without_one():
            vex = real_node_vex()
            vex["statements"].pop()
            return vex

        def one_more():
            vex = real_node_vex()
            extra = copy.deepcopy(vex["statements"][0])
            extra["vulnerability"]["name"] = "CVE-2026-1"
            vex["statements"].append(extra)
            return vex

        def twice():
            vex = real_node_vex()
            vex["statements"][1] = copy.deepcopy(vex["statements"][0])
            return vex

        def swapped():
            vex = real_node_vex()
            vex["statements"][3]["vulnerability"]["name"] = "CVE-2026-1"
            return vex

        def on_one_statement(fn):
            vex = real_node_vex()
            fn(vex["statements"][5])
            return vex

        def a_second_product(st):
            st["products"].append({"@id": "pkg:npm/undici@6.29.1"})

        widened = {
            "one id fewer": without_one(),
            "one id more": one_more(),
            "the first id twice": twice(),
            "an id swapped": swapped(),
            "another version": on_one_statement(lambda st: st.__setitem__("products", [{"@id": "pkg:npm/tar@7.5.25"}])),
            "another package": on_one_statement(lambda st: st.__setitem__("products", [{"@id": "pkg:npm/undici@7.5.24"}])),
            "no version": on_one_statement(lambda st: st.__setitem__("products", [{"@id": "pkg:npm/tar"}])),
            "a second product": on_one_statement(a_second_product),
            "subcomponents": on_one_statement(lambda st: st["products"][0].__setitem__("subcomponents", [{"@id": "pkg:npm/x@1"}])),
            "another status": on_one_statement(lambda st: st.__setitem__("status", "fixed")),
            "the python justification": on_one_statement(lambda st: st.__setitem__("justification", "vulnerable_code_not_present")),
            "another justification": on_one_statement(lambda st: st.__setitem__("justification", "component_not_present")),
            "an alias": on_one_statement(lambda st: st["vulnerability"].__setitem__("aliases", ["GHSA-x"])),
            "an extra field": on_one_statement(lambda st: st.__setitem__("scope", "*")),
            "no reason": on_one_statement(lambda st: st.__setitem__("impact_statement", "")),
            "no statement": dict(real_node_vex(), statements=[]),
            "an extra document field": dict(real_node_vex(), products=[]),
            "text that is not JSON": "{not json",
        }
        for label, doc in widened.items():
            with self.subTest(label=label):
                output, status = self.node_check(doc, name=label.replace(" ", "-"))
                self.assertEqual(status, 1, "%s was accepted" % label)
                self.assertIn("not the one exception the node image is allowed", output)
                self.assertIn("on %s" % NODE_PURL, output)

    def test_needs_a_runtime(self):
        output, status = run(["bash", CHECK_VEX])
        self.assertEqual(status, 2)
        self.assertIn("usage:", output)


@requires_tools("bash", "jq")
class TrivyModulesExceptionTest(VexHelpers):
    """The scanner image's exception: exactly these CVE ids on the two Go modules of Trivy, until a date."""

    def doc(self):
        return json.loads(SCANNER_VEX.read_text())

    def scanner_check(self, doc, name="images", today="2026-12-27"):
        return self.check("scanner", self.images_with("scanner", doc, name=name), today=today)

    def test_the_committed_document_covers_each_id_on_its_modules_and_says_when_it_ends(self):
        statements = self.doc()["statements"]
        found = {st["vulnerability"]["name"]: [p["@id"] for p in st["products"]] for st in statements}
        self.assertEqual(found, SCANNER_PRODUCTS)
        self.assertEqual(len(statements), len(SCANNER_PRODUCTS))
        for st in statements:
            for needle in (SCANNER_UNTIL, "30 days after 2026-12-27", "unprivileged sandbox user", "fixed Trivy release"):
                self.assertIn(needle, st["impact_statement"])

    def test_accepts_the_last_day_and_refuses_the_next(self):
        self.assertEqual(self.scanner_check(self.doc(), today=SCANNER_UNTIL)[1], 0)
        output, status = self.scanner_check(self.doc(), today="2027-01-27")
        self.assertEqual(status, 1)
        self.assertIn("ended on %s" % SCANNER_UNTIL, output)

    def test_refuses_every_way_of_widening_the_exception(self):
        def changed(fn):
            doc = self.doc()
            fn(doc["statements"])
            return doc

        widened = {
            "one id more": changed(lambda s: s.append(dict(s[1], vulnerability={"name": "CVE-2026-1"}))),
            "one id fewer": changed(lambda s: s.pop()),
            "the second module on another id": changed(lambda s: s[1]["products"].append({"@id": NET_PURL})),
            "a third module": changed(lambda s: s[0]["products"].append({"@id": "pkg:golang/x@v1"})),
            "another version": changed(lambda s: s[1].__setitem__("products", [{"@id": "pkg:golang/stdlib@v1.27.5"}])),
            "no version": changed(lambda s: s[1].__setitem__("products", [{"@id": "pkg:golang/stdlib"}])),
        }
        for label, doc in widened.items():
            with self.subTest(label=label):
                output, status = self.scanner_check(doc, name=label.replace(" ", "-"))
                self.assertEqual(status, 1, "%s was accepted" % label)
                self.assertIn("not the one exception the scanner image is allowed", output)


if __name__ == "__main__":
    unittest.main()
