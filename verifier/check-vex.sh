#!/usr/bin/env bash
# Refuses an OpenVEX document that is broader than the one scanner exception an image is
# allowed. The Trivy step of .github/workflows/verifier-images.yml runs this before it hands
# an image directory's *.openvex.json files to `trivy --vex`, so the workflow that publishes
# an image decides for itself what may be suppressed, whatever another workflow's tests say.
#
#   check-vex.sh RUNTIME [IMAGES_DIR]
#
# Every verifier/images/RUNTIME/*.openvex.json (IMAGES_DIR defaults to the images directory
# next to this script) must be exactly the exception that RUNTIME is allowed, written below: for
# those CVEs on that one package, one statement for each CVE (none missing, none more), each
# not_affected with the justification the runtime is allowed, and no other field. A runtime
# with no allowed exception refuses any document. No document at all is fine. An exception may
# carry an end date (`allowed_until`, a calendar day): from the next day on every document of
# that runtime is refused, so the exception ends unless someone renews it on purpose.
#
# tests/test_check_vex.py pins these rules, and the committed documents are some of its cases.

set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 RUNTIME [IMAGES_DIR]" >&2
  exit 2
fi

runtime=$1
images=${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/images}

# The exceptions: runtime, CVEs, purl Trivy reports for the package, justification, end date.
# A statement is only ever added here together with its reasoning in verifier/contract.md.
allowed_until=
# A CVE of the list that is reported on a second package too, and that package.
allowed_shared_cve=
allowed_shared_purl=
case "$runtime" in
  python)
    allowed_cves="CVE-2025-47273"
    allowed_purl=pkg:pypi/setuptools@70.3.0
    allowed_justification=vulnerable_code_not_present
    ;;
  node)
    # npm's bundled node-tar 7.5.24: fixed only in node-tar 8, which no npm release bundles.
    allowed_cves="CVE-2026-140118 CVE-2026-140119 CVE-2026-140229 CVE-2026-140230 CVE-2026-140231 CVE-2026-140234 CVE-2026-140235 CVE-2026-140236 CVE-2026-140238 CVE-2026-140239 CVE-2026-140240 CVE-2026-140241 CVE-2026-140244 CVE-2026-140245 CVE-2026-140246 CVE-2026-140247 CVE-2026-140248 CVE-2026-140249 CVE-2026-140250 CVE-2026-140251 CVE-2026-140252"
    allowed_purl=pkg:npm/tar@7.5.24
    allowed_justification=inline_mitigations_already_exist
    allowed_until=2027-01-18
    ;;
  scanner)
    # Go modules compiled into the Trivy 0.77.0 binary: no Trivy release is built with fixed ones yet.
    # One of the CVEs is reported on both modules.
    allowed_cves="CVE-2026-97044 CVE-2026-97048 CVE-2026-97049 CVE-2026-97050 CVE-2026-97053"
    allowed_purl=pkg:golang/stdlib@v1.27.4
    allowed_shared_cve=CVE-2026-97044
    allowed_shared_purl=pkg:golang/golang.org/x/net@v0.62.0
    allowed_justification=inline_mitigations_already_exist
    allowed_until=2027-01-26
    ;;
  *)
    allowed_cves=
    allowed_purl=
    allowed_justification=
    ;;
esac

# CHECK_VEX_TODAY is a test knob; the workflow never sets it.
today=${CHECK_VEX_TODAY:-$(date -u +%F)}
status=0
for document in "$images/$runtime"/*.openvex.json; do
  [ -e "$document" ] || continue

  if [ -z "$allowed_cves" ]; then
    echo "$document: no scanner exception is allowed for the $runtime image" >&2
    status=1
    continue
  fi

  if [ -n "$allowed_until" ] && [[ "$today" > "$allowed_until" ]]; then
    echo "$document: the scanner exception of the $runtime image ended on $allowed_until; fix what it covers or renew it on purpose (verifier/check-vex.sh and verifier/contract.md)" >&2
    status=1
    continue
  fi

  read -r -a cve_list <<<"$allowed_cves"
  cves_json=$(jq -nc '$ARGS.positional' --args "${cve_list[@]}")
  if ! jq -e --argjson cves "$cves_json" --arg purl "$allowed_purl" --arg justification "$allowed_justification" \
    --arg shared_cve "$allowed_shared_cve" --arg shared_purl "$allowed_shared_purl" '
    ((keys | sort) == ["@context", "@id", "author", "statements", "timestamp", "version"])
    and .["@context"] == "https://openvex.dev/ns/v0.2.0"
    and (.statements | length == ($cves | length))
    and (([.statements[].vulnerability.name] | sort) == ($cves | sort))
    and all(.statements[];
      ((keys | sort) == ["impact_statement", "justification", "products", "status", "vulnerability"])
      and (.vulnerability | keys) == ["name"]
      and .products == (if .vulnerability.name == $shared_cve then [{"@id": $purl}, {"@id": $shared_purl}] else [{"@id": $purl}] end)
      and .status == "not_affected"
      and .justification == $justification
      and (.impact_statement | type == "string" and length > 0))
  ' "$document" >/dev/null 2>&1; then
    echo "$document: not the one exception the $runtime image is allowed ($allowed_cves on $allowed_purl, not_affected, $allowed_justification, one statement for each CVE)" >&2
    status=1
  fi
done

exit "$status"
