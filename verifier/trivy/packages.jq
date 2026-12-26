# Trivy's CycloneDX in, the result document of an image scan out: package names and versions, the
# distribution and the digest, and nothing else of the image (no file path, licence, label, layer
# or configuration). The platform and the forwarder read the same shape.

def prop($name): [(.properties // [])[] | select(.name == "aquasecurity:trivy:" + $name) | .value | strings][0];

def source_version:
  prop("SrcVersion") as $version
  | if $version == null then null
    else
      (prop("SrcEpoch") | if . != null and . != "0" then . + ":" else "" end)
      + $version
      + (prop("SrcRelease") | if . != null and . != "" then "-" + . else "" end)
    end;

def package:
  {purl: .purl}
  + ({source: prop("SrcName"), source_version: source_version, module: prop("Modularitylabel")}
     | with_entries(select(.value != null)));

($ARGS.named.max // 20000) as $max
| [(.components // [])[] | select(.purl | type == "string")] as $all
| {
    schema: 1,
    status: "ok",
    digest: ([(.metadata.component // {}) | prop("RepoDigest") // empty
              | split("@") | last | select(test("\\Asha256:[0-9a-f]{64}\\z"))][0]),
    os: ([(.components // [])[] | select(.type == "operating-system")
          | {family: (.name // ""), version: (.version // "")}][0]),
    package_total: ($all | length),
    truncated: (($all | length) > $max),
    packages: [$all[:$max][] | package]
  }
