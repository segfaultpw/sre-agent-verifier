#!/usr/bin/env bash
# Writes an empty Trivy Java index into DIR. Without one, a single JAR in an image ends the whole
# listing ("--skip-java-db-update cannot be specified on the first run"), and the real index is a
# download of hundreds of megabytes. With the empty one Trivy lists a JAR by the Maven coordinates
# it carries and leaves out one that carries none. NextUpdate is far off so that it never expires.
#
#   empty-java-db.sh DIR
set -euo pipefail

dir=${1:?usage: empty-java-db.sh DIR}
mkdir -p "$dir"
rm -f "$dir/trivy-java.db"
sqlite3 "$dir/trivy-java.db" <<'SQL'
CREATE TABLE artifacts(id INTEGER PRIMARY KEY, group_id TEXT, artifact_id TEXT);
CREATE TABLE indices(artifact_id INTEGER, version TEXT, sha1 BLOB, archive_type TEXT);
CREATE UNIQUE INDEX artifacts_idx ON artifacts(artifact_id, group_id);
CREATE INDEX indices_artifact_idx ON indices(artifact_id);
CREATE UNIQUE INDEX indices_sha1_idx ON indices(sha1);
SQL
printf '{"Version":1,"NextUpdate":"2099-01-01T00:00:00Z","UpdatedAt":"2026-12-26T00:00:00Z","DownloadedAt":"2026-12-26T00:00:00Z"}\n' >"$dir/metadata.json"
chmod 0644 "$dir/trivy-java.db" "$dir/metadata.json"
