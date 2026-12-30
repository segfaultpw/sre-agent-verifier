"""Local package registries for the tests that run a real package manager offline: an npm registry
(packuments and tarballs, served on loopback), a Go module proxy (a directory of the files
`GOPROXY=file://` reads), a Python simple index (wheels, and source distributions whose build leaves a
marker), a sparse Cargo index and a RubyGems compact index. Packages can be published after the lockfile
fixture was made, which is what a fix needs: a version the lockfile does not have yet. Standard library
only."""

import base64
import gzip
import hashlib
import http.server
import io
import json
import socketserver
import tarfile
import threading
import urllib.parse
import zipfile


class NpmRegistry:
    def __init__(self):
        self.packages = {}
        self.tarballs = {}
        self._archives = {}
        self.hits = []
        # Set to a status (403) and every request is refused with it, as a private registry refuses
        # a client with no credential.
        self.refuse = None
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = urllib.parse.unquote(self.path.split("?")[0]).lstrip("/")
                outer.hits.append(path)
                if outer.refuse:
                    self.send_response(outer.refuse)
                    self.end_headers()
                    return
                if "/-/" in path:
                    data = outer.tarballs.get(path)
                    if data is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if path in outer.packages:
                    body = json.dumps(outer.packument(path)).encode()
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *_args):
                pass

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self):
        return "http://127.0.0.1:%d/" % self.port

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def publish(self, name, version, dependencies=None, scripts=None, extra=None):
        """`extra` is more of the manifest, such as peerDependencies."""
        self.packages.setdefault(name, {})[version] = {"dependencies": dependencies or {}, "scripts": scripts or {}, "extra": extra or {}}

    def packument(self, name):
        versions = {}
        for version, meta in self.packages[name].items():
            manifest = {"name": name, "version": version, "dependencies": meta["dependencies"]}
            if meta["scripts"]:
                manifest["scripts"] = meta["scripts"]
            manifest.update(meta["extra"])
            data = self._archives.get((name, version))
            if data is None:
                # Built once, with no time in it: a lockfile records the archive's hash, and a second
                # request must answer the same bytes.
                buffer = io.BytesIO()
                with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as compressed:
                    with tarfile.open(fileobj=compressed, mode="w") as tar:
                        body = json.dumps(manifest).encode()
                        info = tarfile.TarInfo("package/package.json")
                        info.size = len(body)
                        tar.addfile(info, io.BytesIO(body))
                data = self._archives[(name, version)] = buffer.getvalue()
            key = "%s/-/%s-%s.tgz" % (name, name.split("/")[-1], version)
            self.tarballs[key] = data
            versions[version] = dict(
                manifest,
                dist={
                    "tarball": self.url() + key,
                    "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
                    "shasum": hashlib.sha1(data).hexdigest(),
                },
            )
        latest = sorted(versions, key=lambda v: [int(p) for p in v.split(".")])[-1]
        return {"name": name, "dist-tags": {"latest": latest}, "versions": versions}


class GoProxy:
    """A directory GOPROXY=file://<dir> reads: <module>/@v/list, <version>.info, .mod and .zip."""

    def __init__(self, root):
        self.root = root

    def url(self):
        return "file://%s" % self.root

    def publish(self, module, version, requires=()):
        base = self.root / module / "@v"
        base.mkdir(parents=True, exist_ok=True)
        mod = "module %s\n\ngo 1.21\n" % module
        if requires:
            mod += "\nrequire (\n" + "".join("\t%s v%s\n" % (m, v) for m, v in requires) + ")\n"
        (base / ("v%s.mod" % version)).write_text(mod)
        (base / ("v%s.info" % version)).write_text(json.dumps({"Version": "v" + version, "Time": "2026-01-01T00:00:00Z"}))
        with zipfile.ZipFile(base / ("v%s.zip" % version), "w") as archive:
            prefix = "%s@v%s/" % (module, version)
            archive.writestr(prefix + "go.mod", mod)
            archive.writestr(prefix + "leaf.go", "package leaf\n\nconst Version = \"%s\"\n" % version)
        versions = sorted(p.name[1:-5] for p in base.glob("v*.info"))
        (base / "list").write_text("".join("v%s\n" % v for v in versions))


class _Static:
    """A loopback HTTP server that answers GET and HEAD from `self.route(path)`: (content type, bytes) or None."""

    def __init__(self):
        self.hits = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self, body=True):
                path = urllib.parse.unquote(self.path.split("?")[0])
                outer.hits.append(path)
                found = outer.route(path)
                if found is None:
                    self.send_response(404)
                    self.send_header("content-length", "0")
                    self.end_headers()
                    return
                kind, data = found
                self.send_response(200)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                if body:
                    self.wfile.write(data)

            def do_HEAD(self):
                self.do_GET(body=False)

            def log_message(self, *_args):
                pass

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self):
        return "http://127.0.0.1:%d" % self.port

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def _tar_gz(files):
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as tar:
            for name, body in files:
                data = body.encode()
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class PyPIIndex(_Static):
    """A PEP 503 simple index. `publish` adds a wheel; `publish_sdist` a source distribution only, whose
    setup.py writes `marker` when something builds it."""

    def __init__(self):
        self.files = {}
        super().__init__()

    def simple(self):
        return self.url() + "/simple"

    def publish(self, name, version, requires=()):
        module = name.replace("-", "_")
        dist = "%s-%s.dist-info" % (module, version)
        metadata = "Metadata-Version: 2.1\nName: %s\nVersion: %s\n" % (name, version)
        metadata += "".join("Requires-Dist: %s\n" % r for r in requires)
        entries = [
            ("%s/__init__.py" % module, ""),
            (dist + "/METADATA", metadata),
            (dist + "/WHEEL", "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
        ]
        record = ""
        for path, body in entries:
            digest = base64.urlsafe_b64encode(hashlib.sha256(body.encode()).digest()).rstrip(b"=").decode()
            record += "%s,sha256=%s,%d\n" % (path, digest, len(body.encode()))
        record += dist + "/RECORD,,\n"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as wheel:
            for path, body in entries + [(dist + "/RECORD", record)]:
                wheel.writestr(zipfile.ZipInfo(path, (2026, 1, 1, 0, 0, 0)), body)
        self.files.setdefault(name, {})["%s-%s-py3-none-any.whl" % (module, version)] = buffer.getvalue()

    def publish_sdist(self, name, version, marker):
        base = "%s-%s" % (name, version)
        setup = "open(%r, 'w').write('built')\nfrom setuptools import setup\nsetup(name=%r, version=%r)\n" % (str(marker), name, version)
        files = [(base + "/setup.py", setup), (base + "/PKG-INFO", "Metadata-Version: 2.1\nName: %s\nVersion: %s\n" % (name, version))]
        self.files.setdefault(name, {})[base + ".tar.gz"] = _tar_gz(files)

    def route(self, path):
        parts = [p for p in path.split("/") if p]
        if len(parts) == 2 and parts[0] == "simple":
            found = self.files.get(parts[1])
            if found is None:
                return None
            links = "".join(
                '<a href="/files/%s/%s#sha256=%s">%s</a><br/>' % (parts[1], f, hashlib.sha256(d).hexdigest(), f)
                for f, d in sorted(found.items())
            )
            return "text/html", ("<!DOCTYPE html><html><body>%s</body></html>" % links).encode()
        if len(parts) == 3 and parts[0] == "files":
            data = self.files.get(parts[1], {}).get(parts[2])
            return None if data is None else ("application/octet-stream", data)
        return None


class CargoIndex(_Static):
    """A sparse registry, used as a replacement of crates.io (only `cargo update`, which reads the index
    and downloads no crate)."""

    def __init__(self):
        self.crates = {}
        super().__init__()

    def publish(self, name, version, deps=()):
        entry = {
            "name": name,
            "vers": version,
            "deps": [
                {"name": n, "req": r, "features": [], "optional": False, "default_features": True, "target": None, "kind": "normal"}
                for n, r in deps
            ],
            "cksum": hashlib.sha256(("%s-%s" % (name, version)).encode()).hexdigest(),
            "features": {},
            "yanked": False,
        }
        self.crates.setdefault(name, []).append(entry)

    def config(self):
        """The CARGO_HOME/config.toml that puts this index in the place of crates.io."""
        return (
            '[source.crates-io]\nreplace-with = "local"\n\n[source.local]\nregistry = "sparse+%s/index/"\n' % self.url()
        )

    def route(self, path):
        parts = [p for p in path.split("/") if p]
        if parts == ["index", "config.json"]:
            return "application/json", json.dumps({"dl": self.url() + "/dl"}).encode()
        if parts and parts[0] == "index":
            found = self.crates.get(parts[-1])
            if found is not None:
                return "text/plain", "".join(json.dumps(e) + "\n" for e in found).encode()
        return None


class GemIndex(_Static):
    """A compact index (`/versions`, `/info/<gem>`), which is all `bundle lock` reads."""

    def __init__(self):
        self.gems = {}
        super().__init__()

    def publish(self, name, version, deps=()):
        self.gems.setdefault(name, []).append((version, tuple(deps)))

    def info(self, name):
        lines = ["---"]
        for version, deps in self.gems[name]:
            needs = ",".join("%s:%s" % (n, r.replace(", ", "&")) for n, r in deps)
            digest = hashlib.sha256(("%s-%s" % (name, version)).encode()).hexdigest()
            lines.append("%s %s|checksum:%s" % (version, needs, digest))
        return "\n".join(lines) + "\n"

    def route(self, path):
        parts = [p for p in path.split("/") if p]
        if parts == ["versions"]:
            body = "created_at: 2026-01-01T00:00:00Z\n---\n"
            for name in sorted(self.gems):
                body += "%s %s %s\n" % (name, ",".join(v for v, _ in self.gems[name]), hashlib.md5(self.info(name).encode()).hexdigest())
            return "text/plain", body.encode()
        if parts == ["names"]:
            return "text/plain", ("---\n" + "".join(n + "\n" for n in sorted(self.gems))).encode()
        if len(parts) == 2 and parts[0] == "info" and parts[1] in self.gems:
            return "text/plain", self.info(parts[1]).encode()
        return None


class ComposerRepo(_Static):
    """A Composer repository (packages.json and one metadata file per package) with security advisories in
    that metadata, as Packagist gives them. `publish` adds a version, `advise` flags a range of one."""

    def __init__(self):
        super().__init__()
        self.packages = {}
        self.advisories = {}

    def publish(self, name, version, require=None, replace=None):
        entry = {"name": name, "version": version, "dist": {"type": "zip", "url": "%s/dist/%s-%s.zip" % (self.url(), name.replace("/", "-"), version)}}
        if require:
            entry["require"] = require
        if replace:
            entry["replace"] = replace
        self.packages.setdefault(name, []).append(entry)

    def advise(self, name, affected):
        self.advisories.setdefault(name, []).append({"advisoryId": "PKSA-%s" % name.replace("/", "-"), "packageName": name, "affectedVersions": affected})

    def route(self, path):
        if path == "/packages.json":
            body = {"packages": [], "metadata-url": "/p2/%package%.json", "available-packages": sorted(self.packages), "security-advisories": {"metadata": True}}
        elif path.startswith("/p2/") and path.endswith(".json") and path[4:-5] in self.packages:
            name = path[4:-5]
            body = {"packages": {name: self.packages[name]}, "security-advisories": self.advisories.get(name, [])}
        else:
            return None
        return "application/json", json.dumps(body).encode()
