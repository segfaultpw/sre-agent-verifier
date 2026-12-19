"""Local package registries for the tests that run a real package manager offline: an npm registry
(packuments and tarballs, served on loopback) and a Go module proxy (a directory of the files
`GOPROXY=file://` reads). Packages can be published after the lockfile fixture was made, which is
what a fix needs: a version the lockfile does not have yet. Standard library only."""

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
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = urllib.parse.unquote(self.path.split("?")[0]).lstrip("/")
                outer.hits.append(path)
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

    def publish(self, name, version, dependencies=None, scripts=None):
        self.packages.setdefault(name, {})[version] = {"dependencies": dependencies or {}, "scripts": scripts or {}}

    def packument(self, name):
        versions = {}
        for version, meta in self.packages[name].items():
            manifest = {"name": name, "version": version, "dependencies": meta["dependencies"]}
            if meta["scripts"]:
                manifest["scripts"] = meta["scripts"]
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
