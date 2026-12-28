#!/usr/bin/env python3
"""A loopback platform for the runner's tests (verifier/test/contract.sh and tests/).

Two ways to use it.

As a program, the original form: `fake_platform.py PORT BOOTSTRAP_FILE RESULT_FILE`
answers the bootstrap file on `GET .../bootstrap` once (a second claim answers 409, like
the real single-claim URL) and stores the body of `PUT .../result` to the result file.

As a scenario, for session mode: `fake_platform.py --scenario FILE --port PORT --results DIR
[--log FILE]`, or `Platform(scenario, ...)` from Python. A scenario is a JSON object:

  bootstrap          the object answered on the bootstrap `GET` (once); "@PORT@" inside any
                     string is replaced by the listening port
  next               a list of answers to `GET .../next`, in order: {"status": 200, "job": {...}}
                     or {"status": 204} (or 404, 429, 503, ...), each with an optional
                     "delay_ms"; when the list is used up the answer is `exhausted_status`
  exhausted_status   default 410
  ready_answer       the object answered to `PUT .../ready` (default {})
  setup_done_answer  the object answered to `PUT .../setup_done` (default {})
  setup_done_status  the status of that answer (default 200; the end of setup is then not stored)
  result_statuses    {"<seq>": 410} to refuse a job result
  result_answers     a list of statuses answered to `PUT .../result` in order (the body of a 2xx is stored, any other
                     is refused and not stored), then 200; a 409, 413, 415 and 422 are final for a runner
  validate_result    "lockfile": a result is judged as the platform judges a lockfile result (schema 1, the status
                     words, `ok` with at least one file and the others with none, only the two paths the bootstrap's
                     `lockfile` names, each at most once, non-empty UTF-8 with no NUL, at most 16,000,000 bytes, a
                     `runner` that is the number 7) and refused 422 when it is not; a declared length over
                     20,000,000 bytes is refused 413 and an encoding that is not gzip is refused 415
  lose_answer        names of PUTs whose first answer is lost after the body was stored: "ready",
                     "setup_done" or "result-<seq>"; the connection is closed without a reply, and
                     a repeat of the same PUT is refused with 409 (the one-time URL was used)
  credentials        proxy credentials the platform lists as live: {"user", "password", "kind",
                     "from": "start" | "ready" | "setup_done", "until": "never" | "ready" |
                     "setup_done"}; `POST /authorize` answers whether a credential is live now

Every request is recorded (method, path, query, the size, the content encoding and type, time) in `events` and, with a log file, as a
JSON line. A `PUT` with `Content-Encoding: gzip` is stored inflated. Bodies of `PUT`s are stored in the results directory: ready.json, setup_done.json,
result.json and result-<seq>.json.
"""
import gzip
import http.server
import json
import os
import re
import socketserver
import sys
import threading
import time
import urllib.parse


LOCKFILE_WIRE_MAX = 20_000_000
LOCKFILE_FILE_MAX = 16_000_000


def lockfile_result_problem(body, lockfile):
    """The reason the platform's lockfile result reader would refuse BODY (the decoded JSON), or None."""
    import base64

    if not isinstance(body, dict) or body.get("schema") != 1 or body.get("status") not in ("ok", "failed", "unchanged"):
        return "malformed"
    files = body.get("files", [])
    lockfile = lockfile if isinstance(lockfile, dict) else {}
    expected = [lockfile.get("lockfile_path"), lockfile.get("manifest_path")]
    # A platform that says it takes pnpm-workspace.yaml takes that one file beside the lockfile too.
    if lockfile.get("accepts_workspace_file") is True and str(lockfile.get("lockfile_path", "")).endswith("pnpm-lock.yaml"):
        expected.append(lockfile["lockfile_path"][: -len("pnpm-lock.yaml")] + "pnpm-workspace.yaml")
    if not isinstance(files, list) or len(files) > len(expected):
        return "bad_files"
    seen = []
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not isinstance(entry.get("content_base64"), str):
            return "bad_files"
        if entry["path"] not in expected:
            return "bad_path"
        if entry["path"] in seen:
            return "duplicate_path"
        seen.append(entry["path"])
        try:
            content = base64.b64decode(entry["content_base64"] + "=" * (-len(entry["content_base64"]) % 4), validate=True)
        except ValueError:
            return "bad_base64"
        if not content:
            return "empty_file"
        if len(content) > LOCKFILE_FILE_MAX:
            return "too_large"
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            return "bad_text"
        if b"\x00" in content:
            return "bad_text"
    if body["status"] == "ok" and not files:
        return "no_files"
    if body["status"] != "ok" and files:
        return "unexpected_files"
    excerpt = body.get("excerpt")
    if excerpt is not None and not isinstance(excerpt, str):
        return "malformed"
    runner = body.get("runner")
    if not isinstance(runner, int) or isinstance(runner, bool) or runner != 7:
        return "malformed"
    return None


def _fill(value, port):
    if isinstance(value, str):
        return value.replace("@PORT@", str(port))
    if isinstance(value, list):
        return [_fill(v, port) for v in value]
    if isinstance(value, dict):
        return {k: _fill(v, port) for k, v in value.items()}
    return value


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


class Platform:
    def __init__(self, scenario=None, results_dir=None, log_path=None, port=0, legacy=None):
        self.scenario = scenario or {}
        self.results_dir = results_dir
        self.log_path = log_path
        self.legacy = legacy  # (bootstrap_file, result_file) of the original program
        self.events = []
        self.lock = threading.Lock()
        self.claimed = False
        self.ready_done = False
        self.result_puts = 0
        self.setup_done_done = False
        self.lost = set()
        self.bodies = {}
        self.script = list(self.scenario.get("next", []))
        self._server = _Server(("127.0.0.1", port), self._handler())
        self.port = self._server.server_address[1]
        self._thread = None

    def url(self, path):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def start(self):
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    def serve_forever(self):
        self._server.serve_forever()

    def record(self, **event):
        event["t"] = time.time()
        with self.lock:
            self.events.append(event)
            if self.log_path:
                with open(self.log_path, "a") as handle:
                    handle.write(json.dumps(event) + "\n")

    def requests(self, method=None, suffix=None):
        with self.lock:
            found = list(self.events)
        return [
            e
            for e in found
            if "method" in e
            and (method is None or e["method"] == method)
            and (suffix is None or e["path"].endswith(suffix))
        ]

    def store(self, name, body):
        with self.lock:
            self.bodies[name] = body
        if self.results_dir:
            with open(os.path.join(self.results_dir, name), "wb") as handle:
                handle.write(body)

    def body(self, name):
        with self.lock:
            return json.loads(self.bodies[name])

    def has(self, name):
        with self.lock:
            return name in self.bodies

    def is_live(self, credential):
        started = {"start": True, "ready": self.ready_done, "setup_done": self.setup_done_done}
        ended = {"never": False, "ready": self.ready_done, "setup_done": self.setup_done_done}
        return started[credential.get("from", "start")] and not ended[credential.get("until", "never")]

    def authorize(self, request):
        with self.lock:
            for credential in self.scenario.get("credentials", []):
                if (
                    credential["user"] == request.get("user")
                    and credential["password"] == request.get("password")
                    and self.is_live(credential)
                ):
                    return {"allow": True, "kind": credential["kind"]}
        return {"allow": False}

    def _handler(self):
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, status, body=b"{}"):
                try:
                    self.send_response(status)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    # the runner gave up on a held request (its own time limit): not an error here
                    pass

            def _json(self, status, value):
                self._send(status, json.dumps(value).encode())

            def _body(self):
                length = int(self.headers.get("content-length", "0"))
                return self.rfile.read(length)

            def _note(self, body=b""):
                parts = urllib.parse.urlsplit(self.path)
                platform.record(
                    method=self.command,
                    path=parts.path,
                    query=parts.query,
                    bytes=len(body),
                    encoding=self.headers.get("content-encoding"),
                    content_type=self.headers.get("content-type"),
                )
                return parts

            def do_GET(self):
                parts = self._note()
                path = parts.path
                if path.endswith("/bootstrap"):
                    with platform.lock:
                        already = platform.claimed
                        platform.claimed = True
                    if already:
                        self._send(409, b'{"error":"this URL has already been used"}')
                    elif platform.legacy:
                        with open(platform.legacy[0], "rb") as handle:
                            self._send(200, handle.read())
                    else:
                        self._json(200, _fill(platform.scenario.get("bootstrap", {}), platform.port))
                elif path.endswith("/next"):
                    with platform.lock:
                        entry = platform.script.pop(0) if platform.script else None
                    if entry is None:
                        entry = {"status": platform.scenario.get("exhausted_status", 410)}
                    if entry.get("delay_ms"):
                        time.sleep(entry["delay_ms"] / 1000.0)
                    status = entry.get("status", 200)
                    if status == 200:
                        self._json(200, _fill(entry.get("job", {}), platform.port))
                    else:
                        self._json(status, {"status": status})
                else:
                    self._send(404)

            def _lost(self, name):
                """True when this PUT's answer is to be lost: the first one is (the body was
                stored), a repeat is refused as a second use of a one-time URL."""
                if name not in platform.scenario.get("lose_answer", []):
                    return False
                with platform.lock:
                    seen = name in platform.lost
                    platform.lost.add(name)
                if seen:
                    self._json(409, {"error": "this URL has already been used"})
                    return True
                self.close_connection = True
                return True

            def do_PUT(self):
                body = self._body()
                parts = self._note(body)
                if (self.headers.get("content-encoding") or "").lower() == "gzip":
                    # What a platform that takes `Content-Encoding: gzip` stores: the inflated body.
                    body = gzip.decompress(body)
                path = parts.path
                match = re.search(r"/jobs/(\d+)/result$", path)
                if platform.legacy and path == "/result":
                    with open(platform.legacy[1], "wb") as handle:
                        handle.write(body)
                    self._json(200, {"status": "recorded"})
                elif path.endswith("/ready"):
                    first = "ready" not in platform.lost
                    if first:
                        platform.store("ready.json", body)
                        with platform.lock:
                            platform.ready_done = True
                    if not self._lost("ready"):
                        self._json(200, platform.scenario.get("ready_answer", {}))
                elif path.endswith("/setup_done"):
                    status = platform.scenario.get("setup_done_status", 200)
                    if status == 200 and "setup_done" not in platform.lost:
                        platform.store("setup_done.json", body)
                        with platform.lock:
                            platform.setup_done_done = True
                    if status != 200:
                        self._json(status, {"status": "refused"})
                    elif not self._lost("setup_done"):
                        self._json(200, platform.scenario.get("setup_done_answer", {}))
                elif match:
                    seq = match.group(1)
                    status = platform.scenario.get("result_statuses", {}).get(seq, 200)
                    if status == 200 and "result-%s" % seq not in platform.lost:
                        platform.store("result-%s.json" % seq, body)
                    if status != 200:
                        self._json(status, {"status": "refused"})
                    elif not self._lost("result-%s" % seq):
                        self._json(200, {"status": "recorded"})
                elif path.endswith("/result"):
                    answers = platform.scenario.get("result_answers", [])
                    with platform.lock:
                        status = answers[platform.result_puts] if platform.result_puts < len(answers) else 200
                        platform.result_puts += 1
                    if status == 200 and platform.scenario.get("validate_result") == "lockfile":
                        declared = int(self.headers.get("content-length", "0"))
                        encoding = (self.headers.get("content-encoding") or "").lower()
                        if declared > LOCKFILE_WIRE_MAX:
                            status = 413
                        elif encoding not in ("", "gzip"):
                            status = 415
                        else:
                            try:
                                decoded = json.loads(body)
                                problem = lockfile_result_problem(decoded, platform.scenario.get("bootstrap", {}).get("lockfile", {}))
                            except ValueError:
                                problem = "not valid JSON"
                            if problem:
                                status = 422
                                platform.record(refused=problem)
                            # The platform takes a `failed` result before the end-of-clone message (a refusal made
                            # before anything is cloned) and refuses `ok` and `unchanged` there with 409.
                            if not problem and not platform.setup_done_done and decoded.get("status") != "failed":
                                status = 409
                                platform.record(refused="a result before the end-of-clone message")
                    if status != 200:
                        self._json(status, {"error": "refused"})
                    else:
                        platform.store("result.json", body)
                        self._json(200, {"status": "recorded"})
                else:
                    self._send(404)

            def do_POST(self):
                body = self._body()
                parts = urllib.parse.urlsplit(self.path)
                if parts.path == "/authorize":
                    self._json(200, platform.authorize(json.loads(body or b"{}")))
                else:
                    self._send(404)

            def log_message(self, *_args):
                pass

        return Handler


def main(argv):
    if argv and argv[0] == "--scenario":
        options = {}
        it = iter(argv)
        for name in it:
            options[name] = next(it)
        with open(options["--scenario"]) as handle:
            scenario = json.load(handle)
        platform = Platform(
            scenario,
            results_dir=options["--results"],
            log_path=options.get("--log"),
            port=int(options["--port"]),
        )
    else:
        port, bootstrap_file, result_file = int(argv[0]), argv[1], argv[2]
        platform = Platform(port=port, legacy=(bootstrap_file, result_file))
    platform.serve_forever()


if __name__ == "__main__":
    main(sys.argv[1:])
