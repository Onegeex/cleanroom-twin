#!/usr/bin/env python3
"""Cleanroom Twin v2.2 - untrusted parser worker (with isolated OCR).

Runs on the Fly.io Sprite untrusted-sandbox. That Sprite's name does not start
with cleanroom-, so Fly's connector access policy denies it every connector
(Box and OpenRouter). It receives raw untrusted document bytes, extracts every
layer with engine.py inside a temporary directory that is deleted right after,
and returns only structured JSON.

Endpoints (all except /health require header X-Cleanroom-Worker-Key):
  GET  /health
  POST /extract?filename=<name>     body: raw document bytes -> extraction JSON
  GET  /isolation-proof             actively probes the Box and OpenRouter gateways
"""
import hmac
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP_DIR)
sys.path.insert(0, os.path.join(APP_DIR, "vendor"))
import engine  # noqa: E402
import ocr  # noqa: E402

PORT = int(os.environ.get("PORT", "8080"))
KEY_FILE = os.environ.get("WORKER_KEY_FILE", os.path.join(APP_DIR, ".worker-key"))
MAX_BYTES = 25 * 1024 * 1024
BOX_PROBE = "http://sprite.internal/v1/gateway/box/byP98erZpELnXYUWknHazA/2.0/users/me"
OPENROUTER_PROBE = "http://sprite.internal/v1/gateway/openrouter/GiMIhll46IqRy2qug3gzBQ/v1/models"
VERSION = "2.2.0"


def worker_key():
    try:
        with open(KEY_FILE) as fh:
            return fh.read().strip()
    except FileNotFoundError:
        return None


def probe(url):
    t0 = time.time()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=15) as r:
            body = r.read(300).decode("utf-8", "replace")
            return {"url": url, "status": r.status, "body": body, "latency_ms": int((time.time() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code, "body": e.read(300).decode("utf-8", "replace"), "latency_ms": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"url": url, "status": None, "error": repr(e), "latency_ms": int((time.time() - t0) * 1000)}


def _pypdf_version():
    try:
        import pypdf
        return pypdf.__version__
    except Exception:
        return None


def isolation_proof():
    box = probe(BOX_PROBE)
    orr = probe(OPENROUTER_PROBE)
    try:
        with urllib.request.urlopen("http://sprite.internal/v1/gateway/list", timeout=10) as r:
            d = json.loads(r.read())
            connectors = {"connections": [c.get("provider") for c in d.get("connections", [])],
                          "restricted": [c.get("provider") for c in d.get("restricted", [])]}
    except Exception as e:
        connectors = {"error": repr(e)}
    return {
        "sprite": os.environ.get("SPRITE_NAME", socket.gethostname()),
        "role": "untrusted parser worker (raw document bytes are parsed only here)",
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "box_gateway_probe": box,
        "openrouter_gateway_probe": orr,
        "box_blocked_403": box.get("status") == 403,
        "openrouter_blocked_403": orr.get("status") == 403,
        "platform_boundary_enforced": box.get("status") == 403 and orr.get("status") == 403,
        "connector_visibility": connectors,
        "env_variable_names": sorted(os.environ.keys()),
        "pypdf_version": _pypdf_version(),
        "ocr": {"tesseract": ocr.tesseract_version(), "tools": ocr.available(), "languages": ocr.OCR_LANGS,
                "location": "untrusted-sandbox only (inside the per-job temp dir)"},
    }


def extract(data, filename):
    tmp = tempfile.mkdtemp(prefix="cleanroom-extract-")
    t0 = time.time()
    try:
        path = os.path.join(tmp, "document.bin")
        with open(path, "wb") as fh:
            fh.write(data)
        result = engine.analyze(path, filename)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    result.pop("_isolation", None)
    result["worker"] = {
        "sprite": os.environ.get("SPRITE_NAME", socket.gethostname()),
        "service": "cleanroom-sandbox-worker",
        "version": VERSION,
        "pypdf_version": _pypdf_version(),
        "temp_dir_deleted": not os.path.exists(tmp),
        "extract_ms": int((time.time() - t0) * 1000),
    }
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "CleanroomWorker/" + VERSION

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), fmt % args))

    def send_json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def authorized(self):
        key = worker_key()
        got = self.headers.get("X-Cleanroom-Worker-Key", "")
        return bool(key) and hmac.compare_digest(got.encode(), key.encode())

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/health":
            return self.send_json({"ok": True, "service": "cleanroom-sandbox-worker", "version": VERSION,
                                   "sprite": os.environ.get("SPRITE_NAME")})
        if not self.authorized():
            return self.send_json({"error": "unauthorized"}, 401)
        if path == "/isolation-proof":
            return self.send_json(isolation_proof())
        return self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if not self.authorized():
            return self.send_json({"error": "unauthorized"}, 401)
        if parsed.path != "/extract":
            return self.send_json({"error": "not found"}, 404)
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return self.send_json({"error": "empty body"}, 400)
        if length > MAX_BYTES:
            return self.send_json({"error": "document too large"}, 413)
        data = self.rfile.read(length)
        q = urllib.parse.parse_qs(parsed.query)
        filename = os.path.basename((q.get("filename") or ["document"])[0])[:180]
        try:
            return self.send_json(extract(data, filename))
        except Exception as e:
            return self.send_json({"error": "extraction failed: %s: %s" % (type(e).__name__, e)}, 500)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("cleanroom-sandbox-worker listening on :%d" % PORT, flush=True)
    srv.serve_forever()
