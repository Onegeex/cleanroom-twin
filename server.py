#!/usr/bin/env python3
"""Cleanroom Twin - zero-secret Box document quarantine service for Fly.io Sprites.

Stdlib only (plus pypdf when available). Serves the dashboard and JSON API on :8080.
All Box access goes through the Sprites Box connector gateway on sprite.internal;
the Sprite never holds a Box token.
"""
import datetime as dt
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import samples  # noqa: E402
import sandbox  # noqa: E402

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(APP_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "ledger.sqlite")
PORT = int(os.environ.get("PORT", "8080"))
CONNECTOR_ID = os.environ.get("BOX_CONNECTOR_ID", "byP98erZpELnXYUWknHazA")
GATEWAY = os.environ.get("BOX_GATEWAY", "http://sprite.internal/v1/gateway/box/" + CONNECTOR_ID)
GATEWAY_LIST = "http://sprite.internal/v1/gateway/list"
WATCH_INTERVAL = int(os.environ.get("WATCH_INTERVAL", "30"))
MAX_UPLOAD = 25 * 1024 * 1024
SUBFOLDERS = ["Inbox", "Archive", "Quarantine", "Results"]
VERSION = "1.0.0"

os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)


def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# ------------------------------------------------------------------ Box client
class BoxError(Exception):
    def __init__(self, status, body):
        super().__init__("Box gateway HTTP %s: %s" % (status, body[:300]))
        self.status = status
        self.body = body


class Box:
    def __init__(self, base=GATEWAY):
        self.base = base.rstrip("/")

    def req(self, method, path, body=None, headers=None, timeout=40):
        url = path if path.startswith("http") else self.base + path
        h = {"Accept": "application/json"}
        h.update(headers or {})
        r = urllib.request.Request(url, data=body, method=method, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def json(self, method, path, payload=None):
        body = None
        headers = {}
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        st, data, _ = self.req(method, path, body, headers)
        try:
            parsed = json.loads(data.decode() or "null")
        except ValueError:
            parsed = {"raw": data[:300].decode("latin-1")}
        return st, parsed

    def me(self):
        return self.json("GET", "/2.0/users/me")

    def items(self, folder_id):
        out, offset = [], 0
        while True:
            st, d = self.json("GET", "/2.0/folders/%s/items?limit=1000&offset=%d&fields=id,name,type,sha1,size,created_at,modified_at" % (folder_id, offset))
            if st != 200:
                raise BoxError(st, json.dumps(d))
            out.extend(d.get("entries", []))
            offset += len(d.get("entries", []))
            if offset >= d.get("total_count", 0) or not d.get("entries"):
                return out

    def ensure_folder(self, name, parent):
        for it in self.items(parent):
            if it["type"] == "folder" and it["name"] == name:
                return it["id"], False
        st, d = self.json("POST", "/2.0/folders", {"name": name, "parent": {"id": str(parent)}})
        if st == 201:
            return d["id"], True
        if st == 409:
            for c in d.get("context_info", {}).get("conflicts", []):
                return c["id"], False
        raise BoxError(st, json.dumps(d))

    def download(self, file_id):
        st, data, _ = self.req("GET", "/2.0/files/%s/content" % file_id, timeout=120)
        if st != 200:
            raise BoxError(st, data.decode("latin-1"))
        return data

    @staticmethod
    def _multipart(attributes, filename, content):
        boundary = "----cleanroom" + uuid.uuid4().hex
        parts = []
        parts.append(("--%s\r\nContent-Disposition: form-data; name=\"attributes\"\r\n\r\n%s\r\n" % (boundary, json.dumps(attributes))).encode())
        safe = filename.replace('"', "'")
        parts.append(("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n" % (boundary, safe)).encode())
        parts.append(content)
        parts.append(("\r\n--%s--\r\n" % boundary).encode())
        return b"".join(parts), "multipart/form-data; boundary=" + boundary

    def upload(self, folder_id, filename, content):
        """Upload; on name conflict upload a new version of the existing file. Returns (file, action)."""
        body, ctype = self._multipart({"name": filename, "parent": {"id": str(folder_id)}}, filename, content)
        st, data, _ = self.req("POST", "/upload/files/content", body, {"Content-Type": ctype}, timeout=120)
        if st == 201:
            return json.loads(data)["entries"][0], "uploaded"
        if st == 409:
            d = json.loads(data)
            conflicts = d.get("context_info", {}).get("conflicts", [])
            if conflicts:
                fid = conflicts[0]["id"]
                body, ctype = self._multipart({}, filename, content)
                st2, data2, _ = self.req("POST", "/upload/files/%s/content" % fid, body, {"Content-Type": ctype}, timeout=120)
                if st2 == 201:
                    return json.loads(data2)["entries"][0], "new_version"
                raise BoxError(st2, data2.decode("latin-1"))
        raise BoxError(st, data.decode("latin-1"))

    def file_info(self, file_id):
        return self.json("GET", "/2.0/files/%s?fields=id,name,parent,sha1,size" % file_id)


box = Box()
FOLDERS = {}
FOLDER_LOCK = threading.Lock()


def ensure_workspace(force=False):
    with FOLDER_LOCK:
        if FOLDERS and not force:
            return FOLDERS
        root, _ = box.ensure_folder("Cleanroom", "0")
        FOLDERS["Cleanroom"] = root
        for sub in SUBFOLDERS:
            fid, _ = box.ensure_folder(sub, root)
            FOLDERS[sub] = fid
        return dict(FOLDERS)


# ------------------------------------------------------------------ ledger
DB_LOCK = threading.Lock()


def db():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with DB_LOCK, db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS jobs (
            job_id TEXT PRIMARY KEY, created_at TEXT, source TEXT, filename TEXT, sha256 TEXT,
            document_type TEXT, verdict TEXT, risk_score INTEGER, findings_count INTEGER,
            findings_json TEXT, verdict_json TEXT, duration_ms INTEGER,
            inbox_file_id TEXT, filed_file_id TEXT, filed_folder TEXT, result_file_id TEXT,
            sandbox_id TEXT, status TEXT, error TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS processed (
            file_id TEXT PRIMARY KEY, sha1 TEXT, job_id TEXT, processed_at TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, kind TEXT, detail TEXT)""")


def log_event(kind, detail):
    try:
        with DB_LOCK, db() as c:
            c.execute("INSERT INTO events (at, kind, detail) VALUES (?,?,?)", (now_iso(), kind, str(detail)[:1000]))
    except Exception:
        pass


def save_job(rec):
    cols = list(rec.keys())
    with DB_LOCK, db() as c:
        c.execute("INSERT OR REPLACE INTO jobs (%s) VALUES (%s)" % (",".join(cols), ",".join("?" * len(cols))), [rec[k] for k in cols])


def mark_processed(file_id, sha1, job_id):
    with DB_LOCK, db() as c:
        c.execute("INSERT OR REPLACE INTO processed (file_id, sha1, job_id, processed_at) VALUES (?,?,?,?)", (file_id, sha1, job_id, now_iso()))


def processed_map():
    with DB_LOCK, db() as c:
        return {r["file_id"]: r["sha1"] for r in c.execute("SELECT file_id, sha1 FROM processed")}


def job_rows(limit=50):
    with DB_LOCK, db() as c:
        rows = c.execute("SELECT job_id, created_at, source, filename, sha256, document_type, verdict, risk_score, findings_count, duration_ms, inbox_file_id, filed_file_id, filed_folder, result_file_id, sandbox_id, status, error FROM jobs ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def job_detail(job_id):
    with DB_LOCK, db() as c:
        r = c.execute("SELECT verdict_json FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return json.loads(r["verdict_json"]) if r and r["verdict_json"] else None


def ledger_stats():
    with DB_LOCK, db() as c:
        row = c.execute("SELECT COUNT(*) n, SUM(verdict='CLEAN') clean, SUM(verdict='SUSPICIOUS') suspicious, SUM(verdict='QUARANTINED') quarantined, AVG(duration_ms) avg_ms FROM jobs WHERE status='done'").fetchone()
        return {"jobs": row["n"] or 0, "clean": row["clean"] or 0, "suspicious": row["suspicious"] or 0,
                "quarantined": row["quarantined"] or 0, "avg_duration_ms": int(row["avg_ms"] or 0)}


# ------------------------------------------------------------------ pipeline
JOB_LOCK = threading.Lock()
STATE = {"watcher": {"interval_s": WATCH_INTERVAL, "last_scan_at": None, "last_scan_found": 0, "scans": 0, "running": False},
         "started_at": now_iso()}


def box_link_file(fid):
    return "https://app.box.com/file/%s" % fid if fid else None


def box_link_folder(fid):
    return "https://app.box.com/folder/%s" % fid if fid else None


def safe_name(name):
    name = os.path.basename(name or "document")
    name = re.sub(r"[\\/\x00-\x1f]", "_", name).strip() or "document"
    return name[:180]


def split_name(filename):
    stem, ext = os.path.splitext(filename)
    return stem, ext


def process_bytes(data, filename, source, inbox_file=None):
    """Run one document through the cleanroom. inbox_file: dict with id/sha1 if already in Box Inbox."""
    filename = safe_name(filename)
    job_id = "job-" + uuid.uuid4().hex[:10]
    t0 = time.time()
    with JOB_LOCK:
        folders = ensure_workspace()
        if inbox_file is None:
            inbox_file, _ = box.upload(folders["Inbox"], filename, data)
        # 1. analyse inside the ephemeral sandbox
        analysis, proof = sandbox.run_in_sandbox(data, filename)
        verdict = analysis["verdict"]
        dest = "Archive" if verdict == "CLEAN" else "Quarantine"
        stem, ext = split_name(filename)
        # 2. file a copy of the original into Archive / Quarantine.
        #    The Sprites Box gateway does not allow move (PUT), copy or delete, so the
        #    original stays in Inbox (tracked as processed in the ledger) and an exact
        #    copy is written to the destination folder.
        filed_name = filename
        try:
            filed, filed_action = box.upload(folders[dest], filed_name, data)
        except BoxError:
            filed_name = "%s-%s%s" % (stem, job_id, ext)
            filed, filed_action = box.upload(folders[dest], filed_name, data)
        filed_sha_ok = None
        try:
            filed_sha_ok = hashlib.sha1(data).hexdigest() == filed.get("sha1")
        except Exception:
            pass
        duration_ms = int((time.time() - t0) * 1000)
        result_name = "%s-verdict.json" % stem
        verdict_doc = {
            "schema": "cleanroom-twin/verdict/v1",
            "job_id": job_id,
            "inspected_at": now_iso(),
            "source": source,
            "filename": filename,
            "verdict": verdict,
            "risk_score": analysis["risk_score"],
            "document_type": analysis["document_type"],
            "extracted_fields": analysis["extracted_fields"],
            "findings": analysis["findings"],
            "layers": analysis["layers"],
            "sha256": analysis["sha256"],
            "file_info": analysis.get("file_info"),
            "isolation_proof": proof,
            "box_links": {
                "inbox_original": {"file_id": inbox_file["id"], "name": inbox_file.get("name"), "url": box_link_file(inbox_file["id"]),
                                   "note": "Original stays in Inbox: the Box connector gateway does not permit move/delete. Marked processed in the ledger so it is not re-scanned."},
                "filed_copy": {"folder": "Cleanroom/" + dest, "folder_id": folders[dest], "file_id": filed["id"], "name": filed.get("name"),
                               "url": box_link_file(filed["id"]), "folder_url": box_link_folder(folders[dest]),
                               "action": filed_action, "sha1_matches_original": filed_sha_ok},
                "result": {"folder": "Cleanroom/Results", "folder_id": folders["Results"], "name": result_name},
            },
            "disposition": {"filed_to": "Box:/Cleanroom/" + dest, "rule": "CLEAN -> Archive; SUSPICIOUS or QUARANTINED -> Quarantine"},
            "engine": analysis.get("engine"),
            "timing_ms": duration_ms,
        }
        result_file, result_action = box.upload(folders["Results"], result_name, json.dumps(verdict_doc, indent=2, ensure_ascii=False).encode())
        verdict_doc["box_links"]["result"].update({"file_id": result_file["id"], "url": box_link_file(result_file["id"]), "action": result_action})
        duration_ms = int((time.time() - t0) * 1000)
        verdict_doc["timing_ms"] = duration_ms
        mark_processed(inbox_file["id"], inbox_file.get("sha1") or hashlib.sha1(data).hexdigest(), job_id)
        save_job({
            "job_id": job_id, "created_at": verdict_doc["inspected_at"], "source": source, "filename": filename,
            "sha256": analysis["sha256"], "document_type": analysis["document_type"], "verdict": verdict,
            "risk_score": analysis["risk_score"], "findings_count": len(analysis["findings"]),
            "findings_json": json.dumps(analysis["findings"], ensure_ascii=False),
            "verdict_json": json.dumps(verdict_doc, ensure_ascii=False), "duration_ms": duration_ms,
            "inbox_file_id": inbox_file["id"], "filed_file_id": filed["id"], "filed_folder": dest,
            "result_file_id": result_file["id"], "sandbox_id": proof.get("sandbox_id"), "status": "done", "error": None,
        })
        log_event("job", "%s %s -> %s (%s)" % (job_id, filename, verdict, dest))
        return verdict_doc


def scan_inbox(trigger="manual"):
    found = []
    with JOB_LOCK:
        folders = ensure_workspace()
        items = [i for i in box.items(folders["Inbox"]) if i["type"] == "file"]
        done = processed_map()
        pending = [i for i in items if done.get(i["id"]) != i.get("sha1")]
    for it in pending:
        try:
            data = box.download(it["id"])
            v = process_bytes(data, it["name"], "inbox-" + trigger, inbox_file=it)
            found.append({"job_id": v["job_id"], "filename": it["name"], "verdict": v["verdict"], "risk_score": v["risk_score"]})
        except Exception as e:
            log_event("error", "scan %s: %s" % (it.get("name"), e))
            found.append({"filename": it.get("name"), "error": str(e)})
    STATE["watcher"]["last_scan_at"] = now_iso()
    STATE["watcher"]["last_scan_found"] = len(found)
    STATE["watcher"]["scans"] += 1
    return found


def watcher_loop():
    time.sleep(5)
    while True:
        STATE["watcher"]["running"] = True
        try:
            scan_inbox("watcher")
        except Exception as e:
            log_event("error", "watcher: %s" % e)
        time.sleep(WATCH_INTERVAL)


# ------------------------------------------------------------------ status
SECRET_NAME_RX = re.compile(r"(token|secret|password|passwd|api_?key|credential|box_?(?:dev|access)|private_?key|auth)", re.I)


def zero_secret_proof(gateway_status):
    names = sorted(os.environ.keys())
    suspicious = [n for n in names if SECRET_NAME_RX.search(n)]
    token_like_values = 0
    for n, v in os.environ.items():
        if re.search(r"\b(fm2_|fo1_|Bearer\s)", v or ""):
            token_like_values += 1
    return {
        "env_variable_names": names,
        "credential_like_env_names": suspicious,
        "token_like_env_values": token_like_values,
        "box_token_present_in_env": bool(suspicious) or token_like_values > 0,
        "box_gateway": GATEWAY,
        "box_gateway_status": gateway_status,
        "zero_secret": (not suspicious) and token_like_values == 0 and gateway_status == 200,
        "explanation": "Box credentials are held by the Sprites connector gateway (access policy: Sprite name prefix 'cleanroom-'). Requests to sprite.internal carry no Authorization header; the gateway attaches the credential.",
    }


def status():
    out = {"service": "cleanroom-twin", "version": VERSION, "sprite": os.environ.get("SPRITE_NAME", "cleanroom-home"), "time": now_iso()}
    st, me = box.me()
    out["box"] = {"connected": st == 200, "status": st, "user": me.get("name") if isinstance(me, dict) else None,
                  "login": me.get("login") if isinstance(me, dict) else None, "connector_id": CONNECTOR_ID}
    folders = {}
    all_exist = False
    try:
        f = ensure_workspace(force=True)
        for name in ["Cleanroom"] + SUBFOLDERS:
            its = box.items(f[name])
            folders[name] = {"id": f[name], "items": len(its), "files": len([i for i in its if i["type"] == "file"]),
                             "url": box_link_folder(f[name])}
        if "Inbox" in f:
            done = processed_map()
            inbox_files = [i for i in box.items(f["Inbox"]) if i["type"] == "file"]
            folders["Inbox"]["pending"] = len([i for i in inbox_files if done.get(i["id"]) != i.get("sha1")])
            folders["Inbox"]["processed"] = len(inbox_files) - folders["Inbox"]["pending"]
        all_exist = all(n in f for n in ["Cleanroom"] + SUBFOLDERS)
    except Exception as e:
        out["folder_error"] = str(e)
    out["folders"] = folders
    out["all_folders_exist"] = all_exist
    out["zero_secret_proof"] = zero_secret_proof(st)
    out["isolation"] = sandbox.probe_sandbox()
    out["isolation"]["mechanism"] = "ephemeral_linux_sandbox"
    out["isolation"]["real_sprite_fork"] = False
    out["watcher"] = STATE["watcher"]
    out["ledger"] = ledger_stats()
    out["box_gateway_capabilities"] = {
        "upload": "POST /upload/files/content (201)",
        "new_version": "POST /upload/files/{id}/content (201)",
        "move_put": "403 endpoint is not supported by the Box connector",
        "copy": "403 endpoint is not supported by the Box connector",
        "delete": "403 endpoint is not supported by the Box connector",
        "filing_strategy": "copy original into Archive/Quarantine; original remains in Inbox and is marked processed",
    }
    return out


# ------------------------------------------------------------------ multipart parsing
def parse_multipart(body, content_type):
    m = re.search(r'boundary="?([^";]+)"?', content_type or "")
    if not m:
        raise ValueError("missing multipart boundary")
    boundary = ("--" + m.group(1)).encode()
    files = []
    for part in body.split(boundary):
        if not part or part in (b"--", b"--\r\n") or part.startswith(b"--"):
            continue
        part = part.lstrip(b"\r\n")
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        hm = re.search(rb'filename="([^"]*)"', head)
        if hm:
            files.append((hm.group(1).decode("utf-8", "replace"), content))
    return files


# ------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "CleanroomTwin/" + VERSION

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (now_iso(), fmt % args))

    def send_json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_file(self, path, ctype):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except FileNotFoundError:
            return self.send_json({"error": "not found"}, 404)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                return self.send_file(os.path.join(APP_DIR, "static", "index.html"), "text/html; charset=utf-8")
            if path == "/api/status":
                return self.send_json(status())
            if path == "/api/health":
                return self.send_json({"ok": True, "time": now_iso()})
            if path == "/api/jobs":
                return self.send_json({"jobs": job_rows(100), "stats": ledger_stats()})
            m = re.match(r"^/api/jobs/([\w-]+)$", path)
            if m:
                d = job_detail(m.group(1))
                return self.send_json(d if d else {"error": "not found"}, 200 if d else 404)
            if path == "/api/ledger":
                with DB_LOCK, db() as c:
                    ev = [dict(r) for r in c.execute("SELECT at, kind, detail FROM events ORDER BY id DESC LIMIT 50")]
                return self.send_json({"jobs": job_rows(200), "events": ev, "stats": ledger_stats()})
            if path.startswith("/samples/"):
                key = path.split("/")[-1]
                mp = {"clean-invoice.pdf": samples.clean_invoice_pdf, "poisoned-invoice.pdf": samples.poisoned_invoice_pdf,
                      "poisoned-invoice.html": samples.poisoned_invoice_html}
                if key in mp:
                    data = mp[key]()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/pdf" if key.endswith(".pdf") else "text/html; charset=utf-8")
                    self.send_header("Content-Disposition", 'attachment; filename="%s"' % key)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
            return self.send_json({"error": "not found"}, 404)
        except Exception as e:
            traceback.print_exc()
            return self.send_json({"error": str(e)}, 500)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_UPLOAD:
                return self.send_json({"error": "file too large (max 25 MiB)"}, 413)
            body = self.rfile.read(length) if length else b""
            if path in ("/api/demo/clean", "/api/demo/poisoned", "/api/demo/poisoned-html"):
                key = path.rsplit("/", 1)[1]
                stem, ext, fn = samples.SAMPLES[key]
                stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
                name = "%s-%s.%s" % (stem, stamp, ext)
                return self.send_json(process_bytes(fn(), name, "demo-" + key))
            if path == "/api/scan":
                return self.send_json({"scanned": scan_inbox("manual"), "watcher": STATE["watcher"]})
            if path == "/api/upload":
                ctype = self.headers.get("Content-Type", "")
                if ctype.startswith("multipart/form-data"):
                    files = parse_multipart(body, ctype)
                    if not files:
                        return self.send_json({"error": "no file in upload"}, 400)
                    fname, data = files[0]
                else:
                    q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                    fname = self.headers.get("X-Filename") or (q.get("filename") or ["upload.bin"])[0]
                    data = body
                if not data:
                    return self.send_json({"error": "empty file"}, 400)
                return self.send_json(process_bytes(data, urllib.parse.unquote(fname), "upload"))
            if path == "/api/workspace/init":
                return self.send_json({"folders": ensure_workspace(force=True)})
            return self.send_json({"error": "not found"}, 404)
        except Exception as e:
            traceback.print_exc()
            log_event("error", "%s: %s" % (path, e))
            return self.send_json({"error": str(e)}, 500)


def main():
    init_db()
    for attempt in range(10):
        try:
            ensure_workspace(force=True)
            log_event("startup", "workspace ready: %s" % json.dumps(FOLDERS))
            break
        except Exception as e:
            log_event("startup", "workspace init failed: %s" % e)
            time.sleep(3)
    threading.Thread(target=watcher_loop, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("cleanroom-twin listening on :%d" % PORT, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
