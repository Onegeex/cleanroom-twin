"""Per-job isolation for Cleanroom Twin.

Each untrusted document is analysed by engine.py inside a fresh, ephemeral
Linux sandbox created on cleanroom-home:

  sudo unshare --net --pid --fork --mount --mount-proc --ipc --uts
    - network namespace : no interfaces except loopback -> no sprite.internal, no internet
    - PID namespace     : worker sees only itself
    - mount namespace   : /.sprite (Sprites API socket = connector gateway) hidden by tmpfs,
                          app code bind-mounted read-only, root filesystem remounted read-only,
                          job directory is a private tmpfs
    - setpriv           : uid/gid 65534 (nobody), all capabilities dropped, no_new_privs
    - prlimit           : CPU, address space, file size, process count limits
  The job tmpfs disappears when the sandbox exits; nothing from the document persists.

Real Sprite forking is NOT used: 'sprite-env sprite create' from inside cleanroom-home
returns 403 Forbidden, and the Sprite holds no Fly API token (zero-secret principle).
"""
import json
import os
import shutil
import subprocess
import time
import uuid

APP_DIR = os.path.dirname(os.path.abspath(__file__))

SANDBOX_SCRIPT = r'''
set -e
mount --make-rprivate /
mkdir -p /run/cleanroom/app /run/cleanroom/job
mount --bind "$APP_DIR" /run/cleanroom/app
mount -o remount,ro,bind /run/cleanroom/app
mount -t tmpfs -o size=64m,mode=1777 tmpfs /run/cleanroom/job
mount -t tmpfs -o size=1m,mode=755 tmpfs /.sprite
mount -o remount,ro,bind /
cp "$DOC_PATH" /run/cleanroom/job/document.bin
chmod 644 /run/cleanroom/job/document.bin
cd /run/cleanroom/job
exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs --bounding-set=-all \
  prlimit --cpu=25 --as=1610612736 --fsize=33554432 --nofile=256 -- \
  timeout -s KILL 40 python3 /run/cleanroom/app/engine.py /run/cleanroom/job/document.bin "$DOC_NAME"
'''

PROBE_SCRIPT = r'''
set -e
mount --make-rprivate /
mkdir -p /run/cleanroom/app /run/cleanroom/job
mount --bind "$APP_DIR" /run/cleanroom/app
mount -o remount,ro,bind /run/cleanroom/app
mount -t tmpfs -o size=8m,mode=1777 tmpfs /run/cleanroom/job
mount -t tmpfs -o size=1m,mode=755 tmpfs /.sprite
mount -o remount,ro,bind /
cd /run/cleanroom/job
exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs --bounding-set=-all \
  python3 /run/cleanroom/app/sandbox_probe.py
'''


def _run(script, doc_path, doc_name, timeout=60):
    env = {"APP_DIR": APP_DIR, "DOC_PATH": doc_path or "", "DOC_NAME": doc_name or "",
           "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/run/cleanroom/job", "LANG": "C.UTF-8"}
    cmd = ["sudo", "-n", "--preserve-env=APP_DIR,DOC_PATH,DOC_NAME,HOME", "unshare", "--net", "--pid", "--fork", "--mount", "--mount-proc", "--ipc", "--uts",
           "/bin/sh", "-c", script]
    return subprocess.run(cmd, env=env, capture_output=True, timeout=timeout)


def run_in_sandbox(data: bytes, name: str) -> dict:
    job_id = uuid.uuid4().hex[:12]
    staging = os.path.join(APP_DIR, "data", "staging")
    os.makedirs(staging, mode=0o700, exist_ok=True)
    doc_path = os.path.join(staging, "job-%s.bin" % job_id)
    with open(doc_path, "wb") as fh:
        fh.write(data)
    os.chmod(doc_path, 0o600)
    t0 = time.time()
    proof = {
        "mechanism": "ephemeral_linux_sandbox",
        "real_sprite_fork": False,
        "sprite_fork_note": "sprite-env sprite create from inside cleanroom-home is refused (403 Forbidden) and the Sprite holds no Fly API token, so jobs are isolated with Linux namespaces on cleanroom-home instead of a disposable cleanroom-job-* Sprite.",
        "sandbox_id": "cleanroom-sbx-" + job_id,
        "host_sprite": os.environ.get("SPRITE_NAME", "cleanroom-home"),
    }
    try:
        p = _run(SANDBOX_SCRIPT, doc_path, name)
        elapsed = int((time.time() - t0) * 1000)
        if p.returncode != 0:
            raise RuntimeError("sandbox exited %d: %s" % (p.returncode, p.stderr.decode("utf-8", "replace")[-600:]))
        result = json.loads(p.stdout.decode("utf-8"))
        if "error" in result:
            raise RuntimeError("engine error: " + result["error"])
    finally:
        try:
            os.remove(doc_path)
        except FileNotFoundError:
            pass
    proof.update({
        "namespaces": ["net", "pid", "mnt", "ipc", "uts"],
        "staging_copy_wiped": not os.path.exists(doc_path),
        "job_tmpfs_destroyed_on_exit": True,
        "sandbox_wall_ms": elapsed,
        "worker": result.pop("_isolation", None),
    })
    return result, proof


def probe_sandbox() -> dict:
    try:
        p = _run(PROBE_SCRIPT, None, None, timeout=30)
        if p.returncode != 0:
            return {"ok": False, "error": p.stderr.decode("utf-8", "replace")[-400:]}
        d = json.loads(p.stdout.decode())
        d["ok"] = True
        return d
    except Exception as e:
        return {"ok": False, "error": str(e)}
