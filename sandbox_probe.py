"""Runs inside the sandbox and reports what the isolated worker can and cannot reach."""
import json
import os
import socket


def status_fields():
    out = {}
    with open("/proc/self/status") as fh:
        for line in fh:
            k, _, v = line.partition(":")
            if k in ("CapEff", "CapBnd", "NoNewPrivs", "Uid"):
                out[k] = v.strip()
    return out


def can_write(path):
    try:
        with open(path, "w") as fh:
            fh.write("x")
        os.remove(path)
        return True
    except Exception:
        return False


def gateway_socket_reachable():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(2)
        s.connect("/.sprite/api.sock")
        return True
    except Exception:
        return False
    finally:
        s.close()


def network_reachable():
    try:
        socket.getaddrinfo("sprite.internal", 80)
        return True
    except Exception:
        return False


st = status_fields()
try:
    ifaces = [l.split(":")[0].strip() for l in open("/proc/net/dev").read().splitlines()[2:] if ":" in l]
except Exception:
    ifaces = []
report = {
    "uid": os.getuid(),
    "user": "nobody" if os.getuid() == 65534 else str(os.getuid()),
    "capabilities_effective": st.get("CapEff"),
    "capabilities_bounding": st.get("CapBnd"),
    "no_new_privs": st.get("NoNewPrivs") == "1",
    "pid_namespace_processes": len([p for p in os.listdir("/proc") if p.isdigit()]),
    "network_interfaces": ifaces,
    "dns_or_network_reachable": network_reachable(),
    "sprites_api_socket_reachable": gateway_socket_reachable(),
    "home_listable": os.access("/home/sprite", os.R_OK) and os.getuid() != 65534 or False,
    "app_code_writable": can_write("/run/cleanroom/app/.probe"),
    "root_fs_writable": can_write("/usr/.cleanroom-probe"),
    "job_dir_writable": can_write("/run/cleanroom/job/.probe"),
}
try:
    os.listdir("/home/sprite")
    report["home_listable"] = True
except Exception:
    report["home_listable"] = False
print(json.dumps(report))
