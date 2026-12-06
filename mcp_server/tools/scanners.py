"""Port/TLS scanners, scope-locked to a single authorized target.

Scope is enforced exactly like every Wraith tool: the target is check()ed and resolved to
ONE vetted IP before the scanner runs, and the scanner is handed only that host/IP (never a
range/CIDR), so it can only touch the authorized host. No user args reach the scanner. These
run inside wraith-ui (shares the wraith-egress netns), so probes exit through the VPN
tunnel. nmap/naabu use connect-scan (no privilege); masscan needs CAP_NET_RAW (granted to
wraith-ui in compose).
"""
import json
import subprocess
from urllib.parse import urlparse

from ..scope_guard import check, resolve_pin

_NMAP_TIMEOUT = 300
_NAABU_TIMEOUT = 180
_MASSCAN_TIMEOUT = 240
_SSLSCAN_TIMEOUT = 120
_JARM_TIMEOUT = 60


def _ip(target: str):
    check(target)
    host = (urlparse(target if "://" in target else "//" + target).hostname or "").lower()
    return host, resolve_pin(host)


def _port(target: str, default: int) -> int:
    u = urlparse(target if "://" in target else "//" + target)
    return u.port or default


def nmap_scan(target: str) -> dict:
    """TCP connect scan + light service/version detection on the single in-scope target
    (nmap -sT, top 1000 ports). Tunneled, scope-locked to one host."""
    host, ip = _ip(target)
    argv = ["nmap", "-sT", "-Pn", "-sV", "--version-light", "--top-ports", "1000",
            "--open", "-T4", "-oG", "-", ip]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=_NMAP_TIMEOUT)
    except FileNotFoundError:
        return {"error": "nmap not installed", "subject": host}
    except subprocess.TimeoutExpired:
        return {"error": "nmap timed out", "subject": host, "ip": ip}
    ports = []
    for line in p.stdout.splitlines():
        if "Ports:" not in line:
            continue
        for item in line.split("Ports:", 1)[1].split(","):
            parts = item.strip().split("/")
            if len(parts) >= 5 and parts[1] == "open":
                try:
                    ports.append({"port": int(parts[0]), "proto": parts[2], "service": parts[4] or ""})
                except ValueError:
                    pass
    return {"subject": host, "ip": ip, "open_ports": ports, "count": len(ports), "source": "nmap"}


def naabu_scan(target: str) -> dict:
    """Fast TCP connect port sweep (top 1000) on the single in-scope target (naabu, connect
    mode). Tunneled, scope-locked to one host."""
    host, ip = _ip(target)
    argv = ["naabu", "-host", ip, "-scan-type", "connect", "-top-ports", "1000",
            "-silent", "-json"]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=_NAABU_TIMEOUT)
    except FileNotFoundError:
        return {"error": "naabu not installed", "subject": host}
    except subprocess.TimeoutExpired:
        return {"error": "naabu timed out", "subject": host, "ip": ip}
    ports = []
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
            if d.get("port"):
                ports.append(int(d["port"]))
        except (ValueError, TypeError):
            pass
    ports = sorted(set(ports))
    return {"subject": host, "ip": ip, "open_ports": ports, "count": len(ports), "source": "naabu"}


def masscan_scan(target: str) -> dict:
    """masscan raw-socket TCP SYN sweep (rate-limited) on the single in-scope target. Needs
    CAP_NET_RAW (granted to wraith-ui). Scope-locked to one IP. Note: masscan's raw packets
    are best against direct/internal targets; over the userspace WireGuard tunnel an external
    target may not respond."""
    host, ip = _ip(target)
    iface = None
    try:
        _r = subprocess.run(["ip", "route", "get", ip], capture_output=True, text=True, timeout=5).stdout
        if " dev " in _r:
            iface = _r.split(" dev ", 1)[1].split()[0]
    except Exception:
        iface = None
    argv = ["masscan", ip, "-p1-65535", "--rate", "1000", "--wait", "2", "-oJ", "-"]
    if iface:
        argv += ["--interface", iface]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=_MASSCAN_TIMEOUT)
    except FileNotFoundError:
        return {"error": "masscan not installed", "subject": host}
    except subprocess.TimeoutExpired:
        return {"error": "masscan timed out", "subject": host, "ip": ip}
    ports = []
    for line in p.stdout.splitlines():
        line = line.strip().rstrip(",")
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
            for pr in d.get("ports", []):
                if pr.get("status") == "open" and pr.get("port") is not None:
                    ports.append(int(pr["port"]))
        except ValueError:
            pass
    ports = sorted(set(ports))
    if not ports and p.returncode != 0:
        return {"error": "masscan failed (needs CAP_NET_RAW; raw packets may not traverse the VPN tun)",
                "subject": host, "ip": ip, "stderr": (p.stderr or "")[:300]}
    return {"subject": host, "ip": ip, "open_ports": ports, "count": len(ports), "source": "masscan"}


def sslscan_scan(target: str) -> dict:
    """sslscan: enumerate TLS protocols + accepted ciphers on the in-scope target's TLS port
    (default 443). Connects directly (tunneled), scope-checked. testssl covers this in depth."""
    host, _ = _ip(target)
    port = _port(target, 443)
    argv = ["sslscan", "--no-colour", "--connect-timeout=10", host + ":" + str(port)]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=_SSLSCAN_TIMEOUT)
    except FileNotFoundError:
        return {"error": "sslscan not installed", "subject": host}
    except subprocess.TimeoutExpired:
        return {"error": "sslscan timed out", "subject": host, "port": port}
    out = p.stdout
    protocols = []
    for proto in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"):
        for line in out.splitlines():
            low = line.lower()
            if proto.lower() in low and "enabled" in low and "disabled" not in low:
                protocols.append(proto)
                break
    ciphers = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("Accepted")][:40]
    if not protocols and not ciphers:
        return {"subject": host, "port": port, "note": "no TLS detected on this port (is it HTTPS?)",
                "source": "sslscan"}
    return {"subject": host, "port": port, "protocols_enabled": protocols,
            "accepted_ciphers": ciphers, "cipher_count": len(ciphers), "source": "sslscan"}


def jarm_scan(target: str) -> dict:
    """JARM active TLS fingerprint of the in-scope target (identifies the TLS stack; can flag
    shared infra / C2 / CDN). Scope-checked, tunneled. Needs pyjarm (tolerant)."""
    host, _ = _ip(target)
    port = _port(target, 443)
    try:
        from jarm.scanner.scanner import Scanner
    except Exception:
        return {"disabled": True, "note": "pyjarm not installed in this image", "source": "jarm"}
    try:
        res = Scanner.scan(host, port)
    except Exception as e:
        return {"error": "jarm scan failed: " + str(e), "subject": host, "port": port}
    fp = res[0] if isinstance(res, (list, tuple)) and res else res
    return {"subject": host, "port": port, "jarm": fp, "source": "jarm"}