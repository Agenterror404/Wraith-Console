"""OSINT lookups: third-party intelligence ABOUT an in-scope target.

Unlike the recon/scan tools, these query an external data provider (crt.sh, Shodan,
BuiltWith, ...) about the target instead of touching the target itself. The subject is still
scope-checked -- you can only look up an authorized target -- but the HTTP request goes to
the provider. All provider traffic rides the same safehttp path (curl_cffi Chrome
impersonation, IP-pinned, through the VPN egress), so the operator IP is never exposed.
Keyed providers read their key from the environment and return a clear not-configured notice
when the key is absent (present-but-dormant); keyless providers always work.
"""
import base64
import os
from urllib.parse import quote, urlparse

from .. import safehttp, stealth
from ..config import HTTP_TIMEOUT
from ..scope_guard import check, resolve_pin


def _host(target: str) -> str:
    """Scope-check the target and return its hostname (raises OutOfScope if not in scope)."""
    check(target)
    return (urlparse(target if "://" in target else "//" + target).hostname or "").lower()


def _get(url: str, headers: dict | None = None, timeout: float = HTTP_TIMEOUT):
    return safehttp.get(url, timeout=timeout, headers=stealth.headers(headers))


def _dormant(name: str, env: str, source: str) -> dict:
    return {"disabled": True, "note": name + " not configured -- set " + env + " in .env.", "source": source}


def crtsh(target: str) -> dict:
    """crt.sh certificate-transparency search: subdomains and certs seen for the target
    domain. Keyless, passive (queries crt.sh, not the target)."""
    host = _host(target)
    try:
        r = _get("https://crt.sh/?q=" + quote(host) + "&output=json", timeout=45)
    except Exception as e:
        return {"error": "crt.sh request failed: " + str(e), "subject": host}
    if r.status_code != 200:
        return {"error": "crt.sh returned " + str(r.status_code), "subject": host}
    try:
        rows = r.json()
    except ValueError:
        return {"subject": host, "note": "crt.sh returned no JSON (no records or query too broad)",
                "subdomains": [], "source": "crt.sh"}
    names = sorted({n.strip().lower() for row in rows
                    for n in str(row.get("name_value", "")).split("\n") if n.strip()})
    subs = [n for n in names if (n == host or n.endswith("." + host)) and "*" not in n]
    return {"subject": host, "certs": len(rows), "unique_names": len(names),
            "subdomains": subs[:500], "source": "crt.sh"}


def shodan_internetdb(target: str) -> dict:
    """Shodan InternetDB: open ports, CPEs, tags and known CVEs for the target IP.
    Keyless, no credits, passive."""
    host = _host(target)
    ip = resolve_pin(host)
    try:
        r = _get("https://internetdb.shodan.io/" + ip)
    except Exception as e:
        return {"error": "InternetDB request failed: " + str(e), "subject": host, "ip": ip}
    if r.status_code == 404:
        return {"subject": host, "ip": ip, "note": "no InternetDB record for this IP",
                "source": "shodan-internetdb"}
    if r.status_code != 200:
        return {"error": "InternetDB returned " + str(r.status_code), "subject": host, "ip": ip}
    d = r.json()
    return {"subject": host, "ip": ip, "ports": d.get("ports", []), "cpes": d.get("cpes", []),
            "hostnames": d.get("hostnames", []), "tags": d.get("tags", []),
            "vulns": d.get("vulns", []), "source": "shodan-internetdb"}


def shodan_host(target: str) -> dict:
    """Shodan full host lookup (api.shodan.io). Needs SHODAN_API_KEY (free tier = 100 query
    credits/month). Dormant without a key."""
    key = os.environ.get("SHODAN_API_KEY", "").strip()
    if not key:
        return _dormant("Shodan", "SHODAN_API_KEY", "shodan")
    host = _host(target)
    ip = resolve_pin(host)
    try:
        r = _get("https://api.shodan.io/shodan/host/" + ip + "?key=" + quote(key))
    except Exception as e:
        return {"error": "Shodan request failed: " + str(e), "subject": host, "ip": ip}
    if r.status_code == 401:
        return {"error": "Shodan rejected the API key (401)", "subject": host}
    if r.status_code == 404:
        return {"subject": host, "ip": ip, "note": "no Shodan record for this IP", "source": "shodan"}
    if r.status_code != 200:
        return {"error": "Shodan returned " + str(r.status_code), "subject": host, "ip": ip}
    d = r.json()
    v = d.get("vulns")
    vulns = sorted(v.keys()) if isinstance(v, dict) else sorted(v or [])
    svcs = [{"port": s.get("port"), "transport": s.get("transport", ""),
             "product": s.get("product", ""), "version": s.get("version", "")}
            for s in d.get("data", [])]
    return {"subject": host, "ip": ip, "org": d.get("org", ""), "isp": d.get("isp", ""),
            "os": d.get("os", ""), "ports": d.get("ports", []),
            "hostnames": d.get("hostnames", []), "vulns": vulns, "services": svcs[:50],
            "source": "shodan"}


def builtwith(target: str) -> dict:
    """BuiltWith Free API: technology groups/categories for the target domain. Needs
    BUILTWITH_API_KEY (free account). Dormant without a key."""
    key = os.environ.get("BUILTWITH_API_KEY", "").strip()
    if not key:
        return _dormant("BuiltWith", "BUILTWITH_API_KEY", "builtwith")
    host = _host(target)
    try:
        r = _get("https://api.builtwith.com/free1/api.json?KEY=" + quote(key) + "&LOOKUP=" + quote(host))
    except Exception as e:
        return {"error": "BuiltWith request failed: " + str(e), "subject": host}
    if r.status_code != 200:
        return {"error": "BuiltWith returned " + str(r.status_code), "subject": host}
    d = r.json()
    err = d.get("Errors") or d.get("errors")
    if err:
        return {"subject": host, "error": "BuiltWith error (invalid key or unknown domain)",
                "detail": str(err)[:300]}
    groups = [{"name": g.get("name", ""), "live": g.get("live", 0), "dead": g.get("dead", 0)}
              for g in (d.get("groups") or [])]
    return {"subject": host, "groups": groups[:100], "source": "builtwith-free"}


def securitytrails(target: str) -> dict:
    """SecurityTrails subdomains/DNS history. Needs SECURITYTRAILS_API_KEY (paid -- free
    signup is paywalled). Dormant without a key."""
    key = os.environ.get("SECURITYTRAILS_API_KEY", "").strip()
    if not key:
        return _dormant("SecurityTrails", "SECURITYTRAILS_API_KEY", "securitytrails")
    host = _host(target)
    try:
        r = _get("https://api.securitytrails.com/v1/domain/" + quote(host) + "/subdomains",
                 headers={"APIKEY": key})
    except Exception as e:
        return {"error": "SecurityTrails request failed: " + str(e), "subject": host}
    if r.status_code != 200:
        return {"error": "SecurityTrails returned " + str(r.status_code), "subject": host}
    d = r.json()
    subs = sorted((s + "." + host) for s in (d.get("subdomains") or []))
    return {"subject": host, "count": len(subs), "subdomains": subs[:500], "source": "securitytrails"}


def fofa(target: str) -> dict:
    """FOFA asset search. Needs FOFA_EMAIL and FOFA_KEY (free tier, non-commercial). Dormant
    without both."""
    key = os.environ.get("FOFA_KEY", "").strip()
    email = os.environ.get("FOFA_EMAIL", "").strip()
    if not (key and email):
        return _dormant("FOFA", "FOFA_EMAIL and FOFA_KEY", "fofa")
    host = _host(target)
    q = base64.b64encode(('domain="' + host + '"').encode()).decode()
    try:
        r = _get("https://fofa.info/api/v1/search/all?email=" + quote(email) + "&key=" + quote(key) +
                 "&qbase64=" + quote(q) + "&size=100&fields=host,ip,port,protocol")
    except Exception as e:
        return {"error": "FOFA request failed: " + str(e), "subject": host}
    if r.status_code != 200:
        return {"error": "FOFA returned " + str(r.status_code), "subject": host}
    d = r.json()
    if d.get("error"):
        return {"subject": host, "error": "FOFA error", "detail": str(d.get("errmsg"))[:200]}
    return {"subject": host, "size": d.get("size", 0), "results": d.get("results", [])[:100],
            "source": "fofa"}

def wayback(target: str) -> dict:
    """Historical URLs for the target domain from the Wayback Machine (archive.org CDX).
    Keyless, passive -- queries web.archive.org, not the target."""
    host = _host(target)
    url = ("https://web.archive.org/cdx/search/cdx?url=" + quote(host) +
           "&matchType=domain&fl=original&collapse=urlkey&output=json&limit=5000")
    try:
        r = _get(url, timeout=45)
    except Exception as e:
        return {"error": "wayback request failed: " + str(e), "subject": host}
    if r.status_code != 200:
        return {"error": "wayback returned " + str(r.status_code), "subject": host}
    try:
        rows = r.json()
    except ValueError:
        return {"subject": host, "urls": [], "note": "no wayback data", "source": "wayback"}
    urls = sorted({row[0] for row in rows[1:] if row}) if len(rows) > 1 else []
    return {"subject": host, "count": len(urls), "urls": urls[:1000], "source": "wayback"}


def wappalyzer(target: str) -> dict:
    """Wappalyzer technology fingerprint: fetch the in-scope target via the Chrome-impersonated,
    tunneled safehttp client, then run the Wappalyzer fingerprint DB offline on the response.
    whatweb covers this too. Needs the Wappalyzer lib (tolerant)."""
    host = _host(target)
    try:
        from Wappalyzer import Wappalyzer, WebPage
    except Exception:
        return {"disabled": True, "note": "Wappalyzer lib not installed (whatweb covers tech detection)", "source": "wappalyzer"}
    url = target if "://" in target else "http://" + target
    try:
        r = _get(url, timeout=30)
    except Exception as e:
        return {"error": "fetch failed: " + str(e), "subject": host}
    try:
        wp = WebPage(url, r.text, dict(r.headers))
        techs = Wappalyzer.latest().analyze_with_versions_and_categories(wp)
    except Exception as e:
        return {"error": "wappalyzer analysis failed: " + str(e), "subject": host}
    return {"subject": host, "technologies": techs, "count": len(techs), "source": "wappalyzer"}
