"""FastMCP entrypoint. Registers every tool and exposes the scope guard as a refuse
boundary. Stdio transport only — the driver spawns it over docker exec / ssh; there
is no network listener to reach or protect.

  python -m mcp_server.server
"""
import functools
import inspect

from fastmcp import FastMCP

from . import findings
from .config import load_scope
from .scope_guard import OutOfScope
from .tools import analysis, api, authn, browser, ext, injection, misconfig, recon, session, webflaws

mcp = FastMCP("mcp")


def _guarded(fn):
    """Turn an OutOfScope into a structured refuse instead of a crash.
    Preserves fn's signature so FastMCP can parse the tool schema."""
    @functools.wraps(fn)
    def wrap(*a, **k):
        try:
            return fn(*a, **k)
        except OutOfScope as e:
            return {"refused": True, "reason": str(e)}
    wrap.__signature__ = inspect.signature(fn)  # hide the *args wrapper from the schema parser
    return wrap


_REGISTERED = set()


def _reg(fn):
    """Register fn as an MCP tool once, keyed by its name (dedupes manual + auto sweeps)."""
    name = getattr(fn, "__name__", None)
    if not name or name in _REGISTERED:
        return
    _REGISTERED.add(name)
    mcp.tool()(_guarded(fn))


# --- recon ---
_reg(recon.recon_http)
_reg(recon.enum_paths)
# --- analysis ---
_reg(analysis.http_request)
_reg(analysis.injection)
_reg(analysis.xss)
_reg(analysis.authz)
# --- browser ---
_reg(browser.browser_scenario)
_reg(browser.screenshot)
# --- misconfig / crypto (Shannon CONF, CRYP) ---
_reg(misconfig.check_config)
_reg(misconfig.tls)
# --- active injection (Shannon INPV-11/12/18, ATHZ-01) ---
_reg(injection.cmdi)
_reg(injection.ssti)
_reg(injection.path_traversal)
# --- web flaws (Shannon INPV-19, CLNT-04, INPV-02) ---
_reg(webflaws.open_redirect)
_reg(webflaws.ssrf)
_reg(webflaws.stored_xss)
# --- session / csrf (Shannon SESS) ---
_reg(session.csrf)
_reg(session.session)
# --- auth (Shannon ATHN, IDNT) ---
_reg(authn.auth)
# --- api (Shannon APIT) ---
_reg(api.api)
# --- recon pack (external binaries via the sealed tool-runner) ---
_reg(ext.whatweb)
_reg(ext.wafw00f)
_reg(ext.arjun)
_reg(ext.katana)
_reg(ext.ffuf)
# --- scanners ---
_reg(ext.nuclei)
_reg(ext.nikto)
_reg(ext.wapiti)
# --- injection / exploitation ---
_reg(ext.commix)
_reg(ext.sstimap)
_reg(ext.dalfox)
_reg(ext.crlfuzz)
_reg(ext.corsy)
_reg(ext.oralyzer)
# --- session / api / crypto ---
_reg(ext.jwt_tool)
_reg(ext.testssl)
_reg(ext.graphw00f)
_reg(ext.clairvoyance)
_reg(ext.kiterunner)
_reg(ext.smuggler)
# --- js / secrets ---
_reg(ext.linkfinder)
_reg(ext.secretfinder)
_reg(ext.cmseek)

_reg(ext.feroxbuster)
_reg(ext.wpscan)
_reg(ext.xsstrike)

_reg(ext.nosqli)
_reg(ext.ppfuzz)
_reg(ext.joomscan)
_reg(ext.droopescan)
_reg(ext.gobuster_vhost)
_reg(ext.nuclei_dast)


# --- auto-register every target-taking tool in every tools module, so the MCP/driver tool list
#     stays in sync with the web console automatically (new tools appear here with no edit).
#     Runs AFTER the explicit registrations above, which cover the few non-target-first tools
#     (e.g. jwt_tool); duplicates are skipped. Custom drop-in tools are registered too. ---
import importlib as _importlib
import inspect as _inspect
import pkgutil as _pkgutil

from . import tools as _tools_pkg

_TARGET_FIRST = {"target", "url", "host", "domain", "base", "endpoint", "site", "seed"}


def _autoregister_tools():
    n = 0
    for _f, _modname, _p in _pkgutil.iter_modules(_tools_pkg.__path__):
        try:
            _mod = _importlib.import_module("mcp_server.tools." + _modname)
        except Exception:
            continue
        for _name, _fn in _inspect.getmembers(_mod, _inspect.isfunction):
            if _name.startswith("_") or _fn.__module__ != _mod.__name__:
                continue
            try:
                _params = list(_inspect.signature(_fn).parameters)
            except (TypeError, ValueError):
                continue
            if not _params or _params[0] not in _TARGET_FIRST:
                continue
            try:
                _reg(_fn)
                n += 1
            except Exception:
                pass  # already registered, or schema unparseable
    return n


_autoregister_tools()

try:
    from . import custom_loader as _custom_loader
    _cust, _ = _custom_loader.load()
    for _cn, _cm in _cust.items():
        try:
            _reg(_cm["fn"])
        except Exception:
            pass
except Exception:
    pass


# --- evidence ---
@mcp.tool()
def record_finding(title: str, severity: str, target: str, vuln_class: str,
                   description: str, proof: str, remediation: str = "") -> dict:
    """Record a CONFIRMED finding. Rejected unless `proof` is non-empty (no PoC, no finding)."""
    try:
        fid = findings.record(findings.Finding(
            title=title, severity=severity, target=target, vuln_class=vuln_class,
            description=description, proof=proof, remediation=remediation))
        return {"id": fid, "recorded": True}
    except ValueError as e:
        return {"recorded": False, "reason": str(e)}


@mcp.tool()
def export_report(target: str = "") -> dict:
    """Export all recorded findings as a markdown report; returns the path and the text."""
    from .config import EVIDENCE_DIR
    md = findings.export_markdown(target)
    path = EVIDENCE_DIR / "report.md"
    path.write_text(md)
    return {"path": str(path), "markdown": md}


@mcp.tool()
def show_scope() -> dict:
    """Return the current scope allowlist so the driver can confirm what it may touch."""
    return load_scope()


if __name__ == "__main__":
    mcp.run()  # stdio only
