"""Drop-in custom-tool loader for Wraith.

Loads EVERY *.py you drop in WRAITH_CUSTOM_DIR that compiles and exposes WRAITH_TOOLS.
Nothing is rejected for policy -- instead each tool is CLASSIFIED and labeled so you always
know how scope-locked it is:

  ok        follows the template: calls check(target) + uses safehttp (pinned, tunneled).
  guided    no check() in its own code (or makes no requests). Still safe: the target is
            scope-checked server-side at dispatch, and safehttp scope-checks every host.
  unguarded makes its OWN connections (requests / httpx / socket / urllib.request) or runs
            subprocess / os.system / eval. Its traffic is NOT scope-locked (egress still goes
            through the fail-closed tunnel, so no IP leak, but it can reach out-of-scope hosts).

Only genuinely un-loadable files (syntax error, or no WRAITH_TOOLS dict) go to `errors`.

A tool file exposes:
    WRAITH_TOOLS = {"tool_name": func}          # func(target, **params) -> dict
    WRAITH_PARAMS = {"tool_name": ["field"]}    # optional extra form fields
"""
import ast
import importlib.util
import os
import sys

CUSTOM_DIR = os.environ.get("WRAITH_CUSTOM_DIR", "/app/custom_tools")
DATA_TOOLS_DIR = os.environ.get("WRAITH_CUSTOM_DATA", "/app/evidence/_holder") + "/tools"

_UNGUARDED_IMPORTS = {"subprocess", "socket", "requests", "httpx", "ftplib", "telnetlib",
                      "ctypes", "pty", "multiprocessing", "aiohttp", "pycurl"}
_UNGUARDED_SUBMODULES = {"urllib.request", "urllib.error", "http.client"}
_UNGUARDED_CALLS = {"system", "popen", "spawn", "fork", "eval", "exec", "compile", "__import__"}


def _classify(path):
    """Return (src, level, warnings) or None if the file can't be parsed."""
    try:
        src = open(path, encoding="utf-8").read()
    except Exception:
        return None
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    warns = []
    unguarded = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for n in node.names:
                if n.name.split(".")[0] in _UNGUARDED_IMPORTS or n.name in _UNGUARDED_SUBMODULES:
                    unguarded = True
                    warns.append("imports %s" % n.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod.split(".")[0] in _UNGUARDED_IMPORTS or mod in _UNGUARDED_SUBMODULES:
                unguarded = True
                warns.append("from %s" % mod)
        elif isinstance(node, ast.Call):
            nm = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            if nm in _UNGUARDED_CALLS:
                unguarded = True
                warns.append("calls %s()" % nm)
    has_check = "check(" in src and ("scope_guard" in src)
    uses_safehttp = "safehttp" in src
    if unguarded:
        level = "unguarded"
        warns.insert(0, "makes its own connections / runs code -- NOT scope-locked")
    elif not has_check or not uses_safehttp:
        level = "guided"
        if not has_check:
            warns.append("no check() in code -- target is still scope-checked at dispatch")
        if not uses_safehttp:
            warns.append("doesn't use safehttp (fine if it makes no requests)")
    else:
        level = "ok"
    return src, level, dict.fromkeys(warns)


def load():
    """Return (loaded, errors). loaded: {name: {fn,file,params,level,warnings}}. errors: [{file,reason}]."""
    loaded, errors = {}, []
    files = []
    for _d in (CUSTOM_DIR, DATA_TOOLS_DIR):
        if os.path.isdir(_d):
            files += [(_d, fn) for fn in sorted(os.listdir(_d))]
    for _d, fn in files:
        if not fn.endswith(".py") or fn.startswith("_"):
            continue
        path = os.path.join(_d, fn)
        res = _classify(path)
        if res is None:
            errors.append({"file": fn, "reason": "syntax error or unreadable"})
            continue
        src, level, warns = res
        try:
            modname = "wraith_custom_" + fn[:-3]
            spec = importlib.util.spec_from_file_location(modname, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[modname] = mod
            spec.loader.exec_module(mod)
            tools = getattr(mod, "WRAITH_TOOLS", None)
            params = getattr(mod, "WRAITH_PARAMS", {}) or {}
            if not isinstance(tools, dict) or not tools:
                errors.append({"file": fn, "reason": "no WRAITH_TOOLS dict"})
                continue
            for name, func in tools.items():
                if callable(func) and name.isidentifier():
                    loaded[name] = {"fn": func, "file": fn, "params": list(params.get(name, [])),
                                    "level": level, "warnings": list(warns)}
        except Exception as e:
            errors.append({"file": fn, "reason": "import failed: %s" % e.__class__.__name__})
    return loaded, errors