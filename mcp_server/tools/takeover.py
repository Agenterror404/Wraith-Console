"""Subdomain/service takeover + cloud-bucket enumeration (scope-locked, tunneled).

subdomain_takeover: HTTP-fingerprints candidate subdomains for dangling/unclaimed services
(GitHub Pages, S3, Heroku, Shopify, Fastly, ...). cloud_buckets: derives bucket names and
checks S3/GCS/Azure for existence + public listing. Both hit OTHER hosts (subdomains, cloud
storage), which are separate scope entries -- out-of-scope candidates are refused, not sent.
"""
from urllib.parse import urlparse

from .. import safehttp, stealth
from ..config import HTTP_TIMEOUT
from ..scope_guard import OutOfScope, check

# (service, body fingerprint that means "unclaimed / takeover-able")
_FINGERPRINTS = [
    ("GitHub Pages", "There isn't a GitHub Pages site here"),
    ("AWS S3", "NoSuchBucket"),
    ("AWS S3", "The specified bucket does not exist"),
    ("Heroku", "No such app"),
    ("Shopify", "Sorry, this shop is currently unavailable"),
    ("Fastly", "Fastly error: unknown domain"),
    ("Zendesk", "Help Center Closed"),
    ("Cloudfront", "ERROR: The request could not be satisfied"),
    ("Pantheon", "The gods are wise"),
    ("Tumblr", "Whatever you were looking for doesn't currently exist"),
    ("Surge.sh", "project not found"),
    ("Bitbucket", "Repository not found"),
    ("Ghost", "The thing you were looking for is no longer here"),
    ("Readthedocs", "unknown to Read the Docs"),
    ("Azure", "404 Web Site not found"),
    ("Netlify", "Not Found - Request ID"),
    ("Agile CRM", "Sorry, this page is no longer available"),
    ("Help Scout", "No settings were found for this company"),
]
_SUB_PREFIXES = ("www", "dev", "staging", "test", "api", "app", "admin", "cdn", "assets",
                 "blog", "docs", "mail", "shop", "beta", "status", "help", "support", "portal")
_BUCKET_SUFFIXES = ("", "-assets", "-static", "-backups", "-backup", "-media", "-uploads",
                    "-dev", "-prod", "-data", "-public", "-private", "-files", "-cdn")


def _base(target):
    u = urlparse(target if "://" in target else "http://" + target)
    return (u.scheme or "https") + "://" + u.netloc


def _get(url, follow=True):
    try:
        check(url)
    except OutOfScope:
        return "refused"
    try:
        stealth.jitter()
        return safehttp.get(url, timeout=HTTP_TIMEOUT, follow_redirects=follow, headers=stealth.headers())
    except Exception:
        return None


def subdomain_takeover(target, subdomains=""):
    """ACTIVE: fingerprint candidate subdomains for a dangling/unclaimed service (takeover).
    Subdomains are separate scope entries -- out-of-scope ones are refused. Scope-locked."""
    check(target)
    base = _base(target)
    host = urlparse(base).netloc.split(":")[0]
    if subdomains.strip():
        cands = [s.strip() for s in subdomains.split(",") if s.strip()]
    else:
        root = host.split(".", 1)[1] if host.count(".") >= 2 else host
        cands = [p + "." + root for p in _SUB_PREFIXES]
    checked = []
    for sub in list(dict.fromkeys(cands))[:40]:
        r = _get("https://" + sub + "/")
        if r == "refused":
            checked.append({"subdomain": sub, "result": "refused -- add to scope.yaml to scan"})
            continue
        if r is None:
            r = _get("http://" + sub + "/")
        if r is None or r == "refused":
            checked.append({"subdomain": sub, "result": "no response / refused"})
            continue
        body = r.text[:8000] if r.text else ""
        svc = next((s for s, fp in _FINGERPRINTS if fp in body), None)
        checked.append({"subdomain": sub, "status": r.status_code, "takeover_service": svc})
    out = {"base": base, "checked": checked}
    out["candidates"] = [x for x in checked if x.get("takeover_service")]
    out["verdict"] = "takeover-candidate" if out["candidates"] else "clean"
    out["note"] = ("A matched fingerprint means the subdomain points to an unclaimed service you may be able to claim -- verify by claiming it."
                   if out["candidates"] else
                   "No dangling-service fingerprint matched. 'refused' subdomains need adding to scope.yaml first.")
    return out


def cloud_buckets(target, names=""):
    """ACTIVE: derive S3/GCS/Azure bucket names from the target and check existence + public
    listing. Cloud-storage hosts are separate scope entries -- refused unless added. Scope-locked."""
    check(target)
    base = _base(target)
    host = urlparse(base).netloc.split(":")[0]
    slug = host.split(".vercel.app")[0] if host.endswith(".vercel.app") else host.split(".")[0]
    roots = [slug] + [n.strip() for n in names.split(",") if n.strip()]
    variants = []
    for r in roots:
        for suf in _BUCKET_SUFFIXES:
            variants.append(r + suf)
    checked = []
    for v in list(dict.fromkeys(variants))[:40]:
        for provider, url in (
                ("s3", "https://" + v + ".s3.amazonaws.com/"),
                ("gcs", "https://storage.googleapis.com/" + v + "/"),
                ("azure", "https://" + v + ".blob.core.windows.net/" + v + "?restype=container&comp=list")):
            r = _get(url, follow=False)
            if r == "refused":
                checked.append({"bucket": v, "provider": provider, "result": "refused -- cloud host not in scope.yaml"})
                continue
            if r is None:
                continue
            body = r.text[:3000] if r.text else ""
            if r.status_code == 404 or "NoSuchBucket" in body or "BucketNotFound" in body:
                continue  # doesn't exist
            listable = r.status_code == 200 and ("<ListBucketResult" in body or "<EnumerationResults" in body or '"items"' in body)
            checked.append({"bucket": v, "provider": provider, "status": r.status_code, "public_listing": bool(listable)})
    out = {"base": base, "checked": checked}
    out["public"] = [x for x in checked if x.get("public_listing")]
    out["verdict"] = "public-bucket" if out["public"] else ("found" if [x for x in checked if "status" in x] else "none")
    out["note"] = "public_listing=true means the bucket lists its contents to anyone. Cloud hosts (*.s3.amazonaws.com etc.) are separate scope entries -- 'refused' ones need adding to scope.yaml."
    return out