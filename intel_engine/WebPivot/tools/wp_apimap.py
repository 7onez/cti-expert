#!/usr/bin/env python3
"""wp_apimap — which backend servers does a page call while it loads?

wp_assets reads backends out of the JavaScript (static). A kit that builds its API address at run
time, or fetches it from a config call, hides from that. This opens the page once in the Camofox
browser, watches the background requests the page makes on its own, and lists the servers and paths
behind it. (Idea: kalil0321/reverse-api-engineer, MIT, which writes API clients from the same
traffic; no code is taken from it, and this tool never writes or replays a request.)

Safety:
  * The page is loaded ONCE and nothing is clicked, filled in or replayed.
  * It touches the target: on hostile infrastructure pass a proxy.
  * Request and response bodies are never read. Parameter NAMES are kept, their values are not, and
    path parts that look like an id, token, phone or e-mail become `{id}`.
  * An off-site backend shared by several fronts is a kit lead, never an owner link. Nothing here
    is written to the KB.

CLI:
    wp_apimap.py https://shop.example/ [--case CASE-0001] [--proxy http://10.0.0.5:8080] [--wait 10] [--pretty]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
import time
from urllib.parse import unquote, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wp_refs import load_ref, ref_path  # noqa: E402
from wp_common import _registrable, strip_www  # noqa: E402 — also installs the egress proxy
from wp_assets import _skip_backend  # noqa: E402 — the shared analytics/CDN/SaaS list
import wp_camofox  # noqa: E402 — the one browser

_APIMAP_FALLBACK = {
    "api_mime": {"values": ["json"]},
    "static_mime": {"values": ["image/", "font/", "audio/", "video/", "text/css", "text/javascript",
                               "application/javascript"]},
    "api_path": {"values": ["/(api|graphql)(/|$)"]},
    "limits": {"wait_seconds": 3, "endpoints_per_host": 30, "records": 200},
    "caveat": {"text": "Backends the page called while loading. Leads, never attribution."},
}
_REF = load_ref(ref_path(__file__, "api_map.json"), {k: v.get("values", v) for k, v in _APIMAP_FALLBACK.items()})
API_MIME, STATIC_MIME = tuple(_REF["api_mime"]), tuple(_REF["static_mime"])
_API_PATH = re.compile("|".join(_REF["api_path"]), re.I)
LIMITS = _REF["limits"]
CAVEAT = str(_REF["caveat"].get("text") or _APIMAP_FALLBACK["caveat"]["text"])
_ENGINE = os.path.dirname(os.path.dirname(HERE))
_ID_PART = re.compile(r"^(?:\+?\d{4,}|[0-9a-f]{12,}|[0-9a-f]{8}-[0-9a-f-]{27}|(?=[^/]*\d)[A-Za-z0-9_\-.=]{20,}|[^/@]+@[^/@]+)$", re.I)


# Parameter NAMES per requested URL, worked out inside the page so that no value ever leaves it (the
# browser server's own request log drops the query string). Split by hand: URLSearchParams iterators
# do not work in the browser's isolated page context.
_PARAM_NAMES_JS = """JSON.stringify(performance.getEntriesByType('resource').map(e=>{try{
const u=new URL(e.name);return [u.origin+u.pathname,u.search.slice(1).split('&').filter(p=>p.includes('=')).map(p=>p.split('=')[0])]
}catch(_){return null}}).filter(x=>x&&x[1].length))"""


def clean_path(path: str) -> str:
    """The path with every part that identifies a person, session or record replaced by {id}."""
    return "/".join("{id}" if _ID_PART.match(unquote(p)) else p for p in (path or "/").split("/"))[:200]


def is_api_call(rec: dict) -> bool:
    mime = str(rec.get("mimeType") or "").lower()
    if mime.startswith(STATIC_MIME):
        return False
    if rec.get("resourceType") in ("fetch", "xhr", "eventsource") or any(m in mime for m in API_MIME) \
            or str(rec.get("method") or "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
        return True
    try:
        return bool(_API_PATH.search(urlsplit(str(rec.get("url") or "")).path))
    except ValueError:
        return False


def summarise(records, page_url, param_names=()) -> dict:
    """Captured requests → {backends, other_hosts, common_services}. Pure: no network.
    `param_names`: [origin + path, [name, …]] pairs from _PARAM_NAMES_JS."""
    page = strip_www((urlsplit(page_url).hostname or "").lower())
    names = {}
    for where, keys in param_names or ():
        names.setdefault(str(where), set()).update(str(k)[:60] for k in keys)
    hosts, other, common = {}, set(), set()
    for rec in records or []:
        try:
            u = urlsplit(str(rec.get("url") or ""))
            host, port = strip_www((u.hostname or "").lower()), u.port
        except ValueError:
            continue
        if u.scheme not in ("http", "https") or not host:
            continue
        same = host == page or _registrable(host) == _registrable(page)
        if not same and _skip_backend(host):
            common.add(host)
            continue
        if not is_api_call(rec):
            if not same:
                other.add(host)
            continue
        odd_port = port if port and port not in (80, 443) else None
        h = hosts.setdefault((host, odd_port), {"host": host, **({"port": odd_port} if odd_port else {}),
                                                "relation": "same-site" if same else "off-site",
                                                "calls": 0, "_eps": {}})
        h["calls"] += 1
        method, path = str(rec.get("method") or "GET").upper(), clean_path(u.path)
        ep = h["_eps"].setdefault((method, path), {"method": method, "path": path, "params": set(), "status": set()})
        ep["params"] |= names.get(f"{u.scheme}://{u.netloc}{u.path}", set())
        if isinstance(rec.get("status"), int):
            ep["status"].add(rec["status"])
    cap, backends = int(LIMITS.get("endpoints_per_host") or 30), []
    for h in sorted(hosts.values(), key=lambda x: (x["relation"] != "off-site", -x["calls"], x["host"])):
        eps = [{**e, "params": sorted(e["params"]), "status": sorted(e["status"])} for e in h.pop("_eps").values()]
        backends.append({**h, "endpoints": eps[:cap], **({"endpoints_not_shown": len(eps) - cap} if len(eps) > cap else {})})
    return {"backends": backends, "other_hosts": sorted(other - {h for h, _port in hosts}),
            "common_services": sorted(common)}


def api_map(url, *, proxy=None, case=None, wait=None, timeout=45) -> dict:
    """Load `url` once and map what it called. {status: ok, …} | {"error"}. Never raises."""
    url = str(url or "").strip()
    if not url:
        return {"error": "a URL is needed"}
    if "://" not in url:
        url = "https://" + url
    if urlsplit(url).scheme not in ("http", "https"):
        return {"error": "only http and https pages can be mapped"}
    settle = float(LIMITS.get("wait_seconds") or 3) if wait is None else max(0.0, min(float(wait), 60.0))
    try:
        with wp_camofox.open_tab(proxy, purpose="apimap", url=url, timeout=timeout, capture=True) as tab:
            try:
                tab.wait(timeout=min(float(timeout), 30))
            except wp_camofox.CamofoxError:
                pass                              # a page that never goes idle still made its calls
            html = wp_camofox.settle_challenge(tab, tab.content(), wp_camofox.CLOUDFLARE.get("wait_seconds") or 20)
            time.sleep(settle)
            final = tab.url or url
            why = wp_camofox.landing_refusal(tab, url, final)
            if why:
                return {"url": url, "error": f"the page was discarded: {why}"}
            if wp_camofox.is_challenge(html):
                return {"url": url, "error": "still on a bot-check page, so its backend calls were never made"}
            if not tab.network_key:
                return {"url": url, "error": "this browser server does not record network requests"}
            records = tab.responses(limit=int(LIMITS.get("records") or 200), bodies=False)
            try:
                params = json.loads(tab.evaluate(_PARAM_NAMES_JS) or "[]")
            except (wp_camofox.CamofoxError, TypeError, ValueError):
                params = []                       # names are extra; the servers and paths stand without them
    except wp_camofox.CamofoxError as e:
        return {"url": url, "error": str(e)}
    except Exception as e:  # noqa: BLE001 — contract: never raise
        return {"url": url, "error": f"{type(e).__name__}: {e}"}
    if not records:
        # the page itself is a request, so an empty log is a failed capture and not a quiet page
        return {"url": url, "final_url": final, "error": "the browser recorded no requests at all"}
    out = {"url": url, "final_url": final, "status": "ok",
           "captured_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "requests_seen": len(records), **summarise(records, final, params), "caveat": CAVEAT}
    if case:
        out["saved"] = _save(case, out)
    return out


def _save(case, out):
    c = str(case)
    cdir = c if os.path.isabs(c) or os.sep in c else os.path.join(os.environ.get("INTEL_HOME") or _ENGINE, "cases", c)
    host = re.sub(r"[^a-z0-9.-]+", "_", (urlsplit(out["url"]).hostname or "page").lower())
    path = os.path.join(cdir, "apimap", f"{host}-{re.sub(r'[^0-9TZ]', '', out['captured_at'])}.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1)
    return path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="List the backend servers and paths a page calls while it loads.")
    ap.add_argument("url")
    ap.add_argument("--proxy", help="plain-http research egress for the page load")
    ap.add_argument("--case", help="case id or dir: save the map under cases/<case>/apimap/")
    ap.add_argument("--wait", type=float, help="extra seconds to watch after the page is ready (0-60)")
    ap.add_argument("--timeout", type=float, default=45)
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args(argv)
    if a.case:
        os.environ.setdefault("INTEL_CASE", os.path.basename(os.path.normpath(a.case)))
    res = api_map(a.url, proxy=a.proxy, case=a.case, wait=a.wait, timeout=a.timeout)
    print(json.dumps(res, ensure_ascii=False, indent=2 if a.pretty else None))
    return 1 if res.get("error") else 0


if __name__ == "__main__":
    raise SystemExit(main())
