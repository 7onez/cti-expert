#!/usr/bin/env python3
"""
house_report_captures.py — landing-page captures for the deterministic house report.

IntelReport Rule 15a: a rendered screenshot of every estate host sits INLINE in the cluster
section, captioned with what/when; the full sha256 goes to the evidence ledger (Rule 21).
Existing PNGs are reused (cases/<case>/screenshots/<host>.png from the pipeline's --screenshots,
cases/<case>/evidence/screenshots/<host>/<UTC>.png from wp_screenshot); missing ones are captured
through the research-egress proxy policy exactly as a pipeline fetch is — skipped and stated,
never forced, when that policy blocks. Deterministic; PIL (optional) fits captures to a page.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WP_TOOLS = os.path.join(ROOT, "WebPivot", "tools")
PROXY_DIR = os.path.join(os.path.dirname(ROOT), "scripts", "proxy")

MAX_PX = 4000          # xelatex \includegraphics limit (see house_report._MAX_PX)
SHOWN_ASPECT = 0.8     # a full-page capture is cropped to width×0.8 — the first screen a visitor sees;
                       # at text-block width that prints ~13 cm tall, so two captures share a page

# --------------------------------------------------------------------------- captures
def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit
    return (urlsplit(url if "://" in url else "http://" + url).hostname or url).lower()


def _mtime_utc(path: str) -> str:
    return dt.datetime.fromtimestamp(os.path.getmtime(path), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_WAYBACK_RE = re.compile(r"^https?://web\.archive\.org/web/(\d{14})[a-z_]*/(.+)$", re.I)


def _archived_target(url: str):
    """(archived host, archive time ISO-Z) for a web.archive.org/web/<14-digit ts>/<url> URL, else None."""
    m = _WAYBACK_RE.match(url or "")
    if not m:
        return None
    ts = m.group(1)
    host = _host_of(m.group(2))
    if not host or host == "web.archive.org":
        return None
    return host, f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}T{ts[8:10]}:{ts[10:12]}:{ts[12:14]}Z"


def existing_screenshots(case_dir: str) -> dict:
    """host -> {host, path, url, captured_at, sha256, title, actions} for every capture on disk.
    The wp_screenshot manifest wins over the bare pipeline PNG (it carries provenance)."""
    out: dict = {}
    shots = os.path.join(case_dir, "screenshots")
    if os.path.isdir(shots):
        for fn in sorted(os.listdir(shots)):
            if fn.endswith(".png"):
                host = fn[:-4].lower()
                out[host] = {"host": host, "path": os.path.join(shots, fn), "url": f"https://{host}/",
                             "captured_at": _mtime_utc(os.path.join(shots, fn)), "sha256": None,
                             "title": None, "actions": []}
    man_jsonl = os.path.join(case_dir, "evidence", "manifest.jsonl")
    if os.path.exists(man_jsonl):
        for ln in open(man_jsonl, encoding="utf-8"):
            try:
                e = json.loads(ln)
            except ValueError:
                continue
            sp = e.get("screenshot_path")
            host = (e.get("host") or "").lower()
            if sp and host in out and os.path.exists(sp) and e.get("collected_at"):
                out[host]["captured_at"] = e["collected_at"]
    man = os.path.join(case_dir, "evidence", "screenshots", "manifest.json")
    if os.path.exists(man):
        try:
            arr = json.load(open(man, encoding="utf-8"))
        except ValueError:
            arr = []
        for e in arr if isinstance(arr, list) else []:
            p = e.get("path") or ""
            # wp_screenshot stores the path relative to the --root it was given; try the roots we know
            cands = [p] if os.path.isabs(p) else [p, os.path.join(os.path.dirname(ROOT), p), os.path.join(ROOT, p),
                                                  os.path.join(os.path.dirname(man), os.path.basename(os.path.dirname(p)), os.path.basename(p))]
            p = next((x for x in cands if x and os.path.exists(x)), None)
            if not p:
                continue
            host = (e.get("host") or "").lower() or _host_of(e.get("url") or "")
            src = e.get("source") or "live"
            arch = _archived_target(e.get("url") or "")
            if arch and src == "live" and host in ("", "web.archive.org"):
                # a render of a web-archive URL is evidence of the ARCHIVED host, dated by the archive
                host, src = arch[0], "wayback"
                e = {**e, "source_url": e.get("source_url") or e.get("url"),
                     "archived_at": e.get("archived_at") or arch[1]}
            # an archive copy is dated by the ARCHIVE (when the page looked like this), the file by our fetch
            cand = {"host": host, "path": p, "url": e.get("url") or f"https://{host}/",
                    "captured_at": (e.get("archived_at") if src != "live" else None) or e.get("captured_at") or _mtime_utc(p),
                    "retrieved_at": e.get("retrieved_at") or e.get("captured_at"), "sha256": e.get("sha256"),
                    "title": e.get("title"), "actions": e.get("actions") or [],
                    "final_url": e.get("final_url"), "source": src,
                    "source_url": e.get("source_url"), "archived_at": e.get("archived_at")}
            prev = out.get(host)
            if prev and prev.get("sha256"):
                # a live render outranks an archive copy; among equals the newer capture wins. The best
                # archive copy is kept under "archive" so a near-empty live render can fall back to it.
                rank = {"live": 2, "urlscan": 1, "wayback": 1}
                if (rank.get(prev.get("source") or "live", 0), prev.get("captured_at") or "") > \
                        (rank.get(src, 0), cand["captured_at"] or ""):
                    if src != "live" and (not prev.get("archive") or (prev["archive"].get("captured_at") or "") < cand["captured_at"]):
                        prev["archive"] = cand
                    continue
                if (prev.get("source") or "live") != "live":
                    cand["archive"] = prev
            out[host] = cand
    for e in out.values():
        if not e.get("sha256"):
            e["sha256"] = _sha256(e["path"])
    return out


def egress_policy() -> dict:
    """The research-egress decision the pipeline applies to a live fetch, reused verbatim:
    proxied when the proxy pool is enabled and non-empty; direct only when the store allows it;
    otherwise blocked (a report build must never touch hostile infra from the analyst's IP)."""
    try:
        sys.path.insert(0, PROXY_DIR)
        import cti_proxy  # noqa: E402
    except Exception:  # noqa: BLE001
        return {"mode": "blocked", "proxy": None, "why": "proxy policy module unavailable"}
    cti_proxy.load_env_file()
    cfg = cti_proxy.load_store()
    if cti_proxy.is_enabled(cfg):
        pool = cti_proxy.build_pool(cfg)
        if pool:
            start = cti_proxy.pick_start(pool, cti_proxy.rotation_mode(cfg))
            return {"mode": "proxied", "proxy": pool[start], "pool": pool[start:] + pool[:start], "why": ""}
    if cti_proxy.allow_direct(cfg):
        return {"mode": "direct", "proxy": None, "pool": [None], "why": ""}
    return {"mode": "blocked", "proxy": None, "pool": [], "why": "no research-egress proxy configured and direct fetches are not allowed"}


# A proxy-side fault (Firefox network error codes, or wp_camofox's dead-exit wording): retry on the
# next egress rather than read it as "the page did not render".
_PROXY_FAULT = re.compile(r"NS_ERROR_(PROXY_[A-Z_]+|UNKNOWN_PROXY_HOST|NET_(RESET|INTERRUPT|TIMEOUT)|"
                          r"CONNECTION_REFUSED)|unable to connect to proxy")


# Reader-facing wording for a failed render (Rule 12: never the raw browser/tool message).
_NET_WORDS = [
    (r"NS_ERROR_UNKNOWN_HOST|NS_ERROR_DNS", "DNS did not resolve"),
    (r"NS_ERROR_PROXY_|NS_ERROR_UNKNOWN_PROXY_HOST|unable to connect to proxy",
     "not reachable through the research egress"),
    (r"NS_ERROR_CONNECTION_REFUSED", "connection refused"),
    (r"NS_ERROR_NET_(RESET|INTERRUPT)", "connection dropped"),
    (r"NS_ERROR_NET_TIMEOUT", "connection timed out"),
    (r"SSL_ERROR_|SEC_ERROR_|MOZILLA_PKIX_ERROR_|TLS certificate error", "TLS error"),
    (r"NS_ERROR_NET_EMPTY_RESPONSE|NS_ERROR_CORRUPTED_CONTENT|NS_ERROR_NET_PARTIAL_TRANSFER|"
     r"NS_ERROR_NET_HTTP", "server returned no usable response"),
    (r"NS_ERROR_BLOCKED|NS_ERROR_CONTENT_BLOCKED", "blocked"),
]


def _reason(ex: Exception) -> str:
    msg = str(ex).splitlines()[0] if str(ex).strip() else type(ex).__name__
    sys.stderr.write(f"capture failure detail: {msg[:300]}\n")
    for rx, word in _NET_WORDS:
        if re.search(rx, msg):
            return word
    if "imeout" in msg:
        return "timed out"
    return "browser error"


def _near_empty(path: str) -> bool:
    """A capture that is (almost) a blank sheet — an error line on white, an interstitial that never
    painted — is recorded, but not presented as 'the landing page'."""
    try:
        from PIL import Image, ImageStat
        Image.MAX_IMAGE_PIXELS = None
        im = Image.open(path).convert("L")
        im.thumbnail((400, 400))
        return ImageStat.Stat(im).stddev[0] < 10
    except Exception:  # noqa: BLE001
        return False


def _caption_safe(s: str) -> str:
    """Alt text lives inside `![...]`; brackets or a stray backslash would break the image syntax."""
    return re.sub(r"[\[\]\\]", " ", s).strip()


def _entry(h: str, e: dict) -> dict:
    return {"host": h, "path": e["path"], "url": e["url"], "captured_at": e["captured_at"],
            "sha256": e["sha256"], "title": e.get("title"), "actions": e.get("actions") or [],
            "final_url": e.get("final_url"), "source": e.get("source") or "live",
            "source_url": e.get("source_url"), "archived_at": e.get("archived_at")}


# --------------------------------------------------------------------------- archive fallback
# When the live page will not render (host offline, DNS gone, TLS dead) the site is still on record
# at two public archives. Both are third parties, not the target, so they are fetched through the
# research proxy when one is configured and directly otherwise — the egress policy guards the
# analyst's IP against the OPERATOR's infrastructure, not against archive.org.
_ARCHIVE_UA_CACHE: str | None = None


def _archive_ua() -> str:
    """Android-Chrome User-Agent for third-party archive fetches (urlscan, archive.today) — read
    from the one source every collector uses (wp_ua <- references/fetch_profile.json -> ua_pool,
    project decision), never a hardcoded literal here. archive.org itself gets wp_wayback_guard's
    honest client UA instead (see _http_get)."""
    global _ARCHIVE_UA_CACHE
    if _ARCHIVE_UA_CACHE is None:
        if WP_TOOLS not in sys.path:
            sys.path.insert(0, WP_TOOLS)
        from wp_ua import DEFAULT_UA  # noqa: E402 — stdlib-only, carries its own fallback
        _ARCHIVE_UA_CACHE = DEFAULT_UA
    return _ARCHIVE_UA_CACHE


def _http_get(url: str, proxy: str | None, timeout: int = 30) -> bytes:
    import urllib.request
    handlers = [urllib.request.ProxyHandler({"http": proxy, "https": proxy})] if proxy else []
    opener = urllib.request.build_opener(*handlers)
    headers = {}
    from urllib.parse import urlparse
    if (urlparse(url).hostname or "").lower() == "urlscan.io":
        # urlscan tightened auth on /screenshots/ and /dom/ (2026-05): send the key when we hold one;
        # keyless still works where the CDN path is exempt, and a 401 is treated as transient upstream.
        try:
            sys.path.insert(0, WP_TOOLS)
            from wp_common import _secret  # noqa: E402
            key = _secret("URLSCAN_API_KEY")
            if key:
                headers["API-Key"] = key
        except Exception:  # noqa: BLE001 — never let the header lookup break a fetch
            pass
    req = urllib.request.Request(url, headers=headers)
    try:
        sys.path.insert(0, WP_TOOLS)
        import wp_wayback_guard  # noqa: E402
        wp_wayback_guard.scope_ua(req, _archive_ua())   # archive.org UA re-scoped per redirect hop
    except Exception:  # noqa: BLE001 — never let a UA lookup break an archive fetch
        req.add_header("User-Agent", _archive_ua())
    with opener.open(req, timeout=timeout) as r:
        return r.read()


# --- near-empty live renders: hold, re-render on the NEXT build, then fall back ------------------
# A live capture that shows one error line ("server busy", an interstitial) is the SERVER's state of
# that minute, not the page. The audit (2026-09-02) measured exactly this: six estate hosts served an
# error at 04:12Z and full content at 19:15Z from every vantage. Falling straight to an archive copy
# swapped a fresh page for a June scan. So a near-empty render is recorded as PROVISIONAL here and the
# host is re-rendered live on the next build before any archive stand-in; if the archive is also
# near-empty the host is reported as held, never silently dropped.

def _provisional_path(case_dir: str) -> str:
    return os.path.join(case_dir, "evidence", "screenshots", "provisional.json")


def load_provisional(case_dir: str) -> dict:
    """{host: {"since": iso, "builds": n}} — hosts whose live render was near-empty."""
    p = _provisional_path(case_dir)
    if not os.path.exists(p):
        return {}
    try:
        d = json.load(open(p, encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def save_provisional(case_dir: str, prov: dict) -> None:
    p = _provisional_path(case_dir)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump(prov, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)


def _append_manifest(case_dir: str, entry: dict) -> None:
    man_dir = os.path.join(case_dir, "evidence", "screenshots")
    os.makedirs(man_dir, exist_ok=True)
    man = os.path.join(man_dir, "manifest.json")
    arr = []
    if os.path.exists(man):
        try:
            arr = json.load(open(man, encoding="utf-8"))
        except ValueError:
            arr = []
    arr = arr if isinstance(arr, list) else []
    arr.append(entry)
    json.dump(arr, open(man, "w", encoding="utf-8"), ensure_ascii=False, indent=2)


def _same_host(url: str, h: str) -> bool:
    n = _host_of(url or "")
    return n == h or n == "www." + h



def _urlscan_capture(h: str, case_dir: str, proxy: str | None, timeout: int, created: str | None = None) -> dict | None:
    """Newest public web-scan screenshot of the host itself (never a subdomain's), preferring scans
    made after the current registration."""
    import wp_net  # noqa: E402  (WP_TOOLS already on sys.path)
    intel = wp_net.urlscan_intel(h, limit=10, max_pages=1)
    if not intel or intel.get("error") or not intel.get("pages"):
        raise _Transient("web-scan index did not answer")       # not a 'no copy' — never cache it
    scans = [s for s in intel.get("all_scans") or [] if s.get("uuid") and _same_host(s.get("url") or "", h)]
    if not scans:
        return None
    scans.sort(key=lambda s: s.get("time") or "", reverse=True)
    cut = (created or "")[:10]
    after = [s for s in scans if cut and (s.get("time") or "")[:10] >= cut]
    for s in (after or scans)[:3]:
        try:
            png = _http_get(f"https://urlscan.io/screenshots/{s['uuid']}.png", proxy, timeout)
        except Exception:  # noqa: BLE001
            continue
        if len(png) < 1000:
            continue
        out_dir = os.path.join(case_dir, "evidence", "screenshots", re.sub(r"[^A-Za-z0-9._-]", "_", h))
        os.makedirs(out_dir, exist_ok=True)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = os.path.join(out_dir, f"{stamp}_urlscan.png")
        n = 2
        while os.path.exists(path):
            path = os.path.join(out_dir, f"{stamp}_urlscan-{n}.png")
            n += 1
        open(path, "wb").write(png)
        w, hgt = (None, None)
        if png[:8] == b"\x89PNG\r\n\x1a\n":
            import struct
            w, hgt = struct.unpack(">II", png[16:24])
        scan_time = (s.get("time") or "")[:19].replace(" ", "T")
        scan_time = scan_time + ("Z" if scan_time and not scan_time.endswith("Z") else "")
        entry = {"url": f"https://{h}/", "final_url": None, "captured_at": scan_time,
                 "path": path, "sha256": hashlib.sha256(png).hexdigest(), "bytes": len(png),
                 "width": w, "height": hgt, "title": None, "proxy": bool(proxy), "label": "landing page (public web-scan capture)",
                 "actions": [], "full_page": False, "tool": "house_report_captures", "host": h,
                 "source": "urlscan", "source_url": s.get("result"), "archived_at": scan_time,
                 "retrieved_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        import wp_custody
        ev = os.path.join(case_dir, "evidence")
        entry.update(wp_custody.collection_context(proxy, evidence_dir=ev))
        entry["collection_context_scope"] = (
            "retrieval from urlscan.io, not the original target visit; the original collector, "
            "egress and clock state are unknown")
        custody = wp_custody.append(
            ev, "capture", wp_custody.item_ref(ev, path), entry["sha256"],
            f"urlscan PNG retrieval for {h}; source={s.get('result')}; archived_at={scan_time}; "
            f"retrieved_at={entry['retrieved_at']}; context describes retrieval, not original scan",
            entry.get("collector"))
        entry["custody_head"] = custody["head"]
        _append_manifest(case_dir, entry)
        return entry
    return None


class _Transient(Exception):
    """An archive did not answer (throttled, proxy fault, timeout): the negative is NOT definitive."""


def _wayback_after(h: str, created: str | None) -> tuple:
    """(snapshot_ts, note). The newest 200-OK snapshot on/after the registration date via the
    Wayback index; else the nearest snapshot of any date (the previous owner's page, flagged by the
    caller). A non-empty note = the archive did not answer (the negative is not definitive)."""
    sys.path.insert(0, WP_TOOLS)
    import wp_wayback  # noqa: E402
    cut = re.sub(r"\D", "", (created or "")[:10])
    if cut:
        rows, err = wp_wayback.index([("url", h), ("output", "json"), ("fl", "timestamp"),
                                      ("filter", "statuscode:200"), ("from", cut),
                                      ("limit", "-1")], ua=_archive_ua())
        if rows:
            return rows[-1][0], ""
        if err:
            return None, err
    snap, ts, err = wp_wayback.closest(f"https://{h}/", ua=_archive_ua())
    if err:
        return None, err
    if not snap or not ts:
        return None, ""
    return str(ts), ""


def _wayback_capture(h: str, case: str, root: str, proxy: str | None, timeout: int, created: str | None = None) -> dict | None:
    """Render a web-archive snapshot of the host (toolbar-free `if_` view) in the browser."""
    import wp_screenshot  # noqa: E402
    import wp_wayback_guard  # noqa: E402
    ts, note = _wayback_after(h, created)
    if not ts:
        if note:
            raise _Transient(f"web archive {note}")
        return None
    # a browser render pulls the page's archived sub-resources too: take one paced playback slot
    # and honour an active cooldown before it, so the render never lands on a firewalled archive
    reason = wp_wayback_guard.admit("web.archive.org", "playback")
    if reason:
        raise _Transient(f"web archive {reason}")
    render_url = f"https://web.archive.org/web/{ts}if_/https://{h}/"
    archived_at = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}T{ts[8:10]}:{ts[10:12]}:{ts[12:14]}Z"
    e = wp_screenshot.capture_screenshot(render_url, case=case, root=root, proxy=proxy, timeout=timeout,
                                         label="landing page (web-archive snapshot)", host=h,
                                         extra={"source": "wayback", "source_url": f"https://web.archive.org/web/{ts}/https://{h}/",
                                                "archived_at": archived_at,
                                                "retrieved_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    # the ARCHIVE date is when the page looked like this; the render time is kept as retrieved_at
    e["retrieved_at"] = e["captured_at"]
    e["captured_at"] = archived_at
    e["url"] = f"https://{h}/"
    return e


# Negative results are remembered so a "regenerate the PDF" does not re-ask both archives for hosts
# that have no copy anywhere; a check older than this is repeated (archives grow).
_NEGATIVE_TTL_DAYS = 7


def _archive_checks_path(case_dir: str) -> str:
    return os.path.join(case_dir, "evidence", "screenshots", "archive_checks.json")


def _recent_negative(case_dir: str, h: str) -> bool:
    try:
        d = json.load(open(_archive_checks_path(case_dir), encoding="utf-8"))
    except (OSError, ValueError):
        return False
    when = (d.get(h) or {}).get("checked_at")
    if not when:
        return False
    try:
        t = dt.datetime.strptime(when[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return False
    return (dt.datetime.now(dt.timezone.utc) - t).days < _NEGATIVE_TTL_DAYS


def _record_negative(case_dir: str, h: str) -> None:
    p = _archive_checks_path(case_dir)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    try:
        d = json.load(open(p, encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    d[h] = {"source": "none", "checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    json.dump(d, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)


def _archive_copy(h: str, case_dir: str, case: str, root: str, proxy, timeout: int, created: str | None = None) -> dict | None:
    """Public web-scan screenshot first (an actual capture), then a rendered web-archive snapshot;
    both prefer a copy made after the current registration. Negative results are cached."""
    if _recent_negative(case_dir, h):
        return None
    definitive = True
    for fetch in (lambda: _urlscan_capture(h, case_dir, proxy, timeout, created),
                  lambda: _wayback_capture(h, case, root, proxy, timeout, created)):
        try:
            got = fetch()
        except Exception as ex:  # noqa: BLE001 — any failure to ASK is transient; only an answered
            definitive = False                                   # "no copy" from both sources is cached
            sys.stderr.write(f"archive fallback detail ({h}): {str(ex).splitlines()[0][:200]}\n")
            got = None
        if got:
            return got
    if definitive:
        _record_negative(case_dir, h)
    time.sleep(2)                          # pace the next host's archive lookups
    return None


def capture_missing(case_dir: str, hosts: list, existing: dict, *, max_hosts: int = 40,
                    timeout: int = 30, budget_s: int = 600, archives: bool = True, created_of=None) -> tuple:
    """Render every host without a capture; fall back to a public web-scan / web-archive copy when the
    live page will not render — or rendered near-empty (an error line, an interstitial), which shows the
    server's state, not the page. Returns (new_entries: dict, skipped: list[(host, why)])."""
    created_of = created_of or (lambda h: None)
    todo = [h for h in hosts if h not in existing][:max_hosts]
    skipped = [(h, "capture cap reached") for h in [h for h in hosts if h not in existing][max_hosts:]]
    # live captures that are near-empty are held provisional and re-rendered on a later build (see the
    # provisional block below) REGARDLESS of the archive flag; the archive stand-in that follows a
    # failed re-render is the only step `archives` gates.
    empties = [h for h in hosts if h in existing and (existing[h].get("source") or "live") == "live"
               and _near_empty(existing[h]["path"])]
    if not todo and not empties:
        return {}, skipped
    _held = "live render near-empty (server state, not the page) — held provisional; re-render pending"
    sys.path.insert(0, WP_TOOLS)
    import wp_camofox  # noqa: E402
    if not wp_camofox.available():
        _why = wp_camofox.missing_note("landing-page captures")
        return {}, (skipped + [(h, _why) for h in todo] + [(h, _held) for h in empties])
    pol = egress_policy()
    if pol["mode"] == "blocked":
        return {}, skipped + [(h, pol["why"]) for h in todo] + [(h, _held) for h in empties]
    import wp_screenshot  # noqa: E402
    case = os.path.basename(case_dir.rstrip("/"))
    root = os.path.dirname(os.path.dirname(case_dir.rstrip("/")))
    new, deadline = {}, time.monotonic() + budget_s
    pool = pol["pool"] or [None]
    for h in todo:
        if time.monotonic() > deadline:
            skipped.append((h, "capture time budget exhausted"))
            continue
        # One retry through the NEXT egress on a proxy-side fault (tunnel refused/reset) — a proxy
        # hiccup must not read as "the page did not render".
        live_why = None
        for attempt, proxy in enumerate(pool[:2]):
            try:
                e = wp_screenshot.capture_screenshot(f"https://{h}/", case=case, root=root, proxy=proxy,
                                                     timeout=timeout, label="landing page")
                new[h] = _entry(h, e)
                break
            except Exception as ex:  # noqa: BLE001
                if attempt == 0 and len(pool) > 1 and _PROXY_FAULT.search(str(ex)):
                    continue
                live_why = _reason(ex)
                break
        if h in new or live_why is None:
            continue
        if not archives:
            skipped.append((h, f"page did not render ({live_why})"))
            continue
        # Live render failed: the archives are the record of what the page showed.
        got = _archive_copy(h, case_dir, case, root, pool[0], max(timeout, 60), created_of(h))   # archives are slow
        if got:
            new[h] = _entry(h, got)
        else:
            skipped.append((h, f"page did not render ({live_why}); no public web-scan or web-archive copy either"))
    prov = load_provisional(case_dir)
    prov_changed = False
    for h in empties:
        held = existing[h].get("archive")                 # an archive copy already on disk from an earlier build
        if held and not _near_empty(held["path"]):
            new[h] = dict(held)
            continue
        if time.monotonic() > deadline:
            break
        if h not in prov:
            # FIRST sighting of a near-empty render: hold it, re-render on the next build. Surfacing
            # the hold in `skipped` is what keeps the host visible in the report instead of dropped.
            prov[h] = {"since": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "builds": 1}
            prov_changed = True
            skipped.append((h, "live render near-empty (server state, not the page) — held provisional; "
                               "re-rendered on the next build before any archive stand-in"))
            continue
        # a LATER build: try the live page again first
        prov[h]["builds"] = int(prov[h].get("builds") or 1) + 1
        prov_changed = True
        rerendered = False
        for attempt, proxy in enumerate(pool[:2]):
            try:
                e = wp_screenshot.capture_screenshot(f"https://{h}/", case=case, root=root, proxy=proxy,
                                                     timeout=timeout, label="landing page")
                cand = _entry(h, e)
                if not _near_empty(cand["path"]):
                    new[h] = cand
                    rerendered = True
                break
            except Exception as ex:  # noqa: BLE001
                if attempt == 0 and len(pool) > 1 and _PROXY_FAULT.search(str(ex)):
                    continue
                break
        if rerendered:
            prov.pop(h, None)
            continue
        got = (_archive_copy(h, case_dir, case, root, pool[0], max(timeout, 60), created_of(h))
               if archives else None)
        if got and not _near_empty(got["path"]):
            new[h] = _entry(h, got)          # replaces the near-empty live capture in the report
            prov.pop(h, None)
        else:
            skipped.append((h, "live render still near-empty on re-render"
                               + (" and no usable public web-scan or web-archive copy" if archives
                                  else " (archive stand-ins disabled)") + " — held provisional"))
    if prov_changed:
        save_provisional(case_dir, prov)
    return new, skipped


def page_fit_png(entry: dict, rep_dir: str) -> tuple:
    """Copy a capture into report/ as shot_<host>.png sized for a page: cropped to the upper
    width×SHOWN_ASPECT band (a full-page doorway can run 10 000 px tall and would print as a sliver)
    and bounded to MAX_PX. Returns (path, cropped: bool). The ledger keeps the untouched original's hash."""
    dst = os.path.join(rep_dir, "shot_" + re.sub(r"[^A-Za-z0-9.-]", "_", entry["host"]) + ".png")
    try:
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = None
        im = Image.open(entry["path"])
        w, h = im.size
        cropped = False
        cap_h = int(w * SHOWN_ASPECT)
        if h > cap_h:
            im = im.crop((0, 0, w, cap_h))
            h, cropped = cap_h, True
        if max(w, h) > MAX_PX:
            k = MAX_PX / max(w, h)
            im = im.resize((max(1, int(w * k)), max(1, int(h * k))), Image.LANCZOS)
        im.convert("RGB").save(dst, optimize=True, dpi=(150, 150))   # dpi: Word sizes the inline image from it
        return dst, cropped
    except Exception:  # noqa: BLE001 — no PIL: embed as-is
        shutil.copyfile(entry["path"], dst)
        return dst, False


def predates_registration(entry: dict, created: str | None) -> bool:
    """An archive copy taken BEFORE the current WHOIS creation date shows a previous owner's page,
    not this operator's — it is drop-catch evidence and must never be captioned as the landing page."""
    if (entry.get("source") or "live") == "live" or not created:
        return False
    when = (entry.get("archived_at") or entry.get("captured_at") or "")[:10]
    return bool(when) and when < created[:10]


SHEET_COLS, SHEET_ROWS = 5, 6       # one contact sheet fits one page
SHEET_MIN = 6                       # fewer look-alikes than this keep a figure each


def _look(path: str) -> tuple | None:
    """The first screen as its commonest grey (the ground) and a 32×24 map of what stands off it. Two
    pages that share a white ground and little else must not pass for copies of one page."""
    try:
        from PIL import Image, ImageChops
        Image.MAX_IMAGE_PIXELS = None
        im = Image.open(path).convert("L")
        w, h = im.width, int(im.width * SHOWN_ASPECT)
        im = im.crop((0, 0, w, min(im.height, h)))
        ground = max(range(256), key=im.histogram().__getitem__)
        ink = ImageChops.difference(im, Image.new("L", im.size, ground)).crop((0, 0, w, h))
        return ground, list(ink.resize((32, 24), Image.BOX).getdata())
    except Exception:  # noqa: BLE001
        return None


def _same_look(a: tuple | None, b: tuple | None) -> bool:
    """The same ground, and less than a fifth of what is on the page differs: copies of one page stay
    below that with another code or language on them, other pages are far above it."""
    if not a or not b or abs(a[0] - b[0]) > 12:
        return False
    return sum(abs(x - y) for x, y in zip(a[1], b[1])) < max(sum(a[1]), sum(b[1])) / 5


def look_alikes(entries: dict, hosts: list) -> list:
    """Hosts whose captures look the same, grouped in the given order: [[host, …], …]."""
    groups: list = []
    for h in hosts:
        sig = _look(entries[h]["path"])
        for g in groups:
            if _same_look(sig, g[0]):
                g[1].append(h)
                break
        else:
            groups.append((sig, [h]))
    return [g[1] for g in groups]


def contact_sheet_png(entries: dict, hosts: list, dst: str) -> str | None:
    """One picture holding the first screen of each host with its name and capture time under it."""
    try:
        from PIL import Image, ImageChops, ImageDraw, ImageFont
        Image.MAX_IMAGE_PIXELS = None
        cw, ch, pad, text = 440, 300, 20, 62
        rows = -(-len(hosts) // SHEET_COLS)
        sheet = Image.new("RGB", (pad + SHEET_COLS * (cw + pad), pad + rows * (ch + text + pad)), "white")
        draw = ImageDraw.Draw(sheet)

        def font(size):
            for name in ("DejaVuSans.ttf", "Arial.ttf", "LiberationSans-Regular.ttf"):
                try:
                    return ImageFont.truetype(name, size)
                except OSError:
                    continue
            return ImageFont.load_default(size)

        name_f, time_f = font(24), font(20)
        for i, h in enumerate(hosts):
            x, y = pad + (i % SHEET_COLS) * (cw + pad), pad + (i // SHEET_COLS) * (ch + text + pad)
            im = Image.open(entries[h]["path"]).convert("RGB")
            im = im.crop((0, 0, im.width, min(im.height, int(im.width * SHOWN_ASPECT))))
            ground = im.getpixel((im.width - 1, im.height - 1))
            ink = ImageChops.difference(im, Image.new("RGB", im.size, ground)).getbbox()
            if ink:                                       # a small page on an empty ground: come closer
                w = max(ink[2] - ink[0], int((ink[3] - ink[1]) * cw / ch)) * 1.08
                w = min(max(w, im.width * 0.45), im.width)
                left = min(max((ink[0] + ink[2] - w) / 2, 0), im.width - w)
                top = min(max(ink[1] - w * 0.03, 0), max(im.height - w * ch / cw, 0))
                im = im.crop((int(left), int(top), int(left + w), int(min(top + w * ch / cw, im.height))))
            im.thumbnail((cw, ch), Image.LANCZOS)
            draw.rectangle((x, y, x + cw - 1, y + ch - 1), fill=ground)
            sheet.paste(im, (x + (cw - im.width) // 2, y))
            draw.rectangle((x, y, x + cw - 1, y + ch - 1), outline="#c8cdd3", width=2)
            label = h
            while draw.textlength(label, font=name_f) > cw and len(label) > 8:
                label = label[:-2].rstrip("…") + "…"
            draw.text((x, y + ch + 6), label, font=name_f, fill="#1f2933")
            draw.text((x, y + ch + 34), (entries[h].get("captured_at") or "")[:16].replace("T", " "), font=time_f, fill="#616e7c")
        sheet.save(dst, optimize=True, dpi=(300, 300))
        return dst
    except Exception:  # noqa: BLE001 — no PIL: the caller falls back to one figure per host
        return None


def landing_pages_md(entries: dict, hosts: list, seed: str, skipped: list, rep_dir: str,
                     sector_of, escape, created_of=None) -> str:
    """The figure blocks for §V, seed first, then the estate alphabetically; pages that look the same
    share one contact sheet. `created_of(host)` returns the WHOIS creation date so a pre-registration
    archive copy is labelled as a prior owner's."""
    created_of = created_of or (lambda h: None)
    order = [h for h in dict.fromkeys([seed] + sorted(hosts)) if h in entries]
    shown = [h for h in order if not _near_empty(entries[h]["path"])]
    empty = [h for h in order if h not in shown]
    L = ["## Landing pages", ""]
    prior = [h for h in shown if predates_registration(entries[h], created_of(h))]
    current = [h for h in shown if h not in prior]
    n_arch = sum(1 for h in current if (entries[h].get("source") or "live") != "live")
    if shown:
        n_live = len(current) - n_arch
        how = (f"{n_live} opened in a browser for this case and {n_arch} taken from public scan or archive copies" if n_live and n_arch else
               "all opened in a browser for this case" if n_live else
               "all taken from public scan or archive copies")
        L += [f"Pictures exist for {len(current)} of {len(hosts)} hosts, {how}. Each is dated in UTC, and the evidence ledger "
              f"(Appendix B) holds the SHA-256 of the original file."
              + (f" A further {len(prior)} archive cop{'y' if len(prior) == 1 else 'ies'} predate{'s' if len(prior) == 1 else ''} the "
                 f"current registration and show{'s' if len(prior) == 1 else ''} a previous owner's site. {'It is' if len(prior) == 1 else 'They are'} "
                 f"evidence for drop-catching, not this operator's content, and {'is' if len(prior) == 1 else 'are'} shown last." if prior else ""), ""]
    else:
        L += ["No landing page with content could be captured for this build; the reasons are recorded "
              "below so the absence is a stated result, not a silent one.", ""]
    alike = [g for g in look_alikes(entries, current) if len(g) > SHEET_MIN]
    sheets = []
    for g in alike:                                       # the first stays a full figure, the rest share sheets
        rest = g[1:]
        for i in range(0, len(rest), SHEET_COLS * SHEET_ROWS):
            part = rest[i:i + SHEET_COLS * SHEET_ROWS]
            png = contact_sheet_png(entries, part, os.path.join(rep_dir, f"sheet_{len(sheets) + 1}.png"))
            if png:
                sheets.append((g[0], part, png))
    grouped = {h for _, part, _ in sheets for h in part}
    for h in [x for x in current + prior if x not in grouped]:
        e = entries[h]
        png, cropped = page_fit_png(e, rep_dir)
        when = (e.get("captured_at") or "")[:16].replace("T", " ") + " UTC"
        title = _caption_safe((e.get("title") or "").strip())
        src = e.get("source") or "live"
        who = " (the seed)" if h == seed else ""
        created = created_of(h)
        if predates_registration(e, created):
            where = "public web-scan service" if src == "urlscan" else "web archive"
            cap = (f"`{h}`{who} as held by the {where} on {when} — BEFORE the current registrant era began "
                   f"({created[:10]}): a previous registrant's page, not this operator's.")
        elif src == "urlscan":
            cap = f"Landing page of `{h}`{who} as recorded by a public web-scan service on {when}."
        elif src == "wayback":
            cap = f"Landing page of `{h}`{who} as held by the web archive, snapshot {when}."
        else:
            cap = f"Landing page of `{h}`{who}, captured {when}."
        if title:
            cap += f" Page title: \u201c{escape(title[:90])}\u201d."
        if sector_of(h):
            cap += f" Sector by domain label: {sector_of(h)}."
        if cropped:
            cap += " First screen of the full-page capture shown."
        if e.get("actions"):
            cap += " Interaction before capture: " + _caption_safe("; ".join(e["actions"])) + "."
        # Host headings are navigation inside this section, not TOC entries (32 of them would be a
        # page of domain names); 70 % of the text block ≈ 9 cm tall, so two figures share a page.
        L += [f"### {h} {{.unnumbered .unlisted}}", "", f"![{cap}]({os.path.basename(png)}){{width=70%}}", ""]
    for first, part, png in sheets:
        L += ["### Pages that look the same {.unnumbered .unlisted}", "",
              f"![{len(part)} pages with the same look as `{first}`, each with its capture time in UTC.]"
              f"({os.path.basename(png)}){{width=100%}}", ""]
    notes = []
    if empty:
        notes.append("Blank or almost blank when captured (the file is hashed in Appendix B): "
                     + ", ".join(f"`{h}`" for h in empty) + ".")
    if skipped:
        by_why: dict = {}
        for h, why in skipped:                 # a passive case opens no page: the reader needs the result, not the setup
            by_why.setdefault("no picture exists in public scans or archives" if "direct fetches are not allowed" in why else why, []).append(h)
        notes.append("Not captured: " + " ".join(
            f"{', '.join('`' + h + '`' for h in sorted(hs))} — {why}." for why, hs in by_why.items()))
    if notes:
        L += notes + [""]
    return "\n".join(L)


def captures_ledger_md(entries: dict, created_of=None) -> str:
    """Appendix B rows: one per capture, with the frozen public link for archive copies (Rule 21)."""
    if not entries:
        return ""
    rows = ["| When (UTC) | Host | Capture | Evidence link | SHA-256 (PNG) |",
            "|:--------|:-----------|:---------|:------|:----------------------|"]
    for h in sorted(entries):
        e = entries[h]
        src = e.get("source") or "live"
        what = {"urlscan": "public web-scan capture", "wayback": "web-archive snapshot, rendered"}.get(src, "rendered landing page")
        if predates_registration(e, (created_of or (lambda h: None))(h)):
            what += " — predates the current registrant era (previous registrant)"
        if e.get("actions"):
            what += ", " + "; ".join(e["actions"])
        # a live render cites the page it rendered; an archive copy its frozen capture (Rule 21)
        link = e.get("source_url") or (e.get("url") if src == "live" else None) or "—"
        rows.append(f"| {(e.get('captured_at') or '')[:19].replace('T', ' ')} | `{h}` | {what} | {link} | `{e['sha256']}` |")
    return "\n".join(rows)


