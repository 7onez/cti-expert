#!/usr/bin/env python3
"""wp_filmot — Filmot (filmot.com): search inside YouTube subtitles, titles and channel history.

Filmot indexes ~1.7B YouTube transcripts (auto-captions included), titles and metadata for ~18B
videos (unlisted ones too) and channel profiles WITH their history — every previous name, handle,
description and country, each with the dates it was observed. For a case that is three things a
search engine does not give:

  * subtitles      who SAYS the selector on video — a Telegram handle, a wallet, a domain or a phone
                   read out in a promo, a tutorial or a victim's warning (`/getsubtitlesearch`)
  * titles         videos whose title / metadata carry it, unlisted videos included (`/getmetadatasearch`)
  * channel        a channel's profile and its RENAME HISTORY — an operator channel that rebranded
                   keeps its old names here (`/getchannels`, `columns=channelchanges`)
plus channel_lookup (name/@handle → UC id), channel_videos (recent uploads), videos (metadata and
raw subtitles for video ids) and discover (notable channels by description/topic/country/size).

Contract:
  * `search(mode, query=None, *, case=None, refresh=False, free_only=False, **params)` returns
    {"mode", "query", "status": "ok", "results": [...], "count", "credits", "source": "api"|"case-memo",
    "caveat"} | {"skipped": …, "web_urls": […]} | {"error": …, "web_urls": […]}. Never raises.
  * Metered (a monthly credit allowance): refused under --free-only / CTI_FREE_ONLY; every API call
    is ledgered through api_usage.record (provider `filmot`) with Filmot's published price for that
    call; a `case` keeps each response in cases/<case>/filmot/ and answers a repeat from it.
  * No key → `skipped` plus the filmot.com links to run the same search by hand (the site answers
    scripts with a CAPTCHA, so there is no keyless collection).
  * `rows_for(res)` turns subtitle/title hits into corpus rows for the case KB: MENTIONS only (type
    `mention`, rung class `string` → facts, never an edge). A video saying a handle is not the
    handle's owner.

CLI:
    wp_filmot.py subtitles '"t.me/example_handle"' [--channel UC…] [--lang en] [--manual] [--limit N]
    wp_filmot.py titles '"example.com"' [--unlisted] [--channel UC…]
    wp_filmot.py channel-lookup @examplechannel
    wp_filmot.py channel UCxxxxxxxxxxxxxxxxxxxxxx [--columns description,channelchanges]
    wp_filmot.py channel-videos UCxxxxxxxxxxxxxxxxxxxxxx [--limit 20]
    wp_filmot.py videos dQw4w9WgXcQ [--columns description,subtitles]
    wp_filmot.py discover --param description="crypto signals" --param countries=Vietnam
    common: [--case ID] [--refresh] [--free-only] [--page N] [--param KEY=VALUE …] [--pretty]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wp_refs import load_ref, ref_path  # noqa: E402
import wp_http  # noqa: E402 — the one API transport
from wp_common import _secret  # noqa: E402 — env first, then the skill .env files
try:
    import api_usage  # noqa: E402
except Exception:  # noqa: BLE001 — ledger is best-effort, never blocks a lookup
    api_usage = None

# Conservative minimum (RULE 3): the endpoints at their GENERAL price (never the cheaper scoped
# one), small pages, the caveat. A missing reference file never under-states spend.
_FILMOT_FALLBACK = {
    "api": {"base_url": "https://apiv1.filmot.com/api/v1", "timeout_seconds": 60},
    "endpoints": {
        "subtitles": {"path": "/getsubtitlesearch", "credits": 5, "page_size_param": "perPageCount",
                      "default_page_size": 50, "max_page_size": 500},
        "titles": {"path": "/getmetadatasearch", "credits": 3, "page_size_param": "perPageCount",
                   "default_page_size": 100, "max_page_size": 200},
        "channel_lookup": {"path": "/getsearchchannels", "credits": 1},
        "channel": {"path": "/getchannels", "credits": 3},
        "channel_videos": {"path": "/getchannelvideos", "credits": 3, "page_size_param": "countPerChannel",
                           "default_page_size": 5, "max_page_size": 200},
        "videos": {"path": "/getvideos", "credits": 2},
        "discover": {"path": "/getadvancedchannelsearch", "credits": 1, "page_size_param": "perPageCount",
                     "default_page_size": 50, "max_page_size": 300},
    },
    "status_reasons": {},
    "web": {"subtitles": "https://filmot.com/search/{q}/1?gridView=1"},
    "limits": {"ingest_rows": 20, "snippet_chars": 200},
    "caveat": {"text": "Filmot rows are MENTIONS, never attribution."},
}
_REF = load_ref(ref_path(__file__, "filmot.json"), _FILMOT_FALLBACK)
API = _REF["api"]
ENDPOINTS = _REF["endpoints"]
STATUS_REASONS = {str(k): v for k, v in (_REF.get("status_reasons") or {}).items()}
WEB = _REF["web"]
LIMITS = _REF["limits"]
CAVEAT = str((_REF.get("caveat") or {}).get("text") or _FILMOT_FALLBACK["caveat"]["text"])
MODES = tuple(ENDPOINTS)
_ID_PARAM = {"subtitles": "query", "titles": "titleQuery", "channel_lookup": "term",
             "channel": "channelID", "channel_videos": "channelID", "videos": "id"}
_UC_RE = re.compile(r"^UC[A-Za-z0-9_-]{22}$")
_VIDEO_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")
_ENGINE = os.path.dirname(os.path.dirname(HERE))


def filmot_key():
    return _secret("FILMOT_API_KEY")


def configured() -> bool:
    return bool(filmot_key())


def no_spend(flag=False) -> bool:
    return bool(flag) or (os.environ.get("CTI_FREE_ONLY") or "").strip().lower() in ("1", "true", "yes")


# ------------------------------------------------------------------------------- pricing
def _scoped(channel) -> bool:
    """1–5 distinct, valid, INCLUDED UC ids: Filmot's channel-scoped (cheaper) price."""
    v = str(channel or "").strip()
    if not v or v.startswith("-"):
        return False
    ids = {c.strip() for c in v.split(",") if _UC_RE.match(c.strip())}
    return 1 <= len(ids) <= 5


def credits_for(mode, params) -> int:
    """Filmot's published price for one call of `mode` with `params`."""
    ep = ENDPOINTS[mode]
    if ep.get("scoped_credits") is not None and _scoped(params.get("channelID")):
        return int(ep["scoped_credits"])
    heavy = ep.get("heavy_columns") or []
    if ep.get("heavy_credits") is not None and heavy:
        cols = {c.strip() for c in str(params.get("columns") or "").split(",") if c.strip()}
        if ("*" in heavy and (cols or params.get("lang"))) or cols & set(heavy) or "all" in cols:
            return int(ep["heavy_credits"])
    return int(ep.get("credits") or 1)


# ------------------------------------------------------------------------------- keyless links
def web_urls(mode, query) -> list:
    """filmot.com links that run the same search in a browser (the keyless path)."""
    q = str(query or "").strip()
    if not q:
        return []
    if mode in ("subtitles", "titles", "channel_lookup", "discover") and WEB.get("subtitles"):
        return [WEB["subtitles"].replace("{q}", quote(q, safe=""))]
    tmpl = WEB.get("channel" if mode in ("channel", "channel_videos") else "video" if mode == "videos" else "")
    if not tmpl:
        return []
    return [tmpl.replace("{id}", quote(i.strip(), safe="")) for i in q.split(",") if i.strip()][:10]


def backup_urls(links) -> list:
    """The same links on Filmot's second domain, for when filmot.com does not load."""
    host = WEB.get("backup_host")
    return [u.replace("https://filmot.com/", f"https://{host}/", 1) for u in links] if host else []


# ------------------------------------------------------------------------------- query building
def phrase_query(type_, value):
    """A Filmot expression that finds a case selector written or spoken in a video, or None.
    Exact phrases; a domain is also matched as it is read aloud ("example dot com")."""
    v = str(value or "").strip().replace('"', "")
    t = (type_ or "").strip().lower()
    if not v:
        return None
    if t == "telegram":
        low = v.lower()
        h = re.sub(r"^(https?://)?(t|telegram)\.me/", "", low).lstrip("@").split("/")[0]
        if not re.fullmatch(r"[a-z0-9_]{4,32}", h):
            return None
        return f'"t.me/{h}" | "@{h}" | "{h}"'
    if t == "domain":
        d = v.lower().rstrip(".")
        if "." not in d:
            return None
        return f'"{d}" | "{d.replace(".", " dot ")}"'
    if t == "phone":
        digits = re.sub(r"\D", "", v)
        return f'"{digits}"' if 7 <= len(digits) <= 15 else None
    if t in ("wallet", "email", "string", "username"):
        return f'"{v}"' if len(v) >= 4 else None
    return None


# ------------------------------------------------------------------------------- case memo
def _case_dir(case):
    c = str(case or "").strip()
    if not c:
        return ""
    if os.path.isabs(c) or os.sep in c:
        return c
    return os.path.join(os.environ.get("INTEL_HOME") or _ENGINE, "cases", c)


def memo_path(case_dir, mode, params):
    blob = json.dumps({"mode": mode, **params}, sort_keys=True, ensure_ascii=False)
    q = str(params.get(_ID_PARAM.get(mode, ""), "") or mode)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", q)[:40].strip("_") or mode
    return os.path.join(case_dir, "filmot",
                        f"{mode}-{slug}-{hashlib.sha256(blob.encode()).hexdigest()[:10]}.json")


def _memo_read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
        return rec if isinstance(rec, dict) and rec.get("status") == "ok" else None
    except (OSError, ValueError):
        return None


def _memo_write(path, rec):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


# ------------------------------------------------------------------------------- transport
def _records(body):
    """JSON array, a JSON envelope holding one array, or JSON Lines → list of records."""
    text = (body or b"").decode("utf-8", "replace").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        out = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    return None
        return out
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("result", "results", "data", "items", "channels", "videos"):
            if isinstance(data.get(k), list):
                return data[k]
        return [data]
    return None


def _error_text(resp):
    reason = STATUS_REASONS.get(str(resp.status)) or f"HTTP {resp.status}"
    try:
        msg = (json.loads(resp.body.decode("utf-8", "replace")) or {}).get("message")
    except Exception:  # noqa: BLE001 — an HTML error page
        msg = None
    return f"{reason}" + (f": {str(msg)[:200]}" if msg and msg not in reason else "")


def _ledger(mode, query, credits, results, ok, cached=False):
    if api_usage is not None:
        api_usage.record("filmot", mode, credits=0 if cached else credits, query=query,
                         results=results, ok=ok, cached=cached)


# ------------------------------------------------------------------------------- search
def build_params(mode, query=None, *, channel=None, lang=None, title=None, start_date=None,
                 end_date=None, manual=False, unlisted=None, columns=None, limit=None, page=None,
                 sort_field=None, sort_order=None, extra=None):
    """Request parameters for one call; `extra` passes any other documented Filmot filter."""
    ep = ENDPOINTS[mode]
    p = {}
    if query and mode in _ID_PARAM:
        p[_ID_PARAM[mode]] = str(query).strip()
    if channel and mode in ("subtitles", "titles"):
        p["channelID"] = str(channel).strip()
    if lang and mode in ("subtitles", "videos", "channel_videos"):
        p["lang"] = lang
    if title and mode == "subtitles":
        p["title"] = title
    if start_date and mode in ("subtitles", "titles", "channel"):
        p["startDate"] = start_date
    if end_date and mode in ("subtitles", "titles", "channel"):
        p["endDate"] = end_date
    if manual and mode == "subtitles":
        p["searchManualSubs"] = 1
    if unlisted is not None and mode == "titles":
        p["unlisted"] = 1 if unlisted else 0
    cols = columns if columns is not None else ep.get("default_columns")
    if cols:
        p["columns"] = cols
    if sort_field:
        p["sortField"] = sort_field
        p["sortOrder"] = sort_order or "desc"
    size_param = ep.get("page_size_param")
    if size_param:
        size = int(limit or ep.get("default_page_size") or 50)
        p[size_param] = max(1, min(size, int(ep.get("max_page_size") or size)))
    if page and int(page) > 1:
        p["page"] = int(page)
    if mode in ("subtitles", "titles", "discover"):
        p["format"] = "json"
    for k, v in (extra or {}).items():
        if v not in (None, ""):
            p[k] = v
    return p


def search(mode, query=None, *, case=None, refresh=False, free_only=False, timeout=None, **kw):
    """One Filmot call (see the module contract). `kw` → build_params()."""
    mode = (mode or "").strip().lower().replace("-", "_")
    if mode not in ENDPOINTS:
        return {"error": f"unknown mode {mode!r} (one of {', '.join(MODES)})"}
    if mode != "discover" and not str(query or "").strip():
        return {"error": f"{mode} needs a query"}
    params = build_params(mode, query, **kw)
    base = {"mode": mode, "query": query}
    links = web_urls(mode, query)
    if no_spend(free_only):
        return {**base, "skipped": "Filmot is metered (monthly credits); held under --free-only",
                "web_urls": links, "web_urls_backup": backup_urls(links)}
    key = filmot_key()
    if not key:
        return {**base, "skipped": "no FILMOT_API_KEY set (filmot.com/api-keys); open the links by hand",
                "web_urls": links, "web_urls_backup": backup_urls(links)}
    cdir = _case_dir(case)
    path = memo_path(cdir, mode, params) if cdir else ""
    if path and not refresh:
        rec = _memo_read(path)
        if rec:
            _ledger(mode, query, 0, rec.get("count"), True, cached=True)
            return {**rec, "source": "case-memo", "memo": path}
    cost = credits_for(mode, params)
    r = wp_http.request(API["base_url"].rstrip("/") + ENDPOINTS[mode]["path"], params=params,
                        headers={"X-API-Key": key, "Accept": "application/json"},
                        timeout=timeout or API.get("timeout_seconds") or 60)
    if r.status is None:
        _ledger(mode, query, cost, None, False)
        return {**base, "error": f"Filmot not reachable: {r.error}", "web_urls": links}
    if not r.ok:
        _ledger(mode, query, cost, None, False)
        return {**base, "error": _error_text(r), "status_code": r.status, "web_urls": links}
    rows = _records(r.body)
    if rows is None:
        _ledger(mode, query, cost, None, False)
        return {**base, "error": "Filmot answered with a body that is not JSON", "web_urls": links}
    _ledger(mode, query, cost, len(rows), True)
    rec = {**base, "status": "ok", "params": {k: v for k, v in params.items() if k != "format"},
           "results": rows, "count": len(rows), "credits": cost, "caveat": CAVEAT}
    if path:
        _memo_write(path, rec)
        rec = {**rec, "memo": path}
    return {**rec, "source": "api"}


# ------------------------------------------------------------------------------- case rows
def video_url(vid, start=None):
    u = f"https://www.youtube.com/watch?v={vid}"
    return u + (f"&t={int(float(start))}s" if start not in (None, "") else "")


def rows_for(res) -> list:
    """Typed corpus rows (pivot_routes / ingest_typed shape) for a subtitle or title search: one
    MENTION per video (rung class `string` → a fact, never an edge), capped by limits.ingest_rows."""
    if not isinstance(res, dict) or res.get("status") != "ok" or res.get("mode") not in ("subtitles", "titles"):
        return []
    cap = int(LIMITS.get("ingest_rows") or 50)
    snip = int(LIMITS.get("snippet_chars") or 300)
    kind = "youtube_transcript_mention" if res["mode"] == "subtitles" else "youtube_title_mention"
    rows = []
    for v in (res.get("results") or [])[:cap]:
        vid = str((v or {}).get("id") or "")
        if not _VIDEO_RE.match(vid):
            continue
        hit = next(iter(v.get("hits") or []), {}) if res["mode"] == "subtitles" else {}
        start = next(iter(hit.get("matches") or []), {}).get("start", hit.get("start"))
        ev = {"kind": kind, "video_id": vid, "title": v.get("title"), "channel_id": v.get("channelid"),
              "channel_name": v.get("channelname"), "upload_date": v.get("uploaddate"),
              "unlisted": bool(v.get("isunlisted")) or None, "views": v.get("viewcount"),
              "snippet": (str(hit.get("context") or "")[:snip] or None), "hit_start_s": start,
              "hits": len(v.get("hits") or []) or None, "query": res.get("query")}
        rows.append({"type": "mention", "value": video_url(vid, start), "rung_class": "string",
                     "source": f"filmot.{res['mode']}",
                     "evidence": {k: x for k, x in ev.items() if x not in (None, "", [])}})
    return rows


# ------------------------------------------------------------------------------- CLI
def _kv(items):
    out = {}
    for it in items or []:
        k, sep, v = str(it).partition("=")
        if not sep or not k.strip():
            raise SystemExit(f"--param needs KEY=VALUE, got {it!r}")
        out[k.strip()] = v
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Filmot: search YouTube subtitles, titles and channel history.")
    ap.add_argument("mode", choices=[m.replace("_", "-") for m in MODES])
    ap.add_argument("query", nargs="?", help="search expression, @handle / name, UC channel id(s) or video id(s)")
    ap.add_argument("--channel", help="limit a subtitles/titles search to comma-delimited UC ids "
                                      "(1-5 ids = the cheaper scoped price; a leading - excludes)")
    ap.add_argument("--lang", help="subtitle base-language token (en, vi, …)")
    ap.add_argument("--title", help="subtitles: an extra title expression")
    ap.add_argument("--start-date", help="YYYY-MM-DD")
    ap.add_argument("--end-date", help="YYYY-MM-DD")
    ap.add_argument("--manual", action="store_true", help="subtitles: search manual subtitles")
    ap.add_argument("--unlisted", action="store_true", help="titles: unlisted videos only")
    ap.add_argument("--columns", help="optional fields (channel default: description,biography,channelchanges)")
    ap.add_argument("--limit", type=int, help="rows per page (per channel for channel-videos)")
    ap.add_argument("--page", type=int)
    ap.add_argument("--sort", help="sortField (e.g. uploaddate, viewcount)")
    ap.add_argument("--order", choices=("asc", "desc"))
    ap.add_argument("--param", action="append", metavar="KEY=VALUE",
                    help="any other documented Filmot parameter (repeatable)")
    ap.add_argument("--case", help="case id or dir: keep the response in cases/<case>/filmot/ and reuse it")
    ap.add_argument("--refresh", action="store_true", help="ignore the case memo and buy the call again")
    ap.add_argument("--free-only", action="store_true", help="spend nothing (returns the web links)")
    ap.add_argument("--rows", action="store_true", help="print the case-KB mention rows instead")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args(argv)
    res = search(a.mode, a.query, case=a.case, refresh=a.refresh, free_only=a.free_only,
                 channel=a.channel, lang=a.lang, title=a.title, start_date=a.start_date,
                 end_date=a.end_date, manual=a.manual, unlisted=True if a.unlisted else None,
                 columns=a.columns, limit=a.limit, page=a.page, sort_field=a.sort,
                 sort_order=a.order, extra=_kv(a.param))
    out = rows_for(res) if a.rows else res
    print(json.dumps(out, ensure_ascii=False, indent=2 if a.pretty else None))
    return 1 if isinstance(res, dict) and res.get("error") else 0


if __name__ == "__main__":
    raise SystemExit(main())
