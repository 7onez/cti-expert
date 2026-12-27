#!/usr/bin/env python3
"""wp_social — search public social posts for a selector, free sources first.

Who wrote this handle / wallet / domain / phone on Reddit, TikTok, YouTube, X, Telegram, Facebook,
Threads, LinkedIn or Instagram. Services, each optional:

  * Monid (MONID_API_KEY)             free calls for Reddit, TikTok and YouTube; paid calls for the
                                      rest, from a fraction of a cent each
  * PullPush (keyless)                Reddit comment archive; CTI_PULLPUSH=0 turns it off
  * SocialListeningAPI (SOCIALLISTENING_API_KEY)   paid fallback
  * THINKPOL (THINKPOL_MCP_URL + THINKPOL_API_KEY) Reddit since 2005, deleted posts included, over
                                      the MCP server of its paid plan; its free website lookups are
                                      returned as links, because its terms forbid automating them

Contract:
  * search(query, platforms=None, *, tier="auto", …) → {"query", "status": "ok"|"error"|"skipped",
    "rows", "sources": [one outcome per source asked], "caveat", "web_urls"}. Never raises.
    tier: auto = every free source, and the paid chain only for a platform no free source answered;
    free = spend nothing; paid = the paid chain only.
  * free_only / CTI_FREE_ONLY forces tier free. A free Monid call is sent with maxCost 0, so the
    SERVER refuses it if it stopped being free.
  * An answer whose shape is not recognised is reported as `unrecognised`, never as "no results".
  * Every row says whether it really contains the query (`exact`). Social search is fuzzy, and
    rows_for() hands the case KB exact rows only, as MENTIONS (facts, never edges).
  * Every billed call is ledgered through api_usage.record. Monid units are thousandths of a US
    dollar of the cost it reports. A `case` keeps each answer in cases/<case>/social/ and reuses it.

CLI:
    wp_social.py search "example_handle" [--platform reddit,x] [--tier free|paid|auto] [--exact]
    wp_social.py profile example_handle --platform instagram
    wp_social.py thinkpol "example_handle"          | thinkpol-tools | thinkpol-call TOOL --input JSON
    wp_social.py catalog "telegram search" [--tier free]        (Monid's catalog, no key needed)
    wp_social.py inspect PROVIDER ENDPOINT          | run PROVIDER ENDPOINT --input JSON [--max-cost USD]
    wp_social.py status                             which services are set up, and the Monid balance
    common: [--case ID] [--refresh] [--free-only] [--pretty]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import sys
import time
import uuid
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

# Conservative minimum (RULE 3): without the data file only the keyless archive is searched.
_SOCIAL_FALLBACK = {
    "monid": {"base_url": "https://api.monid.ai", "catalog_url": "https://api.monid.ai/public/v1",
              "timeout_seconds": 120, "poll_seconds": 3, "poll_max_seconds": 60, "max_cost_usd": 0.01},
    "sociallistening": {"base_url": "https://api.sociallisteningapi.com/api/v1", "timeout_seconds": 90},
    "pullpush": {"comment_url": "https://api.pullpush.io/reddit/search/comment/", "timeout_seconds": 30,
                 "size": 25, "max_failures": 1, "coverage": "PullPush Reddit archive: partial"},
    "thinkpol": {"query_args": ["query"], "links": {}},
    "platforms": {"reddit": {"free": [{"via": "pullpush", "quote": True}], "paid": []}},
    "profiles": {},
    "routes": {"social.free": ["reddit"], "social.paid": []},
    "input_names": {"search": ["query"], "profile": ["username"]},
    "run_policy": {"categories": [], "deny_words": ["send", "create", "delete"]},
    "limits": {"ingest_rows": 20, "snippet_chars": 200, "raw_chars": 2000},
    "caveat": {"text": "Rows are MENTIONS, never attribution."},
}
_REF = load_ref(ref_path(__file__, "social_search.json"), _SOCIAL_FALLBACK)
MONID, SLA, PULLPUSH, THINKPOL = (_REF[k] for k in ("monid", "sociallistening", "pullpush", "thinkpol"))
PLATFORMS, PROFILES, ROUTES = _REF["platforms"], _REF["profiles"], _REF["routes"]
INPUT_NAMES, RUN_POLICY, LIMITS = _REF["input_names"], _REF["run_policy"], _REF["limits"]
CAVEAT = str(_REF["caveat"].get("text") or _SOCIAL_FALLBACK["caveat"]["text"])
TIERS = ("auto", "free", "paid")
_ENGINE = os.path.dirname(os.path.dirname(HERE))
_OFF = ("0", "false", "no", "off")
_pullpush_failures = 0
_inspected: dict = {}


# ------------------------------------------------------------------------------- configuration
def monid_key():
    return _secret("MONID_API_KEY")


def sociallistening_key():
    return _secret("SOCIALLISTENING_API_KEY")


def thinkpol_key():
    return _secret("THINKPOL_API_KEY")


def pullpush_on() -> bool:
    return (_secret("CTI_PULLPUSH") or "1").strip().lower() not in _OFF


def thinkpol_configured() -> bool:
    return bool(thinkpol_key() and _secret("THINKPOL_MCP_URL"))


def no_spend(flag=False) -> bool:
    return bool(flag) or (os.environ.get("CTI_FREE_ONLY") or "").strip().lower() in ("1", "true", "yes")


def _ready(via) -> bool:
    return {"monid": lambda: bool(monid_key()), "sociallistening": lambda: bool(sociallistening_key()),
            "pullpush": pullpush_on}[via]()


def route_configured(route) -> bool:
    """Offline: does any source of this corpus route have its key (or need none)?"""
    if route == "thinkpol.search":
        return thinkpol_configured() and bool(_secret("THINKPOL_SEARCH_TOOL"))
    tier = "free" if route == "social.free" else "paid"
    return any(_ready(s["via"]) for p in ROUTES.get(route) or [] for s in (PLATFORMS.get(p) or {}).get(tier) or [])


# ------------------------------------------------------------------------------- the selector
def needle(type_, value):
    """The literal text to look for, or None when the selector is too short to mean anything."""
    v = str(value or "").strip().strip('"')
    t = (type_ or "").strip().lower()
    if t == "telegram":
        v = re.sub(r"^(https?://)?(t|telegram)\.me/(s/)?", "", v, flags=re.I).lstrip("@").split("/")[0]
        return v if re.fullmatch(r"[A-Za-z0-9_]{5,32}", v) else None
    if t == "phone":
        digits = re.sub(r"\D", "", v)
        return ("+" if v.startswith("+") else "") + digits if 8 <= len(digits) <= 15 else None
    if t == "domain":
        v = v.lower().rstrip(".")
        return v if "." in v else None
    return v if len(v) >= 5 else None


def _contains(row, query) -> bool:
    """Does the row really carry the query? A phone number matches on digits however it is spaced;
    anything else must stand alone, so `example_bot` is not found inside `my_example_bot2`."""
    q = str(query or "").strip().strip('"').lower()
    hay = " ".join(str(row.get(k) or "") for k in ("title", "text", "url", "author", "link")).lower()
    digits = re.sub(r"\D", "", q)
    if q and re.fullmatch(r"\+?[\d\s().-]+", q) and len(digits) >= 8:
        return any(digits in re.sub(r"\D", "", m) for m in re.findall(r"\+?\d[\d\s().-]{6,}", hay))
    return bool(q) and re.search(rf"(?<![A-Za-z0-9_]){re.escape(q)}(?![A-Za-z0-9_])", hay) is not None


# ------------------------------------------------------------------------------- normalising answers
_LIST_KEYS = ("items", "results", "posts", "data", "comments", "tweets", "videos", "messages", "threads", "output")
_URL_KEYS = ("url", "permalink", "post_url", "postUrl", "webVideoUrl", "tweetUrl", "tweet_url", "share_url", "shareUrl", "link")
_TEXT_KEYS = ("text", "body", "selftext", "full_text", "fullText", "caption", "description", "desc", "message", "snippet", "content")
_DATE_KEYS = ("published_at", "publishedAt", "postedAt", "posted_at", "created_at", "createdAt", "created_utc",
              "createTime", "create_time", "timestamp", "date", "time")
_AUTHOR_KEYS = ("author", "user", "username", "channel", "owner", "from", "creator")
_NAME_KEYS = ("username", "handle", "unique_id", "uniqueId", "screen_name", "userName", "name", "display_name",
              "displayName", "title")


def find_items(node, depth=0):
    """The list of result objects in an answer, or None when there is none to be found."""
    if isinstance(node, list):
        return node if not node or any(isinstance(x, dict) for x in node) else None
    if not isinstance(node, dict) or depth > 5:
        return None
    empty = None
    for k in [k for k in _LIST_KEYS if k in node] + [k for k in node if k not in _LIST_KEYS]:
        if isinstance(node[k], (list, dict)):
            got = find_items(node[k], depth + 1)
            if got:
                return got
            if got == [] and k in _LIST_KEYS:
                empty = []
    return empty


def _first(d, keys):
    for k in keys:
        if d.get(k) not in (None, "", [], {}):
            return d[k]
    return None


def _iso(v):
    try:
        n = float(v)
        return _dt.datetime.fromtimestamp(n / 1000 if n > 1e11 else n, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(v)[:40] if v else None


def _row(item, platform, via):
    """One result object → {platform, url, title, text, author, published_at, via, link?}, or None
    when it has neither a URL nor any text (not a post)."""
    text = _first(item, _TEXT_KEYS)
    title = item.get("title")
    if isinstance(text, dict):
        title, text = title or text.get("title"), _first(text, _TEXT_KEYS)
    author = _first(item, _AUTHOR_KEYS)
    if isinstance(author, dict):
        author = _first(author, _NAME_KEYS)
    url = _first(item, _URL_KEYS)
    # Reddit: `permalink` is the post, `url` is what the post links to
    link, perma = None, item.get("permalink")
    if perma and url and url != perma:
        url, link = perma, url
    url = str(url or "")
    if url.startswith("/r/") or url.startswith("/user/"):
        url = "https://www.reddit.com" + url
    if not url.startswith(("http://", "https://")):
        url = ""
    text = text if isinstance(text, str) else ""
    title = title if isinstance(title, str) else None
    if not url and not text and not title:
        return None
    row = {"platform": platform, "url": url or None, "title": title, "text": text[:2000] or None,
           "author": str(author)[:120] if isinstance(author, (str, int)) else None,
           "published_at": _iso(_first(item, _DATE_KEYS)), "via": via, "link": link}
    return {k: v for k, v in row.items() if v not in (None, "")}


def _normalise(answer, platform, via, *, profile=False):
    """→ (rows, None) or (None, reason) when the answer is not something we can read as results."""
    if profile:
        return ([answer], None) if isinstance(answer, (dict, list)) and answer else (None, "empty profile answer")
    items = find_items(answer)
    if items is None:
        return None, "the answer has no list of results we recognise"
    rows = [r for r in (_row(i, platform, via) for i in items if isinstance(i, dict)) if r]
    if items and not rows:
        return None, "the result objects carry no URL or text we recognise"
    return rows, None


# ------------------------------------------------------------------------------- ledger and memo
def _ledger(provider, action, credits, query, results, ok, cached=False):
    if api_usage is not None:
        api_usage.record(provider, action, credits=0 if cached else credits, query=query, results=results,
                         ok=ok, cached=cached)


def _case_dir(case):
    c = str(case or "").strip()
    if not c or os.path.isabs(c) or os.sep in c:
        return c
    return os.path.join(os.environ.get("INTEL_HOME") or _ENGINE, "cases", c)


def _memo_path(case, *key):
    cdir = _case_dir(case)
    if not cdir:
        return ""
    blob = json.dumps(key, sort_keys=True, ensure_ascii=False)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", "-".join(str(k) for k in key if isinstance(k, str)))[:60].strip("_")
    return os.path.join(cdir, "social", f"{slug}-{hashlib.sha256(blob.encode()).hexdigest()[:10]}.json")


def _memo_read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
        return rec if isinstance(rec, dict) and "answer" in rec else None
    except (OSError, ValueError):
        return None


def _memo_write(path, rec):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _message(resp):
    d = resp.json()
    d = d if isinstance(d, dict) else {}
    e = d.get("error")
    m = d.get("message") or (e.get("message") if isinstance(e, dict) else e)
    return f"HTTP {resp.status}" + (f": {str(m)[:200]}" if m else "")


# ------------------------------------------------------------------------------- Monid
def _monid(method, path, *, body=None, headers=None, timeout=None):
    return wp_http.request(MONID["base_url"].rstrip("/") + path, method=method, json_body=body,
                           headers={"Authorization": f"Bearer {monid_key()}", "Accept": "application/json",
                                    **(headers or {})},
                           timeout=timeout or MONID.get("timeout_seconds") or 120)


def _no_monid():
    return None if monid_key() else {"skipped": "no MONID_API_KEY set (free key: https://app.monid.ai/access/api-keys)"}


def monid_inspect(provider, endpoint):
    """The endpoint's input schema, price and notes (free call). {error} | {skipped} | the answer."""
    if _no_monid():
        return _no_monid()
    key = (provider, endpoint)
    if key not in _inspected:
        r = _monid("POST", "/v1/inspect", body={"provider": provider, "endpoint": endpoint}, timeout=45)
        d = r.json() if r.status is not None else None
        if r.status is None or not r.ok or not isinstance(d, dict):
            return {"error": f"Monid inspect: {r.error or _message(r)}"}
        _inspected[key] = d
    return _inspected[key]


def build_input(schema, text, kind="search"):
    """Map the search text (or a handle) onto a Monid input schema → (input, None) | (None, reason).
    Required fields other than the text need a default or a single allowed value: never a guess."""
    out, placed = {}, False
    for where in ("body", "queryParams", "pathParams"):
        spec = (schema or {}).get(where)
        props = (spec or {}).get("properties") if isinstance(spec, dict) else None
        if not isinstance(props, dict):
            continue
        name = next((n for n in INPUT_NAMES[kind] if n in props), None) if not placed else None
        vals = {}
        if name:
            is_list = "array" in str((props[name] or {}).get("type"))
            vals[name], placed = ([text] if is_list else text), True
        for req in spec.get("required") or []:
            if req in vals:
                continue
            p = props.get(req) if isinstance(props.get(req), dict) else {}
            if "default" in p:
                vals[req] = p["default"]
            elif "const" in p:
                vals[req] = p["const"]
            elif isinstance(p.get("enum"), list) and len(p["enum"]) == 1:
                vals[req] = p["enum"][0]
            else:
                return None, f"it also requires `{req}`; use `run` with --input"
        if vals:
            out[where] = vals
    return (out, None) if placed else (None, "its input schema has no search field we recognise; use `run` with --input")


def monid_run(provider, endpoint, input_, *, free=False, max_cost=None, action="run", query=None):
    """Run one endpoint and wait for it → {"answer", "cost_usd"} | {"error"} | {"skipped"}.
    `free` sends maxCost 0, so the server itself refuses a call that would be billed."""
    if _no_monid():
        return _no_monid()
    cap = 0 if free else float(MONID["max_cost_usd"] if max_cost is None else max_cost)
    body = {"provider": provider, "endpoint": endpoint, "input": input_ or {}, "maxCost": cap}
    # The same key on the retry returns the first run instead of buying a second one.
    headers = {"Idempotency-Key": f"cti-{uuid.uuid4().hex}"}
    r = _monid("POST", "/v1/run", body=body, headers=headers)
    if r.status is None:
        r = _monid("POST", "/v1/run", body=body, headers=headers)
    if r.status is None:
        _ledger("monid", action, 0, query, None, False)
        return {"error": f"Monid not reachable: {r.error}"}
    d = r.json()
    if not isinstance(d, dict) or not d.get("runId"):
        _ledger("monid", action, 0, query, None, False)
        code = d.get("errorCode") if isinstance(d, dict) else None
        if code == "MAX_COST_EXCEEDED":
            return {"error": ("this endpoint is no longer free, so nothing was run" if free else
                              f"the call would cost more than ${cap:g}, so nothing was run") + f" ({_message(r)})"}
        return {"error": f"Monid: {_message(r)}"}
    deadline = time.time() + float(MONID.get("poll_max_seconds") or 60)
    while d.get("status") in ("READY", "RUNNING", "STOPPING"):
        if time.time() >= deadline:
            _ledger("monid", action, 0, query, None, False)
            return {"error": f"Monid run {d['runId']} is still working; read it later in the dashboard", "run_id": d["runId"]}
        time.sleep(float(MONID.get("poll_seconds") or 3))
        p = _monid("GET", f"/v1/runs/{quote(str(d['runId']), safe='')}", timeout=60)
        if p.status is not None and p.ok and isinstance(p.json(), dict):
            d = p.json()
    try:
        cost = float((d.get("cost") or {}).get("value") or 0)
    except (TypeError, ValueError):
        cost = 0.0
    good = d.get("outcome") == "SUCCEEDED"
    n = d.get("resultCount")
    # A failed run can still be billed: ledger the money, not the verdict.
    _ledger("monid", action, round(cost * 1000, 4), query, n if isinstance(n, int) else None, good or cost > 0)
    if not good:
        why = d.get("reason") or (d.get("providerResponse") or {}).get("error") or d.get("status")
        return {"error": f"Monid run failed: {str(why)[:300]}", "cost_usd": cost}
    return {"answer": d.get("output"), "cost_usd": cost}


def monid_catalog(words, free=False, limit=20):
    """Search Monid's public catalog (no key needed): endpoint, price, what it does."""
    params = {"q": words, "limit": int(limit)}
    if free:
        params["tags"] = "free"
    d, r = wp_http.get_json(MONID["catalog_url"].rstrip("/") + "/endpoints", params=params, timeout=45)
    if not isinstance(d, dict) or not isinstance(d.get("items"), list):
        return {"error": f"Monid catalog: {r.error or 'HTTP ' + str(r.status)}"}
    return {"query": words, "status": "ok", "endpoints": [
        {"provider": i.get("provider"), "endpoint": i.get("endpoint"), "price": i.get("price"),
         "runnable": run_refusal(i.get("endpoint"), i.get("categories")) is None,
         "about": str(i.get("displayDescription") or "")[:200]} for i in d["items"] if isinstance(i, dict)]}


def run_refusal(endpoint, categories):
    """Why the generic `run` must not call this endpoint, or None."""
    words = set(re.split(r"[^a-z0-9]+", str(endpoint or "").lower()))
    bad = words & {str(w).lower() for w in RUN_POLICY.get("deny_words") or []}
    if bad:
        return f"it can act, not just read ({', '.join(sorted(bad))})"
    if not set(categories or []) & set(RUN_POLICY.get("categories") or []):
        return "it is not a social or web search endpoint (social_search.json run_policy.categories)"
    return None


def monid_run_any(provider, endpoint, input_, *, free=False, max_cost=None):
    """`run`: any read-only social / search endpoint of the catalog."""
    if _no_monid():
        return _no_monid()
    endpoint = "/" + str(endpoint or "").strip().lstrip("/")
    d, r = wp_http.get_json(f"{MONID['catalog_url'].rstrip('/')}/providers/{quote(str(provider), safe='')}/endpoints"
                            f"/{quote(endpoint.lstrip('/'), safe='/')}", timeout=45)
    if not isinstance(d, dict) or not d.get("endpoint"):
        return {"error": f"not in Monid's catalog: {provider} {endpoint} ({r.error or 'HTTP ' + str(r.status)})"}
    why = run_refusal(endpoint, d.get("categories"))
    if why:
        return {"error": f"refused: {why}"}
    res = monid_run(provider, endpoint, input_, free=free, max_cost=max_cost)
    return {"provider": provider, "endpoint": endpoint, "caveat": CAVEAT,
            **({"status": "ok"} if "answer" in res else {}), **res}


# ------------------------------------------------------------------------------- one source
def _ask_monid(src, text, kind, free):
    spec = monid_inspect(src["provider"], src["endpoint"])
    if spec.get("error") or spec.get("skipped"):
        return spec
    input_, why = build_input(spec.get("input"), text, kind)
    if input_ is None:
        return {"error": f"Monid {src['endpoint']}: {why}"}
    return monid_run(src["provider"], src["endpoint"], input_, free=free, action=src["endpoint"], query=text)


def _ask_sociallistening(src, text, kind, free):
    key = sociallistening_key()
    if not key:
        return {"skipped": "no SOCIALLISTENING_API_KEY set (https://app.sociallisteningapi.com)"}
    r = wp_http.request(SLA["base_url"].rstrip("/") + src["path"], params={src.get("arg") or "query": text},
                        headers={"x-api-key": key, "Accept": "application/json"},
                        timeout=SLA.get("timeout_seconds") or 90)
    d = r.json() if r.status is not None else None
    d = d if isinstance(d, dict) else {}
    ok = bool(r.status is not None and r.ok and d.get("success"))
    used = d.get("credits_used")
    if api_usage is not None:
        api_usage.record("sociallistening", src["path"], query=text, ok=ok, remaining=d.get("credits_remaining"),
                         credits=used if isinstance(used, (int, float)) else int(src.get("credits") or 1))
    if not ok:
        return {"error": f"SocialListeningAPI: {r.error or _message(r)}"}
    return {"answer": d.get("data"), "credits": used, "credits_remaining": d.get("credits_remaining")}


def _ask_pullpush(src, text, kind, free):
    global _pullpush_failures
    if not pullpush_on():
        return {"skipped": "PullPush is off (CTI_PULLPUSH=0)"}
    if _pullpush_failures >= int(PULLPUSH.get("max_failures") or 1):
        return {"skipped": "PullPush stopped answering earlier in this run (a collection gap, not a negative)"}
    r = wp_http.request(PULLPUSH["comment_url"], params={"q": text, "size": int(PULLPUSH.get("size") or 25)},
                        headers={"Accept": "application/json"}, timeout=PULLPUSH.get("timeout_seconds") or 30,
                        bounded=True)
    d = r.json() if r.status is not None and r.ok else None
    if not isinstance(d, dict) or not isinstance(d.get("data"), list):
        _pullpush_failures += 1
        _ledger("pullpush", "comments", 0, text, None, False)
        return {"error": f"PullPush: {r.error or 'HTTP ' + str(r.status)}"}
    _pullpush_failures = 0
    _ledger("pullpush", "comments", 0, text, len(d["data"]), True)
    return {"answer": d["data"], "coverage": PULLPUSH.get("coverage")}


_ASK = {"monid": _ask_monid, "sociallistening": _ask_sociallistening, "pullpush": _ask_pullpush}


def _source(src, platform, query, *, kind, free, exact, case, refresh):
    """Ask one source → (outcome for `sources`, rows)."""
    via = src["via"]
    name = " ".join(x for x in (via, src.get("endpoint") or src.get("path")) if x)
    head = {"platform": platform, "source": name, "tier": "free" if free else "paid"}
    bare = str(query).strip()
    text = f'"{bare}"' if exact and src.get("quote") and '"' not in bare else bare
    path = _memo_path(case, kind, platform, name, text)
    rec = _memo_read(path) if path and not refresh else None
    if rec:
        res = {**rec, "from_case": True}
        _ledger(via, name, 0, text, None, True, cached=True)
    else:
        res = _ASK[via](src, text, kind, free)
    if res.get("skipped") or res.get("error"):
        return {**head, **{k: res[k] for k in ("skipped", "error", "cost_usd") if res.get(k)}}, []
    rows, why = _normalise(res["answer"], platform, via, profile=kind == "profile")
    if path and not rec:
        _memo_write(path, {k: v for k, v in res.items() if k != "from_case"})
    extra = {k: res[k] for k in ("cost_usd", "credits", "credits_remaining", "coverage", "from_case")
             if res.get(k) not in (None, "")}
    if rows is None:
        raw = json.dumps(res["answer"], ensure_ascii=False)[:int(LIMITS.get("raw_chars") or 2000)]
        return {**head, **extra, "unrecognised": why, "raw": raw}, []
    return {**head, **extra, "count": len(rows)}, rows


def _links(platforms):
    links = THINKPOL.get("links") or {}
    keys = [k for p in platforms for k in ([p, "reddit_user", "reddit_deleted"] if p == "reddit" else [p])]
    return [links[k] for k in keys if k in links]


def _collect(query, platforms, table, *, kind, tier, exact, case, refresh, free_only):
    query = str(query or "").strip()
    if not query:
        return {"error": "nothing to search for"}
    if tier not in TIERS:
        return {"error": f"unknown tier {tier!r} (one of {', '.join(TIERS)})"}
    wanted = [p.strip().lower() for p in (platforms or list(table)) if str(p).strip()]
    wanted = ["x" if p == "twitter" else p for p in wanted]
    unknown = [p for p in wanted if p not in table]
    if unknown:
        return {"error": f"unknown platform {', '.join(unknown)} (one of {', '.join(table)})"}
    if no_spend(free_only):
        if tier == "paid":
            return {"query": query, "status": "skipped", "skipped": "the paid tier is held under --free-only",
                    "web_urls": _links(wanted)}
        tier = "free"
    outcomes, rows = [], []
    ask = {"kind": kind, "exact": exact, "case": case, "refresh": refresh}
    for p in wanted:
        answered = False
        if tier != "paid":
            for src in table[p].get("free") or []:
                o, got = _source(src, p, query, free=True, **ask)
                outcomes.append(o)
                rows += got
                answered = answered or "count" in o
        if tier == "paid" or (tier == "auto" and not answered):
            for src in table[p].get("paid") or []:
                o, got = _source(src, p, query, free=False, **ask)
                outcomes.append(o)
                rows += got
                if "count" in o or "unrecognised" in o:
                    break                        # paid for an answer: never buy the same one twice
        elif tier == "free" and not table[p].get("free"):
            outcomes.append({"platform": p, "skipped": "no free source; needs the paid tier"})
    status = ("ok" if any("count" in o or "unrecognised" in o for o in outcomes) else
              "error" if any("error" in o for o in outcomes) else "skipped")
    out = {"query": query, "status": status, "sources": outcomes, "caveat": CAVEAT, "web_urls": _links(wanted)}
    if status == "error":
        out["error"] = "; ".join(f"{o['platform']}: {o['error']}" for o in outcomes if o.get("error"))[:600]
    elif status == "skipped":
        out["skipped"] = "; ".join(dict.fromkeys(o["skipped"] for o in outcomes if o.get("skipped")))[:600]
    if kind == "profile":
        out["profiles"] = rows
        return out
    seen, uniq = set(), []
    for r in rows:
        key = r.get("url") or (r.get("author"), r.get("text"))
        if key not in seen:
            seen.add(key)
            uniq.append({**r, "exact": _contains(r, query)})
    uniq.sort(key=lambda r: not r["exact"])       # stable: exact hits first, service order kept
    out.update(rows=uniq, count=len(uniq), exact_count=sum(r["exact"] for r in uniq))
    return out


def search(query, platforms=None, *, tier="auto", exact=False, case=None, refresh=False, free_only=False):
    return _collect(query, platforms, PLATFORMS, kind="search", tier=tier, exact=exact, case=case,
                    refresh=refresh, free_only=free_only)


def profile(handle, platforms=None, *, tier="auto", case=None, refresh=False, free_only=False):
    return _collect(str(handle or "").strip().lstrip("@"), platforms, PROFILES, kind="profile", tier=tier,
                    exact=False, case=case, refresh=refresh, free_only=free_only)


# ------------------------------------------------------------------------------- THINKPOL (MCP)
def _thinkpol_session():
    import wp_quarry                              # the Streamable-HTTP MCP client
    return wp_quarry.Session(url=_secret("THINKPOL_MCP_URL"), key=thinkpol_key(), label="THINKPOL")


def _thinkpol_off(free_only):
    if no_spend(free_only):
        return {"skipped": "THINKPOL is metered (plan credits); held under --free-only", "web_urls": _links(["reddit"])}
    if not thinkpol_configured():
        return {"skipped": "THINKPOL needs THINKPOL_MCP_URL and THINKPOL_API_KEY (its Pro plan); open the free "
                           "lookups by hand", "web_urls": _links(["reddit"])}
    return None


def thinkpol_tools(free_only=False):
    """The tools the analyst's THINKPOL plan exposes, with their arguments."""
    off = _thinkpol_off(free_only)
    if off:
        return off
    s = _thinkpol_session()
    err = s.initialize()
    if err or s.tools is None:
        return {"error": f"THINKPOL: {(err or {}).get('error') or 'its tool list could not be read'}"}
    return {"status": "ok", "tools": [{"name": n, "about": str(t.get("description") or "")[:300],
                                       "arguments": t.get("inputSchema")} for n, t in s.tools.items()]}


def thinkpol_call(tool, arguments, *, case=None, refresh=False, free_only=False, query=None, _session=None):
    """Call one THINKPOL tool → {"status": "ok", "answer"} | {error} | {skipped}."""
    off = _thinkpol_off(free_only)
    if off:
        return off
    path = _memo_path(case, "thinkpol", tool, arguments or {})
    rec = _memo_read(path) if path and not refresh else None
    if rec:
        _ledger("thinkpol", tool, 0, query, None, True, cached=True)
        return {"status": "ok", "tool": tool, "answer": rec["answer"], "from_case": True}
    res, err = (_session or _thinkpol_session()).call(tool, arguments or {})
    why = (err or {}).get("error") or (res.get("error") if isinstance(res, dict) and res.get("kind") == "tool" else None)
    # One credit per request is the published price; the answer does not say what was charged.
    _ledger("thinkpol", tool, 1, query, None, not why)
    if why:
        return {"error": f"THINKPOL: {why}"}
    if path:
        _memo_write(path, {"answer": res})
    return {"status": "ok", "tool": tool, "answer": res}


def _platform_of(url):
    m = re.search(r"https?://(?:[a-z0-9-]+\.)*(reddit|instagram|threads)\.(?:com|net)/", str(url or ""), re.I)
    return m.group(1).lower() if m else "thinkpol"


def _rows_from_text(text):
    """Rows from a plain-text answer: one per public link, with the line it stands on."""
    rows = []
    for line in str(text or "").splitlines():
        for u in re.findall(r"https?://[^\s<>\"')\]]+", line):
            rows.append({"platform": _platform_of(u), "url": u.rstrip(".,;"), "text": line.strip()[:2000], "via": "thinkpol"})
    return rows


def thinkpol_search(query, *, case=None, refresh=False, free_only=False):
    """Search with the tool THINKPOL_SEARCH_TOOL names (`tool` or `tool:argument`)."""
    query = str(query or "").strip()
    if not query:
        return {"error": "nothing to search for"}
    off = _thinkpol_off(free_only)
    if off:
        return {"query": query, "status": "skipped", **off}
    tool, _, arg = (_secret("THINKPOL_SEARCH_TOOL") or "").partition(":")
    if not tool:
        return {"query": query, "status": "error",
                "error": "set THINKPOL_SEARCH_TOOL to the search tool's name (list them with `thinkpol-tools`)"}
    session = None
    if not arg:
        session = _thinkpol_session()
        err = session.initialize()
        if err or tool not in (session.tools or {}):
            return {"query": query, "status": "error",
                    "error": f"THINKPOL: {(err or {}).get('error') or f'no tool named {tool} on this plan'}"}
        schema = session.tools[tool].get("inputSchema") or {}
        props = schema.get("properties") or {}
        arg = next((n for n in THINKPOL.get("query_args") or [] if n in props), "")
        if not arg:
            return {"query": query, "status": "error",
                    "error": f"say which argument of {tool} takes the text: THINKPOL_SEARCH_TOOL={tool}:<argument> "
                             f"(it has {', '.join(props) or 'none listed'})"}
    res = thinkpol_call(tool, {arg: query}, case=case, refresh=refresh, query=query, _session=session)
    if "answer" not in res:
        return {"query": query, "status": "error", **res}
    answer = res["answer"]
    if isinstance(answer, dict) and set(answer) == {"text"}:
        rows, why = _rows_from_text(answer["text"]), None
        if answer["text"].strip() and not rows:
            rows, why = None, "a text answer without links"
    else:
        rows, why = _normalise(answer, "thinkpol", "thinkpol")
    out = {"query": query, "status": "ok", "caveat": CAVEAT, "from_case": bool(res.get("from_case"))}
    if rows is None:
        return {**out, "unrecognised": why,
                "raw": json.dumps(answer, ensure_ascii=False)[:int(LIMITS.get("raw_chars") or 2000)]}
    for r in rows:
        r["platform"], r["exact"] = _platform_of(r.get("url")), _contains(r, query)
    return {**out, "rows": rows, "count": len(rows), "exact_count": sum(r["exact"] for r in rows)}


# ------------------------------------------------------------------------------- case rows
def rows_for(res) -> list:
    """Typed corpus rows: one MENTION per exact hit with a public link (rung class `string` → a
    fact, never an edge), capped by limits.ingest_rows. Fuzzy hits are never handed over."""
    if not isinstance(res, dict) or res.get("status") != "ok":
        return []
    snip, out = int(LIMITS.get("snippet_chars") or 300), []
    for r in res.get("rows") or []:
        if not r.get("exact") or not r.get("url"):
            continue
        ev = {"kind": "social_post_mention", "platform": r.get("platform"), "author": r.get("author"),
              "published_at": r.get("published_at"), "title": r.get("title"),
              "snippet": str(r.get("text") or "")[:snip] or None, "query": res.get("query")}
        out.append({"type": "mention", "value": r["url"], "rung_class": "string", "source": f"social.{r.get('platform')}",
                    "evidence": {k: v for k, v in ev.items() if v not in (None, "")}})
        if len(out) >= int(LIMITS.get("ingest_rows") or 20):
            break
    return out


def run_route(route, query, *, case=None, free_only=False):
    """One corpus route (pivot_routes) → {rows, total, coverage?, warnings?} | {error} | {skipped}."""
    if route == "thinkpol.search":
        res = thinkpol_search(query, case=case, free_only=free_only)
    else:
        res = search(query, ROUTES[route], tier="free" if route == "social.free" else "paid", exact=True,
                     case=case, free_only=free_only)
    if res.get("status") != "ok":
        return {k: str(res[k]) for k in ("error", "skipped") if res.get(k)} or {"error": "no answer"}
    if res.get("unrecognised") and "rows" not in res:
        return {"error": f"answer not recognised: {res['unrecognised']}"}
    out = {"rows": rows_for(res), "total": res.get("exact_count")}
    gaps = [f"{o['platform']} ({o['source']}): {o.get('error') or o.get('unrecognised') or o.get('skipped')}"
            for o in res.get("sources") or [] if "count" not in o and o.get("source")]
    cover = [o["coverage"] for o in res.get("sources") or [] if o.get("coverage")]
    if gaps:
        out["warnings"] = gaps
    if cover:
        out["coverage"] = "; ".join(dict.fromkeys(cover))
    return out


def status():
    """What is set up. Reads the Monid balance (free call) when a key is there."""
    out = {"monid": bool(monid_key()), "sociallistening": bool(sociallistening_key()), "pullpush": pullpush_on(),
           "thinkpol": thinkpol_configured(), "thinkpol_search_tool": bool(_secret("THINKPOL_SEARCH_TOOL")),
           "routes": {r: route_configured(r) for r in ("social.free", "social.paid", "thinkpol.search")}}
    if out["monid"]:
        r = _monid("GET", "/v1/wallet/balance", timeout=45)
        d = r.json() if r.status is not None and r.ok else None
        out["monid_balance"] = d.get("balance") if isinstance(d, dict) else f"unknown ({r.error or _message(r)})"
    return out


# ------------------------------------------------------------------------------- CLI
def _json_arg(text):
    try:
        d = json.loads(text or "{}")
    except ValueError as e:
        raise SystemExit(f"--input is not valid JSON: {e}") from None
    if not isinstance(d, dict):
        raise SystemExit("--input must be a JSON object")
    return d


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Search public social posts for a selector, free sources first.")
    ap.add_argument("mode", choices=("search", "profile", "thinkpol", "thinkpol-tools", "thinkpol-call", "catalog",
                                     "inspect", "run", "status"))
    ap.add_argument("args", nargs="*", help="search/thinkpol/catalog: the text; profile: the handle; "
                                            "inspect/run: PROVIDER ENDPOINT; thinkpol-call: TOOL")
    ap.add_argument("--platform", help=f"comma-delimited: {', '.join(PLATFORMS)} (default: all)")
    ap.add_argument("--tier", choices=TIERS, default="auto", help="auto = free first, paid only where no free "
                                                                 "source answered (default)")
    ap.add_argument("--exact", action="store_true", help="search the text as one exact phrase")
    ap.add_argument("--input", help="run / thinkpol-call: the input as JSON")
    ap.add_argument("--max-cost", type=float, help="run: highest accepted price estimate in US dollars")
    ap.add_argument("--case", help="case id or dir: keep answers in cases/<case>/social/ and reuse them")
    ap.add_argument("--refresh", action="store_true", help="ignore the saved answers and ask again")
    ap.add_argument("--free-only", action="store_true", help="spend nothing")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args(argv)
    need = {"inspect": 2, "run": 2, "status": 0, "thinkpol-tools": 0}.get(a.mode, 1)
    if len(a.args) < need:
        ap.error(f"{a.mode} needs {need} argument(s)")
    if a.case:
        os.environ.setdefault("INTEL_CASE", os.path.basename(os.path.normpath(a.case)))
    text = " ".join(a.args)
    plats = a.platform.split(",") if a.platform else None
    keep = {"case": a.case, "refresh": a.refresh, "free_only": a.free_only}
    free = a.tier == "free" or no_spend(a.free_only)
    if a.mode == "search":
        res = search(text, plats, tier=a.tier, exact=a.exact, **keep)
    elif a.mode == "profile":
        res = profile(text, plats, tier=a.tier, **keep)
    elif a.mode == "thinkpol":
        res = thinkpol_search(text, **keep)
    elif a.mode == "thinkpol-tools":
        res = thinkpol_tools(a.free_only)
    elif a.mode == "thinkpol-call":
        res = thinkpol_call(a.args[0], _json_arg(a.input), **keep)
    elif a.mode == "catalog":
        res = monid_catalog(text, free=free)
    elif a.mode == "inspect":
        res = monid_inspect(a.args[0], "/" + a.args[1].lstrip("/"))
    elif a.mode == "run":
        res = monid_run_any(a.args[0], a.args[1], _json_arg(a.input), free=free, max_cost=a.max_cost)
    else:
        res = status()
    print(json.dumps(res, ensure_ascii=False, indent=2 if a.pretty else None))
    return 1 if res.get("error") else 0


if __name__ == "__main__":
    raise SystemExit(main())
