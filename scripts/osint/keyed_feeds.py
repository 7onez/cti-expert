#!/usr/bin/env python3
"""keyed_feeds.py — the keys .env held that no collector sent.

abuse.ch (Auth-Key header, required since 2024), Hudson Rock Cavalier v3
(`api-key` header on api.hudsonrock.com), ZoneCruncher/ZETAlytics
(`token` query param on zonecruncher.com/api/v2), the Spamhaus Web Query Service (DNS blocklists
via HTTPS: `Authorization: Bearer <QUERY-KEY>` on apibl.spamhaus.net — listed RIGHT NOW on
ZEN/AUTHBL/DBL/ZRD) and the Spamhaus Intelligence API (username/password -> 24 h bearer token,
cached on disk so a run never logs in per query — Spamhaus penalises that; listing history and
reputation tags). Keyless callers get NOT CONSULTED and make no request. A present key is attached
on every call.

Stealer passwords and session cookies are stripped before anything is returned.
The token/key is scrubbed out of error strings — urllib puts it in the URL.
"""
# /// script
# requires-python = ">=3.9"
# ///
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.normpath(os.path.join(HERE, "..", ".."))
_WP = os.path.join(SKILL, "intel_engine", "WebPivot", "tools")
if _WP not in sys.path:
    sys.path.append(_WP)
from wp_ua import DEFAULT_UA as UA  # noqa: E402 — the one User-Agent source (Android Chrome)
import wp_http  # noqa: E402 — the one transport

_LOADED = False
_REDACT = {"password", "pass", "passwd", "pwd", "cookie", "cookies",
           "session", "session_cookie", "employee_session_cookies"}


def _ledger(provider, action, query, *, results=None, ok=True):
    """Record one keyed call in the shared api_usage ledger (AGENTS.md: every metered call is
    ledgered). Case comes from INTEL_CASE (set by deep_profile/the pipeline). Never raises."""
    try:
        wp = os.path.join(SKILL, "intel_engine", "WebPivot", "tools")
        if wp not in sys.path:
            sys.path.append(wp)
        import api_usage  # noqa: E402
        api_usage.record(provider, action, credits=1, query=query, results=results, ok=ok)
    except Exception:  # noqa: BLE001 — the ledger never breaks a lookup
        pass


def load_keys():
    """Env wins. Then the skill-root .env. Never overrides a var already set."""
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    path = os.environ.get("CTI_API_KEYS_ENV") or os.path.join(SKILL, ".env")
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip().strip('"').strip("'")
                if k and v and k not in os.environ:
                    os.environ[k] = v
    except FileNotFoundError:
        pass


def secret(*names):
    load_keys()
    for n in names:
        v = os.environ.get(n)
        if v and v.strip():
            return v.strip()
    return None


def _scrub(text, *extra):
    s = "" if text is None else str(text)
    for sec in extra:
        if sec:
            s = s.replace(sec, "[redacted]")
            s = s.replace(urllib.parse.quote(sec, safe=""), "[redacted]")
    return s[:300]


def redact(obj):
    """Drop stealer passwords and session material. Keep the rest of the hit."""
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact(v) for k, v in obj.items() if str(k).lower() not in _REDACT}
    return obj


def _open(url, data, headers, timeout, secret_value):
    r = wp_http.request(url, data=data, headers=headers, timeout=timeout, max_body=200000,
                        bounded=True)
    if r.status is None:                      # no answer: network / timeout
        return None, {"error": _scrub(r.error, secret_value)}
    return code_body(r.status, r.body if r.ok else r.body[:4000], secret_value)


def code_body(code, raw, secret_value):
    text = raw.decode("utf-8", "replace") if raw else ""
    try:
        data = json.loads(text) if text else {}
    except Exception:  # noqa: BLE001
        data = {"raw": _scrub(text, secret_value)}
    if code and code >= 400:
        msg = ""
        if isinstance(data, dict):
            msg = data.get("message") or data.get("error") or data.get("query_status") or ""
        return None, {"error": "HTTP %s%s" % (code, (": " + _scrub(msg, secret_value)) if msg else "")}
    return data, None


def _get(url, headers, timeout, secret_value):
    h = {"Accept": "application/json"}
    h.update(headers or {})
    return _open(url, None, h, timeout, secret_value)


def _post(url, body, headers, timeout, secret_value, form=False):
    h = {"Accept": "application/json"}
    h.update(headers or {})
    if form:
        data = urllib.parse.urlencode(body).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    return _open(url, data, h, timeout, secret_value)


def abusech_key():
    return secret("ABUSE_CH_API_KEY", "ABUSECH_API_KEY", "URLHAUS_AUTH_KEY")


def abusech_lookup(ind, kind, timeout=20):
    """URLhaus + ThreatFox (+ MalwareBazaar for a hash). Auth-Key or no request."""
    key = abusech_key()
    if not key:
        return {"status": "NOT CONSULTED — no ABUSE_CH_API_KEY set", "auth": None}
    headers = {"Auth-Key": key}
    out = {"status": "ok", "auth": "Auth-Key", "listed": False, "feeds": {}}
    if kind == "url":
        data, err = _post("https://urlhaus-api.abuse.ch/v1/url/", {"url": ind}, headers, timeout, key, form=True)
        out["feeds"]["urlhaus"] = err or _urlhaus(data)
    elif kind in ("domain", "ip"):
        data, err = _post("https://urlhaus-api.abuse.ch/v1/host/", {"host": ind}, headers, timeout, key, form=True)
        out["feeds"]["urlhaus"] = err or _urlhaus(data)
    elif kind == "hash":
        data, err = _post("https://mb-api.abuse.ch/api/v1/",
                          {"query": "get_info", "hash": ind}, headers, timeout, key, form=True)
        out["feeds"]["malwarebazaar"] = err or _bazaar(data)
    if kind in ("domain", "ip", "url"):
        data, err = _post("https://threatfox-api.abuse.ch/api/v1/",
                          {"query": "search_ioc", "search_term": ind, "exact_match": True},
                          headers, timeout, key, form=False)
        out["feeds"]["threatfox"] = err or _threatfox(data)
    listed = []
    for name, feed in out["feeds"].items():
        if isinstance(feed, dict) and feed.get("listed"):
            listed.append(name)
        if isinstance(feed, dict) and feed.get("error") and feed.get("listed") is not True:
            out.setdefault("errors", []).append("%s: %s" % (name, feed["error"]))
    out["listed"] = bool(listed)
    out["listed_on"] = listed
    if out["feeds"] and all(isinstance(v, dict) and v.get("error") for v in out["feeds"].values()):
        out["status"] = "unavailable"
    return out


def _urlhaus(data):
    if not isinstance(data, dict):
        return {"error": "unparseable"}
    qs = data.get("query_status")
    urls = data.get("urls") or []
    listed = qs in ("is_listed", "listed") or bool(urls)
    return {"query_status": qs, "listed": listed, "url_count": len(urls) if isinstance(urls, list) else 0}


def _threatfox(data):
    if not isinstance(data, dict):
        return {"error": "unparseable"}
    rows = data.get("data") or []
    if isinstance(rows, dict):
        rows = [rows]
    listed = data.get("query_status") == "ok" and bool(rows)
    fams = []
    for row in rows[:5] if isinstance(rows, list) else []:
        fam = row.get("malware_printable") or row.get("malware")
        if fam and fam not in fams:
            fams.append(fam)
    return {"query_status": data.get("query_status"), "listed": listed,
            "hit_count": len(rows) if isinstance(rows, list) else 0, "families": fams}


def _bazaar(data):
    if not isinstance(data, dict):
        return {"error": "unparseable"}
    rows = data.get("data") or []
    listed = data.get("query_status") == "ok" and bool(rows)
    return {"query_status": data.get("query_status"), "listed": listed,
            "hit_count": len(rows) if isinstance(rows, list) else 0}


def hudsonrock_key():
    return secret("HUDSONROCK_API_KEY")


_HR_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_HR_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,64}$")
_HR_PHONE_RE = re.compile(r"^\+?[\d\s().\-]{6,}$")


def hudsonrock_kind(selector, kind=""):
    """Type a selector for Cavalier v3: email | domain | username | '' (unsupported). An explicit
    `kind` wins. A bare username is NEVER sent to search-by-domain (it would query a host that does
    not exist and read as a clean domain). Phones have no Cavalier v3 login endpoint."""
    k = (kind or "").strip().lower()
    if k in ("email", "domain", "username"):
        return k
    sel = (selector or "").strip()
    if not sel or " " in sel:
        return ""
    if "@" in sel and not sel.startswith("@"):
        return "email"
    if "://" in sel:
        return "domain"
    if _HR_PHONE_RE.match(sel) and sum(c.isdigit() for c in sel) >= 6 and not re.search(r"[A-Za-z]", sel):
        return ""
    if _HR_DOMAIN_RE.match(sel.lower().split("/")[0].split(":")[0]):
        return "domain"
    if _HR_USERNAME_RE.match(sel.lstrip("@")):
        return "username"
    return ""


def hudsonrock_lookup(selector, timeout=30, kind=""):
    """Premium Cavalier v3. Sends `api-key`. No key → no request (the free
    Cavalier host does not accept this key and must not be pretended to). The selector is typed
    first: email → search-by-login/emails, domain/URL → search-by-domain, bare username →
    search-by-login/usernames (vendor OpenAPI, api.hudsonrock.com/openapi.json). Anything else is
    skipped, never misrouted."""
    sel = (selector or "").strip()
    kind = hudsonrock_kind(sel, kind)
    if not kind:
        return {"status": "skipped", "skipped": "no Cavalier v3 endpoint for this selector type",
                "auth": None, "kind": "unsupported"}
    key = hudsonrock_key()
    if not key:
        return {"status": "NOT CONSULTED — no HUDSONROCK_API_KEY set", "auth": None, "kind": kind}
    host = sel.split("://", 1)[-1].split("/")[0].split(":")[0].lower()
    if kind == "email":
        url = "https://api.hudsonrock.com/json/v3/search-by-login/emails"
        body = {"logins": [sel]}
    elif kind == "username":
        url = "https://api.hudsonrock.com/json/v3/search-by-login/usernames"
        body = {"logins": [sel.lstrip("@")]}
    else:
        url = "https://api.hudsonrock.com/json/v3/search-by-domain"
        body = {"domains": [host]}
    action = url.split("/json/v3/", 1)[-1]
    data, err = _post(url, body, {"api-key": key}, timeout, key, form=False)
    if err:
        _ledger("hudsonrock", action, sel, ok=False)
        return {"status": "unavailable", "auth": "api-key", "kind": kind, **err}
    clean = redact(data if isinstance(data, dict) else {"data": data})
    rows = clean.get("data") if isinstance(clean, dict) else None
    if not isinstance(rows, list):
        rows = []
    summary = []
    for row in rows[:15]:
        if not isinstance(row, dict):
            continue
        summary.append({k: row.get(k) for k in
                        ("date_compromised", "date_uploaded", "stealer_family", "stealer",
                         "computer_name", "operating_system", "ip", "employeeAt", "clientAt")
                        if row.get(k)})
    _ledger("hudsonrock", action, sel, results=len(rows))
    return {"status": "ok", "auth": "api-key", "kind": kind, "endpoint": action,
            "hits": len(rows), "credentials_redacted": True, "records": summary,
            "nextCursor": bool(isinstance(clean, dict) and clean.get("nextCursor"))}


def zonecruncher_key():
    return secret("ZONECRUNCHER_API_KEY")


def zonecruncher_lookup(selector, timeout=25, size=10):
    """Official v2 client auth: `token` query param on zonecruncher.com/api/v2/.
    Email → email_address (reverse registrant/SOA). Anything else → domain2ip."""
    key = zonecruncher_key()
    if not key:
        return {"status": "NOT CONSULTED — no ZONECRUNCHER_API_KEY set", "auth": None}
    sel = (selector or "").strip()
    if "@" in sel and " " not in sel:
        endpoint, q = "email_address", sel
    else:
        endpoint = "domain2ip"
        q = sel.split("://", 1)[-1].split("/")[0].split(":")[0].lower()
    url = ("https://zonecruncher.com/api/v2/%s?q=%s&size=%d&token=%s"
           % (endpoint, urllib.parse.quote(q, safe=""), int(size), urllib.parse.quote(key, safe="")))
    data, err = _get(url, {}, timeout, key)
    if err:
        _ledger("zonecruncher", endpoint, q, ok=False)
        return {"status": "unavailable", "auth": "token", "endpoint": endpoint, **err}
    if isinstance(data, dict) and data.get("error") and not data.get("results"):
        return {"status": "unavailable", "auth": "token", "endpoint": endpoint,
                "error": _scrub(data.get("error") or data.get("message"), key)}
    rows = []
    if isinstance(data, dict):
        rows = data.get("results") or data.get("data") or data.get("records") or []
    elif isinstance(data, list):
        rows = data
    if not isinstance(rows, list):
        rows = []
    domains = []
    for row in rows:
        if isinstance(row, str) and row not in domains:
            domains.append(row)
        elif isinstance(row, dict):
            for field in ("domain", "qname", "value", "rrname", "ip"):
                v = row.get(field)
                if v and v not in domains:
                    domains.append(v)
                    break
    _ledger("zonecruncher", endpoint, q, results=len(rows))
    return {"status": "ok", "auth": "token", "endpoint": endpoint, "q": q,
            "hits": len(rows), "values": domains[:25]}


# ── Spamhaus Intelligence API (SIA) ─────────────────────────────────────────
SPAMHAUS_API = "https://api.spamhaus.org"
_SPAMHAUS_TOKEN_FILE = os.path.join(SKILL, ".spamhaus-token.json")   # gitignored, chmod 600
_SPAMHAUS_REFRESH_S = 600            # re-login this long before the 24 h token expires
_SPAMHAUS_IP_LIMIT = 50              # history rows per IP; a /32 query costs 1 whatever the rows


def spamhaus_creds():
    return (secret("SPAMHAUS_USERNAME", "SPAMHAUS_USER"),
            secret("SPAMHAUS_PASSWORD", "SPAMHAUS_PASS"))


def _spamhaus_token(force=False, timeout=20):
    """(token, None) or (None, error). Reuses the cached token until it is near expiry; a
    different username (rotated account) never reuses another account's token."""
    user, pw = spamhaus_creds()
    if not (user and pw):
        return None, {"error": "no SPAMHAUS_USERNAME/SPAMHAUS_PASSWORD"}
    tag = hashlib.sha256(user.encode()).hexdigest()[:16]
    if not force:
        try:
            with open(_SPAMHAUS_TOKEN_FILE, encoding="utf-8") as f:
                c = json.load(f)
            if (c.get("user") == tag and c.get("token")
                    and int(c.get("expires") or 0) - _SPAMHAUS_REFRESH_S > time.time()):
                return c["token"], None
        except Exception:  # noqa: BLE001 — no/corrupt cache: log in
            pass
    data, err = _post(SPAMHAUS_API + "/api/v1/login",
                      {"username": user, "password": pw, "realm": "intel"}, {}, timeout, pw)
    if err:
        return None, {"error": "login " + err.get("error", "failed")}
    tok = data.get("token") if isinstance(data, dict) else None
    if not tok:
        return None, {"error": "login returned no token"}
    try:
        tmp = _SPAMHAUS_TOKEN_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"user": tag, "token": tok,
                       "expires": int(data.get("expires") or time.time() + 86400)}, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, _SPAMHAUS_TOKEN_FILE)
    except OSError:
        pass
    return tok, None


def _spamhaus_get(path, timeout):
    """GET with the bearer token; one forced re-login on 401 (expired/revoked token).
    Spamhaus answers "no data" as HTTP 404 {"code":404} — returned as ({}, None), not an error."""
    tok, err = _spamhaus_token(timeout=timeout)
    if err:
        return None, err
    data, err = _get(SPAMHAUS_API + path, {"Authorization": "Bearer " + tok}, timeout, tok)
    if err and str(err.get("error", "")).startswith("HTTP 401"):
        tok, err = _spamhaus_token(force=True, timeout=timeout)
        if err:
            return None, err
        data, err = _get(SPAMHAUS_API + path, {"Authorization": "Bearer " + tok}, timeout, tok)
    if err and str(err.get("error", "")).startswith("HTTP 404"):
        return {}, None
    return data, err


def spamhaus_lookup(ind, kind, timeout=20):
    """IP -> XBL/CSS/BCL listing history (12 months; `active` = still listed). Domain (registrable,
    no www.) -> reputation score, tags, compromised flag, and current DBL listing. 1 SIA query per
    IP, 2 per domain, each ledgered as a COUNT. Developer License = free (no credits; 5,000
    queries/month enforced by the vendor's 429), so like Webamon it is NOT held under --free-only."""
    user, pw = spamhaus_creds()
    if not (user and pw):
        return {"status": "NOT CONSULTED — no SPAMHAUS_USERNAME/SPAMHAUS_PASSWORD set"}
    q = (ind or "").strip()
    if kind == "ip":
        path = ("/api/intel/v1/byobject/cidr/ALL/listed/history/%s?limit=%d"
                % (urllib.parse.quote(q, safe=""), _SPAMHAUS_IP_LIMIT))
        data, err = _spamhaus_get(path, timeout)
        if err:
            _ledger("spamhaus", "ip_history", q, ok=False)
            return {"status": "unavailable", **err}
        rows = data.get("results") if isinstance(data, dict) else None
        rows = rows if isinstance(rows, list) else []
        now = time.time()
        listings = [{"dataset": r.get("dataset"), "listed": r.get("listed"),
                     "valid_until": r.get("valid_until"),
                     "active": int(r.get("valid_until") or 0) > now,
                     "detection": r.get("detection"), "botname": r.get("botname"),
                     "heuristic": r.get("heuristic")} for r in rows if isinstance(r, dict)]
        _ledger("spamhaus", "ip_history", q, results=len(listings))
        return {"status": "ok", "kind": "ip", "history_count": len(listings),
                # measured live: an active C2 hit the row limit — the count is a floor, not a total
                "history_capped": len(listings) >= _SPAMHAUS_IP_LIMIT,
                "active_datasets": sorted({x["dataset"] for x in listings
                                           if x["active"] and x["dataset"]}),
                "listings": listings[:15]}
    if kind == "domain":
        d = urllib.parse.quote(q.lower().rstrip("."), safe="")
        gen, err = _spamhaus_get("/api/intel/v2/byobject/domain/%s" % d, timeout)
        _ledger("spamhaus", "domain", q, ok=not err)
        if err:
            return {"status": "unavailable", **err}
        lst, err2 = _spamhaus_get("/api/intel/v2/byobject/domain/%s/listing" % d, timeout)
        _ledger("spamhaus", "domain_listing", q, ok=not err2)
        gen = gen if isinstance(gen, dict) else {}
        lst = lst if isinstance(lst, dict) else {}
        listed = lst.get("is-listed", lst.get("is_listed"))
        out = {"status": "ok", "kind": "domain", "domain": q, "known": bool(gen),
               "score": gen.get("score"), "tags": gen.get("tags") or [],
               "abused": bool(gen.get("abused")), "last_seen": gen.get("last-seen"),
               "listed": listed is True or str(listed).lower() == "true",
               "listed_until": lst.get("listed-until")}
        if err2:
            out["listing_error"] = err2.get("error")
        return out
    return {"status": "n/a for this indicator type"}


# ── Spamhaus Web Query Service (DNS blocklists via HTTPS) ───────────────────
# Reference DATA: references/spamhaus_wqs.json (zones, return codes, classes). The fallback is the
# conservative minimum: the documented endpoint and zones, and NO code table — an unknown code is
# then resolved through the info API and reported as unclassified (a note), never scored.
_WQS_FALLBACK = {
    "api": {"base_url": "https://apibl.spamhaus.net/lookup/v1", "info_path": "/info/",
            "timeout_seconds": 15},
    "zones": {"ip": ["ZEN", "AUTHBL"], "domain_host": ["DBL"], "domain_apex": ["DBL", "ZRD"]},
    "codes": {},
    "fresh_range": {"first": 3002, "last": 3024, "dataset": "ZRD"},
    "abusech_derived": [],
}
_WQS_INFO = {}                       # return code -> info API answer, for the life of the process


def _wqs_refs():
    try:
        from wp_refs import load_ref  # noqa: E402 — WebPivot loader, path set above
        return load_ref(os.path.join(HERE, "references", "spamhaus_wqs.json"), _WQS_FALLBACK)
    except Exception:  # noqa: BLE001 — loader missing: the conservative minimum, loudly
        print("[!] spamhaus_wqs.json not loaded — using the embedded minimum", file=sys.stderr)
        return dict(_WQS_FALLBACK)


WQS = _wqs_refs()
WQS_ABUSECH_DERIVED = {int(c) for c in WQS.get("abusech_derived") or []}


def spamhaus_wqs_key():
    return secret("SPAMHAUS_QUERY_KEY", "SPAMHAUS_DQS_KEY")


def wqs_classify(code, key=None, timeout=15):
    """Return code -> {code, dataset, class, meaning} from the reference table; a ZRD code from the
    fresh range; else ONE info API call (cached) and class `unknown` (a note, never scored)."""
    c = int(code)
    row = (WQS.get("codes") or {}).get(str(c))
    if isinstance(row, dict):
        return {"code": c, "dataset": row.get("dataset"), "class": row.get("class") or "unknown",
                "meaning": row.get("meaning")}
    fr = WQS.get("fresh_range") or {}
    if int(fr.get("first") or 0) <= c <= int(fr.get("last") or -1):
        return {"code": c, "dataset": fr.get("dataset") or "ZRD", "class": "fresh",
                "meaning": f"first observed less than {c - 3000} hours ago", "hours": c - 3000}
    if c not in _WQS_INFO and key:
        api = WQS["api"]
        data, err = _get(api["base_url"].rstrip("/") + api.get("info_path", "/info/") + str(c),
                         {"Authorization": "Bearer " + key}, timeout, key)
        _WQS_INFO[c] = data if isinstance(data, dict) and not err else {}
    info = _WQS_INFO.get(c) or {}
    return {"code": c, "dataset": info.get("dataset"), "class": "unknown",
            "meaning": (info.get("explanation") or "").strip() or None}


def _wqs_query(zone, q, key, timeout):
    """(codes list, None) — [] when not listed — or (None, error)."""
    api = WQS["api"]
    url = "%s/%s/%s" % (api["base_url"].rstrip("/"), zone, urllib.parse.quote(q, safe=":"))
    r = wp_http.request(url, headers={"Authorization": "Bearer " + key, "Accept": "application/json"},
                        timeout=timeout, max_body=20000, bounded=True)
    if r.status is None:
        _ledger("spamhaus_wqs", zone.lower(), q, ok=False)
        return None, _scrub(r.error, key)
    if r.status == 404:
        _ledger("spamhaus_wqs", zone.lower(), q, results=0)
        return [], None
    if r.status != 200:
        _ledger("spamhaus_wqs", zone.lower(), q, ok=False)
        why = {401: "key refused (SPAMHAUS_QUERY_KEY wrong or expired)", 403: "key not entitled",
               429: "Spamhaus rate limit — retry later"}.get(r.status, "")
        return None, "HTTP %s%s" % (r.status, (": " + why) if why else "")
    try:
        codes = [int(x) for x in (json.loads(r.body.decode("utf-8", "replace")) or {}).get("resp") or []]
    except (ValueError, TypeError, AttributeError):
        _ledger("spamhaus_wqs", zone.lower(), q, ok=False)
        return None, "response was not the documented JSON"
    _ledger("spamhaus_wqs", zone.lower(), q, results=len(codes))
    return codes, None


def spamhaus_wqs_lookup(ind, kind, apex=None, timeout=None):
    """Is the IP / domain listed on a Spamhaus blocklist RIGHT NOW? IP -> ZEN (SBL, CSS, XBL, DROP,
    PBL) + AUTHBL. Domain -> DBL on the host and on `apex` (its registrable domain), ZRD on the apex.
    One call per (zone, name), each ledgered. A subscription, not per-query credits, so it is not
    held under --free-only. Returns {status, kind, listings:[{zone, query, code, dataset, class,
    meaning}], errors?} — `unavailable` only when every call failed."""
    key = spamhaus_wqs_key()
    if not key:
        return {"status": "NOT CONSULTED — no SPAMHAUS_QUERY_KEY set"}
    timeout = timeout or int((WQS.get("api") or {}).get("timeout_seconds") or 15)
    q = (ind or "").strip().lower().rstrip(".")
    zones = WQS.get("zones") or {}
    if kind == "ip":
        plan = [(z, q) for z in zones.get("ip") or []]
    elif kind == "domain":
        a = (apex or q).strip().lower().rstrip(".")
        plan = [(z, q) for z in zones.get("domain_host") or [] if q != a]
        plan += [(z, a) for z in zones.get("domain_apex") or []]
    else:
        return {"status": "n/a for this indicator type"}
    listings, errors = [], {}
    for zone, name in plan:
        codes, err = _wqs_query(zone, name, key, timeout)
        if err:
            errors[f"{zone}:{name}"] = err
            continue
        for c in codes:
            listings.append({"zone": zone, "query": name, **wqs_classify(c, key, timeout)})
    if errors and len(errors) == len(plan):
        return {"status": "unavailable", "kind": kind, "error": "; ".join(sorted(set(errors.values())))}
    out = {"status": "ok", "kind": kind, "query": q, "listings": listings}
    if errors:
        out["errors"] = errors
    return out


def main():
    import argparse
    ap = argparse.ArgumentParser(description="Send a configured key to its vendor. No key → NOT CONSULTED.")
    ap.add_argument("vendor", choices=["abusech", "hudsonrock", "zonecruncher", "spamhaus", "spamhaus-wqs"])
    ap.add_argument("selector")
    ap.add_argument("--kind", default="", help="abusech/spamhaus: url|domain|ip|hash; "
                                               "hudsonrock: email|domain|username (default: guess)")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args()
    if a.vendor == "abusech":
        kind = a.kind or ("url" if "://" in a.selector else "hash" if len(a.selector) in (32, 40, 64) else "domain")
        out = abusech_lookup(a.selector, kind)
    elif a.vendor in ("spamhaus", "spamhaus-wqs"):
        kind = a.kind or ("ip" if a.selector.replace(".", "").isdigit() or ":" in a.selector else "domain")
        out = (spamhaus_lookup(a.selector, kind) if a.vendor == "spamhaus"
               else spamhaus_wqs_lookup(a.selector, kind))
    elif a.vendor == "hudsonrock":
        out = hudsonrock_lookup(a.selector, kind=a.kind)
    else:
        out = zonecruncher_lookup(a.selector)
    print(json.dumps(out, indent=2 if a.pretty else None, ensure_ascii=False))
    return 0 if not str(out.get("status", "")).startswith("unavailable") else 1


if __name__ == "__main__":
    sys.exit(main() or 0)
