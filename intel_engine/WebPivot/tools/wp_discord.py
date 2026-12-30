#!/usr/bin/env python3
"""wp_discord — look up a Discord account, invite or server, free sources first.

  * Discord (keyless)            invite preview and server widget
  * Disdex (keyless)             public servers, live and dead invites, invite creators, bots, history
  * JAPI.rest, Lanyard (keyless) public profile of any ID; live presence of opted-in accounts
  * CordCat (CORDCAT_API_KEY)    breach records with IP / ASN / country, FiveM, EU DSA sanctions,
                                 server list; free key
  * DisDog (DISDOG_API_KEY)      names, servers, messages, linked accounts; the API needs a paid plan
  * Disboard and other directories   found through a search engine and returned as links; never fetched

Contract:
  * Every mode → {"target", "status", "sources": [one outcome per source], "caveat", …}. Never raises.
    status: ok = something was found; not_found = every source that was asked answered "unknown";
    error = nothing was found AND a source failed, so it is a gap, never a negative; skipped.
  * free_only / CTI_FREE_ONLY holds DisDog (paid plan). CordCat's free key costs nothing and runs.
  * CordCat's one free reveal a day (server list, name search) is spent only with `reveal`.
  * Credential values in breach rows are dropped before anything is returned or saved; the field
    names are listed under `withheld_fields`.
  * No server is joined, no Discord user token is used, there is no batch mode.
  * `case` keeps each answer in cases/<case>/discord/ (invites die) and answers a repeat from it.

CLI:
    wp_discord.py lookup TARGET                 ID, @name, invite or Discord URL: picks the mode
    wp_discord.py user ID [--reveal] [--sections names,voice]
    wp_discord.py invite CODE_OR_URL            wp_discord.py server ID_OR_INVITE
    wp_discord.py name USERNAME [--reveal]      wp_discord.py search "text"
    wp_discord.py status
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
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wp_refs import load_ref, ref_path  # noqa: E402
import wp_http  # noqa: E402 — the one API transport
import wp_social  # noqa: E402 — shared case memo, no-spend flag and whole-word match
from wp_common import _secret  # noqa: E402 — env first, then the skill .env files
try:
    import api_usage  # noqa: E402
except Exception:  # noqa: BLE001 — ledger is best-effort, never blocks a lookup
    api_usage = None

# Conservative minimum (RULE 3): without the data file only Discord itself is asked.
_DISCORD_FALLBACK = {
    "snowflake": {"epoch_ms": 1420070400000},
    "discord": {"invite_url": "https://discord.com/api/v10/invites/{id}",
                "widget_url": "https://discord.com/api/guilds/{id}/widget.json", "timeout_seconds": 20},
    "disdex": {}, "japi": {}, "lanyard": {}, "cordcat": {}, "disdog": {"sections": []},
    "secret_fields": ["pass", "pwd", "hash", "salt", "token", "secret", "cookie"],
    "links": {"user": [], "server": [], "search": []},
    "dorks": [],
    "limits": {"rows": 20, "text_chars": 300},
    "caveat": {"text": "Leads, never attribution."},
}
_REF = load_ref(ref_path(__file__, "discord_lookup.json"), _DISCORD_FALLBACK)
DISCORD, DISDEX, JAPI, LANYARD = (_REF[k] for k in ("discord", "disdex", "japi", "lanyard"))
CORDCAT, DISDOG, LINKS, LIMITS = (_REF[k] for k in ("cordcat", "disdog", "links", "limits"))
SECRET_FIELDS, DORKS = tuple(_REF["secret_fields"]), list(_REF["dorks"])
SECTIONS = tuple(DISDOG.get("sections") or ())
CAVEAT = str(_REF["caveat"].get("text") or _DISCORD_FALLBACK["caveat"]["text"])

ID_RE = re.compile(r"[1-9]\d{16,19}")
_CODE_RE = re.compile(r"[A-Za-z0-9-]{2,64}")
_HOST = r"(?:https?://)?(?:[a-z]+\.)?"
_INVITE_RE = re.compile(_HOST + r"(?:discord\.gg(?:/invite)?|discord(?:app)?\.com/invite)/([A-Za-z0-9-]{2,64})/?(?:[?#].*)?", re.I)
_USER_RE = re.compile(r"<@!?(\d{17,20})>|" + _HOST + r"discord(?:app)?\.com/users/(\d{17,20})/?(?:[?#].*)?", re.I)
_SERVER_RE = re.compile(_HOST + r"(?:discord(?:app)?\.com/channels|disboard\.org/(?:[a-z-]+/)?server|disdex\.io/server)/(\d{17,20})(?:[/?#].*)?", re.I)
_NAME_RE = re.compile(r"[^\s@#:/]{2,32}(?:#\d{4})?")


# ------------------------------------------------------------------------------- targets
def created_at(snowflake):
    """Creation time carried by a Discord ID (decoded locally), or None when it is not a real ID."""
    if not ID_RE.fullmatch(str(snowflake or "")):
        return None
    ms = (int(snowflake) >> 22) + int(_REF["snowflake"]["epoch_ms"])
    if ms > time.time() * 1000:
        return None
    return _dt.datetime.fromtimestamp(ms / 1000, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def invite_code(text):
    """The code of a Discord invite LINK, or None. A bare word is never read as an invite here."""
    m = _INVITE_RE.fullmatch(str(text or "").strip())
    return m.group(1) if m else None


def parse_target(text):
    """→ (mode, value); mode is user | server | id (account or server, not told apart) | invite |
    name | search."""
    t = str(text or "").strip()
    code = invite_code(t)
    if code:
        return "invite", code
    m = _USER_RE.fullmatch(t)
    if m:
        return "user", m.group(1) or m.group(2)
    m = _SERVER_RE.fullmatch(t)
    if m:
        return "server", m.group(1)
    if ID_RE.fullmatch(t):
        return "id", t
    name = t.lstrip("@")
    return ("name", name) if _NAME_RE.fullmatch(name) else ("search", t)


# ------------------------------------------------------------------------------- plumbing
def cordcat_key():
    return _secret("CORDCAT_API_KEY")


def disdog_key():
    return _secret("DISDOG_API_KEY")


def _clean(node, withheld=None):
    """Drop empty values and credential fields, cap long lists and texts. A cut list keeps its
    real length under `<key>_total`; a dropped credential leaves its field name in `withheld`."""
    rows, chars = int(LIMITS["rows"]), int(LIMITS["text_chars"])
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if v in (None, "", [], {}):
                continue
            low = str(k).lower()
            if low == "pass" or any(s in low for s in SECRET_FIELDS):
                if withheld is not None:
                    withheld.add(str(k))
                continue
            out[k] = _clean(v, withheld)
            if isinstance(v, list) and len(v) > rows:
                out[f"{k}_total"] = len(v)
        return out
    if isinstance(node, list):
        return [_clean(v, withheld) for v in node[:rows]]
    return node[:chars] if isinstance(node, str) else node


def _why(resp, body):
    """The vendor's reason for a refusal, in one line."""
    if resp.status is None:
        return str(resp.error)
    b = body if isinstance(body, dict) else {}
    e = b.get("error")
    m = b.get("message") or (e.get("message") if isinstance(e, dict) else e)
    if not b and "just a moment" in resp.text[:2000].lower():
        m = "bot check"
    return f"HTTP {resp.status}" + (f": {str(m)[:200]}" if m else "")


def _get(url, source, action, query, *, key=None, params=None, timeout=None, billed=(200,)):
    """One GET → (status or None, parsed body, reason), ledgered. `billed` = statuses the vendor counts."""
    headers = {"Accept": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    r = wp_http.request(url, headers=headers, params=params, timeout=timeout or 30, bounded=True)
    body = r.json() if r.status is not None else None
    if api_usage is not None:
        left = r.headers.get("x-ratelimit-remaining")
        api_usage.record(source, action, credits=1 if key and r.status in billed else 0, query=query,
                         ok=r.status in (200, 404), remaining=left)
    return r.status, body, _why(r, body)


def _memo(source, action, value, case, refresh, fn):
    """Answer from the case when it holds this lookup, else ask `fn` and keep a found answer."""
    cdir = wp_social._case_dir(case)
    path = ""
    if cdir:
        digest = hashlib.sha256(f"{source}|{action}|{value}".encode()).hexdigest()[:12]
        path = os.path.join(cdir, "discord", f"{source}-{re.sub(r'[^a-z]+', '_', action)}-{digest}.json")
        rec = None if refresh else wp_social._memo_read(path)
        if rec:
            return {**rec["answer"], "from_case": True}
    out = {"source": source, **fn()}
    if out["status"] == "ok":
        out["fetched_at"] = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if path and not out.get("partial"):       # half an answer is asked again next time
            wp_social._memo_write(path, {"action": action, "value": value, "answer": out})
    return out


def _err(why):
    return {"status": "error", "error": why}


def _skip(source, why):
    return {"source": source, "status": "skipped", "skipped": why}


def _links(kind, value):
    return [{"label": x["label"], "url": x["url"].replace("{id}", quote(str(value), safe=""))
             .replace("{q}", quote(str(value), safe=""))} for x in LINKS.get(kind) or []]


def _result(target, sources, **extra):
    states = [s["status"] for s in sources]
    status = next((x for x in ("ok", "error", "removed", "not_found") if x in states), "skipped")
    out = {"target": target, "status": "not_found" if status == "removed" else status,
           **{k: v for k, v in extra.items() if v not in (None, "", [], {})}, "sources": sources, "caveat": CAVEAT}
    if status == "error":
        out["error"] = "; ".join(f"{s['source']}: {s['error']}" for s in sources if s.get("error"))[:600]
    elif status == "skipped":
        out["skipped"] = "; ".join(f"{s['source']}: {s['skipped']}" for s in sources if s.get("skipped"))[:600]
    return out


def _bad(target, why):
    return {"target": target, "status": "error", "error": why, "sources": [], "caveat": CAVEAT}


def _person(u):
    """The identifying part of a Discord user object."""
    u = u if isinstance(u, dict) else {}
    tag = u.get("primary_guild") or u.get("clan") or {}
    return _clean({"id": u.get("id"), "username": u.get("username"), "display_name": u.get("global_name"),
                   "created_at": created_at(u.get("id")), "bot": u.get("bot") or None, "bio": u.get("bio"),
                   "badges": u.get("public_flags_array"), "avatar_url": u.get("avatarURL") or u.get("avatar_url"),
                   "server_tag": tag.get("tag"), "server_tag_guild_id": tag.get("identity_guild_id")})


# ------------------------------------------------------------------------------- keyless sources
def _discord_invite(code):
    st, d, why = _get(DISCORD["invite_url"].replace("{id}", quote(code, safe="")), "discord", "invite", code,
                      params={"with_counts": "true"}, timeout=DISCORD["timeout_seconds"])
    if st == 404:
        return {"status": "not_found", "note": "Discord does not know this invite: expired, revoked or never real"}
    if st != 200 or not isinstance(d, dict) or not d.get("code"):
        return _err(why)
    g, ch = d.get("guild") or {}, d.get("channel") or {}
    server = _clean({"id": g.get("id"), "name": g.get("name"), "description": g.get("description"),
                     "created_at": created_at(g.get("id")), "vanity_code": g.get("vanity_url_code"),
                     "members": d.get("approximate_member_count"), "online": d.get("approximate_presence_count"),
                     "boosts": g.get("premium_subscription_count"), "verification_level": g.get("verification_level"),
                     "nsfw": g.get("nsfw"), "features": g.get("features")})
    return {"status": "ok", "server": server if g else None, "inviter": _person(d.get("inviter")) or None,
            "channel": _clean({"id": ch.get("id"), "name": ch.get("name")}), "expires_at": d.get("expires_at"),
            "invite_kind": {0: "server", 1: "group chat", 2: "friend"}.get(d.get("type"), str(d.get("type")))}


def _widget(gid):
    st, d, why = _get(DISCORD["widget_url"].replace("{id}", gid), "discord", "widget", gid,
                      timeout=DISCORD["timeout_seconds"])
    if st == 403:
        return {"status": "skipped", "skipped": "the server exists, but its owner has the widget switched off"}
    if st == 404:
        return {"status": "not_found"}
    if st != 200 or not isinstance(d, dict) or not d.get("id"):
        return _err(why)
    # Member ids in a widget are placeholders (0, 1, …), not Discord IDs: keep the names only.
    return {"status": "ok", "widget": _clean({
        "name": d.get("name"), "invite": d.get("instant_invite"), "online": d.get("presence_count"),
        "channels": [c.get("name") for c in d.get("channels") or []],
        "online_names": [m.get("username") for m in d.get("members") or []]})}


def _disdex(path, action, query, params=None):
    if not DISDEX.get("base_url"):
        return None, None, "not configured"
    return _get(DISDEX["base_url"] + path, "disdex", action, query, params=params, timeout=DISDEX["timeout_seconds"])


def _disdex_record(kind, sid):
    """A server or user record plus its change history."""
    st, d, why = _disdex(f"/{kind}s/{sid}", kind, sid)
    if st == 404:
        return {"status": "not_found"}
    if st != 200 or not isinstance(d, dict) or not d.get("id"):
        return _err(why)
    out = {"status": "ok", kind: _clean({**d, "created_at": created_at(sid)})}
    hs, h, hwhy = _disdex(f"/{kind}s/{sid}/history", f"{kind}_history", sid, {"limit": int(LIMITS["rows"])})
    if hs == 200 and isinstance(h, dict):
        out["history"] = _clean(h.get("data") or [])
    else:
        out.update(history_error=hwhy, partial=True)
    return out


def _disdex_invite(code):
    st, d, why = _disdex(f"/invites/{quote(code, safe='')}", "invite", code)
    if st == 400:
        return {"status": "not_found", "note": "not a possible invite code"}
    if st != 200 or not isinstance(d, dict) or not d.get("status"):
        return _err(why)
    if not d.get("server"):
        return {"status": "not_found", "invite_status": d["status"]}
    return {"status": "ok", "invite_status": d["status"], "last_checked": d.get("last_checked"),
            "server": _clean({**d["server"], "created_at": created_at(d["server"].get("id"))}),
            "other_invites": _clean([i for i in d.get("server_invites") or [] if i.get("code") != code])}


def _japi(uid):
    if not JAPI.get("user_url"):
        return _err("not configured")
    st, d, why = _get(JAPI["user_url"].replace("{id}", uid), "japi", "user", uid, timeout=JAPI["timeout_seconds"])
    u = d.get("data") if isinstance(d, dict) else None
    if isinstance(u, dict) and u.get("code") == 10013:      # Discord's own "Unknown User"
        return {"status": "not_found", "note": "Discord has no account with this ID (it can still be a server ID)"}
    if st != 200 or not isinstance(u, dict) or not u.get("username"):
        return _err(why if st != 200 else "the answer has no profile")
    return {"status": "ok", "profile": _person(u)}


def _lanyard(uid):
    if not LANYARD.get("user_url"):
        return _err("not configured")
    st, d, why = _get(LANYARD["user_url"].replace("{id}", uid), "lanyard", "user", uid,
                      timeout=LANYARD["timeout_seconds"])
    if st == 404:
        return {"status": "skipped", "skipped": "not on Lanyard (only opted-in accounts are)"}
    p = d.get("data") if isinstance(d, dict) else None
    if st != 200 or not isinstance(p, dict):
        return _err(why)
    return {"status": "ok", "presence": _clean({
        "discord_status": p.get("discord_status"), "username": (p.get("discord_user") or {}).get("username"),
        "active_on": [k.rsplit("_", 1)[-1] for k in p if k.startswith("active_on_discord_") and p[k]],
        "activities": [{k: a.get(k) for k in ("name", "details", "state")} for a in p.get("activities") or []]})}


# ------------------------------------------------------------------------------- CordCat
def _cordcat(path, action, query, params=None):
    return _get(CORDCAT["base_url"] + path, "cordcat", action, query, key=cordcat_key(), params=params,
                timeout=CORDCAT["timeout_seconds"])


def _dataset(block):
    """A CordCat `breach` / `fivem` block → (data dict, None) or (None, why it says nothing)."""
    if not isinstance(block, dict) or block.get("success") is False:
        e = (block or {}).get("error")
        e = e.get("message") if isinstance(e, dict) else e
        return None, str(e or "this source did not answer")[:200]
    data = block.get("data") if isinstance(block.get("data"), dict) else block
    return (data, None) if isinstance(data.get("results"), list) else (None, "the answer has no result list")


def breach_summary(block):
    """Breach rows without credential values: {count, records, ips, withheld_fields} or {error}."""
    data, why = _dataset(block)
    if data is None:
        return {"error": f"{why}: exposure is UNKNOWN, not zero"}
    withheld, records, ips = set(), [], dict(data.get("ipGeo") or {})
    for r in data["results"]:
        if not isinstance(r, dict):
            continue
        extra = r.get("fields") if isinstance(r.get("fields"), dict) else {}
        row = _clean({**{k: v for k, v in r.items() if k != "fields"}, **extra}, withheld)
        if isinstance(row.get("ip"), str):
            ips.setdefault(row["ip"], {})
        records.append(row)
    total = block.get("resultsCount")
    return _clean({"count": total if isinstance(total, int) else len(records), "records": records,
                   "ips": [{"ip": ip, **(geo if isinstance(geo, dict) else {})} for ip, geo in ips.items()],
                   "withheld_fields": sorted(withheld)})


def _cordcat_user(uid):
    st, d, why = _cordcat(f"/api/v2/query/{uid}", "query", uid)
    if st != 200 or not isinstance(d, dict) or "breach" not in d:
        return _err(why if st != 200 else "the answer has no breach block")
    five, fwhy = _dataset(d.get("fivem"))
    out = {"status": "ok", "profile": _person(d.get("userInfo")) or None, "breach": breach_summary(d["breach"]),
           "fivem": _clean({"total": five.get("total", len(five["results"])), "records": five["results"]})
           if five else {"error": fwhy},
           "eu_dsa_sanctions": _clean(d.get("statements") or []), "vendor_score": _clean(d.get("score") or {})}
    if out["breach"].get("error") or out["fivem"].get("error"):
        out["partial"] = True
    elif not (out["profile"] or out["breach"]["count"] or out["fivem"]["total"] or out["eu_dsa_sanctions"]):
        out["status"] = "not_found"
    return out


def _cordcat_guilds(uid, reveal):
    time.sleep(float(CORDCAT.get("pace_seconds") or 0))     # its free plan takes one request a second
    st, d, why = _cordcat(f"/api/v2/guilds/{uid}", "guilds", uid, {"reveal": 1} if reveal else None)
    if st != 200 or not isinstance(d, dict) or d.get("unavailable"):
        return _err("the member index is down" if st == 200 else why)
    out = {"status": "ok" if d.get("total") else "not_found", "servers_total": d.get("total"),
           "servers": _clean(d.get("guilds") or [])}
    if d.get("locked") and d.get("total"):
        out["note"] = ("only the count is free; the list needs `--reveal` (one a day on the free plan) or Premium"
                       if not reveal else "still locked: today's free reveal is used up")
    return out


def _cordcat_paged(path, action, query, params=None):
    """An endpoint whose answer is passed through (name search, server profile)."""
    st, d, why = _cordcat(path, action, query, params)
    if st == 403:
        return {"status": "skipped", "skipped": f"needs CordCat Premium ({why})"}
    if st == 404:
        return {"status": "not_found"}
    if st != 200 or not isinstance(d, dict):
        return _err(why)
    if d.get("locked") or d.get("unavailable"):
        return {"status": "skipped", "skipped": "locked: today's free search is used up, or the index is down"}
    return {"status": "ok", "answer": _clean(d)}


# ------------------------------------------------------------------------------- DisDog
def _disdog(path, action, query, params=None):
    """→ (status, body, reason). One retry when the account's 3-second spacing refused the call."""
    for last in (False, True):
        st, d, why = _get(DISDOG["base_url"] + path, "disdog", action, query, key=disdog_key(), params=params,
                          timeout=DISDOG["timeout_seconds"], billed=(200, 404))
        wait = d.get("retryAfterMs") if isinstance(d, dict) and d.get("error") == "rate_limited" else None
        if st != 429 or last or not isinstance(wait, (int, float)):
            return st, d, why
        time.sleep(min(wait / 1000 + 0.1, float(DISDOG.get("max_wait_seconds") or 5)))


def _disdog_answer(st, d, why):
    code = d.get("error") if isinstance(d, dict) else None
    if st == 451:
        return {"status": "removed", "note": "the owner had this ID removed from DisDog; final, do not work around it"}
    if code == "plan_has_no_api":
        return {"status": "skipped", "skipped": "this DisDog key is on the free plan, which has no API; "
                                                "search on the website, or take Hound / Alpha"}
    if st == 404:
        return {"status": "not_found"}
    return _err(why) if st != 200 or not isinstance(d, dict) else None


def _disdog_search(query):
    st, d, why = _disdog("/search", "search", query, {"q": query})
    refused = _disdog_answer(st, d, why)
    if refused:
        return refused
    found, silent, empty = {}, [], []
    for m in d.get("modules") or []:
        if m.get("status") == "found":
            found[m["id"]] = _clean(m.get("data") or {})
        else:
            # `soon` = a module DisDog has not switched on yet: it says nothing about the account.
            (silent if m.get("status") in ("error", "soon") else empty).append(m.get("id"))
    out = {"status": "ok" if found or not silent else "error", "modules": found, "modules_empty": empty,
           "account": _clean(d.get("account") or {}), "name_matches": _clean((d.get("lookup") or {}).get("matches") or [])}
    if silent:
        out["modules_no_answer"] = silent
    if out["status"] == "error":
        out["error"] = "no module answered"
    elif not found and not out["name_matches"]:
        out["status"] = "not_found"
    return out


def _disdog_section(section, uid):
    st, d, why = _disdog(f"/{section}/{uid}", section, uid)
    return _disdog_answer(st, d, why) or {"status": "ok", section: _clean(d)}


def _disdog_off(free_only):
    if wp_social.no_spend(free_only):
        return _skip("disdog", "paid plan; held under --free-only")
    if not disdog_key():
        return _skip("disdog", "no DISDOG_API_KEY (the API needs a paid plan: dis.dog/pricing)")
    return None


def _cordcat_off():
    return None if cordcat_key() else _skip("cordcat", "no CORDCAT_API_KEY (free account: cord.cat/register)")


# ------------------------------------------------------------------------------- modes
def user(uid, *, reveal=False, sections=(), case=None, refresh=False, free_only=False):
    """One account by numeric ID."""
    m = _USER_RE.fullmatch(str(uid or "").strip())
    uid = (m.group(1) or m.group(2)) if m else str(uid or "").strip()
    born = created_at(uid)
    if not born:
        return _bad(uid, "not a Discord ID (17 to 20 digits). For a username use `name`.")
    bad = [s for s in sections if s not in SECTIONS]
    if bad:
        return _bad(uid, f"unknown section {', '.join(bad)} (one of {', '.join(SECTIONS)})")
    keep = (case, refresh)
    src = [_memo("japi", "user", uid, *keep, lambda: _japi(uid)),
           _memo("disdex", "user", uid, *keep, lambda: _disdex_record("user", uid)),
           _memo("lanyard", "user", uid, *keep, lambda: _lanyard(uid))]
    off = _cordcat_off()
    if off:
        src.append(off)
    else:
        src.append(_memo("cordcat", "query", uid, *keep, lambda: _cordcat_user(uid)))
        src.append(_memo("cordcat", "guilds_revealed" if reveal else "guilds", uid, *keep,
                         lambda: _cordcat_guilds(uid, reveal)))
    off = _disdog_off(free_only)
    if off:
        src.append(off)
    else:
        src.append(_memo("disdog", "search", uid, *keep, lambda: _disdog_search(uid)))
        if src[-1]["status"] not in ("removed", "skipped"):
            src += [_memo("disdog", s, uid, *keep, lambda s=s: _disdog_section(s, uid)) for s in sections]
    return _result(uid, src, created_at=born, links=_links("user", uid))


def invite(code, *, case=None, refresh=False, free_only=False):
    """The server behind an invite, dead invites included. The paid index is asked only when the
    free ones do not know the server."""
    code = invite_code(code) or str(code or "").strip()
    if not _CODE_RE.fullmatch(code):
        return _bad(code, "not a Discord invite code or link")
    keep = (case, refresh)
    src = [_memo("discord", "invite", code, *keep, lambda: _discord_invite(code)),
           _memo("disdex", "invite", code, *keep, lambda: _disdex_invite(code))]
    live = {"ok": True, "not_found": False}.get(src[0]["status"])
    if not any(s.get("server") for s in src):
        def ask():
            st, d, why = _disdog(f"/invite/{quote(code, safe='')}", "invite", code)
            return _disdog_answer(st, d, why) or {"status": "ok", "server": _clean(d.get("server") or {}),
                                                 "invite": _clean({k: v for k, v in d.items() if k != "server"})}
        src.append(_disdog_off(free_only) or _memo("disdog", "invite", code, *keep, ask))
    # Disdex first, so Discord's own fresher values win.
    server = {k: v for s in reversed(src) for k, v in (s.get("server") or {}).items()}
    out = _result(code, src, live=live, server=server, inviter=src[0].get("inviter"),
                  links=_links("server", server["id"]) if server.get("id") else None)
    if live is None:
        out["note"] = "Discord did not answer, so whether the invite still works is unknown"
    return out


def server(gid, *, case=None, refresh=False, free_only=False):
    """One server by numeric ID, or by an invite to it."""
    mode, value = parse_target(gid)
    if mode == "invite":
        inv = invite(value, case=case, refresh=refresh, free_only=free_only)
        if not (inv.get("server") or {}).get("id"):
            return inv
        value = inv["server"]["id"]
    born = created_at(value)
    if not born:
        return _bad(value, "not a Discord server ID or invite")
    keep = (case, refresh)
    src = [_memo("discord", "widget", value, *keep, lambda: _widget(value)),
           _memo("disdex", "server", value, *keep, lambda: _disdex_record("server", value)),
           _cordcat_off() or _memo("cordcat", "server", value, *keep,
                                   lambda: _cordcat_paged(f"/api/v2/server/{value}", "server", value))]
    return _result(value, src, created_at=born, links=_links("server", value))


def name(username, *, reveal=False, case=None, refresh=False, free_only=False):
    """Accounts that carry a username. A name can be changed and re-registered: confirm the ID."""
    q = str(username or "").strip().lstrip("@")
    if not _NAME_RE.fullmatch(q):
        return _bad(q, "not a Discord username")
    bare = q.split("#")[0]
    keep = (case, refresh)

    def disdex():
        if len(re.sub(r"[^A-Za-z0-9]", "", bare)) < int(DISDEX.get("min_query_chars") or 3):
            return {"status": "skipped", "skipped": "the index needs three letters or digits"}
        found = []
        for kind in ("user", "bot"):                      # one request returns one kind, never both
            st, d, why = _disdex("/users", "user_search", bare, {"q": bare, "type": kind, "limit": 25})
            if st != 200 or not isinstance(d, dict) or not isinstance(d.get("data"), list):
                return _err(why)
            found += d["data"]
        rows = [{**u, "created_at": created_at(u.get("id")), "exact": str(u.get("username")).lower() == bare.lower()}
                for u in found]
        rows.sort(key=lambda u: not u["exact"])
        return {"status": "ok", "accounts": _clean(rows)} if rows else {"status": "not_found"}

    def disdog():
        st, d, why = _disdog(f"/lookup/{quote(bare, safe='')}", "lookup", bare)
        refused = _disdog_answer(st, d, why)
        if refused:
            return refused
        if not d.get("matches"):
            return _err("its name index did not answer") if d.get("partial") else {"status": "not_found"}
        return {"status": "ok", "resolved_id": d.get("resolvedId"), "accounts": _clean(d["matches"])}

    src = [_memo("disdex", "user_search", bare, *keep, disdex)]
    if not cordcat_key():
        src.append(_cordcat_off())
    elif reveal:
        src.append(_memo("cordcat", "lookup", bare, *keep, lambda: _cordcat_paged(
            f"/api/v2/lookup/{quote(bare, safe='')}", "lookup", bare)))
    else:
        src.append(_skip("cordcat", "name search is one a day on the free plan; add --reveal to use it"))
    src.append(_disdog_off(free_only) or _memo("disdog", "lookup", bare, *keep, disdog))
    return _result(q, src, note="the same username is not proof of the same person; continue on the numeric ID")


def _run_dorks(queries, free_only):
    tools = os.path.join(os.path.dirname(os.path.dirname(HERE)), "tools")
    if tools not in sys.path:
        sys.path.append(tools)
    import search_pivot

    def fetch(url):          # bounded: search_pivot's own fetch may wait for the whole per-call ceiling
        r = wp_http.request(url, timeout=int(DISCORD["timeout_seconds"]), bounded=True)
        if r.status is None:
            raise OSError(r.error)
        return r.status, r.text
    return search_pivot.run_queries({"queries": queries}, free_only=free_only, fetch=fetch)["executed"]


def search(text, *, case=None, refresh=False, free_only=False):
    """Servers that name a text: the free index, then Disboard and other directories through a
    search engine."""
    q = str(text or "").strip().replace('"', "")
    if len(q) < int(DISDEX.get("min_query_chars") or 3):
        return _bad(q, "give at least three characters")
    keep = (case, refresh)

    def disdex():
        st, d, why = _disdex("/servers", "server_search", q, {"q": q, "limit": int(LIMITS["rows"])})
        if st != 200 or not isinstance(d, dict) or not isinstance(d.get("data"), list):
            return _err(why)
        rows = [{**{k: s.get(k) for k in ("id", "name", "description", "vanity_url_code", "members", "online",
                                          "invite_url", "first_seen_at", "last_scraped_at", "url")},
                 "created_at": created_at(s.get("id")),
                 "exact": wp_social._contains({"title": s.get("name"), "text": s.get("description"),
                                               "url": s.get("vanity_url_code")}, q)} for s in d["data"]]
        rows.sort(key=lambda s: not s["exact"])
        # `total` is null when the index stops counting (over 1,000 matches).
        return {"status": "ok", "total": d.get("total"), "servers": _clean(rows)} if rows else {"status": "not_found"}

    def directories():
        try:
            ran = _run_dorks([{"label": x["label"], "q": x["q"].replace("{q}", q)} for x in DORKS],
                             wp_social.no_spend(free_only))
        except Exception as e:  # noqa: BLE001 — a search-engine fault never breaks the lookup
            return _err(f"{type(e).__name__}: {e}")
        rows, silent, unasked = [], [], []
        for r in ran:
            if not r.get("via"):
                silent.append(f"{r['label']}: {r.get('free_failed') or 'not answered'}")
                unasked.append(r["q"])
            for hit in r["results"]:
                m = _SERVER_RE.fullmatch(hit["link"])
                rows.append({"found_by": r["label"], "url": hit["link"], "title": hit.get("title"),
                             "snippet": hit.get("snippet"), "server_id": m.group(1) if m else None,
                             "invite": invite_code(hit["link"])})
        # A refused query is handed back, so the caller can put it to a web search of its own.
        gap = {"run_yourself": unasked} if unasked else {}
        if not rows:
            return {**_err("; ".join(silent)), **gap} if silent else {"status": "not_found"}
        return {"status": "ok", "rows": _clean(rows), **({"not_answered": silent, "partial": True, **gap} if silent else {})}

    src = [_memo("disdex", "server_search", q, *keep, disdex),
           _memo("directories", "search", q, *keep, directories)]
    return _result(q, src, links=_links("search", q))


def lookup(target, *, reveal=False, sections=(), case=None, refresh=False, free_only=False):
    """Pick the mode from the shape of the target. A bare ID is tried as an account first; when no
    source knows such an account it is tried as a server."""
    mode, value = parse_target(target)
    kw = {"case": case, "refresh": refresh, "free_only": free_only}
    if mode in ("user", "id"):
        res = user(value, reveal=reveal, sections=sections, **kw)
        if mode == "id" and not _known_account(res):
            srv = server(value, **kw)
            if srv["status"] == "ok":
                return {"mode": "server", **srv}
        return {"mode": "user", **res}
    if mode == "name":
        return {"mode": mode, **name(value, reveal=reveal, **kw)}
    return {"mode": mode, **{"invite": invite, "server": server, "search": search}[mode](value, **kw)}


def _known_account(res):
    """Did a source name the account? A breach or server-count answer alone says nothing about it."""
    return any(s["status"] == "ok" and any(s.get(k) for k in ("profile", "user", "presence", "modules"))
               for s in res["sources"])


def status():
    """What is set up. Reads the DisDog plan and quota (a free call) when a key is there."""
    out = {"status": "ok", "keyless": ["discord", "disdex", "japi", "lanyard"], "cordcat": bool(cordcat_key()),
           "disdog": bool(disdog_key()),
           "disboard": "has no API and no key: `search` finds its listings through a search engine"}
    if out["disdog"]:
        st, d, why = _get(DISDOG["base_url"] + "/me", "disdog", "me", None, key=disdog_key(), billed=())
        out["disdog_plan"] = _clean(d) if st == 200 and isinstance(d, dict) else f"unknown ({why})"
    return out


# ------------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Look up a Discord account, invite or server, free sources first.")
    ap.add_argument("mode", choices=("lookup", "user", "invite", "server", "name", "search", "status"))
    ap.add_argument("target", nargs="*", help="ID, invite, username or text")
    ap.add_argument("--reveal", action="store_true", help="user / name: spend CordCat's one free server-list "
                                                          "reveal or name search of the day")
    ap.add_argument("--sections", default="", help=f"user: extra DisDog sections, one unit each: {', '.join(SECTIONS)}")
    ap.add_argument("--case", help="case id or dir: keep answers in cases/<case>/discord/ and reuse them")
    ap.add_argument("--refresh", action="store_true", help="ignore the saved answers and ask again")
    ap.add_argument("--free-only", action="store_true", help="hold the paid source (DisDog)")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args(argv)
    text = " ".join(a.target).strip()
    if a.mode != "status" and not text:
        ap.error(f"{a.mode} needs a target")
    if a.case:
        os.environ.setdefault("INTEL_CASE", os.path.basename(os.path.normpath(a.case)))
    kw = {"case": a.case, "refresh": a.refresh, "free_only": a.free_only}
    if a.mode in ("lookup", "user"):
        kw["sections"] = [s.strip() for s in a.sections.split(",") if s.strip()]
    if a.mode in ("lookup", "user", "name"):
        kw["reveal"] = a.reveal
    modes = {"lookup": lookup, "user": user, "invite": invite, "server": server, "name": name, "search": search}
    res = status() if a.mode == "status" else modes[a.mode](text, **kw)
    print(json.dumps(res, ensure_ascii=False, indent=2 if a.pretty else None))
    return 1 if res["status"] == "error" else 0


if __name__ == "__main__":
    raise SystemExit(main())
