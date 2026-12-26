#!/usr/bin/env python3
"""
en_tempid.py — a temporary e-mail inbox or public phone number for ONE confirmed engagement.

SCOPE
-----
Used by en_engage when a sign-up form needs an address or number the synthetic persona does not
have, and the analyst's own puppet-inbox pool (en_inbox) is empty. en_engage.automation_scope()
has already refused mainstream platforms, banks and government hosts.

WHAT IS PUBLIC HERE
-------------------
A temporary inbox and, above all, a shared SMS number can be read by ANYONE. Whoever watches the
same number can take the account over, and an operator may block the address. So:
  * the account is throwaway evidence access, never a place to put anything real;
  * other people's messages are on the same page. Only a message that arrived AFTER our request is
    considered, and only the matching one is returned; the rest is never stored or reported.

A page that hides its messages behind a gate (advert, login, CAPTCHA) is not used.

CONTRACT
--------
Every function returns a dict and never raises; `{"error": …}` means the service did not answer.
Handles are plain JSON, so an engagement can be paused and resumed. `proxy` is the engagement's
egress: the service sees the same exit the operator does, never the analyst's own address.

  new_email(exclude=(), proxy=None)            -> {provider, address, state}
  wait_email(handle, target_domain, proxy)     -> {found, link, code, subject, from}
  new_phone(country, exclude=(), proxy=None)   -> {provider, number, national, country, state}
  wait_sms(handle, hints, proxy)               -> {found, code, sender} | {found: False, why}

DATA: references/engage.json -> identity_automation.
"""
from __future__ import annotations

import html
import json
import os
import re
import secrets
import sys
import time
from urllib.parse import urlencode

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
from en_refs import load_ref, ref_path  # noqa: E402
import en_inbox  # noqa: E402 — the confirm-link picker is shared with the puppet inbox
try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(_HERE)), "WebPivot", "tools"))
    import wp_net  # noqa: E402
except Exception:  # noqa: BLE001 — a standalone Engage copy has no temporary identities
    wp_net = None

_FALLBACK = {"identity_automation": {"enabled": False, "email_providers": [], "phone_providers": [],
                                     "dial_codes": {}, "email_wait_s": 0, "sms_wait_s": 0, "poll_s": 10}}
CFG = load_ref(ref_path(__file__, "engage.json"), _FALLBACK)["identity_automation"]

find_code = en_inbox.find_code      # one definition of "a code", shared with the puppet inbox


def enabled() -> bool:
    return bool(CFG.get("enabled")) and wp_net is not None


def _get(url: str, proxy=None):
    """(status, text) of a GET through the engagement's egress; (None, reason) with no answer."""
    if wp_net is None:
        return None, "WebPivot is not importable"
    # Maildrop's GraphQL endpoint accepts a GET only with this header (its CSRF check).
    extra = {"Apollo-Require-Preflight": "true"} if "/graphql" in url else None
    try:
        _final, status, _h, body = wp_net.fetch(url, timeout=25, proxy=proxy, extra_headers=extra)
        return status, body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
    except Exception as e:  # noqa: BLE001
        return None, type(e).__name__


def _get_json(url: str, proxy=None):
    status, text = _get(url, proxy)
    if status != 200:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _strip(markup: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", markup or ""))).strip()


# ------------------------------------------------------------------ e-mail
def _guerrilla(base, state, **params):
    if state.get("sid"):
        params["sid_token"] = state["sid"]
    return _get_json(base + "?" + urlencode(params), state.get("proxy"))


def new_email(exclude=(), proxy=None) -> dict:
    """Open a temporary inbox at the first provider that answers and is not in `exclude`."""
    if not enabled():
        return {"error": "temporary addresses are off"}
    tried = []
    for p in CFG.get("email_providers") or []:
        if p["name"] in exclude:
            continue
        tried.append(p["name"])
        if p["kind"] == "guerrilla":
            d = _guerrilla(p["api"], {"proxy": proxy}, f="get_email_address")
            if d and d.get("email_addr") and d.get("sid_token"):
                return {"provider": p["name"], "address": d["email_addr"], "state": {"sid": d["sid_token"]}}
        elif p["kind"] == "maildrop":
            # The mailbox name is the only secret of a public inbox, so it is long and random.
            box = "m" + secrets.token_hex(8)
            if _maildrop(p["api"], f'inbox(mailbox:"{box}"){{id}}', proxy) is not None:
                return {"provider": p["name"], "address": f"{box}@{p['domain']}", "state": {"box": box}}
    return {"error": "no temporary e-mail service answered" + (f" ({', '.join(tried)})" if tried else "")}


def _maildrop(api, query, proxy):
    d = _get_json(api + "?" + urlencode({"query": "query{" + query + "}"}), proxy)
    return d.get("data") if isinstance(d, dict) and isinstance(d.get("data"), dict) else None


def _messages(handle: dict, proxy):
    """[(id, from, subject)] now in the inbox, or None when the service did not answer."""
    p = next((x for x in CFG.get("email_providers") or [] if x["name"] == handle.get("provider")), None)
    st = dict(handle.get("state") or {}, proxy=proxy)
    if not p:
        return None
    if p["kind"] == "guerrilla":
        d = _guerrilla(p["api"], st, f="get_email_list", offset=0)
        if not isinstance(d, dict) or not isinstance(d.get("list"), list):
            return None
        return [(str(m.get("mail_id")), m.get("mail_from") or "", m.get("mail_subject") or "") for m in d["list"]
                if "guerrillamail.com" not in str(m.get("mail_from") or "")]      # its own welcome mail
    d = _maildrop(p["api"], f'inbox(mailbox:"{st["box"]}"){{id headerfrom subject}}', proxy)
    return None if d is None else [(str(m.get("id")), m.get("headerfrom") or "", m.get("subject") or "")
                                   for m in d.get("inbox") or []]


def _body(handle: dict, mid: str, proxy) -> str:
    p = next(x for x in CFG["email_providers"] if x["name"] == handle["provider"])
    st = dict(handle.get("state") or {}, proxy=proxy)
    if p["kind"] == "guerrilla":
        return str((_guerrilla(p["api"], st, f="fetch_email", email_id=mid) or {}).get("mail_body") or "")
    safe = re.sub(r"[^\w-]", "", mid)
    d = _maildrop(p["api"], f'message(mailbox:"{st["box"]}",id:"{safe}"){{html data}}', proxy) or {}
    msg = d.get("message") or {}
    return str(msg.get("html") or msg.get("data") or "")


def wait_email(handle: dict, target_domain: str = "", proxy=None, timeout_s=None) -> dict:
    """Wait for the sign-up mail and return its confirm link and/or code. The inbox is ours alone
    and new, so any mail in it answers our request. The link is returned, never opened here."""
    deadline = time.monotonic() + float(CFG.get("email_wait_s") if timeout_s is None else timeout_s)
    answered, seen = False, set()
    while True:
        rows = _messages(handle, proxy)
        answered = answered or rows is not None
        for mid, sender, subject in rows or []:
            if mid in seen:
                continue
            seen.add(mid)
            body = html.unescape(_body(handle, mid, proxy))
            link = en_inbox._pick_link(body, target_domain)
            code = find_code(subject) or find_code(_strip(re.sub(r"(?is)<(style|script).*?</\1>", " ", body)))
            if link or code:
                return {"found": True, "link": link, "code": code, "subject": subject, "from": sender}
        if time.monotonic() >= deadline:
            return {"found": False, "why": ("no sign-up mail arrived" if answered
                                            else "the temporary inbox stopped answering")}
        time.sleep(float(CFG.get("poll_s") or 10))


# ------------------------------------------------------------------ phone
def _phone_provider(name):
    return next((x for x in CFG.get("phone_providers") or [] if x["name"] == name), None)


def _countries(wanted: str) -> list:
    """Dial-code entries, the requested country first."""
    table = CFG.get("dial_codes") or {}
    order = [wanted] if wanted in table else []
    return [(c, table[c]) for c in order + [c for c in table if c not in order]]


def _sms_rows(page: str, provider: dict) -> list:
    """[(sender, text)] on a number's page, newest first, by the provider's block patterns."""
    out = []
    for block in re.findall(provider["message_re"], page, re.S):
        s = re.search(provider["sender_re"], block, re.S)
        t = re.search(provider["text_re"], block, re.S)
        if t:
            out.append((_strip(s.group(1)) if s else "", _strip(t.group(1))))
    return out


def new_phone(country: str = "", exclude=(), proxy=None, strict_country: bool = False) -> dict:
    """Pick a public number, the requested country first. `exclude` holds numbers and provider
    names already tried. `strict_country` returns an error rather than another country's number."""
    if not enabled():
        return {"error": "temporary numbers are off"}
    wanted = (country or "").upper()
    countries = [c for c in _countries(wanted) if not strict_country or c[0] == wanted]
    # The requested country is looked for at every provider before another country is accepted.
    order = [(c, p) for c in countries[:1] for p in CFG.get("phone_providers") or []] + \
            [(c, p) for p in CFG.get("phone_providers") or [] for c in countries[1:]]
    for (code, spec), p in order:
        if p["name"] in exclude:
            continue
        for label in spec["labels"]:
            status, page = _get(p["base"] + p["country_path"].format(label=label), proxy)
            if status != 200:
                continue
            live = 0
            for path, digits in dict.fromkeys(re.findall(p["number_re"], page)):
                if digits in exclude or not digits.startswith(spec["dial"]) or live >= 3:
                    continue
                live += 1
                url = p["base"] + path
                st, body = _get(url, proxy)
                rows = _sms_rows(body, p) if st == 200 else []
                if not rows:                           # dead number, or a layout we cannot read
                    continue
                return {"provider": p["name"], "number": "+" + digits, "national": digits[len(spec["dial"]):],
                        "country": code, "state": {"url": url, "baseline": [_key(r) for r in rows]}}
    return {"error": "no public number is available" + (f" for {wanted}" if strict_country and wanted else "")}


def _key(row) -> str:
    """A message's fingerprint. Only a digest is kept, so strangers' texts never reach a case file."""
    import hashlib
    return hashlib.sha256("\x1f".join(row).encode("utf-8")).hexdigest()[:16]


def wait_sms(handle: dict, hints=(), proxy=None, timeout_s=None) -> dict:
    """Wait for OUR code on a shared number: a message that was not there before the request and
    names the site (`hints`: its brand words). A single new message with a code and no name is
    accepted once the wait is over; several are ambiguous and are never guessed between."""
    p = _phone_provider(handle.get("provider"))
    if not p:
        return {"found": False, "why": "unknown number provider"}
    st = handle.get("state") or {}
    base = set(st.get("baseline") or [])
    hints = [h.lower() for h in hints if len(h) >= 4]
    deadline = time.monotonic() + float(CFG.get("sms_wait_s") if timeout_s is None else timeout_s)
    unnamed, answered = {}, False
    while True:
        status, page = _get(st.get("url") or "", proxy)
        if status == 200:
            answered = True
            for row in _sms_rows(page, p):
                k, code = _key(row), find_code(row[1])
                if k in base or not code:
                    continue
                if any(h in (row[0] + " " + row[1]).lower() for h in hints):
                    return {"found": True, "code": code, "sender": row[0]}
                unnamed[k] = (code, row[0])
        if time.monotonic() >= deadline:
            break
        time.sleep(float(CFG.get("poll_s") or 10))
    if len(unnamed) == 1:
        code, sender = next(iter(unnamed.values()))
        return {"found": True, "code": code, "sender": sender,
                "note": "the message does not name the site; it was the only new code on the number"}
    return {"found": False, "why": ("several unrelated codes arrived and none names the site" if unnamed
                                    else "no code arrived" if answered
                                    else "the number's page stopped answering")}
