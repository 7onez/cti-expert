#!/usr/bin/env python3
"""
en_engage.py — the GATED half of Engage: create an account on the target, log in, and capture the
members area as evidence. Outbound, attributable, irreversible — so it is treated like BinaryPivot's
ANY.RUN submission, not like a page read.

THE GATE (same shape as bp_anyrun.submit)
------------------------------------------
`engage()` REFUSES unless `confirm=True` is passed to the function, and returns `preflight()` — the
risk briefing plus the cheaper things to try first — instead. `confirm` and `synthetic_identity_only`
are enforced in the SIGNATURE, not read from the JSON, so a stale or edited `engagement_policy` can
only make the gate STRICTER, never turn it off. The harness adds a second lock: `engage_submit` is in
the audit gate's approval_required list (env `INTEL_ENGAGE_CONFIRM=1`), so an agent loop cannot reach
the first gate on its own.

GETTING THROUGH THE SIGN-UP (owner decision 2026-12-26)
-------------------------------------------------------
Once an engagement is confirmed, the steps that used to stop it are handled here, on by default:
  * CAPTCHA: en_captcha waits for the widget to pass, ticks its box, or reads a text image locally.
  * E-mail / phone: the persona's own value, else the analyst's puppet inbox, else a temporary
    inbox or public number (en_tempid). The link or code is read and entered automatically.
  * One rejected or silent identity is replaced and tried again. After that, or at a picture puzzle,
    the result is `status: needs_input`: it names the field, the reason and the command to continue.
    When only a code is missing the browser tab stays open and `resume=True` picks it up.
`automation_scope()` keeps this to the site under investigation: never on mainstream platforms,
banks or government hosts, and a bounded number of sign-ups per host and case.

WHAT IT WILL NOT DO
-------------------
  * It never uses real PII. The persona must come from en_persona.py (kind == synthetic-*).
  * It never passes an identity check: government ID, selfie and authenticator apps are a stop.
  * It warns hard and refuses DIRECT egress unless `allow_direct_egress=True` — a signup from the
    analyst's own IP is a self-identifying beacon. Pass `--proxy` (a research VPS/VPN) normally.

EXECUTION
---------
Registration + login are driven in Camofox (wp_camofox — a real Camoufox/Firefox browser; a raw
POST trips anti-bot and misses JS validation), in its own persistent `engage` profile, through the
resolved research egress (the explicit proxy, else the process's pool proxy; a SOCKS proxy is
refused, never sent direct). Without Camofox, `engage()` returns a manual runbook (the fields to
fill from the persona, the actions, what to capture) so the analyst can do it by hand. Every step
is screenshotted and the authenticated DOM saved under cases/<case>/engage/, the members-area API
JSON responses Camofox recorded go to api_log.json, and one line per engagement is appended to
cases/<case>/engage/interactions.jsonl (an audit + evidence record). What the account reveals is
treated as sensitive case material (see engagement_policy.data_handling).
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import secrets
import shlex
import sys
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from en_refs import load_ref, ref_path  # noqa: E402
import en_captcha  # noqa: E402
import en_inbox  # noqa: E402
import en_tempid  # noqa: E402
# The browser engine lives beside the collectors. Engage ships standalone, so a missing engine
# module degrades to the manual runbook rather than failing import.
try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "WebPivot", "tools"))
    import wp_camofox  # noqa: E402
except Exception:  # noqa: BLE001
    wp_camofox = None

_FALLBACK_POLICY = {
    "require_explicit_confirmation": True, "synthetic_identity_only": True,
    "require_nonattributable_egress": True, "never_reuse_real_pii": True,
    "risks": ["Engagement is outbound, attributable and irreversible."],
    "try_first": ["Run en_forms.py first; look for existing/leaked credentials before minting an account."],
    "data_handling": ["Persona + captures are case evidence; never reuse a persona across cases."],
}
_REF = load_ref(ref_path(__file__, "engage.json"),
                {"engagement_policy": _FALLBACK_POLICY,
                 "modal_dismiss_labels": ["Close", "Đóng", "Bỏ qua", "Skip", "Nhắc lại sau",
                                          "Đã hiểu", "OK", "Dismiss", "×"],
                 "signup_phrases": {}, "otp_tokens": ["otp", "sms", "code"], "referral_tokens": ["invite", "referral"],
                 "register_submit_terms": ["register", "sign up"]})
POLICY = _REF.get("engagement_policy", _FALLBACK_POLICY)
MODAL_DISMISS = _REF.get("modal_dismiss_labels") or []
PHRASES = {k: [str(x).lower() for x in v] for k, v in (_REF.get("signup_phrases") or {}).items()
           if isinstance(v, list)}
IDENTITY = en_tempid.CFG


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def preflight(url: str, persona: dict = None, proxy: str = None) -> dict:
    """The briefing an analyst must see BEFORE an engagement — never a skippable step.

    Returned by `engage()` whenever confirmation is absent. Meant to be shown verbatim and put to
    the human as a yes/no; consent to 'investigate this site' is NOT consent to create an account
    on the operator's own box."""
    return {
        "action": "CONFIRMATION REQUIRED — nothing has been sent; no account created",
        "target": url,
        "irreversible": True,
        "why_it_is_gated": (
            "Creating an account is an outbound POST to the operator's backend. They see a new "
            "member at a known time from your egress, with a browser fingerprint, and can tie it "
            "to the report later. You cannot un-register."),
        "risks": list(POLICY.get("risks") or []),
        "try_first": list(POLICY.get("try_first") or []),
        "egress": ("via proxy: " + _egress_label(proxy)) if proxy else (
            "DIRECT — this would originate from the analyst's own network. Strongly discouraged; "
            "pass --proxy <research VPS/VPN>, or override with --allow-direct-egress if you accept it."),
        "identity": (_persona_line(persona) if persona else
                     "no persona supplied — mint one with en_persona.py (synthetic, one per case)"),
        "will_not": [
            "pass an ID, selfie or authenticator check", "use a solving service for a picture CAPTCHA",
            "use real PII", "reuse a persona across cases",
        ],
        "will_do_automatically": [
            "clear a CAPTCHA the browser can pass, a checkbox, or a text image",
            "use a puppet inbox, else a temporary e-mail or PUBLIC phone number (anyone can read it), "
            "when the form needs one",
            f"sign up at most {int(IDENTITY.get('max_attempts') or 1)} time(s) in this run, then ask you",
        ],
        "data_handling": list(POLICY.get("data_handling") or []),
        "to_proceed": ("ask the analyst explicitly, then call engage(..., confirm=True) — or "
                       "`en_engage.py <url> --persona p.json --confirm-engagement` on the CLI "
                       "(the harness also requires INTEL_ENGAGE_CONFIRM=1)"),
    }


def _egress_label(proxy):
    """A proxy for display — scheme://host:port; credentials are never echoed."""
    if not proxy:
        return None
    u = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    try:
        port = u.port
    except ValueError:
        port = None
    return f"{u.scheme}://{u.hostname or '?'}" + (f":{port}" if port else "")


def _resolved_egress(proxy):
    """The proxy the browser actually uses: the explicit one, else the process's (pool) proxy env."""
    return (wp_camofox.resolve_proxy(proxy) if wp_camofox else proxy) or None


def _persona_line(p):
    if not isinstance(p, dict):
        return "invalid persona"
    return (f"{p.get('username')} <{p.get('email')}> "
            f"[{p.get('kind', 'UNKNOWN — refuse if not synthetic')}]")


def _is_synthetic(persona: dict) -> bool:
    return isinstance(persona, dict) and str(persona.get("kind", "")).startswith("synthetic")


def _plan_from_detection(detection: dict, persona: dict) -> dict:
    """Map the detected register form's fields to persona values — the fill plan (also the manual
    runbook when Camofox is unavailable). Never invents a value it does not have."""
    surface = (detection or {}).get("auth_surface", {})
    regs = surface.get("register") or []
    if not regs:
        return {"error": "no registration form in the supplied detection result — run en_forms first"}
    form = max(regs, key=lambda r: r.get("confidence", 0))
    # heuristics mapping a field name to a persona key
    def val_for(f):
        hay = (f.get("name", "") + f.get("id", "") + f.get("placeholder", "")).lower()
        for key, toks in (("email", ("email", "e-mail")), ("username", ("user", "login", "account", "nick")),
                          ("password", ("confirm", "repeat", "retype")), ("password", ("pass", "pwd")),
                          ("phone", ("phone", "tel", "mobile")), ("full_name", ("name",)),
                          ("dob", ("birth", "dob")), ("country", ("country",)), ("city", ("city",)),
                          ("address", ("address", "street")), ("postal", ("zip", "postal"))):
            if any(t in hay for t in toks):
                return persona.get(key, "")
        return ""
    fills = []
    for f in form.get("fields", []):
        if f.get("type") in ("checkbox",):
            fills.append({"field": f.get("name") or f.get("id"), "action": "check (terms)"})
        else:
            v = val_for(f)
            fills.append({"field": f.get("name") or f.get("id"), "type": f.get("type"),
                          "value": v or "(NO PERSONA VALUE — supply or leave blank)"})
    return {"form_action": form.get("action"), "method": form.get("method"),
            "fills": fills, "submit_labels": form.get("submit_labels", []),
            "blockers": (detection.get("engagement_plan", {}) or {}).get("blockers", [])}


def _record(case: str, url: str, event: dict):
    if not case:
        return None
    root = os.environ.get("INTEL_ROOT") or os.getcwd()
    d = os.path.join(root, "cases", case, "engage")
    os.makedirs(d, exist_ok=True)
    line = dict(event, ts=_utcnow(), url=url)
    with open(os.path.join(d, "interactions.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, ensure_ascii=False) + "\n")
    return os.path.join(d, "interactions.jsonl")


def _engage_dir(case: str) -> str:
    return os.path.join(os.environ.get("INTEL_ROOT") or os.getcwd(), "cases", case or "_scratch", "engage")


def automation_scope(url: str, case: str = None) -> str:
    """'' when CAPTCHA and identity automation may run against this host, else the reason it may not."""
    host = _dom(url).lower().rstrip(".")
    labels = host.split(".")
    for suffix in IDENTITY.get("protected_suffixes") or []:
        if "." in suffix:
            hit = host == suffix or host.endswith("." + suffix)
        else:                                            # gov, edu … also as gov.vn, edu.au
            hit = labels[-1] == suffix or (len(labels) > 1 and labels[-2] == suffix and len(labels[-1]) == 2)
        if hit:
            return f"{host} is a mainstream, public or financial service ({suffix}), not an engagement target"
    done = 0
    try:
        with open(os.path.join(_engage_dir(case), "interactions.jsonl"), encoding="utf-8") as fh:
            for line in fh:
                row = json.loads(line)
                done += row.get("event") == "register_attempt" and _dom(row.get("url") or "").lower() == host
    except (OSError, ValueError):
        pass
    cap = int(IDENTITY.get("max_per_host") or 0)
    return f"{done} sign-ups were already tried on {host} in this case (limit {cap})" if cap and done >= cap else ""


def _form_wants(detection: dict) -> dict:
    """Which identity fields the best register form has: {"email": bool, "phone": bool, "code": bool}."""
    regs = ((detection or {}).get("auth_surface") or {}).get("register") or []
    out = {"email": False, "phone": False, "code": False}
    for f in (max(regs, key=lambda r: r.get("confidence", 0)).get("fields") or []) if regs else []:
        hay = (f.get("name", "") + f.get("id", "") + f.get("placeholder", "")).lower()
        out["email"] |= f.get("type") == "email" or "mail" in hay
        out["phone"] |= f.get("type") == "tel" or any(t in hay for t in ("phone", "mobile", "msisdn"))
    plan = (detection or {}).get("engagement_plan") or {}
    out["code"] = any("otp" in b or "verification" in b for b in plan.get("blockers") or [])
    return out


def _deliverable(kind: str, persona: dict) -> bool:
    """Whether the persona already carries a real address / number (its placeholders are neither)."""
    v = str(persona.get(kind) or "")
    return bool(v) and not (v.endswith(".invalid") if kind == "email" else v.startswith("+1555010"))


def _new_identity(kind: str, persona: dict, tried: set, proxy) -> dict:
    """A working address / number put into `persona`: the puppet pool first (e-mail), then a
    temporary one. Returns the handle en_tempid / en_inbox read it back with, or {"error"}."""
    if kind == "email":
        if "pool" not in tried:
            got = en_inbox.claim()
            if got.get("claimed"):
                persona["email"] = got["claimed"]
                return {"provider": "pool", "address": got["claimed"]}
            tried.add("pool")
        h = en_tempid.new_email(exclude=tried, proxy=proxy)
        if not h.get("error"):
            persona["email"] = h["address"]
        return h
    h = en_tempid.new_phone(str(persona.get("country") or ""), exclude=tried, proxy=proxy)
    if not h.get("error"):
        persona["phone"] = h["number"]
    return h


def _identity_view(handles: dict) -> dict:
    return {k: {"value": h.get("address") or h.get("number"), "source": h.get("provider"),
                **({"public": True} if h.get("number") and h.get("provider") != "analyst" else {})}
            for k, h in handles.items()}


def _needs_input(field: str, reason: str, url: str, case: str, *, resume: bool = False, **extra) -> dict:
    """The hand-back to the analyst: what is missing, why, and exactly how to continue."""
    what = {"email": "an e-mail address you can open (a research mailbox, never your personal one)",
            "phone": "a phone number that can receive the SMS (a research SIM, never your own)",
            "otp": "the code or confirmation link the site sent",
            "captcha_text": "the characters shown in the CAPTCHA image",
            "captcha": "a person to finish the sign-up: the site shows a picture puzzle"}[field]
    out = {"status": "needs_input", "field": field, "reason": reason,
           "ask": f"The sign-up on {_dom(url)} needs {what}. Reason: {reason}."}
    if field != "captcha":
        flag = {"email": "--email", "phone": "--phone", "otp": "--otp", "captcha_text": "--captcha-text"}[field]
        args = {field: "<value>", **({"resume": True} if resume else {})}
        out["continue_with"] = {
            "cli": f"en_engage.py {shlex.quote(url)} {flag} '<value>'" + (" --resume" if resume else "")
                   + (f" --case {shlex.quote(case)}" if case else "") + "  (plus the original options)",
            "mcp": {"tool": "engage_account", "add_args": args}}
    if resume:
        out["expires_in_minutes"] = int(IDENTITY.get("resume_minutes") or 0)
    return {**out, **extra}


def engage(url: str, persona: dict, detection: dict = None, *, confirm: bool = False,
           proxy: str = None, allow_direct_egress: bool = False, case: str = None,
           do_login: bool = True, await_confirm: bool = False, target_domain: str = None,
           solve_captcha: bool = True, auto_identity: bool = True, email: str = None, phone: str = None,
           resume: bool = False, otp: str = None, captcha_text: str = None) -> dict:
    """Register (and optionally log in) with the SYNTHETIC persona. Refuses unless confirm=True.

    Returns preflight() when unconfirmed. When confirmed: refuses a non-synthetic persona; refuses
    direct egress unless allowed; clears a CAPTCHA and supplies an e-mail / phone automatically
    where automation_scope() allows (see the module docstring), else returns `needs_input`; drives
    Camofox when it is available, else returns a manual runbook. `email` / `phone` are values the
    analyst supplied; `resume` with `otp` or `captcha_text` continues a paused sign-up. Records
    every step under the case."""
    if not confirm:
        return preflight(url, persona, proxy)
    pending = _load_pending(case, url) if resume else None
    if resume and "error" in pending:
        return pending
    persona = dict((pending or {}).get("persona") or persona or {})
    if POLICY.get("synthetic_identity_only", True) and not _is_synthetic(persona):
        return {"refused": ("persona is not a synthetic research identity (kind must start with "
                            "'synthetic') — engagement never uses real PII. Mint one with en_persona.py."),
                "preflight": preflight(url, persona, proxy)}
    if POLICY.get("require_nonattributable_egress", True) and not proxy and not allow_direct_egress:
        return {"refused": ("no research egress set. A signup from your own IP is a self-identifying "
                            "beacon. Pass proxy=<research VPS/VPN>, or allow_direct_egress=True to "
                            "accept direct egress knowingly."),
                "preflight": preflight(url, persona, proxy)}
    egress = _resolved_egress(proxy)
    if resume:
        return _resume(url, pending, egress, case, otp=otp, captcha_text=captcha_text)

    handles = {}
    for kind, value in (("email", email), ("phone", phone)):
        if value:
            persona[kind] = value
            handles[kind] = {"provider": "analyst", ("address" if kind == "email" else "number"): value}
    wants = _form_wants(detection)
    if wants["email"] and "email" not in handles and _deliverable("email", persona):
        handles["email"] = {"provider": "pool" if en_inbox.owns(persona["email"]) else "analyst",
                            "address": persona["email"]}
    if wants["phone"] and "phone" not in handles and _deliverable("phone", persona):
        handles["phone"] = {"provider": "analyst", "number": persona["phone"]}

    out_of_scope = automation_scope(url, case)
    can_captcha = solve_captcha and en_captcha.enabled() and not out_of_scope
    can_identity = auto_identity and en_tempid.enabled() and not out_of_scope

    plan = _plan_from_detection(detection, persona) if detection else None
    blockers = (plan or {}).get("blockers") or (
        (detection or {}).get("engagement_plan", {}) or {}).get("blockers", [])
    if any(b.startswith("captcha") for b in blockers) and not can_captcha:
        _record(case, url, {"event": "blocked", "reason": "captcha", "blockers": blockers})
        return {"blocked": "CAPTCHA present and automatic solving is not available here: "
                           + (out_of_scope or "it is switched off") + ". A human decides.",
                "blockers": blockers, "plan": plan}
    if any(("2fa" in b or "authenticator" in b) for b in blockers) or (
            wants["code"] and not (can_identity or handles)):
        _record(case, url, {"event": "blocked", "reason": "verification", "blockers": blockers})
        return {"blocked": ("verification step present and no address or number to receive the code: "
                            + (out_of_scope or "supply one with email= / phone=, or allow automatic "
                               "identities") + ". Authenticator apps are never bypassed."),
                "blockers": blockers, "plan": plan}

    # Engagement drives Camofox; without it the analyst gets a fill-by-hand runbook. `egress` is the
    # proxy the browser would use — never reported as direct while a pool proxy is in use.
    if not (wp_camofox and wp_camofox.available()):
        _record(case, url, {"event": "manual_runbook", "persona": persona.get("username")})
        why = (wp_camofox.missing_note("an automated engagement") if wp_camofox
               else "the Camofox engine module (WebPivot/tools/wp_camofox.py) is not importable")
        return {
            "mode": "manual-runbook",
            "note": (why + " — returning a fill-by-hand runbook instead of driving the browser. Do "
                     "the signup from research egress; capture the members area."),
            "egress": _egress_label(egress) or "DIRECT (accepted)",
            "plan": plan,
            "steps": [
                "1. Register with the persona values above (from research egress).",
                ("2. If email confirmation is required, open the puppet inbox for "
                 f"{persona.get('email')} and click the confirm link — or run "
                 "`en_inbox.py wait <address> --target-domain <domain>` to fetch it."),
                "3. Log in with the identifier + password.",
                "4. Save the authenticated DOM and run en_harvest.py on it.",
            ],
            "mission": ["crypto wallet addresses (deposit page)", "bank / payee account details",
                        "the service flow (deposit→task/trade→withdraw-block→top-up)",
                        "the credential-harvester upload path"],
        }

    tried = {"email": set(), "phone": set()}
    attempts = max(1, int(IDENTITY.get("max_attempts") or 1)) if can_identity else 1
    for n in range(1, attempts + 1):
        for kind in ("email", "phone"):
            if can_identity and wants[kind] and kind not in handles:
                h = _new_identity(kind, persona, tried[kind], egress)
                if h.get("error"):
                    _record(case, url, {"event": "needs_input", "field": kind, "reason": h["error"]})
                    return _needs_input(kind, h["error"] + ("; nothing was sent" if n == 1 else ""), url, case)
                handles[kind] = h
        plan = _plan_from_detection(detection, persona) if detection else None
        out = _drive_camofox(url, persona, plan, detection, egress, case, do_login, await_confirm,
                             target_domain, handles=handles, can_captcha=can_captcha)
        bad = out.pop("retry", None)
        if not bad:
            return out
        source = handles.get(bad) or {}
        if n == attempts or source.get("provider") in (None, "analyst"):
            return _needs_input(bad, out["reason"], url, case, attempts=n, evidence_dir=out.get("evidence_dir"),
                                identity_tried=_identity_view(handles))
        # Replace only what failed. The site may have kept the rest, so the username changes too.
        tried[bad].add(source.get("number", "").lstrip("+") if bad == "phone" else source["provider"])
        handles.pop(bad)
        persona["username"] = f"{str(persona.get('username') or 'user').rstrip('0123456789')}{secrets.randbelow(9000) + 1000}"
    return out


def _settle(tab, timeout=15):
    """Wait for network idle + hydration; a page whose network never idles is still usable."""
    try:
        tab.wait(timeout=timeout)
    except wp_camofox.CamofoxError:
        pass


_SUBMIT_WORDS = [t.lower() for t in _REF.get("register_submit_terms") or []] + [
    "verify", "confirm", "submit", "next", "xác nhận", "tiếp tục", "确认", "提交", "下一步"]


def _submit(tab):
    """Click the form's submit control and let the result load. False when there is none."""
    try:
        tab.click("button[type=submit], input[type=submit]")
    except wp_camofox.CamofoxError:
        # Panels often use a plain <button> or several submit controls: take the visible, enabled
        # one whose label is a sign-up / confirm word.
        if not _js(tab, "(()=>{const L=" + json.dumps(_SUBMIT_WORDS) + ";const b=[...document.querySelectorAll("
                        "'button,input[type=submit],input[type=button],[role=button]')].find(e=>e.offsetParent&&!e.disabled"
                        "&&L.includes((e.innerText||e.value||'').trim().toLowerCase()));if(!b)return false;b.click();return true})()"):
            return False
    _settle(tab)
    return True


def _js(tab, expression):
    """Evaluate in the page; None when the page is navigating or refuses."""
    try:
        return tab.evaluate(expression)
    except wp_camofox.CamofoxError:
        return None


def _page_text(tab) -> str:
    got = _js(tab, "((document.body||{}).innerText||'').slice(0,20000)")
    return got.lower() if isinstance(got, str) else ""


def _says(group: str, text: str, before: str = "") -> str:
    """The first phrase of signup_phrases[group] in `text` that was not already in `before`."""
    return next((p for p in PHRASES.get(group) or [] if p in text and p not in before), "")


# Words that make a "code" field something other than a one-time code.
_NOT_OTP = ["post", "zip", "country", "area", "dial", "currency", "bank", "captcha"]


def _code_boxes(tab) -> int:
    """Mark the visible one-time-code input(s) with data-cti-otp="0..n" and return how many: 1 for a
    single box, 4-8 for a row of one-character boxes, 0 for none."""
    n = _js(tab, "(()=>{const T=" + json.dumps([t.lower() for t in _REF.get("otp_tokens") or []]) + ",X="
                 + json.dumps(_NOT_OTP + [t.lower() for t in _REF.get("referral_tokens") or []]) + ";"
                 "const vis=[...document.querySelectorAll('input')].filter(e=>e.offsetParent&&!e.dataset.ctiCaptcha"
                 "&&['text','tel','number','password',''].includes(e.type||''));"
                 "document.querySelectorAll('[data-cti-otp]').forEach(e=>e.removeAttribute('data-cti-otp'));"
                 "let b=vis.filter(e=>e.maxLength===1);if(b.length<4||b.length>8){"
                 "b=vis.filter(e=>{const h=[e.name,e.id,e.placeholder,e.autocomplete].join(' ').toLowerCase();"
                 "return T.some(t=>h.includes(t))&&!X.some(t=>h.includes(t))}).slice(0,1)}"
                 "b.forEach((e,i)=>e.setAttribute('data-cti-otp',i));return b.length})()")
    return n if isinstance(n, int) else 0


def _type_code(tab, code: str) -> bool:
    n = _code_boxes(tab)
    if not n:
        return False
    try:
        for i, part in enumerate(code[:n] if n > 1 else [code]):
            tab.type(f"[data-cti-otp='{i}']", part)
    except wp_camofox.CamofoxError:
        return False
    return True


def _phone_for(tab, sel: str, handle: dict, number: str) -> str:
    """The number in the shape the box accepts: the local form when it is too short for the full one."""
    size = _js(tab, f"(document.querySelector({json.dumps(sel)})||{{}}).maxLength")
    national = (handle or {}).get("national")
    if not (national and isinstance(size, int) and 0 < size < len(number)):
        return number
    trunk = ((IDENTITY.get("dial_codes") or {}).get(handle.get("country")) or {}).get("trunk", "")
    return trunk + national if len(trunk + national) <= size else national


def _login(tab, detection, persona):
    """Fill and submit the detected login form with the persona's identifier + password."""
    surface = (detection or {}).get("auth_surface", {})
    logins = surface.get("login") or []
    if not logins:
        return False
    form = max(logins, key=lambda r: r.get("confidence", 0))
    ident = persona.get("email") or persona.get("username")
    for f in form.get("fields", []):
        hay = (f.get("name", "") + f.get("id", "") + f.get("placeholder", "")).lower()
        try:
            sel = f"[name='{f.get('name')}']" if f.get("name") else f"#{f.get('id')}"
            if f.get("type") == "password" or "pass" in hay:
                tab.type(sel, persona.get("password", ""))
            elif f.get("type") == "tel" or any(t in hay for t in ("phone", "mobile")):
                tab.type(sel, persona.get("phone") or ident)
            elif any(t in hay for t in ("email", "user", "login", "account")) or f.get("type") == "email":
                tab.type(sel, ident)
        except wp_camofox.CamofoxError:
            pass
    return _submit(tab)


def _dismiss_dialogs(tab):
    """Click the first close/skip/later/understood control inside the top-most modal, so an
    interstitial overlay (cookie notice, 'link Telegram' nag, payment splash) stops intercepting
    clicks on the form/panel beneath it. Never touches a submit/confirm control, never a CAPTCHA.
    Returns the label it clicked, or None. Observed necessary on a live VN fraud panel where both
    registration and the deposit walk stalled on an aria-modal overlay."""
    try:
        return tab.evaluate(
            "(()=>{const L=" + json.dumps(MODAL_DISMISS) + ";"
            "const ds=[...document.querySelectorAll('[role=dialog],[aria-modal=\"true\"]')];"
            "const d=ds[ds.length-1]; if(!d) return null;"
            "const btns=[...d.querySelectorAll('button,a,[role=button]')];"
            "for(const t of L){const b=btns.find(e=>((e.innerText||e.getAttribute('aria-label')||'').trim()===t));"
            "if(b){b.click();return t;}}"
            "return null;})()")
    except wp_camofox.CamofoxError:
        return None


def _is_api_json(u, it):
    """A members-area API response worth keeping: JSON from an /api/ path, not framework chunks."""
    return "/api/" in u and "_next" not in u and "json" in (it.get("mimeType") or "")


def _pending_path(case: str) -> str:
    return os.path.join(_engage_dir(case), "pending.json")


def _load_pending(case: str, url: str) -> dict:
    try:
        with open(_pending_path(case), encoding="utf-8") as fh:
            p = json.load(fh)
    except (OSError, ValueError):
        return {"error": "no paused sign-up for this case — start the engagement again"}
    if _dom(p.get("url") or "") != _dom(url):
        return {"error": f"the paused sign-up is on {_dom(p.get('url') or '')}, not {_dom(url)}"}
    if time.time() - float(p.get("saved") or 0) > 60 * float(IDENTITY.get("resume_minutes") or 0):
        return {"error": "the paused sign-up expired and its browser tab is gone — start again"}
    return p


def _pause(tab, run: dict) -> None:
    """Keep the tab open on the Camofox server and store what `resume` needs. Case data (0600)."""
    path = _pending_path(run["case"])
    state = {"saved": time.time(), "tab": {"id": tab.id, "user": tab.user_id, "session": tab.session_key,
                                           "network": tab.network_key},
             **{k: run[k] for k in ("url", "persona", "detection", "do_login", "await_confirm",
                                    "target_domain", "handles", "can_captcha", "ev", "shots", "captured",
                                    "baseline")}}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False)
    tab.id = None                                        # closing the context must not close the tab


def _resume(url, pending, egress, case, *, otp=None, captcha_text=None) -> dict:
    """Continue a sign-up paused by _pause with what the analyst supplied."""
    if not (otp or captcha_text):
        return {"error": "resume needs the missing value: otp=<code or link> or captcha_text=<characters>"}
    if not (wp_camofox and wp_camofox.available()):
        return {"error": "the browser that held the paused sign-up is not running — start again"}
    t = pending["tab"]
    tab = wp_camofox.Tab(t["user"], t["session"], None, True)
    tab.id, tab.network_key = t["id"], t["network"]
    try:
        os.remove(_pending_path(case))
    except OSError:
        pass
    run = dict(pending, case=case, egress=egress)
    try:
        if _js(tab, "document.readyState") is None:
            return {"error": "the paused browser tab is gone — start the engagement again"}
        if captcha_text:
            tab.type("[data-cti-captcha=box]", captcha_text)
            out = _submit_and_follow(tab, run, captcha_done=True)
        else:
            if str(otp).lower().startswith(("http://", "https://")):
                _open_link(tab, run, otp)
            elif not _enter_code(tab, run, str(otp).strip()):
                return {"error": "the page no longer shows a code box — start the engagement again"}
            out = _after_submit(tab, run)
        bad = out.pop("retry", None)                      # a new identity needs a new sign-up
        return _needs_input(bad, out["reason"], url, case, evidence_dir=run["ev"],
                            identity_tried=_identity_view(run["handles"])) if bad else out
    except wp_camofox.CamofoxError as e:
        return {"error": f"the paused sign-up could not continue: {e}"}
    finally:
        tab.close()


def _open_link(tab, run, link):
    tab.goto(link, timeout=30)
    _settle(tab)
    run["shots"].append(_shot(tab, run["ev"], "04_after_confirm"))
    run["captured"]["confirmation"] = {"confirmed_email_found": True, "confirm_link": link}
    _record(run["case"], run["url"], {"event": "email_confirmed"})


def _enter_code(tab, run, code: str) -> bool:
    if not _type_code(tab, code):
        return False
    run["baseline"] = _page_text(tab)
    _submit(tab)
    run["shots"].append(_shot(tab, run["ev"], "04_after_code"))
    _record(run["case"], run["url"], {"event": "code_entered"})
    return True


def _ask(tab, run, field, reason, resume) -> dict:
    run["shots"].append(_shot(tab, run["ev"], "needs_" + field))
    shots = [x for x in run["shots"] if x]
    if resume:
        _pause(tab, run)
    _record(run["case"], run["url"], {"event": "needs_input", "field": field, "reason": reason})
    extra = {"persona": {k: run["persona"].get(k) for k in ("username", "email", "phone", "password")}} \
        if field == "captcha" else {}
    return _needs_input(field, reason, run["url"], run["case"], resume=resume, evidence_dir=run["ev"],
                        screenshots=shots, identity=_identity_view(run["handles"]), **extra)


def _clear_captcha(tab, run):
    """None when the way is clear, else the needs_input result."""
    if not run["can_captcha"]:
        return None
    got = en_captcha.solve(tab)
    if got["status"] == "none":
        return None
    run["captured"]["captcha"] = {k: got[k] for k in ("status", "provider", "method", "why") if got.get(k)}
    _record(run["case"], run["url"], dict(run["captured"]["captcha"], event="captcha"))
    if got["status"] == "solved":
        return None
    text = got.get("provider") == "image-text"
    return _ask(tab, run, "captcha_text" if text else "captcha", got.get("why") or "it did not clear", text)


def _brand_words(tab, url) -> list:
    """Words an SMS from this site would carry: its domain label and declared site name."""
    host = _dom(url).lower()
    host = host[4:] if host.startswith("www.") else host
    name = _js(tab, "(document.querySelector('meta[property=\"og:site_name\"]')||{}).content||''")
    labels = [p for p in host.split(".")[:-1] if p not in ("com", "net", "org", "app", "api", "m")]
    return labels + ([name.strip()] if isinstance(name, str) and name.strip() else [])


def _channel(run, text: str) -> str:
    """Where the code went: the phone when the page says so or it is the only identity, else e-mail."""
    h = run["handles"]
    if "phone" in h and ("email" not in h or _says("check_phone", text)):
        return "phone"
    return "email" if "email" in h else ""


def _receive(tab, run, channel: str) -> dict:
    """{"code"/"link"} from the identity that `channel` names, {"analyst": True} when only the
    analyst can read it, or {"why"} when nothing usable arrived."""
    h = run["handles"].get(channel) or {}
    if h.get("provider") in (None, "analyst"):
        return {"analyst": True}
    if channel == "phone":
        got = en_tempid.wait_sms(h, _brand_words(tab, run["url"]), proxy=run["egress"])
    elif h["provider"] == "pool":
        got = en_inbox.wait_confirm(h["address"], run["target_domain"] or _dom(run["url"]))
        got = {"found": bool(got.get("confirm_link") or got.get("code")), "link": got.get("confirm_link"),
               "code": got.get("code"), "why": got.get("error") or "no sign-up mail arrived"}
    else:
        got = en_tempid.wait_email(h, run["target_domain"] or _dom(run["url"]), proxy=run["egress"])
    _record(run["case"], run["url"], {"event": "code_wait", "channel": channel, "found": bool(got.get("found"))})
    return got


def _drive_camofox(url, persona, plan, detection, egress, case, do_login,
                   await_confirm=False, target_domain=None, *, handles=None, can_captcha=False):
    """One sign-up in Camofox through `egress`, screenshotting each step. Fills the plan, clears a
    CAPTCHA, enters a code, logs in and harvests. Returns the session, a needs_input result, or
    {"retry": "email"|"phone", "reason"} when the site refused or ignored that identity."""
    root = os.environ.get("INTEL_ROOT") or os.getcwd()
    ev = os.path.join(root, "cases", case or "_scratch", "engage",
                      "session_" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    os.makedirs(ev, exist_ok=True)
    run = {"url": url, "persona": persona, "detection": detection, "egress": egress, "case": case,
           "do_login": do_login, "await_confirm": await_confirm, "target_domain": target_domain,
           "handles": handles or {}, "can_captcha": can_captcha, "ev": ev, "shots": [], "captured": {},
           "baseline": ""}

    with wp_camofox.open_tab(egress, purpose="engage", url=url, capture=True) as tab:
        _settle(tab)
        time.sleep(1.2)
        _dismiss_dialogs(tab)  # clear any interstitial overlay before touching the form
        run["shots"].append(_shot(tab, ev, "01_landing"))
        # fill the registration form best-effort by field name
        for fill in (plan or {}).get("fills", []):
            fld, v = fill.get("field"), fill.get("value")
            if not fld:
                continue
            sel = f"[name='{fld}']"
            try:
                if fill.get("action", "").startswith("check"):
                    if not tab.evaluate(f"!!(document.querySelector({json.dumps(sel)})||{{}}).checked"):
                        tab.click(sel)
                elif v and not v.startswith("("):
                    if v == persona.get("phone"):
                        v = _phone_for(tab, sel, run["handles"].get("phone"), v)
                    tab.type(sel, v)
            except wp_camofox.CamofoxError:
                pass  # a field we couldn't locate is logged by absence, not fabricated
        run["shots"].append(_shot(tab, ev, "02_filled"))
        stop = _clear_captcha(tab, run)
        if stop:
            return stop
        # A code box in the form itself: ask the site to send the code first.
        if run["handles"] and _code_boxes(tab):
            before = _page_text(tab)
            sent = _js(tab, "(()=>{const L=" + json.dumps(PHRASES.get("send_code_labels") or []) + ";"
                            "const b=[...document.querySelectorAll('button,a,[role=button],input[type=button],span')]"
                            ".find(e=>e.offsetParent&&L.includes((e.innerText||e.value||'').trim().toLowerCase()));"
                            "if(!b)return false;b.click();return true})()")
            if sent:
                _record(case, url, {"event": "register_attempt", "persona": persona.get("username"),
                                    "action": "send code"})
                time.sleep(2.0)
                stop = _clear_captcha(tab, run) or _refused(tab, run, before)
                if stop:
                    return stop
                stop = _fetch_and_enter(tab, run, _channel(run, _page_text(tab)), submit=False)
                if stop:
                    return stop
                return _submit_and_follow(tab, run, captcha_done=True, counted=True)
        return _submit_and_follow(tab, run)


def _refused(tab, run, before: str):
    """The site said no to an identity: {"retry", "reason", …}, else None."""
    text = _page_text(tab)
    for kind in ("email", "phone"):
        said = _says(kind + "_rejected", text, before) if kind in run["handles"] else ""
        if said:
            run["shots"].append(_shot(tab, run["ev"], f"{kind}_rejected"))
            _record(run["case"], run["url"], {"event": "identity_rejected", "field": kind, "said": said})
            label = "e-mail address" if kind == "email" else "phone number"
            return {"retry": kind, "reason": f'the site refused the {label} ("{said}")', "evidence_dir": run["ev"]}
    return None


def _fetch_and_enter(tab, run, channel: str, submit: bool = True):
    """Get the code or link for `channel` and use it. None on success, else the result to return."""
    got = _receive(tab, run, channel)
    if got.get("analyst"):
        return _ask(tab, run, "otp", "the site sent a code or link that only you can read", True)
    if not got.get("found"):
        return {"retry": channel, "reason": got.get("why") or "no code arrived", "evidence_dir": run["ev"]}
    if got.get("code") and _code_boxes(tab):
        if submit:
            _enter_code(tab, run, got["code"])
        else:
            _type_code(tab, got["code"])
        run["captured"]["code"] = {"channel": channel, **({"note": got["note"]} if got.get("note") else {})}
        return None
    if got.get("link"):
        _open_link(tab, run, got["link"])
        return None
    return {"retry": channel, "reason": "the message held no code or link this page accepts", "evidence_dir": run["ev"]}


def _submit_and_follow(tab, run, *, captcha_done=False, counted=False):
    """Submit the filled form, then deal with whatever the site answers."""
    run["baseline"] = _page_text(tab)
    if not counted:
        _record(run["case"], run["url"], {"event": "register_attempt", "persona": run["persona"].get("username"),
                                          "action": run["url"]})
    _submit(tab)
    time.sleep(1.0)
    _dismiss_dialogs(tab)  # a post-signup 'link Telegram'/notice modal blocks the panel
    run["shots"].append(_shot(tab, run["ev"], "03_after_register"))
    if _says("captcha_rejected", _page_text(tab), run["baseline"]):
        if captcha_done:
            return _ask(tab, run, "captcha", "the site rejected the CAPTCHA answer", False)
        stop = _clear_captcha(tab, run)                  # one more reading, then the analyst
        return stop or _submit_and_follow(tab, run, captcha_done=True, counted=True)
    if not captcha_done and run["can_captcha"]:
        before = (run["captured"].get("captcha") or {}).get("method")
        stop = _clear_captcha(tab, run)                  # a challenge that opened on submit
        if stop:
            return stop
        if before is None and (run["captured"].get("captcha") or {}).get("method") in ("checkbox", "ocr"):
            return _submit_and_follow(tab, run, captcha_done=True, counted=True)
    return _after_submit(tab, run)


def _after_submit(tab, run):
    """Rejected identity, code box, mail link, or done: then log in, capture and harvest."""
    persona, detection, case, url = run["persona"], run["detection"], run["case"], run["url"]
    stop = _refused(tab, run, run["baseline"])
    if stop:
        return _ask(tab, run, stop["retry"], stop["reason"], False) \
            if (run["handles"].get(stop["retry"]) or {}).get("provider") == "analyst" else stop
    text = _page_text(tab)
    done = "code" in run["captured"] or "confirmation" in run["captured"]
    if run["handles"] and not done:
        if _code_boxes(tab):
            stop = _fetch_and_enter(tab, run, _channel(run, text))
        elif "email" in run["handles"] and (run["await_confirm"] or _says("check_email", text, run["baseline"])):
            stop = _fetch_and_enter(tab, run, "email")
        if stop:
            return stop

    captured, shots, ev = run["captured"], run["shots"], run["ev"]
    # log in, then capture the AUTHENTICATED members area
    if run["do_login"]:
        if _login(tab, detection, persona):
            shots.append(_shot(tab, ev, "05_after_login"))
            _record(case, url, {"event": "login_attempt", "persona": persona.get("username")})

    dom_path = os.path.join(ev, "authenticated_dom.html")
    content = tab.content()
    with open(dom_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    captured["authenticated_dom"] = dom_path
    captured["final_url"] = tab.url or url
    api_bodies = [{"m": r.get("method"), "s": r.get("status"), "u": r.get("url"),
                   "b": (r.get("body") or "")[:4000]} for r in tab.responses(_is_api_json)]
    # The identity actually registered: a retry may have changed it, and it is needed to log in again.
    with open(os.path.join(ev, "persona_used.json"), "w", encoding="utf-8") as fh:
        json.dump(dict(persona, identity=_identity_view(run["handles"])), fh, ensure_ascii=False, indent=2)
    captured["persona_used"] = os.path.join(ev, "persona_used.json")

    # persist the captured API responses — on an API-driven SPA this is where the money is
    if api_bodies:
        with open(os.path.join(ev, "api_log.json"), "w", encoding="utf-8") as fh:
            json.dump(api_bodies, fh, ensure_ascii=False, indent=1)
        captured["api_log"] = os.path.join(ev, "api_log.json")

    # run the MISSION harvest over BOTH the DOM and the captured API responses
    mission = None
    try:
        import en_harvest
        mission = en_harvest.harvest(content, base_url=captured.get("final_url", url))
        if api_bodies:
            mission["api_mission"] = en_harvest.harvest_api([x["b"] for x in api_bodies])
        _record(case, url, {"event": "harvest",
                            "found": {"dom_wallets": len(mission.get("wallets", [])),
                                      "api_wallets": len(mission.get("api_mission", {}).get("wallets", [])),
                                      "api_banks": len(mission.get("api_mission", {}).get("bank_details", []))}})
    except Exception as exc:  # noqa: BLE001
        mission = {"error": f"harvest failed: {exc}"}

    _record(case, url, {"event": "session_captured", "evidence_dir": ev, "shots": len([x for x in shots if x])})
    return {
        "mode": "camofox",
        "note": ("Registered + attempted login with the synthetic persona, then harvested the "
                 "members area. Verify the account state by eye — a fresh no-deposit view may be a "
                 "decoy, and a thin panel is not proof the operation is thin."),
        "egress": _egress_label(run["egress"]) or "DIRECT (accepted)",
        "identity": _identity_view(run["handles"]),
        "evidence_dir": ev, "screenshots": [x for x in shots if x], "captured": captured,
        "mission": mission,
        "next": ("feed the mission pivots — deposit wallets, bank/payee accounts, the credential-"
                 "harvester upload path, backend/API hosts, referral tree, support handles — back "
                 "into WebPivot + IntelAnalysis, where each is base-rate checked before it attributes."),
    }


def _dom(url):
    from urllib.parse import urlparse
    return (urlparse(url).netloc or "").split(":")[0]


def _shot(tab, ev, name):
    p = os.path.join(ev, name + ".png")
    try:
        data = tab.screenshot(full_page=True)
        with open(p, "wb") as fh:
            fh.write(data)
    except (wp_camofox.CamofoxError, OSError):
        return None
    return p


def main(argv=None):
    ap = argparse.ArgumentParser(description="GATED: create an account + log in to gather intel.")
    ap.add_argument("url", help="the registration/login URL")
    ap.add_argument("--persona", help="path to a synthetic persona JSON (en_persona.py)")
    ap.add_argument("--detection", help="path to an en_forms.py result JSON (the fill plan)")
    ap.add_argument("--proxy", help="research egress (VPS/VPN) — strongly recommended")
    ap.add_argument("--allow-direct-egress", action="store_true",
                    help="proceed from your own IP (self-identifying — only if you accept it)")
    ap.add_argument("--case", help="cases/<case>/engage/ for evidence + audit")
    ap.add_argument("--await-confirm", action="store_true",
                    help="email-gated signup: fetch the confirm link from the persona's puppet "
                         "inbox (en_inbox) and click it before login")
    ap.add_argument("--target-domain", help="domain to match the confirmation email against")
    ap.add_argument("--no-login", action="store_true", help="register only, do not log in")
    ap.add_argument("--email", help="use this e-mail address (a research mailbox) instead of a temporary one")
    ap.add_argument("--phone", help="use this phone number (a research SIM) instead of a public one")
    ap.add_argument("--resume", action="store_true",
                    help="continue the sign-up that stopped at needs_input; give --otp or --captcha-text")
    ap.add_argument("--otp", help="with --resume: the code, or the confirmation link, the site sent")
    ap.add_argument("--captcha-text", help="with --resume: the characters in the CAPTCHA image")
    ap.add_argument("--no-solve-captcha", action="store_true", help="stop at a CAPTCHA instead of trying it")
    ap.add_argument("--no-auto-identity", action="store_true",
                    help="never use a temporary e-mail or public phone number")
    ap.add_argument("--confirm-engagement", action="store_true",
                    help="REQUIRED to actually act; without it you get the preflight briefing")
    ap.add_argument("--pretty", action="store_true")
    args = ap.parse_args(argv)

    persona = json.load(open(args.persona, encoding="utf-8")) if args.persona else None
    detection = json.load(open(args.detection, encoding="utf-8")) if args.detection else None

    # second lock, mirroring the harness audit gate, so the CLI alone can't act unattended
    env_ok = os.environ.get("INTEL_ENGAGE_CONFIRM") == "1"
    confirm = args.confirm_engagement and env_ok
    if args.confirm_engagement and not env_ok:
        print("[en_engage] --confirm-engagement given but INTEL_ENGAGE_CONFIRM=1 is not set; "
              "showing preflight instead of acting.", file=sys.stderr)

    result = engage(args.url, persona or {}, detection, confirm=confirm, proxy=args.proxy,
                    allow_direct_egress=args.allow_direct_egress, case=args.case,
                    do_login=not args.no_login, await_confirm=args.await_confirm,
                    target_domain=args.target_domain, solve_captcha=not args.no_solve_captcha,
                    auto_identity=not args.no_auto_identity, email=args.email, phone=args.phone,
                    resume=args.resume, otp=args.otp, captcha_text=args.captcha_text)
    print(json.dumps(result, indent=2 if args.pretty else None, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
