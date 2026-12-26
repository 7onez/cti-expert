#!/usr/bin/env python3
"""breach_names.py — which known breaches list this e-mail address? (XposedOrNot, keyless)

Returns breach NAMES, breach dates and the classes of data each breach exposed (e-mail
addresses, passwords, phone numbers ...). Never passwords, hashes, records or descriptions: the
vendor does not return them here and this module keeps nothing beyond those three fields.

Running it DISCLOSES the address to a third party (XposedOrNot, api.xposedornot.com). It runs only
when asked: no collector calls it automatically. Use it on an address the case already holds,
never on a victim's address without a reason that justifies the disclosure.

Reading the answer:
  found         the address is in at least one breach this source indexes
  not_found     HTTP 404 'Not found': no breach on record IN THIS SOURCE — not proof of none
  unavailable   anything else that is not an answer (timeout, 5xx, 429 rate limit, an unparsed
                body): says nothing either way. A 429 honours Retry-After once when it is short.
  invalid       not an e-mail address; nothing was sent

Endpoint, timeout and the Retry-After ceiling: references/breach_names.json.

Usage:
  breach_names.py registrant@example.com
  breach_names.py registrant@example.com --pretty
"""
# /// script
# requires-python = ">=3.9"
# ///
import argparse
import json
import os
import re
import sys
import time
import urllib.parse

_WP = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                                    "intel_engine", "WebPivot", "tools"))
if _WP not in sys.path:
    sys.path.append(_WP)
import wp_http  # noqa: E402 — the one transport
from wp_refs import load_ref, ref_path  # noqa: E402 — reference DATA (RULE 3)

_FALLBACK = {"xposedornot": {"url": "https://api.xposedornot.com/v1/check-email/",
                             "timeout_seconds": 25, "retry_after_max_seconds": 60,
                             "max_breaches": 500}}
XON = load_ref(ref_path(__file__, "breach_names.json"), _FALLBACK)["xposedornot"]

EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DISCLOSURE = ("The e-mail address was sent to XposedOrNot (api.xposedornot.com), a third party. "
              "Its free API is meant for personal and low-volume use.")


def _split(raw):
    return [c.strip() for c in re.split(r"[;,]", str(raw or "")) if c.strip()]


def parse(payload, limit=None):
    """XposedOrNot check-email body -> [{name, date, data_classes}]; [] when it holds none."""
    if not isinstance(payload, dict):
        return []
    limit = int(limit or XON["max_breaches"])
    out = []
    for d in payload.get("breach_details") or []:
        if isinstance(d, dict) and d.get("name"):
            classes = d.get("exposed_data")
            out.append({"name": str(d["name"]),
                        "date": d.get("breach_date") or None,
                        "data_classes": [str(c) for c in classes] if isinstance(classes, list) else _split(classes)})
    if not out:                                    # summary-only shape: {"breaches": [[names]]}
        names = payload.get("breaches") or []
        flat = [n for grp in names for n in (grp if isinstance(grp, list) else [grp])]
        out = [{"name": str(n), "date": None, "data_classes": []} for n in flat if n]
    return out[:limit]


def _ask(url):
    return wp_http.request(url, headers={"Accept": "application/json"},
                           timeout=float(XON["timeout_seconds"]), bounded=True)


def _retry_after(r):
    """Seconds the vendor asked for (delta-seconds or HTTP-date), or None."""
    return wp_http._retry_after(r.headers or {})


def check(email, sleep=time.sleep):
    """-> {email, source, status: found|not_found|unavailable|invalid, breaches, breach_count,
    meaning, disclosure, error?, retry_after_seconds?}. Never raises."""
    email = (email or "").strip()
    base = {"email": email, "source": "XposedOrNot", "breaches": [], "breach_count": 0}
    if not EMAIL.match(email):
        return {**base, "status": "invalid", "meaning": "not an e-mail address; nothing was sent",
                "disclosure": None}
    base["disclosure"] = DISCLOSURE
    url = XON["url"] + urllib.parse.quote(email, safe="@") + "?details=true"
    r = _ask(url)
    if r.status == 429:
        wait = _retry_after(r)
        if wait is not None and wait <= float(XON["retry_after_max_seconds"]):
            sleep(wait)
            r = _ask(url)
    if r.status is None:
        return {**base, "status": "unavailable", "error": r.error,
                "meaning": "no answer from the source — says nothing about breaches"}
    if r.status == 429:
        return {**base, "status": "unavailable", "error": "HTTP 429 — the vendor's rate limit",
                "retry_after_seconds": _retry_after(r),
                "meaning": "rate limited by the source — says nothing about breaches; ask again later"}
    body = r.json()
    if r.status == 404 or (r.ok and isinstance(body, dict) and str(body.get("Error", "")).lower() == "not found"):
        return {**base, "status": "not_found",
                "meaning": "no breach on record in this source — not proof the address was never breached"}
    breaches = parse(body) if r.ok else []
    if not breaches:
        why = f"HTTP {r.status}" if not r.ok else "answer not understood"
        return {**base, "status": "unavailable", "error": why,
                "meaning": "no usable answer from the source — says nothing about breaches"}
    return {**base, "status": "found", "breaches": breaches, "breach_count": len(breaches),
            "meaning": "the address appears in these breaches; names, dates and exposed data classes only"}


def main():
    ap = argparse.ArgumentParser(description="Breach names for an e-mail address (XposedOrNot, keyless).")
    ap.add_argument("email")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args()
    res = check(a.email)
    print(f"{res['email']}: {res['status']} ({res['breach_count']} breach name(s)) — {res['meaning']}",
          file=sys.stderr)
    if res.get("disclosure"):
        print(f"  note: {res['disclosure']}", file=sys.stderr)
    print(json.dumps(res, indent=2 if a.pretty else None, ensure_ascii=False))
    return 2 if res["status"] == "invalid" else 0


if __name__ == "__main__":
    sys.exit(main())
