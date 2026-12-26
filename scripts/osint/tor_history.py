#!/usr/bin/env python3
"""tor_history.py — was this IP address a Tor relay on a given date?

An IP that shows up in a scam case (a login log, a mail header, an abuse report) may be a Tor
relay. If it was, the address holder is a volunteer running a relay, not the operator, and an exit
relay's traffic came from Tor users. This answers that question from two public, keyless Tor
Project sources:

  ExoneraTor  metrics.torproject.org/exonerator.html — the dated answer, from the consensus
              archive: positive, negative, or nothing (server problem, date too recent, ...).
  Onionoo     onionoo.torproject.org/details — current relays only (seen in about the last week):
              nickname, flags, exit policy, first/last seen. Its silence is NOT a historical "no".

`was_relay` is "yes", "no" or "unknown". Only ExoneraTor can say "no". Onionoo can say "yes" only
for the UTC day of a relay's last_seen, because first_seen belongs to the relay key, not to the
address. Anything that is not an answer (timeout, HTTP error, an unparsed page) is "unknown",
never "no".

The result is context for a reader, never a reputation signal and never an owner link:
reputation_check.py adds it as a note only.

IPv4 and IPv6. Endpoints and timings: references/tor_history.json.

Usage:
  tor_history.py 192.0.2.1
  tor_history.py 2001:db8::1 --date 2026-12-01 --pretty
"""
# /// script
# requires-python = ">=3.9"
# ///
import argparse
import datetime
import html
import ipaddress
import json
import os
import re
import sys
import urllib.parse

_WP = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                                    "intel_engine", "WebPivot", "tools"))
if _WP not in sys.path:
    sys.path.append(_WP)
import wp_http  # noqa: E402 — the one transport
from wp_refs import load_ref, ref_path  # noqa: E402 — reference DATA (RULE 3)

_FALLBACK = {
    "exonerator": {"url": "https://metrics.torproject.org/exonerator.html", "lag_days": 2,
                   "timeout_seconds": 45, "max_relays": 20},
    "onionoo": {"url": "https://onionoo.torproject.org/details",
                "fields": "nickname,fingerprint,or_addresses,exit_addresses,first_seen,last_seen,"
                          "running,flags,exit_policy_summary",
                "timeout_seconds": 25},
}
REF = load_ref(ref_path(__file__, "tor_history.json"), _FALLBACK)
EXO = REF["exonerator"]
ONO = REF["onionoo"]

_TITLE = re.compile(r'<h3 class="panel-title">\s*([^<]+?)\s*</h3>\s*</div>[^<]*'
                    r'(?:<!--[^>]*-->\s*)?<div class="panel-body">\s*(.*?)</div>', re.S)
_ROW = re.compile(r"<tr>(.*?)</tr>", re.S)
_CELL = re.compile(r"<td[^>]*>(.*?)</td>", re.S)
_TAG = re.compile(r"<[^>]+>")


def normalize_ip(value):
    """The address in canonical form ('2001:db8::1', '192.0.2.1'), or None when it is not one."""
    try:
        return str(ipaddress.ip_address(str(value or "").strip().strip("[]")))
    except ValueError:
        return None


def default_date(today=None):
    """The newest date ExoneraTor accepts: today (UTC) minus `lag_days`."""
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    return (today - datetime.timedelta(days=int(EXO["lag_days"]))).isoformat()


def exonerator_url(ip, date):
    return (EXO["url"] + "?" + urllib.parse.urlencode({"ip": ip, "timestamp": date, "lang": "en"}))


def _text(fragment):
    return " ".join(html.unescape(_TAG.sub(" ", fragment or "")).split())


def parse_exonerator(page):
    """ExoneraTor HTML -> (result, reason, relays). result: positive | negative | unknown."""
    m = _TITLE.search(page or "")
    if not m:
        return "unknown", "ExoneraTor page not recognised", []
    title, body = _text(m.group(1)), _text(m.group(2))
    low = title.lower()
    if low == "result is positive":
        result = "positive"
    elif low == "result is negative":
        result = "negative"
    else:                      # server problem, date too recent, invalid input, ...: no answer
        return "unknown", f"ExoneraTor: {title} — {body}".rstrip(" —"), []
    relays = {}
    for row in _ROW.findall(page):
        cells = [_text(c) for c in _CELL.findall(row)]
        if len(cells) != 5:
            continue
        ts, addrs, fp, nick, exit_ = cells
        r = relays.setdefault(fp, {"fingerprint": fp, "nickname": nick, "addresses": addrs,
                                   "first_listed": ts, "last_listed": ts, "exit": False})
        r["first_listed"] = min(r["first_listed"], ts)
        r["last_listed"] = max(r["last_listed"], ts)
        r["exit"] = r["exit"] or exit_.lower() == "yes"
    return result, body, list(relays.values())[:int(EXO["max_relays"])]


def exonerator(ip, date):
    """{'status': 'ok'|'unavailable', 'result', 'reason', 'relays', 'url'}. Never raises."""
    url = exonerator_url(ip, date)
    r = wp_http.request(url, headers={"Accept": "text/html"},
                        timeout=float(EXO["timeout_seconds"]), bounded=True)
    if r.status is None:
        return {"status": "unavailable", "result": "unknown", "reason": r.error, "relays": [], "url": url}
    if not r.ok:
        return {"status": "unavailable", "result": "unknown", "reason": f"HTTP {r.status}",
                "relays": [], "url": url}
    result, reason, relays = parse_exonerator(r.text)
    return {"status": "ok" if result != "unknown" else "unavailable", "result": result,
            "reason": reason, "relays": relays, "url": url}


def _addr_only(entry):
    """'198.51.100.7:9001' / '[2001:db8::1]:443' / '198.51.100.7' -> canonical address."""
    s = str(entry or "").strip()
    if s.startswith("["):
        s = s[1:].split("]", 1)[0]
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]
    return normalize_ip(s)


def onionoo(ip):
    """Current relays on exactly this address. {'status', 'relays', 'url'}; silence != 'no'."""
    query = f"[{ip}]" if ":" in ip else ip
    url = ONO["url"] + "?" + urllib.parse.urlencode({"search": query, "fields": ONO["fields"]})
    r = wp_http.request(url, headers={"Accept": "application/json"},
                        timeout=float(ONO["timeout_seconds"]), bounded=True)
    data = r.json() if r.ok else None
    if not isinstance(data, dict) or not isinstance(data.get("relays"), list):
        why = r.error if r.status is None else (f"HTTP {r.status}" if not r.ok else "not JSON")
        return {"status": "unavailable", "reason": why, "relays": [], "url": url}
    out = []
    for rel in data["relays"]:
        if not isinstance(rel, dict):
            continue
        addrs = {_addr_only(a) for a in (rel.get("or_addresses") or []) + (rel.get("exit_addresses") or [])}
        if ip not in addrs:
            continue                       # prefix match on a neighbouring address
        policy = rel.get("exit_policy_summary") or {}
        out.append({"fingerprint": rel.get("fingerprint"), "nickname": rel.get("nickname"),
                    "first_seen": rel.get("first_seen"), "last_seen": rel.get("last_seen"),
                    "running": rel.get("running"), "flags": rel.get("flags") or [],
                    "exit": "Exit" in (rel.get("flags") or []) or bool(policy.get("accept")),
                    "exit_policy_summary": policy})
    return {"status": "ok", "relays": out, "url": url}


def check(ip, date=None):
    """Was `ip` a Tor relay on `date` (YYYY-MM-DD, default: newest ExoneraTor day)?

    -> {ip, date, was_relay: yes|no|unknown, exit: bool|None, basis, relays, first_seen,
        last_seen, evidence_url, sources: {exonerator, onionoo}, note}. Never raises."""
    canon = normalize_ip(ip)
    if not canon:
        return {"ip": ip, "date": date, "was_relay": "unknown", "exit": None,
                "error": "not an IP address", "sources": {}}
    date = date or default_date()
    try:
        datetime.date.fromisoformat(date)
    except (TypeError, ValueError):
        return {"ip": canon, "date": date, "was_relay": "unknown", "exit": None,
                "error": "date must be YYYY-MM-DD", "sources": {}}
    exo, ono = exonerator(canon, date), onionoo(canon)
    same_day = [r for r in ono["relays"] if str(r.get("last_seen") or "")[:10] == date]
    if exo["result"] == "positive" or same_day:
        was, basis = "yes", "exonerator" if exo["result"] == "positive" else "onionoo_last_seen"
    elif exo["result"] == "negative":
        was, basis = "no", "exonerator"
    else:
        was, basis = "unknown", None
    exits = [r["exit"] for r in exo["relays"]] + [r["exit"] for r in same_day]
    is_exit = (any(exits) if exits else None) if was == "yes" else None
    first = min([r["first_seen"] for r in ono["relays"] if r.get("first_seen")] or [None],
                key=lambda x: x or "")
    last = max([r["last_seen"] for r in ono["relays"] if r.get("last_seen")] or [None],
               key=lambda x: x or "")
    if was == "yes":
        note = (f"a Tor relay on {date}" + (" (exit relay)" if is_exit else "")
                + ": the address holder is a relay volunteer, not the operator"
                + ("; traffic from it came from Tor users" if is_exit else ""))
    elif was == "no":
        note = f"ExoneraTor found no Tor relay on this address on or within a day of {date}"
    else:
        note = (f"Tor relay history unknown for {date} ({exo['reason']})"
                + ("; Onionoo lists a current relay here" if ono["relays"] else
                   "; Onionoo keeps only recently seen relays, so its silence is not a 'no'"))
    return {"ip": canon, "date": date, "was_relay": was, "exit": is_exit, "basis": basis,
            "relays": exo["relays"] or same_day, "first_seen": first, "last_seen": last,
            "evidence_url": exo["url"], "sources": {"exonerator": exo, "onionoo": ono}, "note": note}


def main():
    ap = argparse.ArgumentParser(description="Was this IP a Tor relay on a date? (ExoneraTor + Onionoo)")
    ap.add_argument("ip")
    ap.add_argument("--date", help="YYYY-MM-DD (default: the newest date ExoneraTor accepts)")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args()
    res = check(a.ip, a.date)
    print(f"{res['ip']} on {res.get('date')}: was_relay={res['was_relay']}"
          + (f" exit={res['exit']}" if res.get("exit") is not None else "")
          + f" — {res.get('note') or res.get('error')}", file=sys.stderr)
    print(json.dumps(res, indent=2 if a.pretty else None, ensure_ascii=False))
    return 0 if not res.get("error") else 2


if __name__ == "__main__":
    sys.exit(main())
