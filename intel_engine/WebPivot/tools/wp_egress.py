#!/usr/bin/env python3
"""wp_egress — an append-only, per-case ledger of what left this machine, and its summary.

Adapted from getdeadrecon/deadrecon (MIT) — the exposure report idea; the ledger is ours.

A case runs as many processes (the pipeline, each collector, the harness tools), so an in-memory
record would see one of them. Every fetch point that sends a request calls `record()`, which
appends ONE JSON line to `cases/<case>/egress.jsonl`:

    {"ts", "host", "kind", "mode", "tool"}

  host   the host name or IP only — never a path, query, user name, password or proxy credential
  kind   page | api | dns | browser | probe | tool
  mode   proxied | direct | tor
  tool   the script that sent it (sys.argv[0] unless the caller names one)

The case comes from an active case_scope() (a process serving several cases), else WP_CASE_DIR,
else INTEL_CASE under $INTEL_HOME/cases (the variables the pipeline exports to every subprocess).
No case, no ledger: record() is silent. A row is written
with a single O_APPEND write, which is atomic between processes for a line this short, and any
error is swallowed: recording never raises and never retries.

CLI:  wp_egress.py <case-id|case-dir> [--json]   — totals, hosts, bypassing tools, a grade.
"""
from __future__ import annotations

import contextlib
import contextvars
import datetime
import ipaddress
import json
import os
import re
import sys
from urllib.parse import urlsplit

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
try:
    from wp_refs import load_ref, ref_path
except Exception:  # noqa: BLE001 — copied standalone
    load_ref = ref_path = None

__all__ = ["record", "mode_for", "case_scope", "case_dir", "ledger_path", "read_rows", "summarize",
           "KINDS", "MODES"]

KINDS = ("page", "api", "dns", "browser", "probe", "tool")
MODES = ("proxied", "direct", "tor")

# RULE 3 — the conservative minimum: the ledger file name, the Tor SOCKS ports, the DoH resolvers
# and archives as vendor hosts, and the blind spots the summary must always state.
_FALLBACK = {
    "ledger": {"filename": "egress.jsonl"},
    "tor_ports": [9050, 9150],
    "vendor_hosts": ["dns.google", "cloudflare-dns.com", "web.archive.org", "archive.org"],
    "blind_spots": [
        "subprocess tools (subfinder, amass, whois, nuclei and similar binaries) — their own traffic",
        "modules with their own openers (Wayback, crt.sh, CT logs) unless they go through wp_http",
        "raw sockets: TLS / JARM / port probes",
        "what a rendered page loads by itself (scripts, images, beacons inside the browser)",
        "anything run before the case existed or outside a case",
    ],
}
_REF = load_ref(ref_path(__file__, "egress.json"), _FALLBACK) if load_ref else dict(_FALLBACK)
LEDGER_NAME = str((_REF.get("ledger") or {}).get("filename") or "egress.jsonl")
TOR_PORTS = frozenset(int(p) for p in _REF["tor_ports"])
_PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
_HOST_OK = re.compile(r"[^a-z0-9.\-:_]")
_ENGINE = os.path.normpath(os.path.join(_HERE, "..", ".."))


# ------------------------------------------------------------------ where
def _cases_root() -> str:
    home = os.environ.get("INTEL_HOME") or _ENGINE
    return os.path.join(home, "cases")


_SCOPE = contextvars.ContextVar("egress_case_dir", default=None)


@contextlib.contextmanager
def case_scope(directory):
    """Rows recorded inside the block belong to `directory`, whatever case the process environment
    names. None keeps the caller's scope."""
    token = _SCOPE.set(directory) if directory else None
    try:
        yield
    finally:
        if token is not None:
            _SCOPE.reset(token)


def case_dir(case=None):
    """The case directory a row belongs to, or None. Never creates one."""
    if case:
        c = str(case)
        if os.path.isdir(c):
            return os.path.abspath(c)
        p = os.path.join(_cases_root(), os.path.basename(c.rstrip("/\\")))
        return p if os.path.isdir(p) else None
    d = _SCOPE.get() or os.environ.get("WP_CASE_DIR")
    if d and os.path.isdir(d):
        return d
    cid = os.environ.get("INTEL_CASE")
    if cid:
        p = os.path.join(_cases_root(), os.path.basename(cid))
        if os.path.isdir(p):
            return p
    return None


def ledger_path(case=None):
    d = case_dir(case)
    return os.path.join(d, LEDGER_NAME) if d else None


# ------------------------------------------------------------------ what
def host_of(value) -> str:
    """Host name or IP only. A URL loses scheme, credentials, port, path and query."""
    s = str(value or "").strip()
    if not s:
        return ""
    try:
        if "://" in s:
            h = urlsplit(s).hostname or ""
        else:
            h = s.split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1]
            if h.startswith("["):
                h = h[1:].split("]", 1)[0]
            elif h.count(":") == 1:
                h = h.split(":", 1)[0]
    except ValueError:
        return ""
    h = h.strip("[]").rstrip(".").lower()
    return "" if _HOST_OK.search(h) else h[:253]


def _env_proxy():
    return next((os.environ[v] for v in _PROXY_VARS if os.environ.get(v)), None)


def _bypassed(host: str) -> bool:
    raw = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    for e in (x.strip().lower().lstrip(".") for x in raw.split(",")):
        if e and (e == "*" or host == e or host.endswith("." + e)):
            return True
    return False


def proxy_mode(proxy) -> str:
    """'tor' for a SOCKS proxy on a loopback Tor port, else 'proxied' (None -> 'direct')."""
    if not proxy:
        return "direct"
    try:
        u = urlsplit(proxy if "://" in str(proxy) else "http://" + str(proxy))
        if u.scheme.startswith("socks") and u.port in TOR_PORTS:
            ip = ipaddress.ip_address(u.hostname or "")
            if ip.is_loopback:
                return "tor"
    except ValueError:
        pass
    return "proxied"


def mode_for(target, proxy=None) -> str:
    """How a request to `target` leaves: through `proxy` (or the proxy environment) unless
    NO_PROXY sends it direct."""
    p = proxy or _env_proxy()
    if not p:
        return "direct"
    if not proxy and _bypassed(host_of(target)):
        return "direct"
    return proxy_mode(p)


def _tool() -> str:
    base = os.path.basename(sys.argv[0] if sys.argv and sys.argv[0] else "") or "python"
    return base[:-3] if base.endswith(".py") else base


def record(target, kind, mode=None, tool=None, proxy=None, case=None) -> None:
    """Append one row. Silent without a case; never raises."""
    try:
        path = ledger_path(case)
        if not path:
            return
        host = host_of(target)
        if not host or kind not in KINDS:
            return
        mode = mode if mode in MODES else mode_for(target, proxy)
        row = {"ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "host": host, "kind": kind, "mode": mode,
               "tool": re.sub(r"[^A-Za-z0-9._-]", "", str(tool or _tool()))[:60] or "python"}
        line = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except Exception:  # noqa: BLE001 — the ledger must never break or slow a fetch
        pass


# ------------------------------------------------------------------ summary
def read_rows(case):
    path = ledger_path(case)
    rows = []
    if not path or not os.path.isfile(path):
        return rows
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            try:
                r = json.loads(ln)
            except ValueError:
                continue                         # a torn last line from a killed process
            if isinstance(r, dict) and r.get("host"):
                rows.append(r)
    return rows


def _vendor_set():
    hosts = {str(h).lower() for h in _REF["vendor_hosts"]}
    try:
        p = os.path.normpath(os.path.join(_ENGINE, "..", "scripts", "proxy", "vendor_hosts.json"))
        with open(p, encoding="utf-8") as fh:
            hosts |= {str(h).lower() for h in json.load(fh).get("direct_fallback_hosts") or []}
    except Exception:  # noqa: BLE001
        pass
    return hosts


def _is_vendor(row, vendors) -> bool:
    if row.get("kind") == "api":
        return True
    h = str(row.get("host") or "")
    return any(h == v or h.endswith("." + v) for v in vendors)


def summarize(case) -> dict:
    """Totals, hosts and a grade for one case's ledger.

    grade: quiet    — nothing recorded
           masked   — everything went through a proxy or Tor
           partial  — something went direct, but never to a target (a vendor API, a local DNS
                      lookup of a target name)
           exposed  — a target was contacted directly (page / browser / probe / tool)"""
    rows = read_rows(case)
    vendors = _vendor_set()
    out = {"case": case_dir(case) and os.path.basename(case_dir(case)), "rows": len(rows),
           "first": rows[0]["ts"] if rows else None, "last": rows[-1]["ts"] if rows else None,
           "totals": {m: 0 for m in MODES}, "dns": {"proxied": 0, "local": 0},
           "target_hosts": {}, "vendor_hosts": {}, "bypassing_tools": {},
           "blind_spots": list(_REF["blind_spots"])}
    exposed = partial = False
    for r in rows:
        mode = r.get("mode") if r.get("mode") in MODES else "direct"
        kind = r.get("kind") or "page"
        out["totals"][mode] += 1
        if kind == "dns":
            out["dns"]["local" if mode == "direct" else "proxied"] += 1
        vendor = _is_vendor(r, vendors)
        bucket = out["vendor_hosts" if vendor else "target_hosts"]
        modes = bucket.setdefault(r["host"], {})
        modes[mode] = modes.get(mode, 0) + 1
        if mode == "direct":
            t = out["bypassing_tools"].setdefault(r.get("tool") or "?", {})
            t[kind] = t.get(kind, 0) + 1
            if not vendor and kind != "dns":
                exposed = True
            else:
                partial = True
    if not rows:
        grade, why = "quiet", "nothing recorded for this case"
    elif exposed:
        grade, why = "exposed", "a target was contacted directly"
    elif partial:
        grade, why = "partial", ("something went direct (a vendor call or a local DNS lookup), "
                                 "but no target was contacted directly")
    else:
        grade, why = "masked", "every recorded request went through a proxy or Tor"
    out["grade"], out["grade_reason"] = grade, why
    return out


def _fmt_hosts(d, limit=25):
    items = sorted(d.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))
    lines = [f"    {h}  " + " ".join(f"{m}={n}" for m, n in sorted(ms.items()))
             for h, ms in items[:limit]]
    if len(items) > limit:
        lines.append(f"    … (+{len(items) - limit} more)")
    return lines or ["    (none)"]


def render(s: dict) -> str:
    t = s["totals"]
    L = [f"Egress ledger — case {s['case'] or '?'}: {s['rows']} request(s)"
         + (f", {s['first']} .. {s['last']}" if s["rows"] else ""),
         f"  proxied {t['proxied']}   direct {t['direct']}   tor {t['tor']}   "
         f"DNS through the proxy {s['dns']['proxied']}   DNS local {s['dns']['local']}",
         f"  target hosts ({len(s['target_hosts'])}):", *_fmt_hosts(s["target_hosts"]),
         f"  vendor hosts ({len(s['vendor_hosts'])}):", *_fmt_hosts(s["vendor_hosts"]),
         "  tools that went direct:"]
    if s["bypassing_tools"]:
        for tool, kinds in sorted(s["bypassing_tools"].items()):
            L.append(f"    {tool}: " + ", ".join(f"{k}={n}" for k, n in sorted(kinds.items())))
    else:
        L.append("    (none)")
    L.append(f"  grade: {s['grade'].upper()} — {s['grade_reason']}")
    L.append("  not seen by this ledger:")
    L += [f"    - {b}" for b in s["blind_spots"]]
    return "\n".join(L)


def _main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Summarise what a case sent off this machine.")
    ap.add_argument("case", help="case id (under $INTEL_HOME/cases) or a case directory")
    ap.add_argument("--json", action="store_true", help="print the summary as JSON")
    a = ap.parse_args(argv)
    if not case_dir(a.case):
        print(f"no such case: {a.case}", file=sys.stderr)
        return 2
    s = summarize(a.case)
    print(json.dumps(s, indent=2) if a.json else render(s))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
