#!/usr/bin/env python3
"""free_feeds.py — two downloadable public blocklists, read from a local copy.

  OpenPhish community feed   openphish.com/feed.txt — live phishing URLs. OFF by default: the
                             OpenPhish terms allow personal, academic or independent research
                             only and exclude threat-intelligence enrichment and automation
                             for an organisation without written consent. Set
                             CTI_OPENPHISH_OPT_IN=1 (environment or .env) when your use fits.
  abuse.ch Feodo Tracker     feodotracker.abuse.ch ipblocklist.json — botnet C2 IP addresses.
                             CC0, free for commercial and non-commercial use (abuse.ch terms §3.4).

Each feed is downloaded whole into the gitignored cache (intel_engine/cache/free_feeds/) and
reused until its TTL passes, so a lookup sends nothing about the indicator to anyone. A failed
refresh falls back to the last copy with its age stated; no usable copy is 'unavailable', never a
clean result. The exact terms wording each choice rests on is in references/free_feeds.json and
is repeated in the output.

How reputation_check.py scores them:
  OpenPhish  an exact URL, or an exact host that is not a shared hosting platform, is one signal.
             A host on a shared platform (another tenant may own the listed page) and a match on
             the registrable domain only are notes.
  Feodo      an IP whose C2 was online recently is the abuse.ch signal — unless abuse.ch's own
             API already listed the indicator, in which case it is corroboration (a note), never
             a second independent feed. Older entries are history (a note).

Usage:
  free_feeds.py https://login.example.com/verify
  free_feeds.py 192.0.2.10 --pretty
  free_feeds.py --refresh            # download both feeds now (respects the opt-in)
"""
# /// script
# requires-python = ">=3.9"
# ///
import argparse
import datetime
import ipaddress
import json
import os
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import keyed_feeds  # noqa: E402 — sibling; reads the opt-in from env or the gitignored .env

_WP = os.path.normpath(os.path.join(HERE, "..", "..", "intel_engine", "WebPivot", "tools"))
if _WP not in sys.path:
    sys.path.append(_WP)
import wp_http  # noqa: E402 — the one transport
from wp_refs import load_ref, ref_path  # noqa: E402 — reference DATA (RULE 3)

ENGINE = os.path.normpath(os.path.join(HERE, "..", "..", "intel_engine"))
CACHE_DIR = os.path.join(ENGINE, "cache", "free_feeds")

# Conservative minimum: OpenPhish stays opt-in even when the reference file is missing.
_FALLBACK = {
    "feeds": {
        "openphish": {"url": "https://openphish.com/feed.txt", "kind": "lines", "ttl_hours": 12,
                      "max_stale_hours": 72, "opt_in_env": "CTI_OPENPHISH_OPT_IN",
                      "terms_url": "https://openphish.com/terms.html",
                      "terms_note": "OpenPhish terms: personal, academic or independent research only."},
        "feodo": {"url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
                  "kind": "feodo_json", "ttl_hours": 3, "max_stale_hours": 48, "opt_in_env": "",
                  "terms_url": "https://abuse.ch/terms-of-use/",
                  "terms_note": "abuse.ch terms §3.4: Feodo Tracker is CC0."},
    },
    "download": {"timeout_seconds": 30, "max_bytes": 20000000},
    "feodo_scoring": {"recent_days": 30},
}
REF = load_ref(ref_path(__file__, "free_feeds.json"), _FALLBACK)
FEEDS = REF["feeds"]


def _opted_in(cfg):
    env = (cfg.get("opt_in_env") or "").strip()
    if not env:
        return True
    return (keyed_feeds.secret(env) or "").strip().lower() in ("1", "true", "yes")


def _parse(kind, body):
    """Parsed feed, or None when the body is not that feed (an HTML error page, truncation)."""
    text = (body or b"").decode("utf-8", "replace")
    if kind == "lines":
        rows = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not rows or not all(r.lower().startswith(("http://", "https://")) for r in rows):
            return None
        return rows
    if kind == "feodo_json":
        try:
            data = json.loads(text)
        except ValueError:
            return None
        if not isinstance(data, list) or not all(isinstance(x, dict) and x.get("ip_address") for x in data):
            return None
        return data
    return None


def _cache_path(name, cfg):
    ext = ".json" if cfg.get("kind") == "feodo_json" else ".txt"
    return os.path.join(os.path.realpath(CACHE_DIR), name + ext)


def _read_copy(path, kind):
    try:
        with open(path, "rb") as fh:
            data = _parse(kind, fh.read())
        return data, os.path.getmtime(path)
    except OSError:
        return None, None


def load_feed(name, refresh=False, now=None):
    """-> (meta, data). meta: {feed, state: fresh|stale|unavailable|not_enabled, age_hours,
    fetched_at, error, terms_url, terms_note}; data is None unless state is fresh or stale."""
    cfg = FEEDS[name]
    now = now if now is not None else time.time()
    meta = {"feed": name, "state": "unavailable", "age_hours": None, "fetched_at": None,
            "error": None, "terms_url": cfg.get("terms_url"), "terms_note": cfg.get("terms_note")}
    if not _opted_in(cfg):
        meta["state"] = "not_enabled"
        meta["error"] = (f"off by default under its terms; set {cfg['opt_in_env']}=1 only when "
                         "your use is allowed (see terms_note)")
        return meta, None
    path = _cache_path(name, cfg)
    data, mtime = _read_copy(path, cfg["kind"])
    age = (now - mtime) / 3600.0 if mtime is not None else None
    if data is not None and not refresh and age is not None and age <= float(cfg["ttl_hours"]):
        meta.update(state="fresh", age_hours=round(age, 2))
    else:
        dl = REF["download"]
        r = wp_http.request(cfg["url"], timeout=float(dl["timeout_seconds"]), bounded=True,
                            max_body=int(dl["max_bytes"]))
        fresh = _parse(cfg["kind"], r.body) if r.ok else None
        if fresh is not None:
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                tmp = path + ".tmp"
                with open(tmp, "wb") as fh:
                    fh.write(r.body)
                os.replace(tmp, path)
            except OSError as e:     # a read-only cache still answers this run from memory
                meta["error"] = f"cache not written: {type(e).__name__}"
            data, age = fresh, 0.0
            meta.update(state="fresh", age_hours=0.0)
            mtime = now
        else:
            why = r.error if r.status is None else (f"HTTP {r.status}" if not r.ok else "not a valid feed body")
            meta["error"] = f"download failed: {why}"
            if data is not None and age is not None and age <= float(cfg["max_stale_hours"]):
                meta.update(state="stale", age_hours=round(age, 2))
            else:
                if data is not None:
                    meta["error"] += f"; local copy is {round(age, 1)} h old, past max_stale_hours"
                return meta, None
    meta["fetched_at"] = datetime.datetime.fromtimestamp(mtime, datetime.timezone.utc).isoformat(timespec="seconds")
    return meta, data


def _status(meta):
    if meta["state"] == "not_enabled":
        return f"NOT CONSULTED — {meta['feed']} {meta['error']}"
    if meta["state"] == "unavailable":
        return f"unavailable ({meta['error']})"
    return "ok"


def _feed_fields(meta):
    return {"feed_state": meta["state"], "age_hours": meta["age_hours"], "fetched_at": meta["fetched_at"],
            "stale": meta["state"] == "stale", "error": meta["error"], "terms_url": meta["terms_url"],
            "terms_note": meta["terms_note"]}


def _host(u):
    try:
        return (urllib.parse.urlsplit(u).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _norm_url(u):
    return (u or "").strip().rstrip("/")


def _registrable(host):
    """eTLD+1 by the repo's Public Suffix List helper (wp_common._registrable)."""
    try:
        from wp_common import _registrable as reg
        return (reg(host) or host).lower()
    except Exception:  # noqa: BLE001 — helper missing: the crude last-two-labels guess
        parts = [p for p in host.split(".") if p]
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_platform(host):
    """True when `host` sits on shared hosting (noise_filters.is_shared_infra_apex). When that
    helper cannot be loaded every host counts as shared, so a host match is never over-scored."""
    try:
        kb = os.path.normpath(os.path.join(ENGINE, "tools", "kb"))
        if kb not in sys.path:
            sys.path.append(kb)
        from noise_filters import is_shared_infra_apex
        return bool(is_shared_infra_apex(host) or is_shared_infra_apex(_registrable(host)))
    except Exception:  # noqa: BLE001
        print("[!] noise_filters not loaded — OpenPhish host matches are notes only", file=sys.stderr)
        return True


def openphish_lookup(indicator, refresh=False):
    """{status, match: exact_url|exact_host|platform_host|registrable_domain|None, scored,
    hits, hit_count, feed_state, age_hours, stale, terms_*}. Never raises."""
    meta, rows = load_feed("openphish", refresh=refresh)
    out = {"status": _status(meta), "match": None, "scored": False, "hits": [], "hit_count": 0,
           **_feed_fields(meta)}
    if rows is None:
        return out
    ind = (indicator or "").strip()
    is_url = ind.lower().startswith(("http://", "https://"))
    host = _host(ind) if is_url else ind.lower().strip("[]").rstrip(".")
    if not host:
        return out
    urls = {_norm_url(u): u for u in rows}
    if is_url and _norm_url(ind) in urls:
        hits, match = [urls[_norm_url(ind)]], "exact_url"
    else:
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        hits = [u for u in rows if _host(u) == host]
        match = ("exact_host" if is_ip or not _is_platform(host) else "platform_host") if hits else None
        if not hits and not is_ip:          # an address has no registrable domain
            reg = _registrable(host)
            hits = [u for u in rows if _host(u) != host and _registrable(_host(u)) == reg]
            match = "registrable_domain" if hits else None
    out.update(match=match, scored=match in ("exact_url", "exact_host"), hits=hits[:10],
               hit_count=len(hits))
    return out


def _recent(entry, recent_days, now):
    if str(entry.get("status") or "").lower() == "online":
        return True
    try:
        last = datetime.date.fromisoformat(str(entry.get("last_online") or "")[:10])
    except ValueError:
        return False
    return (now.date() - last).days <= recent_days


def feodo_lookup(ip, refresh=False):
    """{status, listed, recent, entries, feed_state, age_hours, stale, terms_*}. Never raises."""
    meta, rows = load_feed("feodo", refresh=refresh)
    out = {"status": _status(meta), "listed": False, "recent": False, "entries": [], **_feed_fields(meta)}
    if rows is None:
        return out
    try:
        want = ipaddress.ip_address(str(ip).strip().strip("[]"))
    except ValueError:
        out["status"] = "n/a for this indicator type"
        return out
    hits = []
    for e in rows:
        try:
            if ipaddress.ip_address(str(e.get("ip_address")).strip()) == want:
                hits.append({k: e.get(k) for k in ("ip_address", "port", "status", "malware",
                                                   "first_seen", "last_online", "as_name", "country")})
        except ValueError:
            continue
    days = int(REF["feodo_scoring"]["recent_days"])
    now = datetime.datetime.now(datetime.timezone.utc)
    out.update(listed=bool(hits), recent=any(_recent(h, days, now) for h in hits), entries=hits,
               recent_days=days)
    return out


def main():
    ap = argparse.ArgumentParser(description="OpenPhish + Feodo Tracker lookups from a local copy.")
    ap.add_argument("indicator", nargs="?", help="URL, host or IP")
    ap.add_argument("--refresh", action="store_true", help="download the feeds now, ignoring the TTL")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args()
    if not a.indicator and not a.refresh:
        ap.error("give an indicator, or --refresh")
    res = {}
    if a.indicator:
        ind = a.indicator.strip()
        res["indicator"] = ind
        res["openphish"] = openphish_lookup(ind, refresh=a.refresh)
        host = _host(ind) if ind.lower().startswith(("http://", "https://")) else ind
        try:
            ipaddress.ip_address(host.strip("[]"))
            res["feodo"] = feodo_lookup(host, refresh=a.refresh)
        except ValueError:
            res["feodo"] = {"status": "n/a for this indicator type"}
    else:
        for name in FEEDS:
            res[name] = load_feed(name, refresh=True)[0]
    for name in ("openphish", "feodo"):
        x = res.get(name) or {}
        line = x.get("status") or x.get("state")
        if x.get("stale"):
            line += f" (stale copy, {x.get('age_hours')} h old)"
        if x.get("match") or x.get("listed"):
            line += f" — match: {x.get('match') or 'listed'}"
        print(f"{name}: {line}", file=sys.stderr)
    print(json.dumps(res, indent=2 if a.pretty else None, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
