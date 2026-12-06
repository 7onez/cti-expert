#!/usr/bin/env python3
# cti-expert skill — ported from the Quarry OSINT toolkit (github.com/7onez/quarry): sensitive_path_classifier.py
"""sensitive_paths.py — classify a URL / Wayback-index list against sensitive-path patterns.

Pure post-processing — NO network at all. Reads inputs (a bare URL, a
"timestamp url" pair, or a full CDX / waymore index row) from positional args,
--file, or --stdin; matches each URL's path against the ported Quarry
SENSITIVE_PATH_RULES rule set; and emits severity-annotated hits
(CRITICAL/HIGH/MEDIUM/LOW) plus a per-year timeline derived from the 14-digit
Wayback timestamp when present. A malformed input line is skipped, never fatal.

Soft-404 / catch-all rail: a site that answers every path with its home page turns every
pattern match into a false hit. When a row carries the response size and/or content digest
(the CDX `digest`/`length` columns, or `size=`/`digest=` tokens), a hit whose every capture
equals the site's baseline — the root page's captures, a --baseline-size/--baseline-digest the
analyst measured on the home page or a random nonexistent path, or one body served at several
distinct paths of the same host — is moved to `soft404_baseline` and is not a finding. A hit
without size/digest is kept and marked `baseline: unchecked`. Tunables:
scripts/references/soft404_baseline.json.

Usage:
  uv run sensitive_paths.py https://x.com/.git/config https://x.com/.env
  uv run sensitive_paths.py --file waymore_index.txt --severity HIGH --pretty
  waymore -i example.com -mode U | uv run sensitive_paths.py --stdin -o hits.json
  uv run sensitive_paths.py --file cdx.txt --baseline-size 28104 --baseline-digest <SHA1>
"""
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///

import sys
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

import os
import re
import json
import argparse
from collections import defaultdict
from urllib.parse import urlsplit


# ---------------------------------------------------------------------------
# Soft-404 / catch-all baseline — tunables in scripts/references/soft404_baseline.json
# ---------------------------------------------------------------------------

SOFT404_LABEL = "soft404_baseline"
# Conservative minimum: exact size equality only, and a body must repeat at 3 distinct paths
# before it is read as a catch-all.
_BASELINE_FALLBACK = {
    "size_match": {"tolerance_bytes": 0},
    "catch_all": {"min_shared_paths": 3},
}


def baseline_refs():
    """soft404_baseline.json through the engine's wp_refs loader, or the embedded minimum."""
    tools = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "..", "..", "intel_engine", "WebPivot", "tools"))
    if tools not in sys.path:
        sys.path.insert(0, tools)
    try:
        import wp_refs
    except Exception:  # noqa: BLE001
        print("[!] wp_refs unavailable — soft404_baseline.json not loaded, using the embedded "
              "minimum", file=sys.stderr)
        return json.loads(json.dumps(_BASELINE_FALLBACK))
    return wp_refs.load_ref(wp_refs.ref_path(__file__, "soft404_baseline.json"), _BASELINE_FALLBACK)


def _norm_digest(d):
    d = str(d or "").strip()
    if d.lower().startswith(("sha1:", "sha256:")):
        d = d.split(":", 1)[1]
    return d.lower() or None


def _int_or_none(v):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _size_close(size, base, size_match):
    """`size` equals `base` within the tolerance: the smaller of tolerance_bytes and
    tolerance_ratio x base (a reflected path or a CSRF token moves a catch-all page by a few
    bytes; a real file the size of the home page to the byte is not plausible)."""
    tol_b = float(size_match.get("tolerance_bytes", 0) or 0)
    tol_r = float(size_match.get("tolerance_ratio", 0) or 0)
    return abs(size - base) <= min(tol_b, tol_r * base)


def _host_path(url):
    try:
        parts = urlsplit(_extract_target_url(url))
    except Exception:  # noqa: BLE001
        return None, None
    return parts.netloc.lower(), parts.path or "/"


def baseline_verdicts(observations, baselines=None, refs=None):
    """{url: verdict} for every url in `observations`.

    observations: iterable of (url, size, digest) — size/digest may be None. A url may repeat
      (several captures); it is a soft-404 only when EVERY capture with a size/digest equals a
      baseline, so one capture that differs keeps the hit.
    baselines: {"sizes": [...], "digests": [...]} measured by the analyst (home page, or a random
      nonexistent path) — applies to every host.
    The root page's captures of each host are that host's baseline too, and a body (exact digest,
      or exact size when no digest is known) served under >= catch_all.min_shared_paths distinct
      file names of one host is a catch-all response (distinct NAMES, so the same real file
      copied to /app/.env and /old/.env is not mistaken for one).
    A digest is authoritative where the baseline has digests; size is the fallback comparison.

    verdict: {"baseline": "unchecked"} (no size/digest), {"baseline": "differs"}, or
      {"baseline": "soft404_baseline", "baseline_match": "digest"|"size"|"catch_all"}."""
    refs = refs or baseline_refs()
    size_match = refs.get("size_match") or {}
    min_paths = int((refs.get("catch_all") or {}).get("min_shared_paths", 3) or 3)
    g_sizes = {s for s in (_int_or_none(x) for x in (baselines or {}).get("sizes") or []) if s}
    g_digests = {d for d in (_norm_digest(x) for x in (baselines or {}).get("digests") or []) if d}

    obs_by_url = defaultdict(list)
    root = defaultdict(lambda: {"sizes": set(), "digests": set()})
    names_by_body = defaultdict(set)               # (host, kind, value) -> distinct file names
    for url, size, digest in observations:
        size, digest = _int_or_none(size), _norm_digest(digest)
        host, path = _host_path(url)
        if host is None:
            continue
        obs_by_url[url].append((host, size, digest))
        if path == "/":
            if size:
                root[host]["sizes"].add(size)
            if digest:
                root[host]["digests"].add(digest)
        name = path.rstrip("/").rsplit("/", 1)[-1]
        if digest:
            names_by_body[(host, "digest", digest)].add(name)
        elif size:
            names_by_body[(host, "size", size)].add(name)
    catch_all = {k for k, names in names_by_body.items() if len(names) >= min_paths}

    def _match(host, size, digest):
        digests = g_digests | root[host]["digests"]
        if digest and digests:
            if digest in digests:
                return "digest"
        elif size and any(_size_close(size, b, size_match) for b in g_sizes | root[host]["sizes"]):
            return "size"
        if digest and (host, "digest", digest) in catch_all:
            return "catch_all"
        if not digest and size and (host, "size", size) in catch_all:
            return "catch_all"
        return None

    out = {}
    for url, caps in obs_by_url.items():
        known = [c for c in caps if c[1] or c[2]]
        if not known:
            out[url] = {"baseline": "unchecked"}
            continue
        how = [_match(*c) for c in known]
        if all(how):
            out[url] = {"baseline": SOFT404_LABEL, "baseline_match": how[0]}
        else:
            out[url] = {"baseline": "differs"}
    return out


def apply_baseline(classification, rows, baselines=None, refs=None):
    """Split classify_archive_urls() output by the soft-404 rail.

    rows: the parsed (url, timestamp, size, digest) inputs — every row, not just the hits, so the
    root captures and repeated bodies can serve as the baseline. Returns the classification with
    `paths` holding only real hits (each tagged `baseline`) and `soft404_baseline` holding the
    rest, re-labelled — those are not findings."""
    verdicts = baseline_verdicts(((u, s, d) for u, _ts, s, d in rows), baselines, refs)
    by_target = defaultdict(list)
    for url, v in verdicts.items():
        by_target[_extract_target_url(url)].append(v)
    kept, soft = [], []
    for p in classification["paths"]:
        vs = by_target.get(p["target_url"]) or [{"baseline": "unchecked"}]
        checked = [v for v in vs if v["baseline"] != "unchecked"]
        if checked and all(v["baseline"] == SOFT404_LABEL for v in checked):
            soft.append({**p, "label": SOFT404_LABEL, "baseline": SOFT404_LABEL,
                         "baseline_match": checked[0]["baseline_match"]})
        else:
            kept.append({**p, "baseline": "differs" if checked else "unchecked"})
    return {**classification, "paths": kept, "soft404_baseline": soft}


# ---------------------------------------------------------------------------
# Rule set — (compiled_pattern, path_type, severity)      [ported VERBATIM]
# Patterns match against the lowercased URL *path component only* (no query
# string). Each is anchored to a path boundary + end so partial matches inside
# legitimate filenames are rejected (e.g. /assets/env-banner.png is NOT .env).
#
# Boundary anchors used:
#   (^|/)  — must be immediately after a slash or at the start of the path
#   (\.|$) — must be followed by a dot or end of string
# ---------------------------------------------------------------------------

# Helper to build a word-boundary-anchored pattern for a plain name
def _pat(name):
    """Anchor ``name`` so it only matches as a full path segment or filename.

    Matches: /secret/.env  /foo/.env.local  but NOT /foo/env-banner.png
    """
    return re.compile(r"(^|/)" + re.escape(name) + r"(\.|$)")


def _prefix_pat(prefix):
    """Match paths that start with ``prefix`` (after a slash or at root)."""
    return re.compile(r"(^|/)" + re.escape(prefix))


def _suffix_pat(suffix):
    """Match filenames that end with ``suffix``."""
    return re.compile(r"(^|/)[^/]+" + re.escape(suffix) + r"$")


# Rule list: (compiled_regex, path_type, severity)
# Order matters only for display; first match per URL wins.
_RAW_RULES = [
    # ── CRITICAL ──────────────────────────────────────────────────────────
    (_pat(".git/config"),           ".git/config",          "critical"),
    (_pat(".git-credentials"),      ".git-credentials",     "critical"),
    (_pat(".npmrc"),                ".npmrc",               "critical"),
    (_pat("wp-config.php"),         "wp-config.php",        "critical"),
    (_pat(".htpasswd"),             ".htpasswd",            "critical"),
    # id_rsa / id_dsa — bare filenames (no extension anchor needed, they have none)
    (re.compile(r"(^|/)id_rsa$"),   "id_rsa",               "critical"),
    (re.compile(r"(^|/)id_dsa$"),   "id_dsa",               "critical"),
    # *.pem / *.key — any filename ending with these extensions
    (_suffix_pat(".pem"),           "*.pem",                "critical"),
    (_suffix_pat(".key"),           "*.key",                "critical"),
    (_pat(".aws/credentials"),      ".aws/credentials",     "critical"),
    # SQL dumps
    (_pat("dump.sql"),              "dump.sql",             "critical"),
    (_suffix_pat(".sql"),           "*.sql",                "critical"),

    # ── HIGH ──────────────────────────────────────────────────────────────
    # .env and .env.* (e.g. .env.local, .env.production)
    (re.compile(r"(^|/)\.env(\.|$)"), ".env",              "high"),
    (_pat("docker-compose.yml"),    "docker-compose.yml",   "high"),
    (_pat("web.config"),            "web.config",           "high"),
    (_pat("config.php"),            "config.php",           "high"),
    (_pat("settings.py"),           "settings.py",          "high"),
    (_pat(".dockercfg"),            ".dockercfg",           "high"),

    # ── MEDIUM ────────────────────────────────────────────────────────────
    # .git/HEAD (less severe than config — no credential exposure)
    (_pat(".git/HEAD"),             ".git/HEAD",            "medium"),
    # SVN metadata directory
    (_prefix_pat(".svn/"),          ".svn/",                "medium"),
    # Backup extensions — anchor end-of-path
    (_suffix_pat(".bak"),           "*.bak",                "medium"),
    (_suffix_pat(".old"),           "*.old",                "medium"),
    (_suffix_pat(".swp"),           "*.swp",                "medium"),
    (_suffix_pat("~"),              "*~",                   "medium"),
    (_suffix_pat(".orig"),          "*.orig",               "medium"),
    (_suffix_pat(".zip"),           "*.zip",                "medium"),
    (_suffix_pat(".tar.gz"),        "*.tar.gz",             "medium"),
    (_suffix_pat(".tgz"),           "*.tgz",                "medium"),
    (_pat(".DS_Store"),             ".DS_Store",            "medium"),

    # ── LOW ───────────────────────────────────────────────────────────────
    (_suffix_pat(".log"),           "*.log",                "low"),
    (_pat("phpinfo.php"),           "phpinfo.php",          "low"),
    # backup keyword in path segment — e.g. /backup/, /backup.tar
    (re.compile(r"(^|/)backup(\.|/|$)"), "backup",         "low"),
]

# Public: compiled rule set as (pattern, path_type, severity)
SENSITIVE_PATH_RULES = _RAW_RULES

# Severity ordering (ported verbatim). Lower rank = higher severity.
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# Fixed output labels, most-severe first (the JSON contract uses upper-case).
_SEV_LABELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# ---------------------------------------------------------------------------
# Path classifier      [ported VERBATIM]
# ---------------------------------------------------------------------------

def _parse_year(timestamp):
    """Extract 4-digit year from Wayback timestamp (YYYYMMDDhhmmss).

    Returns the integer year if parseable, otherwise the string "unknown".
    Never calls int('') — handles empty/short/non-numeric safely.
    """
    ts = (timestamp or "").strip()
    if len(ts) >= 4:
        try:
            return int(ts[:4])
        except ValueError:
            pass
    return "unknown"


def _classify_path(path):
    """Return (path_type, severity) for the first matching rule, or None."""
    lpath = path.lower()
    for pattern, path_type, severity in SENSITIVE_PATH_RULES:
        if pattern.search(lpath):
            return path_type, severity
    return None


def _extract_target_url(archive_url):
    """Reconstruct the original target URL from a Wayback Machine URL.

    Wayback format: http://web.archive.org/web/<timestamp>/<original_url>
    If not a Wayback URL, returns the raw URL unchanged.
    """
    try:
        parts = urlsplit(archive_url)
        # path looks like /web/20190103120000/http://example.com/path
        if parts.netloc in ("web.archive.org", "timetravel.mementoweb.org"):
            path = parts.path  # /web/20190103.../http://...
            # Remove /web/<timestamp>/ prefix
            idx = path.find("/", 5)  # skip "/web/"
            if idx != -1:
                rest = path[idx + 1:]
                # rest starts with the original scheme://...
                return rest
    except Exception:
        pass
    return archive_url


def classify_archive_urls(urls_with_ts):
    """Classify a list of (archive_url, timestamp) pairs against sensitive-path rules.

    Args:
        urls_with_ts: Each item is (url, timestamp) where timestamp may be ''
                      (empty = unknown year; never raises ValueError).

    Returns:
        {
          "paths": [{url, target_url, path_type, severity, year, timestamp}],
          "timeline": {year: {total, by_severity, by_type}},
          "stats": {urls_scanned, flagged, unique_paths, year_range},
        }
    """
    urls_scanned = 0
    # Dedupe by target_url — keep earliest + latest snapshot
    seen = {}  # target_url → hit record

    for archive_url, timestamp in urls_with_ts:
        urls_scanned += 1
        try:
            target_url = _extract_target_url(archive_url)
            parsed_path = urlsplit(target_url).path
        except Exception:
            continue

        result = _classify_path(parsed_path)
        if result is None:
            continue

        path_type, severity = result
        year = _parse_year(timestamp)

        if target_url not in seen:
            seen[target_url] = {
                "url": archive_url,
                "target_url": target_url,
                "path_type": path_type,
                "severity": severity,
                "year": year,
                "timestamp": timestamp,
                # Track earliest/latest for dedup logic
                "_earliest_ts": timestamp,
                "_latest_ts": timestamp,
            }
        else:
            existing = seen[target_url]
            # Update URL to the earliest snapshot (better historical evidence)
            if timestamp and (not existing["_earliest_ts"] or timestamp < existing["_earliest_ts"]):
                existing["_earliest_ts"] = timestamp
                existing["url"] = archive_url
                existing["year"] = year
                existing["timestamp"] = timestamp
            if timestamp and timestamp > existing.get("_latest_ts", ""):
                existing["_latest_ts"] = timestamp

    # Build paths list (strip internal tracking keys)
    paths = []
    for hit in seen.values():
        paths.append({
            "url": hit["url"],
            "target_url": hit["target_url"],
            "path_type": hit["path_type"],
            "severity": hit["severity"],
            "year": hit["year"],
            "timestamp": hit["timestamp"],
        })

    # Sort by severity (critical first), then year
    paths.sort(key=lambda p: (_SEV_ORDER.get(p["severity"], 9),
                              p["year"] if isinstance(p["year"], int) else 9999))

    # Build per-year timeline (numeric years only; "unknown" excluded from chart)
    timeline = defaultdict(
        lambda: {"total": 0, "by_severity": defaultdict(int), "by_type": defaultdict(int)}
    )
    numeric_years = set()

    for hit in paths:
        yr = hit["year"]
        yr_key = str(yr)
        timeline[yr_key]["total"] += 1
        timeline[yr_key]["by_severity"][hit["severity"]] += 1
        timeline[yr_key]["by_type"][hit["path_type"]] += 1
        if isinstance(yr, int):
            numeric_years.add(yr)

    # Serialize defaultdicts to plain dicts
    serialized_timeline = {
        yr_key: {
            "total": data["total"],
            "by_severity": dict(data["by_severity"]),
            "by_type": dict(data["by_type"]),
        }
        for yr_key, data in timeline.items()
    }

    year_range = sorted(numeric_years)[:2] if numeric_years else []
    if numeric_years:
        year_range = [min(numeric_years), max(numeric_years)]

    return {
        "paths": paths,
        "timeline": serialized_timeline,
        "stats": {
            "urls_scanned": urls_scanned,
            "flagged": len(paths),
            "unique_paths": len(paths),
            "year_range": year_range,
        },
    }


# ---------------------------------------------------------------------------
# Input parsing — robust; never raises on a malformed line, just skips it
# ---------------------------------------------------------------------------

_TS_RE = re.compile(r"^\d{14}$")  # 14-digit Wayback timestamp column
_KV_SIZE = ("size=", "length=")
_KV_DIGEST = ("digest=", "sha1=", "sha256=")


def parse_input_line(line):
    """Extract (url, timestamp, size, digest) from one input line, or None if no URL present.

    Accepts, from whitespace-separated columns:
      - a bare URL                       -> (url, "", None, None)
      - a "timestamp url" pair           -> (url, "YYYYMMDDhhmmss", None, None)   (order-free)
      - a full CDX/waymore index row     -> first http(s) token + first 14-digit token
      - the 7-column Wayback CDX row (urlkey timestamp original mimetype statuscode digest
        length)                          -> also its digest + length
      - `size=N` / `length=N` / `digest=X` / `sha1=X` / `sha256=X` tokens on any row
    Lines that are blank, comments (#...), or contain no http(s) token are skipped.
    """
    line = (line or "").strip()
    if not line or line.startswith("#"):
        return None
    url = None
    ts = ""
    size = digest = None
    toks = line.split()
    for tok in toks:
        low = tok.lower()
        if url is None and (low.startswith("http://") or low.startswith("https://")):
            url = tok
        elif not ts and _TS_RE.match(tok):
            ts = tok
        elif low.startswith(_KV_SIZE):
            size = _int_or_none(tok.split("=", 1)[1])
        elif low.startswith(_KV_DIGEST):
            digest = _norm_digest(tok.split("=", 1)[1])
    if url is None:
        return None
    if len(toks) == 7 and toks[2] == url and toks[6].isdigit():
        size = size if size is not None else int(toks[6])
        if digest is None and toks[5] != "-":
            digest = _norm_digest(toks[5])
    return (url, ts, size, digest)


def gather_inputs(positional, file_path, use_stdin):
    """Collect raw input lines from args / --file / --stdin (in that order)."""
    lines = list(positional or [])
    if file_path:
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                lines += fh.read().splitlines()
        except OSError as e:
            print(f"[!] could not read {file_path}: {e}", file=sys.stderr)
            sys.exit(2)
    if use_stdin:
        try:
            lines += sys.stdin.read().splitlines()
        except Exception:
            pass
    return lines


# ---------------------------------------------------------------------------
# Output shaping — reshape the ported classification into the CLI JSON contract
# ---------------------------------------------------------------------------

def build_output(classification, severity_filter=None):
    """Reshape classify_archive_urls() (+ apply_baseline) output into the tool's JSON contract.

    Applies an optional severity floor (>= severity_filter), upper-cases the
    severity labels, and aggregates by_severity / by_type / per-year timeline.
    Soft-404 baseline matches are listed under `soft404_baseline` and counted nowhere else.
    """
    threshold = _SEV_ORDER[severity_filter.lower()] if severity_filter else None

    hits = []
    for p in classification["paths"]:
        sev_lc = p["severity"]
        if threshold is not None and _SEV_ORDER.get(sev_lc, 9) > threshold:
            continue
        ts = p.get("timestamp") or ""
        yr = p.get("year")
        hits.append({
            "url": p["url"],
            "path_type": p["path_type"],
            "severity": sev_lc.upper(),
            "timestamp": ts if ts else None,
            "year": yr if isinstance(yr, int) else None,
            "baseline": p.get("baseline", "unchecked"),
        })

    # Sort hits by severity (CRITICAL first) then url
    hits.sort(key=lambda h: (_SEV_ORDER.get(h["severity"].lower(), 9), h["url"]))

    by_severity = {lab: 0 for lab in _SEV_LABELS}
    by_type = {}
    timeline_counts = {}
    for h in hits:
        by_severity[h["severity"]] = by_severity.get(h["severity"], 0) + 1
        by_type[h["path_type"]] = by_type.get(h["path_type"], 0) + 1
        if h["year"] is not None:
            k = str(h["year"])
            timeline_counts[k] = timeline_counts.get(k, 0) + 1
    timeline = {k: timeline_counts[k] for k in sorted(timeline_counts)}

    soft = [{"url": p["url"], "path_type": p["path_type"], "label": SOFT404_LABEL,
             "baseline_match": p.get("baseline_match")}
            for p in classification.get("soft404_baseline") or []]
    soft.sort(key=lambda s: s["url"])

    return {
        "hits": hits,
        "by_severity": by_severity,
        "by_type": by_type,
        "timeline": timeline,
        "soft404_baseline": soft,
        "summary": {
            "urls_scanned": classification["stats"]["urls_scanned"],
            "hits": len(hits),
            "soft404_baseline": len(soft),
        },
    }


def main():
    ap = argparse.ArgumentParser(
        description="Classify URLs / Wayback-index rows against sensitive-path patterns "
                    "(Quarry port; pure, no network).")
    ap.add_argument("urls", nargs="*",
                    help="URLs or index rows (bare URL, 'timestamp url', or CDX/waymore row)")
    ap.add_argument("--file", help="file of inputs, one entry per line")
    ap.add_argument("--stdin", action="store_true",
                    help="also read inputs from stdin, one entry per line")
    ap.add_argument("--severity", choices=_SEV_LABELS,
                    help="only report hits at or above this severity")
    ap.add_argument("--pretty", action="store_true", help="pretty-print the JSON output")
    ap.add_argument("-o", "--out", help="write JSON to FILE instead of stdout")
    ap.add_argument("--baseline-size", action="append", type=int, default=[],
                    help="byte size of the site's home page or of a random nonexistent path "
                         "(repeatable); a hit of the same size is re-labelled soft404_baseline")
    ap.add_argument("--baseline-digest", action="append", default=[],
                    help="content digest (CDX SHA-1 / sha256) of the home page or of a random "
                         "nonexistent path (repeatable); an equal hit is re-labelled "
                         "soft404_baseline")
    args = ap.parse_args()

    if not args.urls and not args.file and not args.stdin:
        ap.error("provide URLs positionally, or --file PATH, or --stdin")

    raw_lines = gather_inputs(args.urls, args.file, args.stdin)
    rows = []
    for line in raw_lines:
        parsed = parse_input_line(line)
        if parsed is not None:
            rows.append(parsed)

    classification = classify_archive_urls([(u, ts) for u, ts, _s, _d in rows])
    classification = apply_baseline(classification, rows,
                                    {"sizes": args.baseline_size, "digests": args.baseline_digest})
    out = build_output(classification, args.severity)

    out_json = json.dumps(out, indent=2 if args.pretty else None, ensure_ascii=False)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(out_json + "\n")
        except Exception as e:
            print(f"[!] could not write {args.out}: {e}", file=sys.stderr)
            print(out_json)
    else:
        print(out_json)

    bs = out["by_severity"]
    print(f"{out['summary']['urls_scanned']} urls → {out['summary']['hits']} sensitive hits "
          f"({bs['CRITICAL']} crit / {bs['HIGH']} high / {bs['MEDIUM']} medium / {bs['LOW']} low)"
          f"; {out['summary']['soft404_baseline']} equal to the site baseline (soft-404, not "
          "findings)", file=sys.stderr)


if __name__ == "__main__":
    main()
