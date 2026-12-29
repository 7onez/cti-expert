#!/usr/bin/env python3
"""Execute machine-runnable case enrichment leads; keep analyst-only leads open.

Each lead has a structured run spec from case_state.frontier(). A successful step is
checkpointed before the next one, so a partial multi-call lead resumes without buying
its successful calls again. The caller supplies spend posture; no producer display text
is ever interpreted as a command.
"""
import argparse
import functools
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import case_state  # noqa: E402
if os.path.join(ROOT, "WebPivot", "tools") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "WebPivot", "tools"))
import wp_exhaust  # noqa: E402 — the shared execution-outcome vocabulary (ran|empty|error|…)

SCRIPTS = {
    "email-deep": os.path.join(ROOT, "..", "scripts", "osint", "deep_profile.py"),
    "phone": os.path.join(ROOT, "..", "scripts", "osint", "phone_osint.py"),
    "cld": os.path.join(ROOT, "..", "scripts", "cld", "cld_api.py"),
    "intelx": os.path.join(ROOT, "WebPivot", "tools", "wp_intelx.py"),
    "github": os.path.join(ROOT, "WebPivot", "tools", "wp_github.py"),
    "hudsonrock": os.path.join(ROOT, "..", "scripts", "osint", "keyed_feeds.py"),
    # person-profile mode (case_state._person_profile_leads) — free, keyless legs
    "vncorp": os.path.join(ROOT, "WebPivot", "tools", "wp_vncorp.py"),
    "email-hygiene": os.path.join(ROOT, "..", "scripts", "webpivot", "email_hygiene.py"),
    "username-hints": os.path.join(ROOT, "..", "scripts", "osint", "username_enum.py"),
    # @handle → numeric id + creation date (read-only resolve on the research session; a numeric
    # id is dated offline). Free; no session → `unavailable`, the lead stays open.
    "telegram": os.path.join(ROOT, "WebPivot", "tools", "wp_telegram.py"),
    # automatic legs (tools/kb/references/auto_legs.json) — keyless, type-matched, leads only
    "threat-check": os.path.join(ROOT, "..", "scripts", "osint", "reputation_check.py"),
    "msftrecon": os.path.join(ROOT, "..", "scripts", "osint", "msft_recon.py"),
    "traffic": os.path.join(ROOT, "..", "scripts", "osint", "traffic_rank.py"),
    "username": os.path.join(ROOT, "..", "scripts", "osint", "username_enum.py"),
    "search-pivot": os.path.join(ROOT, "tools", "search_pivot.py"),
    "sellers": os.path.join(ROOT, "WebPivot", "tools", "wp_sellers.py"),
    "app-developer": os.path.join(ROOT, "WebPivot", "tools", "wp_appdev.py"),
    "api-map": os.path.join(ROOT, "WebPivot", "tools", "wp_apimap.py"),
    "discord": os.path.join(ROOT, "WebPivot", "tools", "wp_discord.py"),
}
_AUTO_OPS = frozenset(leg["op"] for leg in case_state.AUTO_LEGS)
METERED = {"email-deep", "intelx", "hudsonrock"}   # spend-gated legs held under free-only/no_spend/defer.
# Lead classes that act from the analyst's own account: never run on discovery. The runner holds
# them (`held`, policy awaiting_approval, lead stays open) until a run names the class in
# `approve` — the analyst confirms the whole pending batch at once (`enrich --approve telegram`).
APPROVAL_CLASSES = ("telegram",)
# ChongLuaDao is NOT here: it charges no per-call credit (keys are rate-limited only), so CLD legs run
# under free-only and no_spend like a free source. The api_usage ledger still LOGS every CLD
# request — a usage log never caps — but it is not a spend gate.
_KEY_REGISTRY = os.path.join(ROOT, "WebPivot", "references", "api_keys.json")


def _registry_aliases():
    """canonical env name -> (canonical, *aliases) from the key registry (reference data, RULE 3).
    A missing/broken file degrades to identity so a name still matches itself."""
    try:
        with open(_KEY_REGISTRY, encoding="utf-8") as fh:
            entries = json.load(fh)["api_keys"]["entries"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    out = {}
    for canon, meta in entries.items():
        names = [canon] + [a for a in (meta.get("aliases") or []) if isinstance(a, str)]
        out[canon] = tuple(dict.fromkeys(names))
    return out


_ALIASES = _registry_aliases()


def _with_aliases(names):
    """Expand canonical env names to include every registered alias, order-preserving. Blanking a
    key must blank ITS ALIASES too, or deep_profile's .env reload resurrects a memoized metered
    step through the alias and buys it a second time."""
    seen = []
    for n in names:
        for x in _ALIASES.get(n, (n,)):
            if x not in seen:
                seen.append(x)
    return tuple(seen)


KEY_ENVS = {op: _with_aliases(names) for op, names in {
    "cld": ("CHONGLUADAO_API_KEY", "CLD_API_KEY", "CHONGLUADAO_KEY", "BURNER_API_KEY"),
    "intelx": ("INTELX_KEY", "INTELX_API_KEY"),
    "hudsonrock": ("HUDSONROCK_API_KEY",),
    "email-deep": ("HUDSONROCK_API_KEY", "ZONECRUNCHER_API_KEY", "INTELX_KEY",
                   "INTELX_API_KEY", "WHOISXML_API_KEY", "OSINT_INDUSTRIES_API_KEY"),
}.items()}
EMAIL_METERED = {step: _with_aliases(names) for step, names in {
    "hudsonrock": ("HUDSONROCK_API_KEY",),
    "zonecruncher": ("ZONECRUNCHER_API_KEY",),
    "intelx_search": ("INTELX_KEY", "INTELX_API_KEY"),
    "reverse_whois": ("WHOISXML_API_KEY",),
    "osint_industries": ("OSINT_INDUSTRIES_API_KEY",),
}.items()}
FINAL_OUTCOMES = ("ran", "empty")


def _has_any(names):
    return any(os.environ.get(k) for k in names)


def _keys(op):
    return True if op not in KEY_ENVS else _has_any(KEY_ENVS[op])


def _scope(case_dir):
    try:
        with open(os.path.join(case_dir, "scope.json"), encoding="utf-8") as fh:
            return json.load(fh).get("constraints") or {}
    except (OSError, ValueError, AttributeError):
        return {}


def _artifact(case_dir, key):
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]
    return os.path.join(case_dir, "enrichment", digest + ".json")


def _save(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _load(path, key):
    try:
        with open(path, encoding="utf-8") as fh:
            row = json.load(fh)
        if row.get("key") == key:
            return row
    except (OSError, ValueError, AttributeError):
        pass
    return {"key": key, "steps": {}}


def _ledger_delta(ledger, before):
    """Metered rows the child appended to the shared api_usage ledger since `before` bytes. Read on
    EVERY return path: a child killed at the timeout may already have spent credits, and dropping
    them silently under-reports the run's spend."""
    rows = []
    if not os.path.isfile(ledger):
        return rows
    try:
        with open(ledger, encoding="utf-8") as fh:
            fh.seek(before)
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("credits"):
                    rows.append({"provider": row.get("provider"), "action": row.get("action"),
                                 "credits": row["credits"]})
    except OSError:
        pass
    return rows


def _call(op, argv, case_dir, hide_env=None, free_only=False):
    cmd = [sys.executable, SCRIPTS[op], *argv]
    if op == "email-deep":
        cmd += ["--case", case_dir]
    env = os.environ.copy()
    for name in hide_env or ():
        env[name] = ""
    env["WP_CASE_DIR"] = case_dir
    if free_only:
        env["CTI_FREE_ONLY"] = "1"
    wp = os.path.join(ROOT, "WebPivot", "tools")
    if wp not in sys.path:
        sys.path.insert(0, wp)
    import api_usage
    import wp_timeouts  # the ONE ceiling resolver: env CTI_CALL_TIMEOUT → .env → references → 18000
    ledger = api_usage._log_path()
    before = os.path.getsize(ledger) if os.path.isfile(ledger) else 0
    timeout = wp_timeouts.resolve_call_timeout()
    if op in _AUTO_OPS:          # a stuck free service must not hold up the rest of the case
        timeout = min(timeout, int(case_state.AUTO_LIMITS["leg_seconds"]))
    try:
        r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout)
        result = {"returncode": r.returncode, "stdout": r.stdout, "stderr": r.stderr[-1000:]}
    except subprocess.TimeoutExpired:
        result = {"returncode": 124,
                  "error": f"{op} {' '.join(argv)} timed out after {timeout}s — killed, not silently retried"}
    except OSError as exc:
        result = {"returncode": 127, "error": str(exc)}
    result["credits"] = _ledger_delta(ledger, before)
    return result


def _index_path(case_dir):
    return os.path.join(case_dir, "enrichment", "index.json")


def _load_index(case_dir):
    try:
        with open(_index_path(case_dir), encoding="utf-8") as fh:
            data = json.load(fh)
        leads = data.get("leads") or {}
        return {"leads": leads if isinstance(leads, dict) else {}}
    except (OSError, ValueError, AttributeError):
        return {"leads": {}}


def _write_index(case_dir, data):
    leads = data.get("leads") or {}
    data["leads"] = leads if isinstance(leads, dict) else {}
    _save(_index_path(case_dir), data)


def _short(text, limit=260):
    s = " ".join(str(text or "").split())
    return s if len(s) <= limit else s[:limit - 1].rstrip() + "…"


def _result_json(result):
    if result.get("returncode") != 0:
        detail = result.get("error") or result.get("stderr") or result.get("stdout")
        return None, f"exit {result.get('returncode')}: {_short(detail, 180)}"
    # exit 0 with NOTHING on stdout (or a bare `{}`) is a step that broke quietly — FAILED and
    # retried, never "asked and found nothing", which would close the lead for good.
    if not (result.get("stdout") or "").strip():
        return None, "exit 0 with empty stdout — the step produced nothing (failed, not empty)"
    try:
        data = json.loads(result.get("stdout") or "")
    except (TypeError, ValueError):
        return None, "exit 0 but stdout was not JSON"
    result["data"] = data
    result.pop("stdout", None)
    if not isinstance(data, dict):
        return None, "JSON output was not an object"
    if not data:
        return None, "exit 0 with an empty JSON object — the step produced nothing (failed, not empty)"
    return data, None


def _row_count(data, names):
    for name in names:
        rows = data.get(name)
        if isinstance(rows, list):
            return len(rows)
    return 0


def _cld_summary(data):
    result = data.get("result") or {}
    usage = data.get("usage") or {}
    parts = []
    sides = result.get("sides") if isinstance(result, dict) else None
    if isinstance(sides, dict) and sides:
        for name, side in sorted(sides.items()):
            if not isinstance(side, dict):
                continue
            if side.get("ok"):
                matched = side.get("matched")
                if matched is None:
                    matched = _row_count(side.get("result") or {}, ("items", "data", "results", "victims"))
                verdict = (side.get("result") or {}).get("verdict")
                suffix = f", verdict={verdict}" if verdict else ""
                parts.append(f"{name}: ok matched={matched}{suffix}")
            else:
                status = side.get("status") if side.get("status") is not None else "n/a"
                parts.append(f"{name}: unavailable status={status}")
    else:
        rows = result if isinstance(result, dict) else {}
        count = _row_count(rows, ("items", "data", "results", "victims"))
        if "matched" in rows:
            count = rows.get("matched") or count
        parts.append(f"{data.get('op') or 'cld'}: matched={count}")
    if usage:
        calls = usage.get("calls")
        units = usage.get("billable_units")
        if calls is not None or units is not None:
            parts.append(f"usage calls={calls or 0} units={units or 0}")
    return _short("; ".join(parts) or "CLD completed")


def _email_hits(name, row):
    if not isinstance(row, dict):
        return 0
    if name in ("hudsonrock", "zonecruncher", "osint_industries"):
        return int(row.get("hits") or 0)
    if name == "intelx_search":
        return int(row.get("records") or 0)
    if name == "reverse_whois":
        if isinstance(row.get("count"), int):
            return row["count"]
        domains = row.get("domains")
        return len(domains) if isinstance(domains, list) else 0
    return 0


def _email_state_from_run(name, row):
    status = str((row or {}).get("status") or "")
    if status == "ok" or (name == "reverse_whois" and status == "skipped"):
        return {"state": "done", "status": status, "hits": _email_hits(name, row)}
    if status == "skipped":
        return {"state": "unavailable", "status": status, "hits": _email_hits(name, row)}
    if status == "unavailable":
        return {"state": "retry", "status": status, "hits": _email_hits(name, row)}
    return {"state": "retry", "status": status or "failed", "hits": _email_hits(name, row)}


def _email_state_from_plan(plan):
    status = str((plan or {}).get("status") or "")
    if status.startswith("BLOCKED"):
        return {"state": "unavailable", "status": "missing key", "hits": 0}
    if status.startswith("HELD") or status.startswith("READY"):
        return {"state": "held", "status": status.split("—", 1)[0].strip().lower(), "hits": 0}
    if status.startswith("n/a"):
        return {"state": "done", "status": "n/a", "hits": 0}
    return {"state": "unavailable", "status": status or "not run", "hits": 0}


def _email_completed(memo):
    return {name for name, row in (memo or {}).items()
            if isinstance(row, dict) and row.get("state") == "done"}


def _email_hide_env(memo):
    hide = set()
    for name in _email_completed(memo):
        hide.update(EMAIL_METERED.get(name, ()))
    return sorted(hide)


def _email_pending_have_key(memo):
    done = _email_completed(memo)
    for name, keys in EMAIL_METERED.items():
        if name not in done and _has_any(keys):
            return True
    return False


def _email_summary(memo, data=None):
    pieces = []
    for name in EMAIL_METERED:
        row = (memo or {}).get(name) or {}
        state = row.get("state") or "pending"
        hits = row.get("hits", 0)
        pieces.append(f"{name}={state}:{hits}")
    if data:
        free = [k for k, v in (data.get("ran") or {}).items()
                if k not in EMAIL_METERED and isinstance(v, dict)]
        if free:
            failures = [k for k in free if str((data.get("ran") or {}).get(k, {}).get("status")) != "ok"]
            pieces.append(f"free={len(free)} ran/{len(failures)} failed")
    return _short("; ".join(pieces))


def _email_outcome(memo):
    states = {((memo or {}).get(name) or {}).get("state") for name in EMAIL_METERED}
    if "retry" in states:
        return "retry"
    if "unavailable" in states:
        return "unavailable"
    if "held" in states:
        return "held"
    if all(((memo or {}).get(name) or {}).get("state") == "done" for name in EMAIL_METERED):
        return "ran"
    return "unavailable"


def _judge_email(result, memo):
    data, err = _result_json(result)
    if err:
        return "retry", err, dict(memo or {})
    merged = dict(memo or {})
    ran = data.get("ran") or {}
    planned = {p.get("step"): p for p in (data.get("planned") or []) if isinstance(p, dict)}
    for name in EMAIL_METERED:
        current = merged.get(name) if isinstance(merged.get(name), dict) else None
        if current and current.get("state") == "done":
            continue
        if isinstance(ran.get(name), dict):
            merged[name] = _email_state_from_run(name, ran[name])
        else:
            merged[name] = _email_state_from_plan(planned.get(name))
    return _email_outcome(merged), _email_summary(merged, data), merged


_LEAK_COUNT_KEYS = frozenset({"count", "total", "total_count", "matched", "hits", "found",
                              "exposed", "exposure_count", "records", "breaches", "leaks"})
_LEAK_LIST_KEYS = frozenset({"items", "data", "results", "records", "accounts", "breaches",
                             "sources", "leaks", "victims"})
_LEAK_FLAG_KEYS = frozenset({"exposed", "found", "is_exposed", "leaked", "compromised"})


def _leak_hits(obj, depth=0):
    """Largest positive exposure signal anywhere in a leak-check response: a count, a non-empty
    row list, or a true exposed/found flag. 0 means the vendor answered and found nothing."""
    if depth > 4:
        return 0
    if isinstance(obj, list):
        return len(obj)
    if not isinstance(obj, dict):
        return 0
    best = 0
    for k, v in obj.items():
        kl = str(k).lower()
        if isinstance(v, bool):
            best = max(best, 1 if (v and kl in _LEAK_FLAG_KEYS) else 0)
        elif isinstance(v, (int, float)) and kl in _LEAK_COUNT_KEYS:
            best = max(best, int(v))
        elif isinstance(v, list) and kl in _LEAK_LIST_KEYS:
            best = max(best, len(v))
        elif isinstance(v, dict):
            best = max(best, _leak_hits(v, depth + 1))
    return best


def _judge(op, result, memo=None, argv=None):
    if op == "email-deep":
        return _judge_email(result, memo or {})
    data, err = _result_json(result)
    if err:
        return "retry", err, memo
    if op == "hudsonrock":
        status = str(data.get("status") or "")
        if status == "ok":
            hits = int(data.get("hits") or 0)
            return ("ran" if hits else "empty"), f"hudsonrock {data.get('endpoint')}: hits={hits}", memo
        if status.startswith("NOT CONSULTED") or status == "skipped":
            return "unavailable", _short(data.get("skipped") or status), memo
        return "retry", _short(f"hudsonrock {status or 'failed'}: {data.get('error') or ''}"), memo
    if op == "cld" and argv and argv[0] == "leaks":
        if not data.get("ok") or data.get("skipped"):
            return "retry", _short(data.get("error") or "CLD leak search was skipped"), memo
        blocks = [b for b in ((data.get("result") or {}).get("results") or []) if isinstance(b, dict)]
        hits = sum(int(b.get("total") or 0) for b in blocks)
        open_blocks = [b for b in blocks if b.get("status") in ("pending", "unavailable")]
        if open_blocks and not hits:
            return "retry", _short("CLD leak search incomplete: " + ", ".join(
                f"{b.get('kind')}={b.get('status')}" for b in open_blocks)), memo
        kinds = ", ".join(f"{b.get('kind')}={b.get('total') or 0}" for b in blocks)
        return ("ran" if hits else "empty"), f"cld leaks ({argv[-1]}): hits={hits} [{kinds}]", memo
    if op == "cld":
        if not data.get("ok") or data.get("skipped"):
            reason = data.get("error") or "CLD lookup was skipped"
            return "retry", _short(reason), memo
        sides = (data.get("result") or {}).get("sides") or {}
        if any(isinstance(row, dict) and not row.get("ok") for row in sides.values()):
            return "retry", _cld_summary(data), memo
        if sides:
            positive = any(isinstance(row, dict) and (
                row.get("hit") or row.get("matched") or (row.get("result") or {}).get("verdict"))
                for row in sides.values())
            return ("ran" if positive else "empty"), _cld_summary(data), memo
        rows = data.get("result") or {}
        count = _row_count(rows, ("items", "data", "results", "victims"))
        return ("ran" if count else "empty"), _cld_summary(data), memo
    if op == "telegram":
        return _judge_telegram(data) + (memo,)
    if op in _AUTO_JUDGES and not data.get("error"):
        return _AUTO_JUDGES[op](data) + (memo,)
    if data.get("error") or data.get("skipped"):
        reason = data.get("error") or data.get("skipped")
        return "retry", _short(reason), memo
    if op == "phone":
        summary = data.get("summary") or {}
        valid = summary.get("valid") or 0
        return ("ran" if valid else "empty"), f"phone valid={valid}", memo
    if op == "github":
        api = data.get("api") or {}
        counts = {k: len(data.get(k) or []) for k in ("repos", "identities")}
        has_profile = bool(data.get("profile"))
        summary = (f"github profile={'yes' if has_profile else 'no'} repos={counts['repos']} "
                   f"identities={counts['identities']}")
        if api.get("errors"):
            return "retry", _short(summary + f"; api errors={api.get('errors')}"), memo
        return ("ran" if has_profile or any(counts.values()) else "empty"), summary, memo
    if op == "intelx":
        counts = {k: len(data.get(k) or []) for k in ("emails", "domains", "urls", "records")}
        summary = "intelx " + " ".join(f"{k}={v}" for k, v in counts.items())
        return ("ran" if any(counts.values()) else "empty"), summary, memo
    if op == "vncorp":
        n = len(data.get("results") or [])
        return ("ran" if n else "empty"), f"vn_corp {argv[0] if argv else ''}: rows={n}", memo
    if op == "email-hygiene":
        rows = [r for r in data.get("spoofability") or [] if isinstance(r, dict)]
        spoofable = sum(1 for r in rows if r.get("grade") == "spoofable")
        return ("ran" if rows else "empty"), f"spoofability domains={len(rows)} spoofable={spoofable}", memo
    if op == "username-hints":
        n = len(data.get("numeric_suffix_hints") or [])
        return ("ran" if n else "empty"), f"numeric-suffix hints={n} (hypotheses)", memo
    return "ran", f"{op} completed", memo


# ---- automatic legs: (outcome, summary). A service that did not answer is `retry`, never `empty`.
def _judge_threat(d):
    if not any(isinstance(s, dict) and s.get("status") == "ok" for s in (d.get("sources") or {}).values()):
        return "retry", "threat-check: no feed answered"
    signals = [str(s) for s in d.get("signals") or []]
    return ("ran" if signals else "empty"), _short(
        f"threat-check {d.get('verdict')} ({d.get('confidence')}): " + ("; ".join(signals) or "no signal"))


def _judge_msft(d):
    tenant = d.get("tenant") or {}
    if tenant.get("tenant_id"):
        others = [x for x in (d.get("tenant_domains") or {}).get("domains") or [] if x != d.get("domain")]
        return "ran", _short(f"{d.get('verdict')}; tenant {tenant['tenant_id']}"
                             + (f"; other tenant domains: {', '.join(others)}" if others else ""))
    return "empty", _short(d.get("verdict") or "no tenant resolved")


def _judge_traffic(d):
    row = (d.get("results") or [{}])[0].get("tranco") or {}
    if row.get("status") != "ok":
        return "retry", _short(f"traffic rank: {row.get('status') or 'no answer'}")
    return (("ran", f"Tranco rank #{row.get('latest_rank')}") if row.get("ranked")
            else ("empty", "not in the Tranco top 1M"))


def _judge_username(d):
    rows = [r for r in d.get("results") or [] if isinstance(r, dict)]
    found = [str(r.get("platform")) for r in rows if r.get("exists") is True]
    unknown = [str(r.get("platform")) for r in rows if r.get("exists") is None]
    tail = f"; no answer from {', '.join(unknown)}" if unknown else ""
    if found:
        return "ran", _short(f"handle exists on {', '.join(found)} (not proof of the same person){tail}")
    if rows and len(unknown) == len(rows):
        return "retry", "username: no platform answered"
    return "empty", _short(f"handle not found on {len(rows) - len(unknown)} platform(s){tail}")


def _judge_search(d):
    rows = [r for r in d.get("executed") or [] if isinstance(r, dict)]
    answered = [r for r in rows if r.get("via")]
    if not answered:
        return "retry", _short("search: no query was answered — " + str(
            (rows[0].get("free_failed") if rows else "") or "nothing executed"))
    hosts = d.get("found_hosts") or []
    text = f"search: {len(answered)}/{len(rows)} queries answered, {len(hosts)} host(s)"
    return ("ran" if hosts else "empty"), _short(text + (f": {', '.join(hosts)}" if hosts else ""))


def _judge_sellers(d):
    rows = {k: v for k, v in (d.get("results") or {}).items() if isinstance(v, dict)}
    return (("ran", _short("; ".join(
        f"{k}: {v.get('name') or 'name withheld'} {v.get('domain') or ''}".strip() for k, v in rows.items())))
        if rows else ("empty", "publisher not in Google's sellers.json"))


def _judge_app(d):
    dev = d.get("developer") or {}
    if not dev:
        return "empty", _short(d.get("note") or "no developer record")
    return "ran", _short("app developer: " + ", ".join(
        str(dev[k]) for k in ("name", "legal_name", "email", "phone", "website") if dev.get(k)))


def _judge_apimap(d):
    hosts = [f"{b.get('host')} ({b.get('relation')})" for b in d.get("backends") or []]
    return (("ran", _short(f"page calls {len(hosts)} backend(s): {', '.join(hosts)}")) if hosts
            else ("empty", "the page made no API call while loading"))


def _judge_discord(d):
    if d.get("status") == "not_found":
        return "empty", "Discord invite unknown to Discord and to the invite index (expired or never real)"
    if d.get("status") != "ok":
        return "retry", _short(d.get("skipped") or "Discord invite: no source answered")
    srv = d.get("server") or {}
    if not srv.get("id"):
        return "empty", "Discord invite to a group chat or a friend request, not to a server"
    by = (d.get("inviter") or {}).get("username")
    state = {True: "live", False: "dead"}.get(d.get("live"), "state unknown")
    return "ran", _short(f"Discord invite ({state}) → server {srv.get('name')} [{srv['id']}], created "
                         f"{str(srv.get('created_at'))[:10]}, {srv.get('members')} members"
                         + (f"; invite made by {by}" if by else ""))


_AUTO_JUDGES = {"threat-check": _judge_threat, "msftrecon": _judge_msft, "traffic": _judge_traffic,
                "username": _judge_username, "search-pivot": _judge_search, "sellers": _judge_sellers,
                "app-developer": _judge_app, "api-map": _judge_apimap, "discord": _judge_discord}


_TG_ABSENT = ("UsernameNotOccupied", "UsernameInvalid", "No user has", "Nobody is using")


def _judge_telegram(data):
    """`telegram age` → (outcome, summary). No session is `unavailable` (lead stays open); a
    username nobody holds is `empty`; FloodWait or any other failure is `retry`."""
    rows = [r for r in data.get("results") or [] if isinstance(r, dict)]
    if data.get("skipped") or (rows and all(r.get("skipped") for r in rows)):
        why = data.get("skipped") or rows[0].get("skipped")
        return "unavailable", _short(f"telegram: {why} — @username → id needs the research session")
    if data.get("error") or not rows:
        return "retry", _short(data.get("error") or "telegram age returned no rows")
    summary = _short("; ".join(str(r.get("summary") or "") for r in rows), 400)
    if any(r.get("id") is not None for r in rows):
        return "ran", summary
    if all(any(m in str(r.get("error") or "") for m in _TG_ABSENT) for r in rows):
        return "empty", summary
    return "retry", summary


TG_COLLECTOR = "enrichment_run/telegram_age"


def _telegram_facts(case_dir, key, data, kb_root=None):
    """KB facts for a resolved handle: its numeric id and its creation date (estimate or
    Telegram's own). add_fact only — an id or an account age is never a same-operator edge."""
    kb_dir = os.path.join(HERE, "kb")
    if kb_dir not in sys.path:
        sys.path.insert(0, kb_dir)
    try:
        from knowledge_base import KB
        from selector_types import kb_key
        kb = KB(kb_root or os.path.join(ROOT, os.environ.get("HARNESS_KB", "knowledge")),
                case=case_dir)
    except Exception as exc:  # noqa: BLE001 — the enrichment artifact is the record; KB best-effort
        print(f"   enrichment {key}: KB facts not written ({type(exc).__name__}: {exc})")
        return 0
    when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    case = os.path.basename(os.path.normpath(case_dir))
    ref = "/".join(("cases", case, "enrichment", os.path.basename(_artifact(case_dir, key))))
    n = 0
    for r in (data or {}).get("results") or []:
        if not isinstance(r, dict) or r.get("id") is None:
            continue
        et, ev = kb_key("telegram", str(r.get("target") or ""))
        kb.add_fact(et, ev, "telegram_account",
                    {"id": r["id"], "peer_id": r.get("peer_id"), "type": r.get("type"),
                     "usernames": r.get("usernames"), "case": case},
                    "telegram", TG_COLLECTOR, when, "high", ref)
        est = r.get("created_estimate") or {}
        if est.get("estimate"):
            kb.add_fact(et, ev, "telegram_created",
                        {"date": est["estimate"], "range": est.get("range"),
                         "error_days": est.get("error_days"), "confidence": est.get("confidence"),
                         "extrapolated": est.get("extrapolated"), "basis": "id_estimate",
                         "case": case},
                        "telegram", TG_COLLECTOR, when,
                        "medium" if est.get("confidence") == "high" else "low", ref)
        elif (r.get("created") or {}).get("date"):
            kb.add_fact(et, ev, "telegram_created",
                        {"date": r["created"]["date"], "basis": "telegram_date",
                         "note": r["created"].get("note"), "case": case},
                        "telegram", TG_COLLECTOR, when, "high", ref)
        n += 1
    return n


#: lead outcome -> execution-outcome status (wp_exhaust vocabulary). `retry` is a FAILED step —
#: error, or timed_out when the child was killed at the ceiling — never collected-empty.
_STATUS_OF = {"ran": "ran", "empty": "empty", "retry": "error",
              "unavailable": "skipped_no_key", "held": "skipped_policy"}


def _execution_outcome(outcome, summary, policy="", returncode=None, elapsed=None):
    status = _STATUS_OF.get(outcome, "error")
    if status == "error" and returncode == 124:
        status = "timed_out"
    reason = policy if status == "skipped_policy" else ("" if status in ("ran", "empty") else summary)
    return wp_exhaust.outcome(status, reason, elapsed)


def _index_row(case_dir, key, outcome, summary, execution=None):
    path = _artifact(case_dir, key)
    row = {"outcome": outcome, "summary": _short(summary)}
    if os.path.isfile(path):
        row["file"] = os.path.basename(path)
    if execution:                       # additive: status / reason / elapsed_s (+ at)
        row.update({k: execution[k] for k in ("status", "reason", "elapsed_s", "at")})
    return row


def _update_index(case_dir, key, outcome, summary, execution=None):
    index = _load_index(case_dir)
    index["leads"][key] = _index_row(case_dir, key, outcome, summary, execution)
    _write_index(case_dir, index)


def _lead_ops(lead):
    return [step.get("op") for step in (lead.get("run") or [])]


def _all_runnable_leads(case_dir):
    leads = {}
    raw = os.path.join(case_dir, "raw")
    for name in sorted(os.listdir(raw)) if os.path.isdir(raw) else ():
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(raw, name), encoding="utf-8") as fh:
                obj = json.load(fh)
            case_state._enrichment_leads_from_raw(obj, leads)
        except Exception:
            continue
    return {v["key"]: v for v in leads.values() if v.get("run")}


def _legacy_can_reopen(lead, free_only, constraints, defer_metered):
    ops = _lead_ops(lead)
    if defer_metered and any(op in METERED for op in ops):
        return False
    if (free_only or constraints.get("no_spend")) and any(op in METERED for op in ops):
        return False
    return all(_keys(op) for op in ops)


def _reopen_legacy(case, case_dir, free_only, constraints, defer_metered, reopen_legacy=False):
    st = case_state.load_state(case)
    done = case_state._done_map(st)
    if not done:
        return [], []
    index = _load_index(case_dir)["leads"]
    leads = _all_runnable_leads(case_dir)
    reopened, ambiguous = [], []
    for key, reason in list(done.items()):
        if reason not in ("skipped", "unavailable"):
            continue
        if key in index or key not in leads:
            continue
        if not _legacy_can_reopen(leads[key], free_only, constraints, defer_metered):
            continue
        if os.path.isfile(_artifact(case_dir, key)) or reopen_legacy:
            done.pop(key, None)
            reopened.append(key)
        else:
            ambiguous.append(key)
    if reopened:
        st["enrichment_done"] = done
        case_state.save_state(case, st)
    return reopened, ambiguous


def _missing_key_summary(ops):
    missing = []
    for op in ops:
        if op in KEY_ENVS and not _keys(op):
            missing.append(f"{op}: set one of {', '.join(KEY_ENVS[op])}")
    return "; ".join(missing) or "required key unavailable"


def _invoke(invoke, op, argv, case_dir, hide_env=None):
    """A runner that RAISES is a failed step (retry, status error) — not a crash of the whole
    case, and never a silent empty."""
    try:
        return invoke(op, argv, case_dir, hide_env=hide_env)
    except Exception as exc:  # noqa: BLE001
        return {"returncode": 1, "error": f"{op} raised {type(exc).__name__}: {exc}", "credits": []}


def _run_step(invoke, case_dir, record, step):
    op, argv = step.get("op"), step.get("argv")
    if op not in SCRIPTS or not isinstance(argv, list):
        return "retry", "invalid runner step", False
    step_key = json.dumps([op, argv], ensure_ascii=False)
    previous = record["steps"].get(step_key) or {}
    if previous.get("outcome") in FINAL_OUTCOMES:
        return previous["outcome"], previous.get("summary") or f"{op} memoized", False
    memo = previous.get("memo") or {}
    if op == "email-deep":
        if all(name in _email_completed(memo) for name in EMAIL_METERED):
            outcome = _email_outcome(memo)
            summary = _email_summary(memo)
            record["steps"][step_key] = {"outcome": outcome, "summary": summary, "memo": memo}
            return outcome, summary, True
        if memo and not _email_pending_have_key(memo):
            summary = _email_summary(memo) + "; pending keyed steps unavailable"
            record["steps"][step_key] = {"outcome": "unavailable", "summary": _short(summary),
                                         "memo": memo}
            return "unavailable", _short(summary), True
        response = _invoke(invoke, op, argv, case_dir, hide_env=_email_hide_env(memo))
        outcome, summary, memo = _judge(op, response, memo)
        record["steps"][step_key] = {"outcome": outcome, "summary": summary, "memo": memo, **response}
    else:
        response = _invoke(invoke, op, argv, case_dir)
        outcome, summary, _ = _judge(op, response, argv=argv)
        record["steps"][step_key] = {"outcome": outcome, "summary": summary, **response}
        if op == "telegram" and outcome == "ran":
            _telegram_facts(case_dir, record["key"], response.get("data"))
    _save(_artifact(case_dir, record["key"]), record)
    credits = (record["steps"].get(step_key) or {}).get("credits") or []
    if credits:
        print(f"   credits {record['key']}: " + ", ".join(
            f"{r['provider']}/{r['action']} ~{r['credits']}" for r in credits))
    return outcome, summary, True


_VIA_STEP = {"hudsonrock": "hudsonrock", "intelx": "intelx_search"}   # vendor -> email-deep memo step
LEAK_COLLECTOR = "enrichment_run/leak_fanout"


def _leak_cell(row, done_reason, key):
    """(state, reason) for one runnable vendor leg from its index row: hit | clean | not_consulted."""
    if not row:
        if done_reason in FINAL_OUTCOMES:
            return ("hit" if done_reason == "ran" else "clean"), f"closed as {done_reason} ({key})"
        if done_reason:
            return "not_consulted", f"closed as {done_reason} by analyst/legacy state ({key})"
        return "not_consulted", "not run yet — lead open"
    outcome, summary = row.get("outcome"), row.get("summary") or ""
    if outcome == "ran":
        return "hit", summary
    if outcome == "empty":
        return "clean", summary
    if outcome == "held":
        return "not_consulted", f"[{row.get('reason') or 'spend posture'}] {summary}"
    if outcome == "unavailable":
        return "not_consulted", f"missing key / unsupported: {summary}"
    return "not_consulted", f"error, retryable: {summary}"


def _email_memo(case_dir, key, email):
    rec = _load(_artifact(case_dir, key), key)
    step = rec["steps"].get(json.dumps(["email-deep", [email]], ensure_ascii=False)) or {}
    return step.get("memo") or {}


def _email_deep_cell(row, done_reason, key, memo):
    """deep_profile's own cell: a finished chain is a hit when ANY metered step found rows."""
    state, reason = _leak_cell(row, done_reason, key)
    if state == "hit":           # email-deep `ran` = every keyed step done, not "found something"
        hits = sum(int((memo.get(n) or {}).get("hits") or 0) for n in EMAIL_METERED)
        state = "hit" if hits else "clean"
    return state, reason


def _via_cell(row, done_reason, key, memo, vendor):
    """A vendor deep_profile sends for an email (never bought twice): read from its memo."""
    sub = memo.get(_VIA_STEP.get(vendor, vendor)) or {}
    st = sub.get("state")
    if st == "done":
        hits = int(sub.get("hits") or 0)
        return ("hit" if hits else "clean"), f"via deep_profile: {vendor} hits={hits}"
    if st:
        return "not_consulted", f"via deep_profile: {vendor} {st} ({sub.get('status') or '?'})"
    state, reason = _leak_cell(row, done_reason, key)
    if state in ("hit", "clean"):
        return "not_consulted", f"via deep_profile: no {vendor} step recorded"
    return "not_consulted", f"via deep_profile — {reason}"


def leak_coverage(case, case_dir=None, kb_root=None):
    """Per-selector × per-vendor leak coverage for every CONFIRMED selector (case_state.
    leak_selectors). Writes enrichment/leak_coverage.json and records consulted results (hit /
    clean) as KB EXPOSURE FACTS (attribute leak_exposure) — never edges, never attribution."""
    case_dir = case_dir or case_state._case_dir(case)
    index = _load_index(case_dir)["leads"]
    done = case_state._done_map(case_state.load_state(case))
    rows = []
    for sel in case_state.leak_selectors(case):
        plan = case_state.leak_vendor_plan(sel["type"], sel["value"])
        for vendor in case_state.LEAK_VENDORS:
            step = plan.get(vendor) or {"na": "not planned"}
            if step.get("na"):
                state, reason, key = "not_consulted", f"n/a: {step['na']}", ""
            elif step.get("via"):
                via = plan.get(step["via"]) or {}
                key = via.get("key", "")
                memo = _email_memo(case_dir, key, sel["value"]) if key else {}
                state, reason = _via_cell(index.get(key), done.get(key), key, memo, vendor)
            else:
                key = step["key"]
                if step["op"] == "email-deep":
                    state, reason = _email_deep_cell(index.get(key), done.get(key), key,
                                                     _email_memo(case_dir, key, sel["value"]))
                else:
                    state, reason = _leak_cell(index.get(key), done.get(key), key)
            rows.append({"type": sel["type"], "selector": sel["value"], "origin": sel["origin"],
                         "vendor": vendor, "state": state, "reason": _short(reason, 200),
                         "lead": key})
    doc = {"case": str(case), "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "vendors": list(case_state.LEAK_VENDORS), "rows": rows}
    _save(os.path.join(case_dir, "enrichment", "leak_coverage.json"), doc)
    _leak_facts(case, case_dir, rows, kb_root)
    return doc


def _leak_facts(case, case_dir, rows, kb_root=None):
    consulted = [r for r in rows if r["state"] in ("hit", "clean")]
    if not consulted:
        return 0
    kb_dir = os.path.join(HERE, "kb")
    if kb_dir not in sys.path:
        sys.path.insert(0, kb_dir)
    try:
        from knowledge_base import KB
        from selector_types import kb_key
        kb = KB(kb_root or os.path.join(ROOT, os.environ.get("HARNESS_KB", "knowledge")),
                case=case_dir)
    except Exception as exc:  # noqa: BLE001 — coverage JSON is the record; the KB is best-effort
        print(f"   leak coverage: KB facts not written ({type(exc).__name__}: {exc})")
        return 0
    when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    ref = "/".join(("cases", os.path.basename(os.path.normpath(case_dir)), "enrichment",
                    "leak_coverage.json"))
    for r in consulted:
        et, ev = kb_key(r["type"], r["selector"])
        kb.add_fact(et, ev, "leak_exposure",
                    {"vendor": r["vendor"], "state": r["state"], "detail": r["reason"],
                     "case": str(case)},
                    r["vendor"], LEAK_COLLECTOR, when, "medium", ref)
    return len(consulted)


def _print_coverage(doc):
    rows = doc.get("rows") or []
    if not rows:
        print("   leak coverage: no confirmed selector in this case yet")
        return
    print(f"   leak coverage ({len({(r['type'], r['selector']) for r in rows})} confirmed "
          "selector(s); hit | clean | not_consulted — exposure, not attribution):")
    for r in rows:
        print(f"     {r['type']:8} {r['selector'][:48]:48} {r['vendor']:12} {r['state']:13} {r['reason']}")


def _audit():
    """harness/audit.py (the approval-mode policy and the tool-call ledger), or None."""
    try:
        harness = os.path.join(ROOT, "harness")
        if harness not in sys.path:
            sys.path.append(harness)
        import audit
        return audit
    except Exception:  # noqa: BLE001 — no ledger module: auto approval is not available either
        return None


def _auto_classes(case):
    """The APPROVAL_CLASSES a case approves on its own: all of them when the mode the run RECORDED
    (state.json `approval_mode`) is "auto"; none in review mode, when nothing was recorded (a
    standalone `intel.py enrich`), or when the ledger cannot be written. A class naming an
    auto-gated tool (tool_policy.json auto_mode.gated_tools) never qualifies."""
    try:
        mode = str(case_state.load_state(case).get("approval_mode") or "")
    except Exception:  # noqa: BLE001
        return set()
    audit = _audit() if mode == "auto" else None
    if audit is None:
        return set()
    return {c for c in APPROVAL_CLASSES if c not in audit.AUTO_GATED}


def _ledger_auto_approval(case, lead):
    """One tool-call ledger line per auto-approved lead, written BEFORE the lead runs."""
    audit = _audit()
    if audit is None:
        return
    audit.record("enrich_approve", {"class": lead.get("approval"), "lead": lead.get("key"),
                                    "value": lead.get("value")},
                 allowed=True, reason="", classes=["auto-approved"], case=str(case),
                 phase="enrich-auto",
                 extra={"approved_by": "auto", "approved_at": time.strftime(
                     "%Y-%m-%dT%H:%M:%SZ", time.gmtime())})


def _target_held(passive, hostile):
    """Why a leg that loads the investigated site must wait, or '' when it may run."""
    if passive:
        return "passive"
    if hostile:
        import wp_common  # noqa: F401 — installs the egress pool, which proxy_active() reads
        import wp_netguard
        if not wp_netguard.proxy_active():
            return "hostile_no_proxy"
    return ""


def run_case(case, free_only=False, passive=False, call=None, defer_metered=False, reopen_legacy=False,
             leak_only=False, approve=(), hostile=False):
    """Run eligible leads once; checkpoint results and close only accounted-for legs.

    `passive` never blocks third-party lookups; it holds only a leg that loads the investigated
    site (`touches_target`), which `hostile` allows through a proxy alone. Non-executable
    dork/secret query leads remain open for the slash-command agent to execute and review.
    `leak_only` runs just the leak fan-out leads (the harness's round-1 step). Every run ends by
    writing the per-selector leak coverage table (enrichment/leak_coverage.json). Leads carrying
    an `approval` class run only when that class is in `approve` (the analyst's batch confirm) —
    or, when the case's recorded approval mode is AUTO (state.json `approval_mode`, written by the
    harness from audit.resolve_approval_mode), on their own: each such lead is ledgered in
    tool_calls.jsonl with approved_by=auto before it runs. `--review` / unrecorded → held.
    """
    case_dir = case_state._case_dir(case)
    constraints = _scope(case_dir)
    hold = free_only or constraints.get("no_spend")
    reopened, ambiguous = _reopen_legacy(
        case, case_dir, free_only, constraints, defer_metered, reopen_legacy=reopen_legacy)
    for key in reopened:
        print(f"   enrichment {key}: reopened legacy held/unavailable state")
    if ambiguous:
        print(f"   enrichment: {len(ambiguous)} legacy held/unavailable lead(s) are runnable now but "
              "cannot be distinguished from manual analyst closure; pass --reopen-legacy to reopen")
    no_metered = bool(hold or defer_metered)
    invoke = call or functools.partial(_call, free_only=no_metered)
    results = []
    approve = set(approve or ())
    auto_classes = _auto_classes(case) - approve
    awaiting, auto_ran = {}, {}
    for lead in case_state.frontier(case).get("enrichment_leads", []):
        if leak_only and not lead.get("leak"):
            continue
        run = lead.get("run") or []
        if not run:
            continue
        key = lead["key"]
        ops = _lead_ops(lead)
        if no_metered and lead.get("free_only_argv"):
            run = [{**step, "argv": [*step["argv"], *lead["free_only_argv"]]} for step in run]
        blocked = _target_held(passive, hostile) if lead.get("touches_target") else ""
        policy, rc, t0 = "", None, time.monotonic()
        if lead.get("approval") in auto_classes:
            _ledger_auto_approval(case, lead)
            auto_ran.setdefault(lead["approval"], []).append(lead.get("value") or key)
        if lead.get("approval") and lead["approval"] not in approve | auto_classes:
            reason, policy = "held", "awaiting_approval"
            summary = (f"held: awaiting analyst approval — runs on the research account only after "
                       f"`enrich <case> --approve {lead['approval']}`")
            awaiting.setdefault(lead["approval"], []).append(lead.get("value") or key)
        elif blocked:
            reason, policy = "held", blocked
            summary = ("held: this lookup loads the investigated site — "
                       + ("not in a passive run" if blocked == "passive"
                          else "the case is hostile and no proxy is set"))
        elif defer_metered and any(op in METERED for op in ops):
            reason, policy = "held", "defer_metered"
            summary = "held: default loop defers metered enrichment; rerun full/keyed collection"
        elif hold and any(op in METERED for op in ops):
            reason, policy = "held", ("free_only" if free_only else "no_spend")
            why = "free-only posture" if free_only else "case no_spend constraint"
            summary = f"held: {why} blocks metered enrichment; lead remains open"
        elif any(not _keys(op) for op in ops):
            reason = "unavailable"
            summary = _missing_key_summary(ops)
        else:
            path = _artifact(case_dir, key)
            record = _load(path, key)
            reason = "empty"
            summaries = []
            for step in run:
                outcome, summary, _changed = _run_step(invoke, case_dir, record, step)
                summaries.append(summary)
                if outcome in ("retry", "unavailable", "held"):
                    reason = outcome
                    rc = (record["steps"].get(json.dumps([step.get("op"), step.get("argv")],
                                                          ensure_ascii=False)) or {}).get("returncode")
                    policy = "memoized step held" if outcome == "held" else ""
                    break
                if outcome == "ran":
                    reason = "ran"
            summary = "; ".join(s for s in summaries if s) or f"{key} completed"
        execution = _execution_outcome(reason, summary, policy, rc, time.monotonic() - t0)
        _update_index(case_dir, key, reason, summary, execution)
        if reason in FINAL_OUTCOMES:
            case_state.mark_enrichment_done(case, [key], reason)
        results.append({"key": key, "reason": reason, "status": execution["status"],
                        "summary": _short(summary)}
                       | ({"approved_by": "auto"} if lead.get("approval") in auto_classes else {}))
        print(f"   enrichment {key}: {reason} [{execution['status']}]"
              + (" (open for later run)" if reason not in FINAL_OUTCOMES else ""))
    remaining = len(case_state.frontier(case).get("enrichment_leads", []))
    print(f"   enrichment: {len(results)} handled; {remaining} lead(s) still open "
          "(query-only, held, unavailable, and retryable leads require later review/run)")
    for cls, values in auto_ran.items():
        print(f"   enrichment: AUTO mode — {len(values)} {cls} lead(s) approved (approved_by=auto, "
              f"ledgered in tool_calls.jsonl): {', '.join(values)}")
    for cls, values in awaiting.items():
        print(f"   enrichment: {len(values)} {cls} lead(s) AWAITING APPROVAL — {', '.join(values)}. "
              f"Ask the analyst; on yes run: intel.py enrich {case} --approve {cls}")
    try:
        _print_coverage(leak_coverage(case, case_dir))
    except Exception as exc:  # noqa: BLE001 — the table is a report; a failure never fails the run
        print(f"   leak coverage: not computed ({type(exc).__name__}: {exc})")
    return results


def main():
    ap = argparse.ArgumentParser(description="Run structured case enrichment leads.")
    ap.add_argument("case")
    ap.add_argument("--free-only", action="store_true", help="hold metered leads")
    ap.add_argument("--passive", action="store_true",
                    help="third-party passive enrichment stays allowed; reserved for hostile egress")
    ap.add_argument("--reopen-legacy", action="store_true",
                    help="reopen old skipped/unavailable state rows that lack runner index evidence")
    ap.add_argument("--leak-only", action="store_true",
                    help="run only the leak/stealer fan-out leads on confirmed selectors")
    ap.add_argument("--approve", action="append", choices=APPROVAL_CLASSES, default=[],
                    help="run the held approval leads of this class (the analyst confirmed the batch)")
    a = ap.parse_args()
    import intel  # noqa: E402 — the pipeline's env resolver is the one key store
    intel._load_env()
    run_case(a.case, free_only=a.free_only, passive=a.passive,
             reopen_legacy=a.reopen_legacy, leak_only=a.leak_only, approve=a.approve)

if __name__ == "__main__":
    main()
