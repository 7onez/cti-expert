#!/usr/bin/env bash
# audit.sh — structural drift + leak gate for cti-expert.
#
# Stdlib/grep only (no claude_agent_sdk, no venv needed), so it runs in plain CI and locally in
# seconds. The one exception is §10: where a Python with claude_agent_sdk exists (the skill venv),
# the SDK-dependent engine tests run under it; without one they are skipped loudly.
# Catches the failure modes CLAUDE.md's rules exist to prevent: leaked case data (RULE 1), a
# collector shim silently turned back into a copy (RULE 4), a DISPATCH op with no script behind it,
# a doc count that drifted from reality (RULE 3), and a regression in the shared collector core.
#
#   bash scripts/audit.sh          # exit 0 = clean, non-zero = a gap listed above
set -uo pipefail
root="$(git rev-parse --show-toplevel)"; cd "$root"
# The gate runs entry points (dispatcher, MCP server) as tests: never let one start a real
# background update of the machine's tools (scripts/autoupdate.py).
export CTI_AUTOUPDATE=0
fail=0
note(){ printf '  %s\n' "$1"; }
bad(){ printf '  FAIL: %s\n' "$1"; fail=1; }
# TESTS ARE LOCAL-ONLY: tests/, intel_engine/tests/, intel_engine/tools/eval/ and every test_*.py
# are gitignored and never pushed. A checkout without them (CI, a fresh clone) skips the test
# sections LOUDLY; a working copy that has them runs every one and still fails on a missing file.
has_root_tests=0;   [ -d tests ] && has_root_tests=1
has_engine_tests=0; [ -d intel_engine/tests ] && has_engine_tests=1

echo "== 1. leak check (RULE 1) =="
# Two passes, because they answer different questions.
#
# DIFF pass — what this commit ADDS. Added lines only: a `-` line is a leak leaving, and refusing
# that made the gate self-locking (the only way to remove a leaked value was --no-verify, i.e. the
# gate pushed you toward the exact bypass it exists to prevent). Locally this scans your staged
# changes; in CI it is empty (nothing staged) and the workflow's own step scans the PR diff.
if bash scripts/leakcheck.sh >/tmp/audit_lk 2>&1; then
  note "clean (staged diff)"
else
  cat /tmp/audit_lk; bad "leakcheck found newly-added case data"
fi
# TREE pass — what is ALREADY there. The diff pass can only ever see lines someone touched, so a
# leak that predates the hook lives forever in a file nobody edits. This scans every tracked text
# file. Four such values survived for months exactly this way, in usage examples nobody had reason
# to open. Skips binaries; the file mode reads whole files, not a diff.
lkfiles="$(git ls-files | grep -vE '\.(png|jpg|jpeg|gif|svg|pdf|ico|woff2?|zip|gz|tgz)$')"
if [ -n "$lkfiles" ] && bash scripts/leakcheck.sh $lkfiles >/tmp/audit_lk2 2>&1; then
  note "clean (all $(printf '%s\n' "$lkfiles" | wc -l | tr -d ' ') tracked text files)"
else
  cat /tmp/audit_lk2; bad "leakcheck found case data already present in a tracked file"
fi

echo "== 2. every DISPATCH op resolves to a script (no dangling command, RULE 3) =="
python3 - <<'PY' || fail=1
import re, os, sys
src = open("scripts/backend/intel.py").read()
m = re.search(r"DISPATCH\s*=\s*\{(.*?)\n\}", src, re.S)
ops = re.findall(r'"([a-z-]+)":\s*\("([^"]+)"', m.group(1))
# Ops backed by the local-only eval harness resolve only where that harness exists.
local_only = [(o, s) for o, s in ops if s.startswith("tools/eval/")
              and not os.path.isdir("intel_engine/tools/eval")]
miss = [(o, s) for o, s in ops if (o, s) not in local_only
        and not os.path.isfile(os.path.join("intel_engine", s))]
print(f"  {len(ops)} ops, {len(ops) - len(miss) - len(local_only)} resolve to a real script")
for o, s in local_only:
    print("  SKIPPED (local-only test harness absent):", o, "->", s)
for o, s in miss:
    print("  FAIL missing:", o, "->", s)
sys.exit(1 if miss else 0)
PY

echo "== 3. every dual-layer collector is ONE canonical + ONE shim, and STRUCTURE.md says which (RULE 4) =="
# Checked as a PAIR, not as a fixed list of which-side-is-the-shim: whichever layer holds the
# canonical is an implementation detail that legitimately changes (pivot_extract's facade has to
# sit beside the wp_* siblings it imports by bare name, so its shim is the scripts/ copy, while
# cdn_ranges' is the other way round). What must NEVER change is the invariant — exactly one
# real implementation and one re-export. Two copies is the drift RULE 4 exists to stop; two shims
# means the import chain has no implementation at all. Pinning the direction instead of the
# invariant makes this check fail on a correct refactor and stay silent on a real regression.
#
# The pair list is DERIVED — every basename present in both layers — because a hand-kept list
# went stale (it named 7 of 9). The STRUCTURE.md table between the shim-table markers is then
# compared with what is on disk, so the document contributors are told to trust cannot drift.
python3 - <<'PY' || fail=1
import os, re, sys
ENG, SCR = "intel_engine/WebPivot/tools", "scripts/webpivot"
def stems(d):
    return {f[:-3] for f in os.listdir(d) if f.endswith(".py")}
def is_shim(p):
    with open(p, encoding="utf-8") as fh:
        src = fh.read()
    return src.count("\n") < 25 and "spec_from_file_location" in src
bad, canon = [], {}
for name in sorted(stems(ENG) & stems(SCR)):
    sides = {d: is_shim(f"{d}/{name}.py") for d in (ENG, SCR)}
    n_shim = sum(sides.values())
    if n_shim == 1:
        canon[name] = next(d for d, shim in sides.items() if not shim)
        print(f"  shim ok: {name} (canonical: {canon[name]}/{name}.py)")
    elif n_shim == 0:
        bad.append(f"{name}: BOTH layers are copies — the shim was turned back into a duplicate")
    else:
        bad.append(f"{name}: BOTH layers are shims — no implementation behind the re-export")
doc = {}
m = re.search(r"<!-- shim-table:begin -->(.*?)<!-- shim-table:end -->",
              open("STRUCTURE.md", encoding="utf-8").read(), re.S)
if not m:
    bad.append("STRUCTURE.md: shim-table markers missing — the layout table cannot be checked")
else:
    for row in m.group(1).splitlines():
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        if len(cells) != 3 or not cells[1].startswith("`"):
            continue                                    # header / separator rows
        for name in re.findall(r"`([a-z_]+)`", cells[0]):
            doc[name] = cells[1].strip("`").rstrip("/")
    for name in sorted(set(canon) - set(doc)):
        bad.append(f"{name}: dual-layer collector missing from the STRUCTURE.md shim table")
    for name in sorted(set(doc) - set(canon)):
        bad.append(f"{name}: listed in the STRUCTURE.md shim table but is not a canonical+shim pair on disk")
    for name in sorted(set(doc) & set(canon)):
        if doc[name] != canon[name]:
            bad.append(f"{name}: STRUCTURE.md says canonical is {doc[name]}/, the files say {canon[name]}/")
    if not bad:
        print(f"  STRUCTURE.md shim table matches the files ({len(canon)} pairs)")
for b in bad:
    print("  FAIL:", b)
sys.exit(1 if bad else 0)
PY

echo "== 3b. collection HTTP goes through wp_http, the User-Agent through wp_ua; vendored JS/markup stays network-free =="
# A new client that opens its own connection gets its own answer to the questions wp_http exists to
# answer once (which User-Agent, what an HTTP error means, what a dropped connection means), and a
# hard-coded User-Agent goes stale on its own schedule. Both are read from each file's SYNTAX TREE,
# so a mention in a comment or docstring never counts. The exceptions are data, each with a reason:
# scripts/references/http_allowlist.json. An entry that no longer matches fails too.
python3 - <<'PY' || fail=1
import ast, json, re, subprocess, sys
ALLOW = "scripts/references/http_allowlist.json"
UA_NAME = re.compile(r"^(UA|_UA|USER_AGENT|DEFAULT_UA|_[A-Z]+_UA|[A-Z]+_UA)$")
OPENERS = ("urlopen", "build_opener")

def scan(path):
    """-> (transport_lines, ua_lines). Transport = any reference to urllib's urlopen /
    build_opener (a call, an alias, an import by name). UA = a hard-coded User-Agent string."""
    try:
        tree = ast.parse(open(path, encoding="utf-8").read(), path)
    except SyntaxError as e:
        return [f"syntax error: {e}"], []
    doc = {id(n.value) for n in ast.walk(tree)
           if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    def s(n):
        return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None
    transport, ua = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and n.attr in OPENERS:
            transport.add(n.lineno)
        elif isinstance(n, ast.Name) and n.id in OPENERS:
            transport.add(n.lineno)
        elif isinstance(n, ast.ImportFrom) and any(a.name in OPENERS for a in n.names):
            transport.add(n.lineno)
        elif isinstance(n, ast.Call):
            f = n.func
            if (isinstance(f, ast.Attribute) and f.attr == "add_header" and len(n.args) == 2
                    and (s(n.args[0]) or "").lower() == "user-agent" and s(n.args[1]) is not None):
                ua.add(n.lineno)
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if k is not None and (s(k) or "").lower() == "user-agent" and s(v) is not None:
                    ua.add(v.lineno)
        elif isinstance(n, ast.Assign) and s(n.value) is not None:
            if any(isinstance(t, ast.Name) and UA_NAME.match(t.id) for t in n.targets):
                ua.add(n.lineno)
        elif (isinstance(n, ast.Constant) and isinstance(n.value, str)
              and "Mozilla/5.0" in n.value and id(n) not in doc):
            ua.add(n.lineno)
    return sorted(transport), sorted(ua)

try:
    allow = json.load(open(ALLOW, encoding="utf-8"))
except Exception as e:
    print(f"  FAIL: {ALLOW} unreadable ({e})")
    sys.exit(1)
ok_t = {k: v for k, v in (allow.get("direct_transport") or {}).items() if not k.startswith("_")}
ok_u = {k: v for k, v in (allow.get("ua_literal") or {}).items() if not k.startswith("_")}
files = subprocess.run(["git", "ls-files", "*.py"], capture_output=True, text=True).stdout.split()
bad, seen_t, seen_u = [], set(), set()
for path in files:
    t, u = scan(path)
    if t:
        seen_t.add(path)
        if path not in ok_t:
            bad.append(f"{path}:{t[0]} opens its own connection — use wp_http.request (an API) or "
                       f"wp_net.fetch (a page), or list it in {ALLOW} with the reason")
    if u:
        seen_u.add(path)
        if path not in ok_u:
            bad.append(f"{path}:{u[0]} hard-codes a User-Agent — read wp_ua.DEFAULT_UA, or list it "
                       f"in {ALLOW} and in fetch_profile.json -> ua_exceptions")
for kind, listed, seen in (("direct_transport", ok_t, seen_t), ("ua_literal", ok_u, seen_u)):
    for path, reason in sorted(listed.items()):
        if not str(reason).strip():
            bad.append(f"{ALLOW}: {kind} entry {path} has no reason")
        if path not in seen:
            bad.append(f"{ALLOW}: {kind} entry {path} no longer applies — remove it")
for b in bad:
    print("  FAIL:", b)
if not bad:
    print(f"  {len(files)} files: {len(seen_t)} documented direct-transport, "
          f"{len(seen_u)} documented User-Agent exceptions; everything else uses wp_http / wp_ua")
sys.exit(1 if bad else 0)
PY

# The same gate for the vendored JavaScript and markup under scripts/vendor/: the renderers must
# not reach the network, and the HTML they emit must not pull a remote font, script, stylesheet or
# image (a report opened offline would leak its open to that host). Read as TEXT with comments
# blanked out; XML-namespace / JSON-schema URIs and data: URLs never count. The exceptions are the
# vendor_js_network entries {path, pattern, reason} in the same allowlist; a stale entry fails too.
python3 - <<'JSNET' || fail=1
import json, re, subprocess, sys
ALLOW = "scripts/references/http_allowlist.json"
EXTS = (".js", ".mjs", ".cjs", ".html", ".css", ".svg")
NET_MODS = r"(?:node:)?(?:https?|http2|net|tls|dgram|dns(?:/promises)?|undici)"
URL = r"""["']?\s*(?P<url>(?:https?:)?//[^"'\s)>]*)"""
CHECKS = [   # (label, regex, carries a URL to vet)
    ("fetch() call", r"(?<![\w$])fetch\s*\(", False),
    ("XMLHttpRequest", r"\bXMLHttpRequest\b", False),
    ("node http(s) request", r"\bhttps?\.(?:request|get)\s*\(", False),
    ("network module require", r"\brequire\s*\(\s*[\"'`]" + NET_MODS + r"[\"'`]\s*\)", False),
    ("network module import", r"\bimport\b[^;]*?\bfrom\s*[\"']" + NET_MODS + r"[\"']", False),
    ("network module import", r"\bimport\s*\(?\s*[\"'`]" + NET_MODS + r"[\"'`]", False),
    ("dns.lookup", r"\bdns\.lookup\b", False),
    ("WebSocket", r"\bnew\s+WebSocket\b", False),
    ("sendBeacon", r"\bnavigator\.sendBeacon\b", False),
    ("EventSource", r"\bEventSource\b", False),
    ("remote <link href>", r"<link\b[^>]*?\bhref\s*=\s*" + URL, True),
    ("remote <script src>", r"<script\b[^>]*?\bsrc\s*=\s*" + URL, True),
    ("remote <img src>", r"<img\b[^>]*?\bsrc\s*=\s*" + URL, True),
    ("remote CSS @import", r"@import\s+(?:url\(\s*)?" + URL, True),
    ("remote CSS url()", r"\burl\(\s*" + URL, True),
]
CHECKS = [(label, re.compile(rx, re.I if url else 0), url) for label, rx, url in CHECKS]
INERT = re.compile(r"^(?:https?:)?//(?:www\.w3\.org|json-schema\.org)/", re.I)

def _blank(text, a, b):
    """Replace text[a:b] with spaces, keeping newlines so line numbers hold."""
    return text[:a] + re.sub(r"[^\n]", " ", text[a:b]) + text[b:]

def strip_js(src):
    """Blank // and /* */ comments; strings, template literals and regex literals are skipped
    so a '//' inside 'https://…' is never read as a comment."""
    out, i, n, prev = list(src), 0, len(src), ""
    while i < n:
        c = src[i]
        if c in "\"'`":
            j = i + 1
            while j < n and src[j] != c and not (c != "`" and src[j] == "\n"):
                j += 2 if src[j] == "\\" else 1
            i, prev = j + 1, c
        elif src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out[i:j] = [ch if ch == "\n" else " " for ch in src[i:j]]
            i = j
        elif c == "/" and (prev == "" or prev in "(,=:[!&|?{};+-*%<>~^"):
            j, cls = i + 1, False                       # regex literal: skip to its closing /
            while j < n and src[j] != "\n" and (cls or src[j] != "/"):
                if src[j] == "\\":
                    j += 1
                elif src[j] == "[":
                    cls = True
                elif src[j] == "]":
                    cls = False
                j += 1
            i, prev = j + 1, "/"
        else:
            if not c.isspace():
                prev = c
            i += 1
    return "".join(out)

def strip_comments(path, src):
    if path.endswith((".js", ".mjs", ".cjs")):
        return strip_js(src)
    for rx in ((r"<!--.*?-->",) if path.endswith((".html", ".svg")) else ()) + (r"/\*.*?\*/",):
        for m in reversed(list(re.finditer(rx, src, re.S))):
            src = _blank(src, m.start(), m.end())
    return src

def scan(path):
    """-> [(line, label, source line)] for every network call / remote reference in one file."""
    try:
        raw = open(path, encoding="utf-8", errors="replace").read()
    except OSError as e:
        return [(0, f"unreadable ({e})", "")]
    text, lines, hits = strip_comments(path, raw), raw.splitlines(), set()
    for label, rx, has_url in CHECKS:
        for m in rx.finditer(text):
            if has_url and INERT.match(m.group("url")):
                continue
            ln = text.count("\n", 0, m.start()) + 1
            hits.add((ln, label, lines[ln - 1].strip() if ln <= len(lines) else ""))
    return sorted(hits)

try:
    allow = json.load(open(ALLOW, encoding="utf-8"))
    entries = (allow.get("vendor_js_network") or {}).get("entries") or []
except Exception as e:
    print(f"  FAIL: {ALLOW} unreadable ({e})")
    sys.exit(1)
bad, rules = [], []
for k, e in enumerate(entries):
    e = e if isinstance(e, dict) else {}
    path, pat, reason = (str(e.get(f) or "") for f in ("path", "pattern", "reason"))
    if not (path and pat and reason.strip()):
        bad.append(f"{ALLOW}: vendor_js_network entry #{k} needs path, pattern and reason")
        continue
    try:
        rules.append([path, re.compile(pat), 0])
    except re.error as err:
        bad.append(f"{ALLOW}: vendor_js_network entry {path} pattern {pat!r} is not a regex ({err})")
# Tracked plus not-yet-committed (but not gitignored) files: a vendored drop is gated before its commit.
files = [p for p in subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard",
                                    "scripts/vendor"], capture_output=True, text=True).stdout.splitlines()
         if p.endswith(EXTS)]
n_hits = 0
for path in files:
    for ln, label, line in scan(path):
        n_hits += 1
        covering = [r for r in rules if r[0] == path and r[1].search(line)]
        for r in covering:
            r[2] += 1
        if not covering:
            bad.append(f"{path}:{ln} {label}: {line[:120]} — the vendored renderer must stay "
                       f"network-free; remove it, or list it in {ALLOW} -> vendor_js_network with the reason")
for path, rx, used in rules:
    if not used:
        bad.append(f"{ALLOW}: vendor_js_network entry {path} /{rx.pattern}/ no longer applies — remove it")
for b in bad:
    print("  FAIL:", b)
if not bad:
    print(f"  {len(files)} vendored JS/markup files: {n_hits} network reference(s), "
          f"all documented in {ALLOW} -> vendor_js_network")
sys.exit(1 if bad else 0)
JSNET

echo "== 4. @tool count matches CLAUDE.md RULE 3 =="
n="$(grep -cE '^@tool\(' intel_engine/harness/tools.py)"
doc="$(grep -oE 'every .@tool. \(([0-9]+) today' CLAUDE.md | grep -oE '[0-9]+' | head -1)"
if [ "$n" = "$doc" ]; then note "@tool count $n matches CLAUDE.md"; else bad "@tool count is $n but CLAUDE.md says $doc"; fi

echo "== 5. core modules byte-compile =="
if python3 -m py_compile intel_engine/tools/collect_core.py intel_engine/tools/intel.py \
        intel_engine/harness/tools.py 2>/tmp/audit_pc; then note "compile ok"; else cat /tmp/audit_pc; bad "compile failed"; fi

echo "== 5b. no live credential in the committed tree (values, not names) =="
# A pasted key must live in .env (gitignored) only. Match common vendor key SHAPES against every
# tracked file; .env.example is allowed to carry the NAME but never a value after '='.
if git ls-files -z | xargs -0 grep -nE \
     -e '\b(sk|pk)_(live|test)_[A-Za-z0-9]{16,}' \
     -e '\bAKIA[0-9A-Z]{16}\b' \
     -e '\bghp_[A-Za-z0-9]{36}\b' \
     -e '\bxox[abpr]-[A-Za-z0-9-]{20,}' \
     -e '^[A-Z][A-Z0-9_]*(API_)?(KEY|TOKEN|PAT|SECRET|PASSWORD)=[^# ]{16,}' \
     2>/dev/null | grep -v 'scripts/audit.sh'; then
  bad "credential-shaped value in a tracked file — move it to .env"
else
  note "no credential-shaped values in tracked files"
fi

echo "== 6. zero-dep test runners =="
# Tests stub vendor HTTP but the clients still ledger the (mocked) call; that must never land in the
# real MEMORY/api_usage.jsonl — it inflates the Censys/urlscan monthly budgets with phantom credits.
export API_USAGE_LOG="$(mktemp)"   # bare mktemp: portable (BSD/macOS reject a non-X suffix)
# Pin the per-call ceiling LOW for the offline gate: a §6 test that accidentally makes a real
# (sandbox-unreachable) call must fail fast, never wait the 30-min production default. Tests that
# assert the default read it from references/timeouts.json with the env cleared in their own scope.
export CTI_CALL_TIMEOUT=10
# Isolate run-scoped state the tests would otherwise write into the real engine store — the run
# breaker AND the machine-wide egress pacer/cooldown (a stubbed refusal must never cool the real
# archive host), with request spacing off: nothing in §6 reaches the network.
export WAYBACK_GUARD_STATE="$(mktemp -d)/wayback_breaker.json"
export WAYBACK_PACE_STATE="$(mktemp -d)/wayback_pace.json"
export WAYBACK_MIN_INTERVAL=0
if [ "$has_root_tests" = 0 ]; then
  note "SKIPPED (tests/ is local-only and absent from this checkout)"
else
for t in tests/test_collect_core.py tests/test_indicator_classification.py tests/test_third_party_licences.py \
         tests/test_references.py tests/test_no_sample_submission.py tests/test_binary_auto.py \
         tests/test_binary_backend_hosts.py tests/test_binary_rea.py \
         tests/test_email_permute.py tests/test_hooks.py tests/test_data_home.py \
         tests/test_phish_domain_survival.py tests/test_clickfix_detect.py \
         tests/test_html_visibility_analysis.py tests/test_apk_permission_scope.py \
         tests/test_kit_template_fingerprint.py tests/test_render_confirm.py \
         tests/test_phishtrace_features.py tests/test_engine_additions.py \
         tests/test_whois_phone_ingest.py tests/test_wildcard_frontier_guard.py \
         tests/test_title_pivot.py tests/test_case_pipeline_smoke.py \
         tests/test_pipeline_step_timeout.py tests/test_key_alias_registry.py \
         tests/test_house_report_compose.py tests/test_docx_timeline_chart.py \
         tests/test_house_report_risk_sections.py tests/test_house_report_actor_profile.py tests/test_telemetry_baselines.py \
         tests/test_deep_archive.py tests/test_house_report_mo_neighbours.py \
         tests/test_intelx_autofire.py tests/test_shodan_search.py \
         tests/test_build_report_data_privacy.py tests/test_report_json_sections.py tests/test_archive_recovery_hygiene.py \
         tests/test_ioc_exclusion_gate.py tests/test_subdomain_frontier.py tests/test_search_pivot_fallback.py \
         tests/test_proxy.py tests/test_github_harvest.py tests/test_cld_reputation.py \
         tests/test_call_timeout.py tests/test_registrable_psl.py tests/test_landlord_ip.py tests/test_social_handle.py \
         tests/test_archify_blueprint.py tests/test_camofox_engine.py \
         tests/test_email_hygiene_nullmx.py scripts/test_pivot_orchestrator.py tests/test_handle_rarity.py \
         tests/test_osint_tools.py tests/test_cluster_corroboration.py tests/test_social_noise_classification.py \
         tests/test_keyed_feeds.py tests/test_reference_type_infer.py tests/test_query_entity_lookup.py \
         tests/test_dispatcher_fixes.py tests/test_prior_overlap_same_run.py tests/test_cti_driver.py \
         tests/test_mcp_host_targets.py tests/test_loop_spend_label.py tests/test_whois_era_purge.py tests/test_mail_signals.py \
         tests/test_urlscan_dom_recovery.py tests/test_pivot_extract_dom_undecodable.py tests/test_bogon_ip_guard.py \
         tests/test_passivedns_host_normalize.py tests/test_collect_status_lines.py tests/test_android_ua_defaults.py \
         tests/test_proxy_https_connect.py tests/test_whois_pivot_era_guard.py tests/test_wayback_breaker.py \
         tests/test_wayback_exhaust.py tests/test_quarry_bridge.py tests/test_quarry_reuse.py \
         tests/test_extract_accuracy.py tests/test_idn_selectors.py tests/test_ct_client.py \
         tests/test_ct_reporting.py tests/test_cert_queries.py tests/test_register_agents.py \
         tests/test_report_data_hygiene.py tests/test_crypto_reference.py tests/test_osint_industries.py tests/test_filmot.py tests/test_social_search.py tests/test_discord_lookup.py tests/test_api_map.py tests/test_auto_legs.py tests/test_autoupdate.py \
         tests/test_grayhatwarfare.py tests/test_stix_conformance.py tests/test_card_map.py \
         tests/test_exposure_actor.py \
         tests/test_hunt_packages.py tests/test_hunt_rules_yamato.py \
         tests/test_exposure_organisation.py tests/test_suppliers.py tests/test_appliance_scan.py tests/test_telemetry_baseline_render.py \
         tests/test_audit_js_network.py tests/test_phase_budget.py \
         tests/test_hostile_exit_retry.py tests/test_collect_screenshot.py tests/test_snapshot_citations.py \
         tests/test_notice_pack.py \
         tests/test_evidence_images_manifest.py tests/test_house_report_ledger_links.py \
         tests/test_cti_passive_no_live.py tests/test_soft404_baseline.py tests/test_dmarc_misplaced.py \
         tests/test_rotating_cloud_lb.py tests/test_cert_manual_reissue.py tests/test_report_quality_rails.py \
         tests/test_report_brief.py \
         tests/test_tor_history.py tests/test_free_feeds.py tests/test_breach_names.py tests/test_c2pa_check.py \
         tests/test_netguard.py tests/test_dns_egress.py tests/test_egress_report.py; do
  if python3 "$t" >/tmp/audit_t 2>&1; then note "PASS $t"; else cat /tmp/audit_t; bad "$t"; fi
  # EXIT CONTRACT: a §6 file is only a gate if a failure makes it exit nonzero. A file written in the
  # run_eval tuple-`check()` style that never calls check()/exits reports PASS while testing nothing.
  if ! grep -qE 'SystemExit\(|sys\.exit\(' "$t"; then bad "$t has no nonzero-exit path (SystemExit/sys.exit) — it can never redden this gate"; fi
done
fi
# …and prove the shape works: a deliberately failing file MUST redden the same check.
_smoke="$(mktemp)"; printf 'raise SystemExit(1)\n' > "$_smoke"
if python3 "$_smoke" >/dev/null 2>&1; then bad "§6 exit-contract smoke: a failing test file did NOT exit nonzero"; else note "§6 exit-contract smoke: a failing file reddens the gate"; fi
rm -f "$_smoke"

echo "== 7. every hook the plugin registers exists on disk (RULE 3, hook layer) =="
# A hooks.json entry pointing at a script that was moved or renamed fails SILENTLY: Claude Code
# logs it and carries on, so the rail is gone and nothing says so. Resolve each registered path.
if [ -f hooks/hooks.json ]; then
  miss=0
  for p in $(python3 - <<'PY'
import json
d = json.load(open("hooks/hooks.json"))
for groups in d.get("hooks", {}).values():
    for g in groups:
        for h in g.get("hooks", []):
            for a in h.get("args", []):
                if a.startswith("${CLAUDE_PLUGIN_ROOT}/"):
                    print(a.replace("${CLAUDE_PLUGIN_ROOT}/", ""))
PY
  ); do
    if [ -f "$p" ]; then note "hook resolves: $p"; else bad "hooks.json registers a missing script: $p"; miss=1; fi
  done
  [ "$miss" = 0 ] && note "all registered hooks resolve"
else
  bad "hooks/hooks.json missing — the RULE 1 write-time gate and the outbound gate are not wired"
fi

echo "== 8. registered command count matches commands/ across SKILL.md + the 3 READMEs + command reference (RULE 3, command layer) =="
# The drift this catches: a new commands/*.md ships but a doc still advertises the old count or never
# names it (exactly how /cti-proxy slipped past all three READMEs). Compare the architecture-tree
# count and every command basename against each README, and each /slash-name against SKILL.md and
# handbook/command-reference.md (the full command rows moved there; SKILL.md keeps the index).
n_cmd="$(ls commands/*.md 2>/dev/null | wc -l | tr -d ' ')"
cmd_ok=1
for f in README.md README.vi.md README.zh-CN.md; do
  d="$(grep -oE '[0-9]+ (registered slash commands|条已注册斜杠命令)' "$f" | grep -oE '^[0-9]+' | head -1)"
  if [ "$d" = "$n_cmd" ]; then note "$f tree count $d matches commands/ ($n_cmd)"; else bad "$f tree count '$d' != commands/ ($n_cmd)"; cmd_ok=0; fi
  for c in commands/*.md; do
    grep -qF "$(basename "$c")" "$f" || { bad "$f never names $(basename "$c")"; cmd_ok=0; }
  done
done
for c in commands/*.md; do
  s="/$(basename "$c" .md)"
  grep -qF "$s" SKILL.md || { bad "SKILL.md never documents $s"; cmd_ok=0; }
  grep -qF "$s" handbook/command-reference.md || { bad "handbook/command-reference.md never documents $s"; cmd_ok=0; }
done
[ "$cmd_ok" = 1 ] && note "all $n_cmd commands referenced in SKILL.md + handbook/command-reference.md + all 3 READMEs"
# SKILL.md loads in full on every invocation; reference material lives in linked files. Raise the
# ceiling only by moving text out, never by deleting a rule.
skill_max=95000
skill_bytes="$(wc -c < SKILL.md | tr -d ' ')"
if [ "$skill_bytes" -le "$skill_max" ]; then
  note "SKILL.md is $skill_bytes bytes (ceiling $skill_max)"
else
  bad "SKILL.md is $skill_bytes bytes, over the $skill_max ceiling — move reference text to handbook/command-reference.md, handbook/report-export.md, handbook/technique-activation.md, handbook/architecture-reference.md, handbook/case-pipeline-detail.md or scripts/platform-setup.md instead of growing SKILL.md"
fi

echo "== 9. vendored-engine tests (stdlib-only subset) =="
# These 15 live in intel_engine/tests/ and ran NOWHERE in CI until 2026-08-28. That gap let 15
# newly-registered @tools sit outside the context governor across two phases: audit.sh was green
# the whole time because it simply never executed the suite that checks governance. They cost ~1s
# total, so there is no reason for them to be optional — wherever the local-only suite exists.
if [ "$has_engine_tests" = 0 ]; then
  note "SKIPPED (intel_engine/tests/ is local-only and absent from this checkout)"
else
for t in intel_engine/tests/test_dashboard.py intel_engine/tests/test_diagram.py \
         intel_engine/tests/test_docmeta.py intel_engine/tests/test_engage.py \
         intel_engine/tests/test_engage_signup.py \
         intel_engine/tests/test_exhaustion.py intel_engine/tests/test_impersonation.py \
         intel_engine/tests/test_indicator_classification.py intel_engine/tests/test_liveness.py \
         intel_engine/tests/test_misconfig.py intel_engine/tests/test_misp.py \
         intel_engine/tests/test_paths_capture.py intel_engine/tests/test_pssl.py \
         intel_engine/tests/test_evidence_custody.py \
         intel_engine/tests/test_serp.py intel_engine/tests/test_timeline.py \
         intel_engine/tests/test_mcp_server_concurrency.py \
         intel_engine/tests/test_validin_engines.py \
         intel_engine/tests/test_validin_engines_quota_frontier.py \
         intel_engine/tests/test_tool_registry.py intel_engine/tests/test_flag_coercion.py \
         intel_engine/tools/eval/test_webamon_same_kit.py \
         intel_engine/tools/eval/test_enrichment_run.py \
         intel_engine/tools/eval/test_whois_eras.py intel_engine/tools/eval/test_whois_current_parse.py \
         intel_engine/tools/eval/test_frontier_golden.py intel_engine/tools/eval/test_propose.py \
         intel_engine/tools/eval/test_propose_page_selectors.py \
         intel_engine/tools/eval/test_pivot_routes.py intel_engine/tools/eval/test_origin_history.py \
         intel_engine/tests/test_timeline_inputs.py \
         intel_engine/tests/test_cli_backend.py; do
  if [ ! -f "$t" ]; then bad "engine test missing: $t"; continue; fi
  if python3 "$t" >/tmp/audit_e 2>&1; then note "PASS $t"; else tail -5 /tmp/audit_e; bad "$t"; fi
done
fi

echo "== 10. vendored-engine tests needing claude_agent_sdk =="
# test_context_budget.py is the one that catches an @tool escaping the context governor, and
# test_tool_gate.py guards the egress rails — both import the SDK, which system python3 usually
# does not have. So this section looks for a Python that DOES have it, in the same order the MCP
# launch shim uses ($INTEL_PY, the skill venv, the engine's WebPivot venv, then python3), and runs
# the tests under that. They are SKIPPED LOUDLY only when no such Python exists. A skip is
# reported, never silent: a silently-skipped guard is the same as no guard.
sdk_py=""
for cand in "${INTEL_PY:-}" .venv/bin/python3 .venv/bin/python \
            intel_engine/WebPivot/.venv/bin/python3 python3; do
  [ -n "$cand" ] || continue
  if "$cand" -c "import claude_agent_sdk" >/dev/null 2>&1; then sdk_py="$cand"; break; fi
done
if [ "$has_engine_tests" = 0 ]; then
  note "SKIPPED (intel_engine/tests/ is local-only and absent from this checkout)"
elif [ -n "$sdk_py" ]; then
  note "running under $sdk_py"
  for t in intel_engine/tests/test_context_budget.py intel_engine/tests/test_tool_gate.py \
           intel_engine/tests/test_references.py intel_engine/tests/test_case_scope.py \
           intel_engine/tests/test_openai_backend.py intel_engine/tests/test_spend_rails.py \
           intel_engine/tests/test_cross_type_loop.py intel_engine/tests/test_mcp_protocol.py \
           intel_engine/tests/test_snapshot_render.py; do
    if [ ! -f "$t" ]; then bad "engine test missing: $t"; continue; fi
    if "$sdk_py" "$t" >/tmp/audit_e 2>&1; then note "PASS $t"; else tail -5 /tmp/audit_e; bad "$t"; fi
  done
else
  note "SKIPPED (no Python with claude_agent_sdk found) — 9 tests incl. the context-governor check."
  note "  Create the skill venv (scripts/install.sh) or export INTEL_PY=<python with the SDK>."
fi

echo
if [ "$fail" = 0 ]; then echo "AUDIT: clean"; else echo "AUDIT: failures above"; exit 1; fi
