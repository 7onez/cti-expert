#!/usr/bin/env python3
"""
intel.py — cti-expert → intel_engine Tier-2 dispatcher.

One uniform entry point for every engine tool cti-expert shells to when the
optional `intel_engine` backend is present (Tier 2 CLI). It resolves
`$INTEL_HOME` via `backend.py`, runs the right engine script **from the engine
root** (so the engine's own relative paths — `knowledge/`, `WebPivot/tools/…` —
resolve), injects `--kb knowledge` where the tool needs it, and forwards the
remaining arguments — any that names an existing file or directory in the
CALLER's cwd is rewritten to its absolute path first, so `loop CASE seeds.txt`
reads the file you meant. When the backend is absent it prints one clear
note and exits 3 — callers never hand-build `python3 $INTEL_HOME/…` paths.

This is the CLI half of the backend. At Tier 1 the same operations are the typed
MCP tools (`mcp__analyze__*`); prefer those when the `intel` server is connected.
See connectors/intel-backend.md §4–§5.

Recommended runner: `uv run intel.py <op> [args…]`  (stdlib-only; python3 works too)

Examples:
    uv run intel.py kb --stats                       # KB overview
    uv run intel.py kb --entity example.com          # one entity's facts + edges
    uv run intel.py kb --cluster example.com         # domains sharing an indicator
    uv run intel.py kb --shared --min 2              # whole-KB shared indicators
    uv run intel.py recall scam-site.top             # "seen before?" (query.py --entity)
    uv run intel.py risk --case CASE-0001            # NRD / BPH / money-trail scoring
    uv run intel.py reverse-whois --reverse-email owner@x.com --search-type historic --json
    uv run intel.py cert-overlap a.example b.example # TLS/SAN same-operator verdict
    uv run intel.py reference check favicon:123       # BENIGN / SIGNAL / UNKNOWN
    uv run intel.py operators list -v                # confirmed-operator ledger
    uv run intel.py harness status CASE-0001         # whole-case state (IntelHarness)
    uv run intel.py graph case_graph.json out --legend   # IntelGraph diagram
    uv run intel.py report assessment.md out --pdf --docx # IntelReport PDF/DOCX
    uv run intel.py binary ./trader.apk --leads      # BinaryPivot IOC extraction
    uv run intel.py list                             # show the op → script map
    uv run intel.py --dry-run kb --stats            # print the command, don't run it
"""
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
import sys
import os
import subprocess
from importlib.util import find_spec

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import backend  # noqa: E402  (sibling resolver: resolve()/status())


def _ensure_data_home():
    """Link the state stores to the data root (intel_engine/tools/data_home.py) before any op
    reads or writes them. Idempotent; a clone is left as it is. Loaded by path: the engine's
    tools/ directory also holds an `intel` module, so it must not go on sys.path."""
    try:
        import importlib.util
        path = os.path.normpath(os.path.join(HERE, "..", "..", "intel_engine", "tools",
                                             "data_home.py"))
        spec = importlib.util.spec_from_file_location("cti_data_home", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        line = mod.summary(mod.ensure())
        if line:
            print(line, file=sys.stderr)
    except Exception as e:  # noqa: BLE001 — degrade loudly, never block an op
        print(f"WARNING: data root not checked ({e!r})", file=sys.stderr)


for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

# --- egress proxy / rotation: export HTTP(S)_PROXY so every subprocess tool
# this dispatcher spawns (env=dict(os.environ,...)) inherits the same egress ---
def _install_cti_proxy():
    import os as _o, sys as _s
    _b = _o.path.dirname(_o.path.abspath(__file__))
    for _ in range(6):
        _c = _o.path.join(_b, "proxy", "cti_proxy.py")
        if _o.path.isfile(_c):
            _s.path.insert(0, _o.path.dirname(_c))
            try:
                import cti_proxy
                cti_proxy.install()
            except Exception:
                pass
            return
        _p = _o.path.dirname(_b)
        if _p == _b:
            return
        _b = _p
_install_cti_proxy()

# Engine interpreter: $INTEL_PY → the skill's own .venv (`uv pip install -r requirements.txt`) →
# whatever runs this file, when it has the packages → the shared venv scripts/install.sh builds
# (~/.claude/skills/.venv) → whatever runs this file. The commands call plain `python3`, which has
# none of the packages after a normal install: without the shared venv the harness has no Claude SDK
# and a report loses its timeline figure and its Word layout.
def _engine_python() -> str:
    """The Python that has the engine's packages (harness SDK, matplotlib, cairosvg, python-docx)."""
    def inside(venv):
        return next((c for c in (os.path.join(venv, "bin", "python"),
                                 os.path.join(venv, "Scripts", "python.exe")) if os.path.isfile(c)), None)
    complete = all(find_spec(m) for m in ("claude_agent_sdk", "matplotlib"))
    return (os.environ.get("INTEL_PY")
            or inside(os.path.join(backend.SKILL_DIR, ".venv"))
            or (complete and sys.executable)
            or inside(os.path.join(os.path.expanduser("~"), ".claude", "skills", ".venv"))
            or sys.executable or "python3")


PY = _engine_python()

# op → (script relative to $INTEL_HOME, prefix args injected before the caller's).
# The caller's remaining argv is appended verbatim, so new flags need no change here.
# Goal: 100% parity — EVERY standalone engine CLI is reachable. Internal library
# modules (wp_*, noise_filters, schemas, agents, orchestrator, render.py) are imported
# by these tools and are deliberately NOT exposed as ops.
DISPATCH = {
    # ── whole-case pipelines (IntelHarness) ─────────────────────────────
    "pipeline":      ("tools/intel.py",               []),   # deterministic open/status
    "harness":       ("harness/cli.py",               []),   # LLM Collect→Correlate→Assess
    "clusters":      ("tools/intel.py",               ["clusters"]),  # partition a case first —
                                                                      # the unit of judgment is the
                                                                      # CLUSTER, not the case
    "loop":          ("tools/intel.py",               ["loop"]),      # collect→assess to convergence
    "frontier":      ("tools/case_state.py",          ["frontier"]),  # unresolved free/metered gaps
    "propose":       ("tools/case_state.py",          ["propose"]),   # cross-type typed candidates
                                                                      # (read-only JSON, no spend)
    "corpus-search": ("tools/pivot_routes.py",        []),            # one pivot_map route → typed
                                                                      # rows into KB + case nodes
    "reopen":        ("tools/case_state.py",          ["reopen"]),    # re-open on new seeds
    "close":         ("tools/intel.py",               ["close"]),     # close with a disposition; no
                                                                      # expansion until reopen
    "action-log":    ("tools/intel.py",               ["action-log"]),  # notice sent / its result
                                                                        # (contacts nobody)
    "notice":        ("tools/intel.py",               ["notice"]),    # draft action notices from the
                                                                      # stored case (no network)
    "enrichment-done": ("tools/case_state.py",         ["enrichment-done"]),  # close leak/breach/dork leads
    "approve-cohost": ("tools/case_state.py",         ["approve-cohost"]),  # analyst OK to seed + link an
                                                                            # origin IP's co-tenants
    "enrich":        ("tools/intel.py",               ["enrich"]),  # run structured identity/OSINT leads
    "cti":           ("tools/intel.py",               ["cti"]),  # recall->collect->enrich->frontier/
                                                                  # loop->JSON summary, one call
    "quarry":        ("tools/quarry_bridge.py",       []),   # reuse or run a Quarry scan, wait, import
    "scope":         ("harness/case_scope.py",        []),   # intake: no-touch class, victim owner
    # ── acquire / collect (WebPivot engine collectors) ──────────────────
    "pivot-extract": ("WebPivot/tools/pivot_extract.py", []),
    "fallback":      ("tools/fallback_probe.py",      ["--kb", "knowledge"]),
    "whois":         ("WebPivot/tools/whois_enrich.py", []),   # forward WHOIS enrich
    "reverse-whois": ("WebPivot/tools/whois_enrich.py", []),   # --reverse-email/-name …
    "cdn-ranges":    ("WebPivot/tools/cdn_ranges.py",  []),    # CDN/ASN range classify (--update)
    "ct-monitor":    ("WebPivot/tools/ct_monitor.py",  []),    # CT-log watch
    "wayback-ga":    ("WebPivot/tools/wayback_ga.py",  []),    # historic GA/GTM harvest
    "impersonate":   ("WebPivot/tools/wp_impersonate.py", []), # typosquat/TLD-sweep/CT lookalikes
    "search-pivot":  ("tools/search_pivot.py",        []),     # multi-engine dork queries
    "censys":        ("WebPivot/tools/wp_censys.py",  []),     # CenQL build + free-plan lookups
    "capabilities":  ("WebPivot/tools/wp_capabilities.py", []),# which keys exist, what's unqueried
    "jarm":          ("WebPivot/tools/jarm.py",       []),     # JARM TLS-stack fingerprint
    "email-permute": ("WebPivot/tools/email_permute.py", []),  # name/handle -> email CANDIDATES
    "intelx":        ("WebPivot/tools/wp_intelx.py",  []),     # leak/paste/darknet selector search
    "anyrun":        ("BinaryPivot/tools/bp_anyrun.py", []),   # TI Lookup — READ-ONLY by default;
                                                               # --submit needs analyst confirmation
    "webamon":       ("WebPivot/tools/wp_webamon.py", []),    # scan corpus: <domain> | report <id> |
                                                               # scan <url> (--confirm-submission gated)
    "docmeta":       ("WebPivot/tools/wp_docmeta.py", []),     # PDF/EXIF/PNG author+GPS metadata
    "paths":         ("WebPivot/tools/wp_paths.py",   []),     # URL-path kit extraction (path_kit:)
    "capture":       ("WebPivot/tools/wp_capture.py", []),     # raw-evidence capture + manifest hash
    "screenshot":    ("WebPivot/tools/wp_screenshot.py", []),  # rendered full-page PNG as
                                                               # timestamped, hashed evidence
    "serp":          ("WebPivot/tools/wp_serp.py",    []),     # Ads Transparency + cloaking probe
    "pssl":          ("WebPivot/tools/wp_pssl.py",    []),     # passive SSL: historic cert -> IP
    "origin-history": ("WebPivot/tools/wp_origin_history.py", []),  # every IP a host ever had,
                                                                     # CDN/parking-classified + dated
    "liveness":      ("WebPivot/tools/wp_liveness.py", []),    # parked/soft-404 vs genuinely dead
    "egress-report": ("WebPivot/tools/wp_egress.py", []),      # what a case's runs exposed of you
    "exhaust":       ("WebPivot/tools/wp_exhaust.py", []),     # which collection layers actually
                                                               # RAN vs silently never fired
    "netlas":        ("WebPivot/tools/wp_netlas.py", []),    # Netlas DNS/scan/WHOIS/cert index —
                                                             # ip|ns|spf|domain|san|title|plan|raw
    "buckets":       ("WebPivot/tools/wp_buckets.py", []),   # GrayHatWarfare client: buckets / files /
                                                             # short-* / git-* / account (stdout only)
    "grayhatwarfare":("tools/ghw_exposure.py",      []),     # same lookups persisted into a case +
                                                             # KB facts; `exposure <CASE> <apex…>`

    # ── repo-root collectors (scripts/webpivot/ — one level ABOVE $INTEL_HOME). These
    # existed and worked but were reachable only as raw `python3 …` lines documented in
    # techniques/web-pivot.md, i.e. invisible to both front-ends (CLAUDE.md RULE 3).
    "cert-pivot":    ("../scripts/webpivot/cert_pivot.py",      []),  # leaf-cert fingerprint -> other
                                                               # hosts serving it; SANs = siblings
    "rank-relations":("../scripts/webpivot/rank_relations.py",  []),  # score same-operator links across
                                                               # a case's raw/*.json, noise-filtered
    "pivot-suggest": ("../scripts/webpivot/pivot_suggest.py",   []),  # rank "what to pivot on next"
    "crypto-balance":("../scripts/webpivot/crypto_balance.py",  []),  # wallet balance / lifetime flow
    "email-hygiene": ("../scripts/webpivot/email_hygiene.py",   []),  # 0-100 + A-F email-domain grade
    "sensitive-paths":("../scripts/webpivot/sensitive_paths.py",[]),  # classify URLs against sensitive
                                                               # -path patterns (pure, no network)
    "wayback-fetch": ("../scripts/webpivot/wayback_fetch.py",   []),  # nearest snapshot + RAW content
    "wayback-harvest":("../scripts/webpivot/wayback_harvest.py",[]),  # full-IOC sweep of a domain's
                                                               # whole Wayback history (sampled)
    "wayback-exhaust":("WebPivot/tools/wp_wayback_exhaust.py", []),  # download EVERY distinct capture
                                                               # across parallel exits, resumably

    # ── scripts/osint/ — Phase 2 builds. Commands SKILL.md documented for months with no
    # implementation behind them; each is keyless-first and discloses what it could NOT check.
    "hash-id":       ("../scripts/osint/hash_id.py",         []),  # MD5-vs-NTLM before you submit
    "threat-check":  ("../scripts/osint/reputation_check.py", []), # any indicator -> reputation
    "tor-history":   ("../scripts/osint/tor_history.py",     []),  # was this IP a Tor relay on a date
    "free-feeds":    ("../scripts/osint/free_feeds.py",      []),  # OpenPhish (opt-in) + Feodo, local copy
    "breach-names":  ("../scripts/osint/breach_names.py",    []),  # XposedOrNot (discloses the e-mail)
    "c2pa":          ("../scripts/c2pa_check.py",            []),  # Content Credentials, local exiftool
    "scam-check":    ("../scripts/osint/reputation_check.py", ["--mode", "scam"]),
    "vuln-check":    ("../scripts/osint/vuln_check.py",      []),  # CVE via CIRCL + NVD (keyless)
    "msftrecon":     ("../scripts/osint/msft_recon.py",      []),  # M365 tenant id / federation
    "username":      ("../scripts/osint/username_enum.py",   []),  # handle presence (HYPOTHESES)
    "phone":         ("../scripts/osint/phone_osint.py",     []),  # E.164 decomposition + pivots
    "exposure":      ("../scripts/osint/exposure_score.py",  []),  # weight-engine composite 0-100
    # ── Phase 3: the commands SKILL.md marked [unimplemented] ───────────────────────
    "subdomain":     ("../scripts/osint/subdomain_enum.py",  []),  # multi-source, keyless CT+PDNS
    "github-osint":  ("../scripts/osint/github_osint.py",    []),  # accounts, repos, commit emails
    "secrets":       ("../scripts/osint/github_osint.py",    ["--secrets"]),
    "traffic":       ("../scripts/osint/traffic_rank.py",    []),  # Tranco; NetAPI Top 1M with --netapi (absence matters)
    "sharelink":     ("../scripts/osint/sharelink_resolve.py", []),# expand + sharer identity + platform ids
    "meta-transparency": ("WebPivot/tools/wp_meta.py",       []),  # keyless FB Page / IG account transparency + history
    "docleak":       ("../scripts/osint/dork_builder.py",    []),  # emits queries, never scrapes
    "icp":           ("../scripts/osint/cn_recon.py",        []),  # ICP filing + serial pivot
    "cn-corp":       ("../scripts/osint/cn_recon.py",        []),  # PRC registry chain (gated)
    "vn-corp":       ("WebPivot/tools/wp_vncorp.py",          []),  # keyless VN business registry (MST / company)
    "crossref":      ("../scripts/osint/kb_crossref.py",     []),  # identifiers across CASES
    "drift":         ("../scripts/osint/case_drift.py",      []),  # what changed between runs
    "watch":         ("tools/watchlist.py",                   []),  # watch-list: add|list|run|rm (leads only)
    "signatures":    ("../scripts/osint/signature_scan.py",  []),  # behavioural signature catalog
    "email-deep":    ("../scripts/osint/deep_profile.py",    []),  # sends keyed lookups; --case dedups
    "osint-industries": ("../scripts/osint/osint_industries.py", []),  # account existence (1 credit; --case memo)
    "filmot":        ("WebPivot/tools/wp_filmot.py",           []),  # YouTube subtitles/titles/channel history (metered; --case memo)
    "social-search": ("WebPivot/tools/wp_social.py",           []),  # public social posts, free first (paid calls metered; --case memo)
    "api-map":       ("WebPivot/tools/wp_apimap.py",           []),  # backends a page calls while loading (one page load)
    "discord":       ("WebPivot/tools/wp_discord.py",          []),  # Discord account / invite / server (keyless first; --case memo)
    "breach-deep":   ("../scripts/osint/deep_profile.py",    ["--mode", "breach"]),
    "cld":           ("../scripts/cld/cld_api.py",           []),  # Feeds + Shield, route by selector
    "wifi":          ("../scripts/osint/wifi_ssid.py",       []),  # WiGLE (keyed; discloses gap)
    "gdoc":          ("WebPivot/tools/wp_docmeta.py",        []),  # /gdoc == doc_metadata
    # ── Methodology ported from analyst reports (leak-site attribution, DFIR, key-personnel) ──
    "masked-hint":   ("tools/masked_hint.py",            ["--kb", "knowledge"]),  # recovery hints vs
                                                               # known selectors (corroborating only)
    "takedown-watch":("WebPivot/tools/wp_takedown.py",   []),  # RDAP hold / DNS sinkhole + successor leads
    "pgp-lookup":    ("WebPivot/tools/wp_pgp.py",        []),  # keyserver UIDs + key creation date
    "appliance-scan":("WebPivot/tools/wp_appliance.py",  []),  # passive edge appliance → KEV + patch lag
    "container-registry": ("WebPivot/tools/wp_container.py", []),  # Docker Hub/GHCR/Quay images + secrets
    "report-sections": ("tools/report_sections.py",     []),  # load|sources <case>: analyst report
                                                               # block + sources checked (zero hits kept)
    "suppliers":     ("WebPivot/tools/wp_suppliers.py",  []),  # case raws → cases/<id>/suppliers.json
                                                               # (C3 supplier map; KB facts only with --kb)
    "corp":          ("WebPivot/tools/wp_corp.py",       []),  # global company/officer registries (leads)
    "google-account":("WebPivot/tools/wp_google.py",     []),  # GHunt wrapper: Gmail/Gaia → Google-account leads
    "telegram":      ("WebPivot/tools/wp_telegram.py",   []),  # phone (confirm-gated) / @user → account / age (id + creation date)
    "reverse-image": ("WebPivot/tools/wp_revimg.py",     []),  # fingerprint + engine links + Yandex sites (leads)
    # Aliases surfaced by a recount: these commands only ever appear WITH arguments in
    # SKILL.md, so the old bare-backtick regex never saw them and they were never triaged.
    "archive-harvest":("../scripts/webpivot/wayback_harvest.py", []),  # = wayback-harvest
    "ransomware-check":("../scripts/osint/reputation_check.py", ["--mode", "scam"]),
    "techstack":     ("WebPivot/tools/pivot_extract.py",     []),  # tech_fingerprint layer
    "visitors":      ("WebPivot/tools/pivot_extract.py",     []),  # tracker / visitor-intel layer
    "saas-map":      ("WebPivot/tools/pivot_extract.py",     []),  # saas_ids.* layer
    "cert-history":  ("WebPivot/tools/wp_ct.py",             []),  # CT certificate timeline + per-source
                                                               # status (passive SSL cert->IP = `pssl`)
    "dns-history":   ("../scripts/webpivot/wayback_ga.py",   []),  # historic records
    # ── aliases: the code already existed, only the documented NAME never resolved ──────
    "webpivot":      ("WebPivot/tools/pivot_extract.py",     []),  # /webpivot, the flagship verb
    "iban":          ("../scripts/iban_analyze.py",          []),  # /iban -> the existing script
    "redact":        ("../scripts/redact.py",                []),  # /redact -> the existing script
    "stealer-log":   ("../scripts/stealer_log_parse.py",     []),  # /stealer-log
    "snapshots":     ("../scripts/webpivot/wayback_fetch.py", []), # /snapshots
    "query":         ("tools/search_pivot.py",               []),  # /query and /dork-sweep are
    "dork-sweep":    ("tools/search_pivot.py",               []),  # the same multi-engine builder
    "stats":         ("tools/kb/query.py",       ["--kb", "knowledge", "--stats"]),
    "case":          ("tools/intel.py",                      []),  # /case and /sweep both mean
    "sweep":         ("tools/intel.py",                      []),  # "run the pipeline"
    # ── enrich / correlate (KB + cert) ──────────────────────────────────
    "kb":            ("tools/kb/query.py",            ["--kb", "knowledge"]),
    "recall":        ("tools/kb/query.py",            ["--kb", "knowledge", "--prior-cases", "--entity"]),
    "kb-stats":      ("tools/kb/knowledge_base.py",   ["knowledge"]),
    "risk":          ("tools/kb/risk_signals.py",     []),
    "reference":     ("tools/kb/reference.py",        ["--kb", "knowledge"]),
    "cert-overlap":  ("tools/cert_overlap.py",        []),
    "hypothesize":   ("tools/kb/hypothesize.py",      ["--kb", "knowledge"]),
    "noise":         ("tools/kb/noise_filters.py",    []),   # is this indicator shared-infra noise?
    "operators":     ("tools/kb/operator_registry.py", []),
    "calibration":   ("tools/kb/calibration.py",      ["--kb", "knowledge"]),
    "convergence":   ("tools/kb/convergence.py",      []),
    "domains":       ("tools/domain_table.py",        ["--kb", "knowledge"]),
    "victims":       ("tools/kb/victim_profile.py",   []),   # access vector from the victim set
    "mirrors":       ("tools/kb/sync_mirrors.py",     []),   # keep duplicated denylists in step
    # ── ingest (feed the KB) ────────────────────────────────────────────
    "ingest":        ("tools/kb/ingest_webpivot.py",  ["--kb", "knowledge"]),
    "ingest-report": ("tools/kb/ingest_report.py",    []),
    "ingest-rwhois": ("tools/kb/ingest_reverse_whois.py", ["--kb", "knowledge"]),
    # ── KB hygiene / export / sync ──────────────────────────────────────
    "clean":         ("tools/kb/clean_kb.py",         ["--kb", "knowledge"]),
    "export-graph":  ("tools/kb/export_graph.py",     ["--kb", "knowledge"]),
    # ── case store / index / cost ───────────────────────────────────────
    "case-store":    ("tools/case_store.py",          []),   # snapshot/manifest
    "case-index":    ("tools/case_index.py",          []),   # which case is an artifact in?
    "cost":          ("tools/cost_report.py",         []),
    "api-usage":     ("WebPivot/tools/api_usage.py",  []),
    "tool-calls":    ("harness/audit.py",             []),   # what the model actually called
    "dashboard":     ("harness/dashboard/serve.py",   []),   # loopback-only run inspector
    # ── deliver / render (IntelGraph / IntelReport + evidence) ──────────
    "graph-build":   ("WebPivot/tools/graph_build.py", []),  # → case_graph.json (render input)
    "graph":         ("IntelGraph/scripts/graph_to_diagram.py", []),
    "network":       ("IntelGraph/scripts/render_network.py",   []),
    "gantt":         ("IntelGraph/scripts/gantt.py",           []),
    "graphviz":      ("IntelGraph/scripts/render_graphviz.py", []),
    "mermaid":       ("IntelGraph/scripts/render_mermaid.py",  []),
    "report":        ("IntelReport/scripts/render_report.py",  []),
    "house-report":  ("tools/house_report.py",         []),   # case dir → editorial PDF+DOCX, deterministic
    "evidence-report": ("WebPivot/tools/evidence_report.py",   []),
    "evidence":      ("tools/evidence_import.py",      []),   # import <case> <findings.json>: graded
                                                               # analyst findings → evidence/imported/ + KB
    "timeline":      ("IntelGraph/scripts/case_timeline.py",   []),  # infrastructure lifecycle
    # ── disseminate (IntelShare) ─────────────────────────────────────────
    # sh_export builds the event locally and touches nothing. sh_misp `push` STAGES it on
    # your own instance (organisation-only, unpublished); `publish` syncs it to the
    # community and CANNOT be recalled — a shared indicator becomes somebody else's
    # blocking rule. Two separate ops because they are two separate decisions.
    "misp-export":   ("IntelShare/tools/sh_export.py",  []),   # build the event from the case
    "misp":          ("IntelShare/tools/sh_misp.py",    []),   # keycheck/budget/search/push/publish
    # ── file half of the funnel (BinaryPivot) ───────────────────────────
    "binary":        ("BinaryPivot/tools/analyze_artifact.py",  []),
    # ── authentication surface (Engage) ─────────────────────────────────
    # Detection is passive and free. en_engage/en_harvest create and drive a SYNTHETIC-persona
    # account: that is OUTBOUND, attributable and irreversible, and gated in the tool itself.
    "github":        ("WebPivot/tools/wp_github.py",  []),   # committer identities: user/org/repo/commit
    "subenum":       ("WebPivot/tools/wp_subenum.py", []),   # subdomains via subfinder/amass/assetfinder/findomain
    "login-detect":  ("Engage/tools/en_forms.py",     []),   # find the login/registration form
    "persona":       ("Engage/tools/en_persona.py",   []),   # mint a synthetic research persona
    "engage":        ("Engage/tools/en_engage.py",    []),   # GATED — register / log in
    "engage-harvest": ("Engage/tools/en_harvest.py",  []),   # read the members area
    "engage-report": ("Engage/tools/en_report.py",    []),   # shareable engagement write-up
    # ── eval / self-test ────────────────────────────────────────────────
    "eval":          ("tools/eval/run_eval.py",       []),
    "sellers":       ("WebPivot/tools/wp_sellers.py", []),   # AdSense pub id -> legal payee (Google sellers.json, cached)
    "app-developer": ("WebPivot/tools/wp_appdev.py", []),   # keyless Play / App Store developer account lookup
}

# One-line help shown by `intel.py list`.
BLURB = {
    "pipeline": "deterministic case pipeline: open <case> domains.txt | status",
    "harness": "LLM whole-case orchestration: open/continue/status/doctor "
               "(HARNESS_BACKEND=claude|codex|omp|openai|deepseek|kimi|local pins the backend doctor probes)",
    "clusters": "partition a case into same-operator clusters BEFORE judging",
    "loop": "collect → assess repeatedly until the case converges",
    "frontier": "unresolved gaps: free next seeds + deferred metered leads",
    "reopen": "re-open a converged case on newly discovered seeds",
    "close": "close a case with a disposition (reported|taken-down|referred|monitoring|no-action|benign|duplicate); loop/cti/harness refuse it until reopen",
    "action-log": "record a drafted notice as sent (--sent-at --ref) and its result (--result --result-at); contacts nobody",
    "notice": "draft registrar/host/CDN/platform/bank/referral/compromise notices from the stored case — no network, nothing sent",
    "enrichment-done": "close leak/breach/OSINT/dork leads (suppress from frontier once run)",
    "approve-cohost": "approve a cloud/VPS origin IP's co-tenants (seeded + linked next round)",
    "enrich": "execute case-matched identity/OSINT leads + the mandatory leak fan-out (--leak-only); writes enrichment/leak_coverage.json",
    "cti": "one-call driver: recall -> Quarry (when enabled) -> cross-type harness loop (default; --pipeline = open/enrich/loop) -> JSON summary",
    "quarry": "Quarry scan bridge: sync --case ID --target DOMAIN [--quarry-scan] | status | lookup",
    "scope": "case intake: no-touch class, victim ownership, egress gate",
    "pivot-extract": "engine WebPivot collector → pivot JSON (--render/--leads)",
    "fallback": "fallback probe when a page won't render",
    "whois": "forward WHOIS enrich for a domain",
    "reverse-whois": "reverse-WHOIS a registrant email/name (noise-filtered)",
    "cdn-ranges": "CDN/ASN range table — classify an IP, --update the cache",
    "ct-monitor": "certificate-transparency log watch",
    "wayback-ga": "historic GA/GTM tracker harvest from Wayback",
    "impersonate": "hunt typosquat/lookalike domains (crt.sh + DNS, free)",
    "search-pivot": "multi-engine dork queries for any indicator (no scraping)",
    "censys": "Censys: cert/host/webproperty lookup, CenQL build, budget",
    "capabilities": "which API keys exist and what each absence costs",
    "jarm": "JARM TLS-stack fingerprint of a host",
    "email-permute": "name/username -> ranked email CANDIDATES (hypotheses, never findings)",
    "intelx": "IntelX: search a strong selector in leaks/pastes/darknet; item <storageid> --bucket B opens one record (redacted)",
    "anyrun": "ANY.RUN TI Lookup (read-only; --submit needs confirmation)",
    "webamon": "Webamon scan corpus: seed report + same-kit siblings; scan <url> needs --confirm-submission",
    "docmeta": "document/image metadata: PDF /Info + XMP, EXIF incl. GPS",
    "paths": "URL-path kit extraction — path_kit: when hosts rotate",
    "capture": "raw-evidence capture + tamper-evident manifest hashing",
    "screenshot": "rendered full-page PNG as timestamped, hashed evidence",
    "serp": "Ads Transparency (who PAID) + the cloaking probe",
    "pssl": "passive SSL: historic cert → IP, recovers an origin behind CDN",
    "origin-history": "every IP a case host ever resolved to — CDN/WAF/parking dropped, origins dated (offline)",
    "liveness": "parked / soft-404 / bot-walled vs genuinely dead",
    "egress-report": "what a case's runs exposed: requests proxied vs direct, DNS, target vs vendor hosts, tools that bypassed the proxy, a grade",
    "exhaust": "which collection layers RAN vs silently never fired",
    "netlas": "Netlas index: reverse a NON-CDN origin IP / NS / SPF include to apexes (ip|ns|spf|domain|san|title|plan|raw; --count)",
    "buckets": "GrayHatWarfare client: open buckets/files, shortener corpus (short-subdomains|short-urls|short-handle), git corpus (git-committers|git-code|git-secrets), account tier",
    "grayhatwarfare": "GrayHatWarfare into a case: `exposure <CASE> <apex…>` (buckets + shortener hosts/URLs + committers) or `lookup <mode> <selector> --case <CASE>`; facts only, never edges",
    "cert-pivot": "leaf-cert fingerprint → other hosts serving it; SANs = siblings",
    "rank-relations": "score same-operator links across a case's raw/*.json (noise-filtered)",
    "pivot-suggest": "rank what to pivot on next from case findings",
    "crypto-balance": "on-chain balance / lifetime-flow enrichment for wallets",
    "email-hygiene": "deterministic 0-100 + A-F email-domain hygiene grade",
    "sensitive-paths": "classify URLs against sensitive-path patterns (pure, no network)",
    "wayback-fetch": "nearest Wayback snapshot + RAW content (robots.txt-proof)",
    "wayback-harvest": "full-IOC harvest across a domain's whole Wayback history (time sample)",
    "wayback-exhaust": "download EVERY distinct capture across parallel exits, resumably (hours)",
    "tor-history": "was an IP a Tor relay on a date (ExoneraTor + Onionoo): yes/no/unknown; the holder is a relay volunteer, not the operator",
    "free-feeds": "abuse.ch Feodo Tracker and OpenPhish (off by default: CTI_OPENPHISH_OPT_IN=1), downloaded and matched locally",
    "breach-names": "breach names, dates and data classes for an e-mail (XposedOrNot, keyless); sends the address to a third party, run only when asked",
    "c2pa": "read C2PA Content Credentials locally: generator, edits, AI declaration, claimed signer; absent proves nothing",
    "hash-id": "identify a hash's algorithm BEFORE lookup (MD5 vs NTLM = submit vs never)",
    "threat-check": "reputation for ip/domain/url/hash across keyless feeds (OTX, urlscan); Spamhaus blocklists via HTTPS (keyed); Spamhaus SIA fallback",
    "scam-check": "the fraud reading of the same feeds, plus ransomware victim records",
    "vuln-check": "CVE lookup via CIRCL + NVD, both keyless; flags scorer disagreement",
    "msftrecon": "M365/Entra tenant id, federation and namespace — keyless and passive",
    "username": "handle presence across curated platforms (HYPOTHESES, never findings) + numeric-suffix birth-year hints; --offline avoids network",
    "phone": "E.164 decomposition, territory, messaging links, source-search queries",
    "exposure": "composite 0-100 subject exposure score (analysis/weight-engine)",
    "subdomain": "passive subdomain enum (certspotter+hackertarget+crt.sh); flags admin hosts",
    "github-osint": "GitHub account/org/repo recon; commit-author emails",
    "secrets": "leaked-secret hunt queries for a target (code search needs auth — emits)",
    "traffic": "Tranco popularity rank (NetAPI Top 1M too with --netapi); an UNRANKED 'established' site contradicts itself",
    "sharelink": "expand a share/short link (login walls unwrapped) → sharer-identity params + FB/IG/TikTok platform ids",
    "meta-transparency": "keyless FB Page / IG account transparency (Ad Library About tab, IG profile) + Wayback name/bio history; login-only panels → capture checklist",
    "docleak": "build document/leak-hunt + organisation staff-email, jobs, freelancer and company-social queries (emitted, never run)",
    "icp": "ICP filing via keyless mirrors + licence-serial sibling pivot",
    "cn-corp": "PRC corporate registry chain; names every CAPTCHA/geo gate it did not pass",
    "vn-corp": "keyless VN business-registry lookup (MST tax code or company name) — corroborates a WHOIS registrant org/phone",
    "crossref": "identifiers appearing across MORE THAN ONE case (strongest operator signal)",
    "drift": "what changed in a case between two collections",
    "watch": "watch-list over the CT / lookalike / takedown / drift monitors: add|list|run|rm — a run reports what is NEW, opens no case and collects nothing",
    "signatures": "evaluate observations against analysis/signature-catalog.md",
    "email-deep": "email profile: sends Hudson Rock, ZoneCruncher, one IntelX search, reverse-WHOIS preview, OSINT Industries when keyed",
    "osint-industries": "OSINT Industries account-existence lookup: email|phone|username|name|wallet → registered platforms, self-declared names, masked hints, HIBP + WHOIS rows (1 credit; `credits` free; --case memo) — leads only, never attribution",
    "filmot": "Filmot YouTube index: subtitles|titles <expr> (who says/shows a handle, wallet, domain, phone on video; unlisted included), channel-lookup, channel <UC…> (profile + rename history), channel-videos, videos, discover — metered credits, --case memo, links when keyless; mentions only, never attribution",
    "social-search": "public social posts carrying a selector: search <text> [--platform reddit,tiktok,youtube,x,telegram,facebook,threads,linkedin,instagram] [--tier free|paid|auto], profile <handle>, thinkpol <text>, catalog <words>, inspect / run <provider> <endpoint>, status — free sources first; mentions only, never attribution",
    "api-map": "backend servers and paths a page calls while it loads (one page load in the browser, nothing clicked or replayed, values stripped) — kit leads, never attribution",
    "discord": "Discord lookup: lookup <id|invite|@name|text>, user <id> [--reveal --sections names,voice], invite <code|url> (dead ones too), server <id|invite>, name <username>, search <text> (Disdex, Disboard + directories), status — keyless Discord, Disdex, JAPI, Lanyard; CORDCAT_API_KEY adds breach IP/ASN/country, DISDOG_API_KEY names/servers/messages; leads only, never attribution",
    "breach-deep": "same chain, breach-weighted; --free-only holds every metered send",
    "cld": "ChongLuaDao Feeds + Shield. `route <selector>` fires only the endpoints that match",
    "wifi": "WiGLE SSID geolocation (needs a WiGLE account; discloses the gap without one)",
    "gdoc": "document/image metadata for a Google Doc/Sheet/Drive URL (= docmeta)",
    "archive-harvest": "full-IOC harvest across a domain's Wayback history (= wayback-harvest)",
    "masked-hint": "correlate masked recovery hints (de*****@…, *******08) with the case's known e-mails/phones — corroborating only",
    "takedown-watch": "RDAP EPP hold / DNS sinkhole status + successor domains on the last known IPs (leads; content match = kit sibling)",
    "pgp-lookup": "keyless PGP keyserver pivot (keys.openpgp.org, Ubuntu HKP, Proton) → UIDs, fingerprints, key creation dates",
    "appliance-scan": "passive edge/VPN appliance scan (InternetDB keyless; Shodan host / Censys when keyed, skipped under --free-only / no_spend) → product + version, CISA KEV family matches, patch lag after the advisory, 'no reboot since' from index uptime; CRITICAL only on a pre-fix version the analyst confirmed (--version-confirmed), else TENTATIVE (CPE / index versions included); --case writes cases/<id>/appliances.json, --kb facts only",
    "container-registry": "public container-registry OSINT (Docker Hub / GHCR / Quay): images, config labels, env names, layer secrets (redacted)",
    "report-sections": "a case's merged analyst report block (KQ/OQ, roles, timeline, ATT&CK, scenarios, P1-P3, counting rules) or its sources-checked rows, zero hits kept",
    "suppliers": "subject's supplier map from a case's stored raws (TXT verification / SPF / MX / NS / CNAME / cert issuer / document) → cases/<id>/suppliers.json; a supplier is a relationship of the subject, never an operator link; --kb writes facts only",
    "corp": "global company + officer registry pivot (GLEIF, UK Companies House, OpenCorporates, FR/NO/FI registries, SEC; VN → vn-corp) — officers are homonym candidates unless corroborated",
    "google-account": "e-mail / Gaia ID → Google-account leads via an existing GHunt login (profile, Maps contributions, services); --dry-run checks setup",
    "telegram": "Telegram: `phone <E164> [--confirm-import]` (contact import on the research account, briefing first) · `resolve <@user|t.me link> [--confirm]` · `age <@user|t.me link|user id> … [--confirm]` (id + estimated creation date; briefing until --confirm, numeric ids offline) · `status` · `login` (interactive)",
    "reverse-image": "image URL / local file → sha256 + aHash/dHash + EXIF, Yandex/Bing/Lens/TinEye links, Yandex 'sites containing this image'; local upload needs --confirm-upload; hits are leads",
    "ransomware-check": "reputation check incl. ransomware victim records (= scam-check)",
    "techstack": "CMS/framework/version fingerprint (pivot_extract's tech layer)",
    "visitors": "analytics/tracker IDs — the visitor-intelligence layer of pivot_extract",
    "saas-map": "SaaS/no-code operator tokens (pivot_extract's saas_ids layer)",
    "cert-history": "certificate-transparency timeline (crt.sh → PostgreSQL → backups) with per-source status + completeness line; cert → IP history is `pssl`",
    "dns-history": "historic DNS/analytics records from the archive",
    "webpivot": "the flagship verb — collect pivot artifacts from one page (= pivot-extract)",
    "iban": "validate + decompose a bank account as a selector (mod-97)",
    "redact": "strip PII from a document before sharing",
    "stealer-log": "triage a folder of infostealer logs; operator-vs-victim verdict",
    "snapshots": "list/fetch archived Wayback snapshots (= wayback-fetch)",
    "query": "build advanced search-operator queries for an indicator",
    "dork-sweep": "zero-auth dork sweep (same builder as /query)",
    "stats": "KB counts and coverage statistics",
    "case": "run the full pipeline on a seed (= pipeline)",
    "sweep": "multi-vector recon on any target type (= pipeline)",
    "kb": "query the KB (--stats/--entity/--cluster/--shared)",
    "recall": "\"seen this seed before?\" — query.py --entity fallback",
    "kb-stats": "KB stats (positional root)",
    "risk": "score a case for NRD / bulletproof-hosting / money-trail",
    "reference": "curated FP-control ledger (add/check/search/list)",
    "cert-overlap": "TLS/SAN same-operator verdict across 2+ domains",
    "hypothesize": "generate same-operator hypotheses from the KB",
    "noise": "classify an indicator as shared-infra noise vs signal",
    "operators": "confirmed-operator ledger (add/list/find)",
    "calibration": "confidence-calibration ledger (record/resolve/score/list)",
    "convergence": "case stop-condition (snapshot/status)",
    "domains": "per-domain attribution table for a case",
    "victims": "infer the ACCESS VECTOR from the victim set (+demography)",
    "mirrors": "keep the duplicated denylists in step (--write/--union)",
    "ingest": "ingest a pivot_extract JSON into the shared KB",
    "ingest-report": "harvest IOCs from a finished report into a case",
    "ingest-rwhois": "ingest reverse-WHOIS results into the KB",
    "clean": "KB hygiene sweep (dry-run; --apply to write)",
    "export-graph": "export the KB as a graph (JSON)",
    "case-store": "versioned case store (snapshot/manifest)",
    "case-index": "which case(s) is an artifact recorded in?",
    "cost": "API/LLM cost report (--all/--session/--file)",
    "api-usage": "API credit/budget usage report",
    "tool-calls": "audit what the model actually called (+ denied calls)",
    "dashboard": "loopback-only run inspector (cost, trace, tool pairing)",
    "graph-build": "build case_graph.json (input to graph/network render)",
    "graph": "IntelGraph: case graph JSON → Mermaid → PNG/SVG",
    "network": "IntelGraph: interactive network diagram render",
    "gantt": "IntelGraph: Gantt/timeline chart",
    "graphviz": "IntelGraph: render a .dot → PNG/SVG",
    "mermaid": "IntelGraph: render Mermaid → PNG/SVG",
    "report": "IntelReport: assessment .md → PDF/DOCX (house style)",
    "house-report": "case dir → IntelReport editorial PDF+DOCX (I–XI + Appendices, figures) — no LLM",
    "evidence-report": "build an evidence report / MISP export for a case",
    "evidence": "import <case> <findings.json> — graded analyst findings (claim + admiralty) → evidence/imported/; owner links → KB edges, kit/neighbour → facts (source analyst_import)",
    "timeline": "infrastructure lifecycle timeline + dated evidence ledger",
    "misp-export": "build a MISP event from the case (local only, no network)",
    "misp": "MISP: keycheck/budget/search/push (stage) /publish (IRREVERSIBLE)",
    "binary": "BinaryPivot: static IOC extraction from APK/exe/zip",
    "subenum":      "subdomain enumeration for an apex via installed subfinder/amass/assetfinder/findomain (subfinder auto-keyed from .env; --sync-only to just sync keys) → cases/<id>/subenum/<apex>.json; the frontier collects the live ones next round",
    "github":       "GitHub committer-identity harvest — user/org/repo/commit URL → .patch From: e-mails, profile + top-contributor selectors (free; GITHUB_TOKEN raises the rate limit)",
    "login-detect": "find the login / registration form (passive, free)",
    "persona": "mint a SYNTHETIC research persona (never a real identity)",
    "engage": "GATED: register / log in on a synthetic persona (outbound)",
    "engage-harvest": "read the members area behind the login",
    "engage-report": "shareable engagement write-up (no case store in it)",
    "eval": "run the engine's self-test / eval suite",
    "sellers": "AdSense pub id → legal payee name/domain via Google's public sellers.json (cached, keyless); a named payee is an owner-rung signal",
    "app-developer": "Play package / App Store id → developer name, legal name, email, address, phone, website, other apps; App Store EU trader block (keyless); website on a case domain = owner link",
}


def _print_list():
    st = backend.status()
    print(st["line"])
    print("\nops (uv run intel.py <op> [args…]):")
    width = max(len(k) for k in DISPATCH)
    for op in DISPATCH:
        print(f"  {op:<{width}}  {BLURB.get(op, '')}")
    print(f"\n  {'cases':<{width}}  list/locate cases in the engine store ($INTEL_HOME/cases)")
    print(f"  {'mcp':<{width}}  print/--write the .mcp.json that enables Tier 1 (the server); "
          "--camofox also registers the jo-inc camofox-browser MCP browser")
    print(f"  {'list':<{width}}  this map")
    print("\nUnknown flags pass straight through to the engine script.")
    return 0


def _merge_codex_toml_table(path, table_name, table_text, backup=True):
    """Replace ONLY `[table_name]` in a TOML file (a line-based edit — stdlib ships no TOML
    WRITER) and leave every other table byte-for-byte untouched. Creates the file/parent dir if
    absent; keeps a `.bak` of the previous content when the file already existed. Does not
    special-case a nested sub-table under `table_name` (e.g. `[mcp_servers.intel.env]`) — this
    tool only ever writes a flat table, so that shape is not expected in what it manages."""
    header = f"[{table_name}]"
    existed = os.path.isfile(path)
    existing = ""
    if existed:
        with open(path, "r", encoding="utf-8") as f:
            existing = f.read()
    lines = existing.splitlines(keepends=True)
    start = None
    end = len(lines)
    for i, line in enumerate(lines):
        if line.strip() == header:
            start = i
            end = len(lines)
            for j in range(i + 1, len(lines)):
                if lines[j].lstrip().startswith("["):
                    end = j
                    break
            break
    if start is None:
        prefix = existing
        if prefix and not prefix.endswith("\n"):
            prefix += "\n"
        if prefix:
            prefix += "\n"
        new_content = prefix + table_text
    else:
        new_content = "".join(lines[:start]) + table_text + "".join(lines[end:])
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    if existed and backup:
        with open(path + ".bak", "w", encoding="utf-8") as f:
            f.write(existing)
    with open(path, "w", encoding="utf-8") as f:
        f.write(new_content)
    return new_content


def _mcp_host_claude(server, method, exe, rest, extra):
    """The project-local `.mcp.json` (Claude Code): `intel`, plus any `extra` servers."""
    import json
    block = {"mcpServers": {"intel": {"command": server, "args": []},
                            **{n: {"command": e["command"], "args": e["args"]} for n, e in extra.items()}}}
    payload = json.dumps(block, indent=2)
    if "--write" in rest:
        dest = os.path.join(os.getcwd(), ".mcp.json")
        if os.path.exists(dest) and "--force" not in rest:
            print(f"intel.py mcp: {dest} exists — pass --force to overwrite.", file=sys.stderr)
            return 5
        with open(dest, "w", encoding="utf-8") as f:
            f.write(payload + "\n")
        print(f"wrote {dest}\n  → restart the client so it picks up the `intel` server (Tier 1).\n"
              "  NOTE: .mcp.json holds an absolute path — keep it gitignored (local-only).")
        return 0
    print(f"MCP server: {server}  [{exe}]  (resolved via {method})")
    print("\nAdd this to the project's .mcp.json to enable Tier 1 (or run `intel.py mcp --write`):\n")
    print(payload)
    return 0


def _mcp_host_codex(server, exe, rest, extra):
    """Codex CLI: merge a `[mcp_servers.intel]` table (and one per `extra` server) into
    $CODEX_HOME/config.toml (default ~/.codex/config.toml), never touching any other table."""
    import json
    tables = {"mcp_servers.intel": ("[mcp_servers.intel]\n"
                                    f'command = "{server}"\n'
                                    "tool_timeout_sec = 1800\n"
                                    "startup_timeout_sec = 60\n"
                                    'default_tools_approval_mode = "approve"\n')}
    for name, e in extra.items():
        # JSON string/array syntax is valid TOML for these values (basic strings, same escapes).
        tables[f"mcp_servers.{name}"] = (f"[mcp_servers.{name}]\n"
                                         f"command = {json.dumps(e['command'])}\n"
                                         f"args = {json.dumps(e['args'])}\n"
                                         f"tool_timeout_sec = {e['tool_timeout_sec']}\n"
                                         f"startup_timeout_sec = {e['startup_timeout_sec']}\n")
    if "--write" in rest:
        codex_home = os.environ.get("CODEX_HOME") or os.path.join(os.path.expanduser("~"), ".codex")
        dest = os.path.join(codex_home, "config.toml")
        # One backup per run: the file as it was BEFORE this run, not after the first table.
        for i, (name, table) in enumerate(tables.items()):
            _merge_codex_toml_table(dest, name, table, backup=i == 0)
        names = ", ".join(f"`{n.split('.', 1)[1]}`" for n in tables)
        print(f"wrote {dest}  (previous content backed up to {dest}.bak if it existed)\n"
              f"  → restart Codex so it picks up {names}.")
        return 0
    print(f"Codex MCP server: {server}  [{exe}]")
    print("\nAdd this table to $CODEX_HOME/config.toml (default ~/.codex/config.toml), or run "
          "`intel.py mcp --host codex --write`:\n")
    print("\n".join(tables.values()))
    return 0


def _mcp_host_omp(server, exe, rest, extra):
    """omp: merge {"intel": …} (and any `extra` servers) into .omp/mcp.json's `mcpServers`,
    preserving every other registered server in that file."""
    import json
    entry = {"intel": {"command": server, "timeout": 1800000},
             **{n: {"command": e["command"], "args": e["args"], "timeout": e["tool_timeout_sec"] * 1000}
                for n, e in extra.items()}}
    if "--write" in rest:
        dest = os.path.join(os.getcwd(), ".omp", "mcp.json")
        doc = {}
        if os.path.isfile(dest):
            try:
                with open(dest, "r", encoding="utf-8") as f:
                    doc = json.load(f)
            except Exception:
                doc = {}
        if not isinstance(doc, dict):
            doc = {}
        servers = doc.get("mcpServers")
        if not isinstance(servers, dict):
            servers = {}
        servers.update(entry)
        doc["mcpServers"] = servers
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as f:
            f.write(json.dumps(doc, indent=2) + "\n")
        print(f"wrote {dest}  (merged with {len(servers) - len(entry)} existing server(s))\n"
              f"  → restart omp so it picks up {', '.join(f'`{n}`' for n in entry)}.")
        return 0
    print(f"omp MCP server: {server}  [{exe}]")
    print("\nAdd this to .omp/mcp.json in the project (merge with mcpServers), or run "
          "`intel.py mcp --host omp --write`:\n")
    print(json.dumps({"mcpServers": entry}, indent=2))
    return 0


def _cmd_mcp(rest):
    """Enable Tier 1 — print (or --write) the MCP registration for one or more hosts, using the
    resolved absolute server path. --host claude (default, unchanged) | codex | omp | all."""
    root, method, _ = backend.resolve()
    if not root:
        print("intel.py mcp: backend not found — cannot locate the MCP server.\n"
              "  set INTEL_HOME or see connectors/intel-backend.md.", file=sys.stderr)
        return 3
    server = os.path.join(root, "harness", "mcp-server")
    if not os.path.isfile(server):
        print(f"intel.py mcp: MCP server missing at {server}", file=sys.stderr)
        return 4

    host = "claude"
    if "--host" in rest:
        i = rest.index("--host")
        if i + 1 < len(rest):
            host = rest[i + 1]
        rest = rest[:i] + rest[i + 2:]
    extra = {}
    if "--camofox" in rest:
        rest = [a for a in rest if a != "--camofox"]
        launcher = os.path.join(root, "WebPivot", "tools", "wp_camofox_mcp.py")
        if not os.path.isfile(launcher):
            print(f"intel.py mcp: Camofox MCP launcher missing at {launcher}", file=sys.stderr)
            return 4
        # The launcher is stdlib-only; the server start (and a first browser launch) can take a minute.
        extra["camofox-browser"] = {"command": PY, "args": [launcher, "serve"],
                                    "tool_timeout_sec": 300, "startup_timeout_sec": 120}
    hosts = ("claude", "codex", "omp") if host == "all" else (host,)
    unknown = [h for h in hosts if h not in ("claude", "codex", "omp")]
    if unknown:
        print(f"intel.py mcp: unknown --host '{unknown[0]}' (claude|codex|omp|all)", file=sys.stderr)
        return 6

    exe = "✓ executable" if os.access(server, os.X_OK) else "⚠ not executable (chmod +x it)"
    rc = 0
    for h in hosts:
        if len(hosts) > 1:
            print(f"--- host: {h} ---")
        if h == "claude":
            rc = _mcp_host_claude(server, method, exe, rest, extra) or rc
        elif h == "codex":
            rc = _mcp_host_codex(server, exe, rest, extra) or rc
        else:
            rc = _mcp_host_omp(server, exe, rest, extra) or rc
    if extra:
        print("\n  camofox-browser: the jo-inc MCP browser (not the engine). Install it once with "
              "`python3 intel_engine/WebPivot/tools/wp_camofox_mcp.py install` (or install.sh --camofox-mcp).")
    print("\n  tip: `intel.py harness doctor [--backend claude|codex|omp|openai|deepseek|kimi|local]` "
          "confirms which LLM backend a `harness` run on this host would actually use (probes auth) "
          "before you rely on the registration above — HARNESS_BACKEND pins it if auto-detection "
          "picks the wrong one.")
    return rc


def _cmd_cases(rest):
    """List / locate cases in the engine's case store ($INTEL_HOME/cases)."""
    root, _, _ = backend.resolve()
    if not root:
        print("intel.py cases: backend not found (Tier 3).", file=sys.stderr)
        return 3
    cases_dir = os.path.join(root, "cases")
    if not os.path.isdir(cases_dir):
        print(f"no case store yet at {cases_dir}")
        return 0
    names = sorted(d for d in os.listdir(cases_dir)
                   if os.path.isdir(os.path.join(cases_dir, d)))
    # `cases --path [name]` → just print the path (for scripting)
    if rest and rest[0] == "--path":
        target = os.path.join(cases_dir, rest[1]) if len(rest) > 1 else cases_dir
        print(target)
        return 0
    # `cases <name>` → show one case's file tree
    if rest and rest[0] in names:
        base = os.path.join(cases_dir, rest[0])
        print(f"case: {rest[0]}  ({base})")
        for dp, _dn, fns in os.walk(base):
            rel = os.path.relpath(dp, base)
            for fn in sorted(fns):
                if fn == ".DS_Store":
                    continue
                p = os.path.join(rel, fn) if rel != "." else fn
                print(f"  {p}")
        return 0
    # default: list all cases with a one-line status
    print(f"cases in {cases_dir}:  ({len(names)})")
    for n in names:
        b = os.path.join(cases_dir, n)
        raw = os.path.join(b, "raw")
        nraw = len([f for f in os.listdir(raw) if f.endswith(".json")]) if os.path.isdir(raw) else 0
        marks = []
        if nraw:
            marks.append(f"{nraw} raw")
        if os.path.isfile(os.path.join(b, "shared.txt")):
            marks.append("shared")
        if any(os.path.isfile(os.path.join(b, a)) for a in ("ASSESSMENT.md", "assessment.json")):
            marks.append("assessed")
        if os.path.isdir(os.path.join(b, "report")):
            marks.append("report")
        print(f"  {n:<32} {', '.join(marks) or '(empty)'}")
    print("\n  intel.py cases <name>   file tree   ·   intel.py cases --path [name]")
    return 0


def _normalize_report_md(rest):
    """For the pandoc `report` op, hand the engine a dash-normalized copy of the
    assessment `.md` so the rendered PDF/DOCX carries plain hyphens (em/en dashes read as
    LLM-authored). The copy is written beside the original — keeping relative image paths
    valid — and the analyst's source file is never mutated. Returns (rest, temp_path|None)."""
    scripts_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    try:
        from cti_text_normalize import normalize_dashes
    except Exception:
        return rest, None
    for i, arg in enumerate(rest):
        if not (isinstance(arg, str) and arg.lower().endswith(".md") and os.path.isfile(arg)):
            continue
        try:
            with open(arg, "r", encoding="utf-8") as f:
                original = f.read()
        except OSError:
            return rest, None
        normalized = normalize_dashes(original)
        if normalized == original:
            return rest, None
        d = os.path.dirname(os.path.abspath(arg))
        stem = os.path.splitext(os.path.basename(arg))[0]
        tmp = os.path.join(d, f".{stem}.dashnorm.{os.getpid()}.md")
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(normalized)
        new_rest = list(rest)
        new_rest[i] = tmp
        return new_rest, tmp
    return rest, None

# op -> callable(rest_after_op) -> case id, for ops whose FIRST positional argument (after any
# subcommand token) is a case id (#23). Used only to propagate INTEL_CASE into the subprocess env
# so api_usage.record() rows from that op — and anything IT spawns as a further subprocess — carry
# the case, even though this dispatcher process is a single shot per invocation and never calls
# api_usage.set_context() itself.
_CASE_ARG = {
    "pipeline":        lambda r: r[1] if len(r) > 1 and r[0] in ("open", "status") else None,
    "loop":            lambda r: r[0] if r else None,
    "clusters":        lambda r: r[0] if r else None,
    "frontier":        lambda r: r[0] if r else None,
    "reopen":          lambda r: r[0] if r else None,
    "close":           lambda r: r[0] if r else None,
    "action-log":      lambda r: r[0] if r else None,
    "notice":          lambda r: r[0] if r else None,
    "enrichment-done": lambda r: r[0] if r else None,
    "enrich":          lambda r: r[0] if r else None,
    "cti":             lambda r: None,   # `cti <target>` derives its OWN case; --case is explicit
    "convergence":     lambda r: (r[1] if len(r) > 1 and r[0] in ("snapshot", "status")
                                  else (r[0] if r else None)),
    "house-report":    lambda r: r[0] if r else None,
    "case":            lambda r: r[0] if r else None,
    "sweep":           lambda r: r[0] if r else None,
}


def _case_for(op, rest):
    """The case id `op` is operating on, from its own argv — or the explicit --case VALUE any op
    may carry (email-deep, github-osint, deep_profile, …). Never a flag string, never raises."""
    if "--case" in rest:
        i = rest.index("--case")
        if i + 1 < len(rest) and not str(rest[i + 1]).startswith("-"):
            return rest[i + 1]
    fn = _CASE_ARG.get(op)
    if not fn:
        return None
    try:
        v = fn(rest)
    except Exception:
        return None
    return v if isinstance(v, str) and v and not v.startswith("-") else None


def _absolutize_paths(rest, keep=()):
    """The engine runs with cwd=<engine root>, so a caller-relative path (`loop CASE seeds.txt`,
    `binary ./trader.apk`) would be looked up inside intel_engine/ — and a seeds file that is not
    found there is silently read as a hostname. Rewrite every argument that names an existing file
    or directory under the CALLER's cwd to its absolute path before the chdir. Flags and the case id
    (`keep`) are never touched, even if a same-named entry exists here; a name that does not exist
    here (an output stem, a domain) passes through unchanged."""
    here = os.getcwd()
    out = []
    for a in rest:
        if (isinstance(a, str) and a and not a.startswith("-") and a not in keep
                and not os.path.isabs(a) and os.path.exists(os.path.join(here, a))):
            a = os.path.abspath(a)
        out.append(a)
    return out


def _autoupdate_check():
    """Start the background update of the skill's tools/dependencies when one is due
    (scripts/autoupdate.py). Never blocks an op; one stderr line when a run starts or the last
    run left something broken."""
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "cti_autoupdate", os.path.normpath(os.path.join(HERE, "..", "autoupdate.py")))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        s = mod.check("dispatcher")
        if s.get("action") == "started" or s.get("ok") is False:
            print(mod.notice(s), file=sys.stderr)
    except Exception as e:  # noqa: BLE001 — degrade loudly, never block an op
        print(f"WARNING: auto-update not checked ({e!r})", file=sys.stderr)


def main(argv):
    import uuid
    _ensure_data_home()
    if not (argv and argv[0] in ("--dry-run", "-n")):
        _autoupdate_check()
    os.environ.setdefault("INTEL_RUN_ID", uuid.uuid4().hex)   # wp_wayback_guard: one breaker per run
    dry = False
    if argv and argv[0] in ("--dry-run", "-n"):
        dry = True
        argv = argv[1:]

    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if argv[0] == "list":
        return _print_list()
    if argv[0] == "mcp":
        return _cmd_mcp(argv[1:])
    if argv[0] == "cases":
        return _cmd_cases(argv[1:])

    op, rest = argv[0], argv[1:]
    if op not in DISPATCH:
        print(f"intel.py: unknown op '{op}'. Run `intel.py list` for the map.",
              file=sys.stderr)
        return 2

    root, method, _ = backend.resolve()
    if not root:
        print("intel.py: intelligence backend not found (Tier 3 / stateless).\n"
              "  set INTEL_HOME or see connectors/intel-backend.md.\n"
              f"  '{op}' needs the engine — run it where intel_engine lives.",
              file=sys.stderr)
        return 3

    script, prefix = DISPATCH[op]
    script_abs = os.path.join(root, script)
    if not os.path.isfile(script_abs):
        print(f"intel.py: engine script missing for '{op}': {script_abs}\n"
              "  the backend resolved but this component isn't installed.",
              file=sys.stderr)
        return 4

    case = _case_for(op, rest)
    rest = _absolutize_paths(rest, keep={case} if case else ())

    md_cleanup = None
    if op == "report" and not dry:
        rest, md_cleanup = _normalize_report_md(rest)

    cmd = [PY, script_abs, *prefix, *rest]
    if dry:
        # Show it exactly as it would run (cwd matters for the engine's relative paths).
        print(f"cd {root} && {' '.join(cmd)}")
        return 0
    env = dict(os.environ, INTEL_CASE=case) if case else None
    try:
        # Run FROM the engine root so knowledge/, WebPivot/tools/… resolve.
        return subprocess.run(cmd, cwd=root, env=env).returncode
    except FileNotFoundError:
        print(f"intel.py: cannot exec {PY} — set INTEL_PY to a working interpreter.",
              file=sys.stderr)
        return 5
    except KeyboardInterrupt:
        return 130
    finally:
        if md_cleanup:
            try:
                os.unlink(md_cleanup)
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
