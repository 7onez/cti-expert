#!/usr/bin/env python3
"""
house_report.py — deterministic case dir -> IntelReport house-style PDF + DOCX.

The harness emits the editorial deliverable (Roman-numbered sections, Methodology with the
Admiralty / ICD-203 scales, relationship graph, attribution inference chain, temporal view,
landing-page captures, Appendices A–E) only when an LLM writes the report body. The deterministic
`/cti` path (`pipeline open`, `case-store snapshot`) stopped at the dashboard generators, so a case
worked without the harness never got the house PDF. This module composes that document from what
the case dir already holds — zero LLM. The ONLY egress is the landing-page capture of estate hosts
that have no screenshot yet (Rule 15a); it goes through the research-egress proxy policy exactly as
a pipeline fetch does and is skipped, not forced, when that policy blocks (`--no-screenshots` opts out):

  assessment.json      engine schema (bluf, decision_supported, attribution_level, confidence,
                       cluster[], evidence[], alternatives[], gaps[], next_pivots[])
  assessment.md        analyst-authored body (optional; its sections are folded in, scrubbed)
  scope.json           intake (claim, brand, purpose, target class)
  whois/<host>.json    registrant triple, registrar, dates, nameservers
  raw/<host>.json      collected pivots (for the temporal view + artifact register)
  clusters.json        same-operator partition
  case_graph.json      relationship graph (rendered via IntelGraph)
  shared.txt           shared-indicator seeds (artifact register)
  knowledge/reference.jsonl   §2.5 verdicts (benign rows are marked "excluded")
  knowledge/operators.jsonl   confirmed-operator ledger
  evidence/imported/   analyst `report` blocks via report_sections.load (key questions, roles,
                       incident timeline, ATT&CK mapping, scenarios, P1-P3 roadmap, open
                       questions, counting rules, findings' confirmation / not-proven)
  tool_calls.jsonl     + case-scoped licensed-API rows -> the "Sources checked" appendix
                       (report_sections.sources_checked; zero-hit sources are listed)

The composed markdown is linted (warn only) by report_sections.lint_prose (graded tables without a
linked Source, long sentences, undefined abbreviations, number-word starts, middle dots, handling
labels in the body) and lint_brief against itself (summary vs Key judgments, unnamed candidates,
unsourced source assertions, grading key); warnings go to stderr and <stem>.lint.json.

Every build also writes the EXECUTIVE BRIEF beside the full report, same formats (report_brief.py:
copied from the finished markdown, never rephrased): CTI-BRIEF-<case>-<date>.house.md (+ .pdf/.docx
rendered at audience executive), linted against the full report into <brief stem>.lint.json.
`--no-brief` skips it; a brief failure is reported as brief_error and never fails the full report.

House rules enforced here (IntelReport SKILL Rules 0–23): decision statement first, BLUF table and
bottom-line callout, Methodology early with both scales, headings unnumbered (the template numbers
them), one captured landing page per estate host inline in the cluster section, per-domain dossiers,
appendices after a raw `\\appendix` marker, appendices = evidence only (full capture hashes in the
ledger), a glossary of the terms the report actually uses, no internal tool/vendor/path names in
the body (Rule 12) while every indicator VALUE is kept (Rule 12a).

Usage:
    python3 tools/house_report.py <CASE-ID|case-dir> [--stem NAME] [--classification TLP:AMBER]
                                  [--audience technical|executive|le] [--no-figures] [--md-only]
                                  [--no-screenshots] [--max-screenshots 40] [--screenshot-timeout 30] [--no-archive-fallback]
                                  [--show-sensitive] [--no-brief]
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import glob
import ipaddress
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = sys.executable
GRAPH_TO_DIAGRAM = os.path.join(ROOT, "IntelGraph", "scripts", "graph_to_diagram.py")
RENDER_GRAPHVIZ = os.path.join(ROOT, "IntelGraph", "scripts", "render_graphviz.py")
RENDER_MERMAID = os.path.join(ROOT, "IntelGraph", "scripts", "render_mermaid.py")
CASE_TIMELINE = os.path.join(ROOT, "IntelGraph", "scripts", "case_timeline.py")
RENDER_REPORT = os.path.join(ROOT, "IntelReport", "scripts", "render_report.py")
KB = os.path.join(ROOT, "knowledge")

FIGURE_DROP_TYPES = ["nameserver", "registrar", "template", "theme", "email", "social", "favicon"]
GRAPH_BUILD = os.path.join(ROOT, "WebPivot", "tools", "graph_build.py")
FIGURE_MAX_NODES = 14   # above this the main figure is a representative subset; Appendix D enumerates all

# IntelGraph house palette (theme.py PALETTE) — keep the DOT figure on the same paper.
INK, MUTED, GRID = "#1f1d1a", "#6f6a61", "#d9d3c7"
STEEL, SLATE, OCHRE, BRICK, PAPER = "#3b5566", "#22333f", "#b0790f", "#8c2d2d", "#ffffff"

# Rule 12 vendor/tool -> public source CLASS table and the Rule 21 citation primitives live in
# report_citations.py, shared with the per-round assessment snapshots so both apply ONE scrub.
from report_citations import scrub_vendors, strip_secrets, _URL_RE, _URL_SLOT_RE, _is_public_url, cite_urls  # noqa: E402
import report_citations as _rc  # noqa: E402
# case_timeline source keys (IntelGraph references/evidence_sources.json `source_grading`) -> public class
TIMELINE_SOURCE_CLASS = {
    "rdap": "registration data (RDAP)", "whois_registry": "registry WHOIS",
    "whois_registrar": "registrar WHOIS", "whois_history": "historical WHOIS",
    "whois_registrant_contact": "WHOIS registrant contact",
    "certificate_transparency": "certificate transparency", "tls_handshake": "live TLS handshake",
    "bgp": "routing data", "passive_dns": "passive DNS", "securitytrails": "passive DNS",
    "live_dns": "live DNS", "wayback": "web-archive", "archive_today": "web-archive",
    "urlscan": "web-scan index", "fofa": "web-scan index", "shodan": "web-scan index",
    "censys": "web-scan index", "page_content": "live page",
    "page_self_declared_date": "page self-declared date", "analyst_inference": "analyst inference",
}
# backticked internal tooling (slash-commands, pipeline flags, script names) -> one neutral phrase
_TOOL_TICK_RE = re.compile(r"`(?:/[a-z][a-z-]*[^`]*|[^`]*(?:--no-collect|--passive|pivot_extract|pipeline open|intel\.py|case-store|urllib)[^`]*)`")
_UNITS_RE = re.compile(r"\s*\((?:\d+\s*[×x]\s*)?\d+\s*(?:units?|credits?)\)")
# a case-store path, including any absolute install prefix in front of it
# (/root/.claude/skills/cti-expert/intel_engine/cases/CASE-0001/raw/x.json -> one replacement)
_PLAIN_PATH_RE = re.compile(r"(?:(?<![\w.:/-])(?:~|\.{1,2})?/(?:[A-Za-z0-9_.-]+/)*)?"
                            r"\b(?:evidence|raw|whois|report|knowledge|cases|MEMORY)/[A-Za-z0-9_.*<>/-]+")
_TAG_RE = re.compile(r"\s*`?\[(?:[a-z0-9-]+)(?:\]\[(?:[a-z0-9-]+))*\]`?(?=[\s.,;)]|$)")
_PATH_RE = re.compile(r"`(?:[A-Za-z0-9_./-]+/)+[A-Za-z0-9_.*<>-]+`")
_DROP_LINE_RE = re.compile(r"api_usage|MEMORY/|Credits spent|ledger window", re.I)

# Shareable-export masking (/cti output rule; assessment Rec "do not name third parties") lives in
# scripts/cti_text_normalize.py so the dashboard path (build_report_data.py) and this composer apply
# the SAME gate. _KEEP is filled per case by load_case() from the join-key registrant fields (values
# present on >= 2 case hosts); _HOSTS are the estate's own domains; _MASK_EXTRA comes from
# <case>/report_mask.json (display names, page slugs …).
sys.path.insert(0, os.path.join(os.path.dirname(ROOT), "scripts"))
from cti_text_normalize import normalize_dashes  # noqa: E402
from cti_third_party_mask import mask_third_parties as _mask, load_case_mask, load_case_keep  # noqa: E402
from cti_case_meta import resolve_seed, case_classification, expansion_anchor, raw_host_names  # noqa: E402
import house_report_captures as hrc  # noqa: E402
import house_report_correlations as hrx  # noqa: E402
import house_report_dossier as hrd  # noqa: E402
import house_report_charts as hrg  # noqa: E402
import house_report_sections as hrs  # noqa: E402
import report_sections  # noqa: E402
from noise_filters import org_name_parts  # noqa: E402 — the ONE reader of a company's legal form
from evidence_import import grades_in_text  # noqa: E402 — split Admiralty grades ('B2 (website: A1)')
import house_report_exposure_charts as hrxc  # noqa: E402
try:  # registrar/privacy-proxy classifier for the Registrant-eras table (best-effort)
    sys.path.insert(0, os.path.join(ROOT, "WebPivot", "tools"))
    from whois_enrich import is_privacy as _is_privacy  # noqa: E402
except Exception:  # pragma: no cover — the table still renders, class falls back to "named"
    _is_privacy = None
# Per-call ceiling for every figure/renderer subprocess (env CTI_CALL_TIMEOUT → .env →
# references/timeouts.json → 18000s / 5 h). _run() floors a caller's shorter bound to it.
from wp_timeouts import floor as _floor  # noqa: E402
# WHOIS-history era splitter (whois_eras.py) — the ONLY module allowed to turn history into
# owner-link values; a previous owner's contact/name from an earlier registration era must never
# reach _KEEP, a report subject, or a figure.
from whois_eras import owner_values, prior_values  # noqa: E402
try:  # eTLD+1 reducer shared with the collectors/frontier (PSL-aware); degrade to last-two-labels
    from wp_common import _registrable as _registrable_apex  # noqa: E402
except Exception:  # pragma: no cover
    def _registrable_apex(host):
        parts = (host or "").lower().split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "")

_KEEP: set = set()
_HOSTS: set = set()
_MASK_EXTRA: list = []
_CURRENT_CASE: str = ""


def mask_third_parties(text: str) -> str:
    return _mask(text, keep=_KEEP, hosts=_HOSTS, extra=_MASK_EXTRA, current_case=_CURRENT_CASE)


MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


# --------------------------------------------------------------------------- loading
def _load_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def _case_dir(arg: str) -> str:
    if os.path.isdir(arg):
        return os.path.abspath(arg)
    return os.path.join(ROOT, "cases", arg)


def case_seed(c: dict) -> str:
    return resolve_seed(c["dir"], c.get("hosts") or [], c.get("raw") or [])


def load_case(case_dir: str, mask_personas: bool = False) -> dict:
    c = {"dir": case_dir, "case": os.path.basename(case_dir.rstrip("/"))}
    c["assessment"] = _load_json(os.path.join(case_dir, "assessment.json"), {}) or {}
    md_path = os.path.join(case_dir, "assessment.md")
    c["analyst_md"] = open(md_path, encoding="utf-8").read() if os.path.exists(md_path) else ""
    c["scope"] = _load_json(os.path.join(case_dir, "scope.json"), {}) or {}
    c["clusters"] = _load_json(os.path.join(case_dir, "clusters.json"), {}) or {}
    c["mo_neighbours"] = _load_json(os.path.join(case_dir, "mo_neighbours.json"), {}) or {}
    c["mask_personas"] = bool(mask_personas)
    c["graph"] = os.path.join(case_dir, "case_graph.json")
    # EXPANSION ANCHOR: the report's ESTATE is the hosts within the loop's expansion depth (state.json
    # hops / clusters.json related_hosts). A LEAF — owner-linked to a previous hop, not to the operator —
    # is rendered ONCE as a bounding host and is otherwise invisible: no dossier, no WHOIS era, no
    # cohort, no landing page, and its registrant never enters _KEEP (so it masks like any third party).
    # One leaf rule, shared with build_report_data (cti_case_meta.expansion_anchor): a host absent
    # from a hop-tracked case's hops is not a seed — it is a leaf.
    anchor = expansion_anchor(case_dir)
    hops = anchor.hops
    all_raw = sorted(p for p in glob.glob(os.path.join(case_dir, "raw", "*.json"))
                     if not os.path.basename(p).startswith("harvest.")
                     and not p.endswith(".impersonation.json"))
    # Collected ORIGIN IPs (the loop's historical origin sweep — IPPivot raws named after the address)
    # are infrastructure, not domains: never an estate host, a dossier, a WHOIS row or a graph seed.
    # They render once, in the "Historical origin hosting" table.
    c["ip_raw"] = {os.path.basename(p)[:-5]: p for p in all_raw if _is_ip_name(os.path.basename(p)[:-5])}
    all_raw = [p for p in all_raw if os.path.basename(p)[:-5] not in c["ip_raw"]]
    leaf_paths = {p for p in all_raw if anchor.is_leaf(*raw_host_names(p))}
    c["related_hosts"] = sorted(os.path.basename(p)[:-5].lower() for p in all_raw if p in leaf_paths)
    c["hops"] = hops
    c["raw"] = [p for p in all_raw if p not in leaf_paths]
    c["hosts"] = sorted(os.path.basename(p)[:-5].lower() for p in c["raw"])
    estate_apexes = {_registrable_apex(h) for h in c["hosts"]}
    c["whois"] = {}
    for p in glob.glob(os.path.join(case_dir, "whois", "*.json")):
        dom = os.path.basename(p)[:-5].lower()
        if dom in c["hosts"] or dom in estate_apexes:
            c["whois"][dom] = _load_json(p, {}) or {}
    for p in c["raw"]:                         # no whois/ file: the collection's own registration record
        host = os.path.basename(p)[:-5].lower()
        if host not in c["whois"] and _registrable_apex(host) not in c["whois"]:
            w = ((_load_json(p, {}) or {}).get("artifacts") or {}).get("whois")
            if isinstance(w, dict) and w.get("created"):
                c["whois"][host] = dict(w, name_servers=[str(n).rstrip(".") for n in w.get("name_servers") or []])
    for w in c["whois"].values():              # clientHold and "client hold" are one status; a record holds a list or one string
        st = w.get("status") or []
        parts = ",".join(str(s) for s in (st if isinstance(st, list) else [st]) if s).split(",")
        parts = [re.sub(r"\s*\(?https?://\S*", "", s).strip() for s in parts]      # port 43 adds the explanation page
        w["status"] = list(dict.fromkeys(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", s).lower() for s in parts if s))
    c["registrar_names"] = registrar_names(c["whois"].values())
    for w in c["whois"].values():
        w["registrar"] = c["registrar_names"].get(w.get("registrar"), w.get("registrar"))
    sh = os.path.join(case_dir, "shared.txt")
    c["shared"] = parse_shared(open(sh, encoding="utf-8").read()) if os.path.exists(sh) else []
    c["benign"] = load_benign()
    c["operators"] = load_operators(c["case"], c["hosts"])
    c["seed"] = case_seed(c)
    global _KEEP, _MASK_EXTRA, _CURRENT_CASE, _HOSTS
    _CURRENT_CASE = c["case"]
    _HOSTS = set(c["hosts"])
    # Era-aware join key (whois_eras.py — the single place history becomes an owner-link value):
    # owner_values() is the live registrant field + the CURRENT era's history records only, so a
    # previous owner's contact from an earlier registration era can never become a join key.
    # Grouped by REGISTRABLE APEX (not host) so identical subdomain WHOIS copies of one apex's
    # history cannot inflate a single apex's value past the >=2-apex threshold.
    apex_values: dict = {}
    for host, w in c["whois"].items():             # estate WHOIS only — a leaf's registrant stays masked
        apex = _registrable_apex(host)
        for kind in ("email", "phone"):
            for v in owner_values(w, kind):
                vl = v.strip().lower()
                if not vl or "privacy" in vl or vl.startswith("abuse@") or (_is_privacy and _is_privacy(vl)):
                    continue
                apex_values.setdefault(vl, set()).add(apex)
    _KEEP = {v for v, apexes in apex_values.items() if len(apexes) >= 2}
    # The assessment's own operator selectors: a cluster[].shared_artifacts e-mail/phone is the
    # analyst's own asserted join key and does not have to re-earn the >=2-apex count (e.g. a
    # single-apex benign-check estate).
    for m in (c["assessment"].get("cluster") or []):
        for art in (m.get("shared_artifacts") or []) if isinstance(m, dict) else []:
            mm = re.match(r"(?:registrant_email|email|registrant_phone|phone)\s*:\s*(.+)", str(art or ""), re.I)
            if mm:
                v = mm.group(1).strip().lower()
                if v and "privacy" not in v and not v.startswith("abuse@"):
                    _KEEP.add(v)
    # Case-scoped keep file: analyst-certified operator identifiers WHOIS never carries (a tax id,
    # a support e-mail/phone) — <case>/report_keep.json.
    for v in load_case_keep(case_dir):
        vl = str(v).strip().lower()
        if vl:
            _KEEP.add(vl)
    # Related personas (MO-neighbour, rung 10) render IN CLEAR by default — an analyst decision
    # (Validation Session 1) — so exactly those verified identities are folded into _KEEP. Scoped:
    # every other third-party value in the case stays masked. --mask-personas skips the fold-in.
    if not mask_personas:
        for p in c["mo_neighbours"].get("related_personas") or []:
            v = str(p.get("persona") or "").strip().lower()
            if v:
                _KEEP.add(v)
    _MASK_EXTRA = load_case_mask(case_dir)
    # A registrant NAME from a PREVIOUS ownership era (whois_eras.prior_values — never the current
    # era) that is neither the current registrant nor an operator identity is an uninvolved third
    # party under the output rule; e-mails/phones already fall to the generic mask, names need the
    # same treatment. Counted by REGISTRABLE APEX (not host) so identical subdomain histories of
    # one drop-caught apex cannot lift a stranger's name over the >=2-apex escape hatch.
    ops_text = " ".join(str(r.get("operator") or "") for r in c["operators"]).lower()
    current = {str(w.get(k) or "").strip().lower()
               for w in c["whois"].values() for k in ("registrant_name", "registrant_org")}
    name_apexes: dict = {}
    whois_sources = list(c["whois"].items())
    for rp in c["raw"]:                       # the collector's own WHOIS layer keeps the era names
        arts = (_load_json(rp, {}) or {}).get("artifacts") or {}
        w2 = arts.get("whois") or {}
        if w2:
            whois_sources.append((os.path.basename(rp)[:-5].lower(), w2))
    for host, w in whois_sources:
        apex = _registrable_apex(host)
        for item in prior_values(w, "name"):
            n = str(item.get("value") or "").strip()
            if not n or (_is_privacy and _is_privacy(n)):
                continue
            if re.search(r"whois|privacy|private|redacted|domain", n, re.I):
                continue                      # a privacy service / registrar placeholder, not a person
            name_apexes.setdefault(n, set()).add(apex)
    for n, apexes in name_apexes.items():
        nl = n.lower()
        if len(apexes) >= 2 or nl in current or nl in _KEEP or (ops_text and (nl in ops_text or ops_text in nl)):
            continue
        if n not in _MASK_EXTRA:
            _MASK_EXTRA.append(n)
    # Analyst report sections (evidence_import `report` blocks) + the sources-checked ledger view.
    # A damaged import or ledger degrades to "no section", never to a failed report.
    try:
        c["report_sections"] = report_sections.load(case_dir)
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"report sections not read: {e}\n")
        c["report_sections"] = {}
    try:
        c["sources_checked"] = report_sections.sources_checked(case_dir)
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"sources checked not read: {e}\n")
        c["sources_checked"] = []
    try:
        c["qa_warnings"] = report_sections.lint(c["report_sections"])
    except Exception as e:  # noqa: BLE001 — QA never blocks the report
        c["qa_warnings"] = [f"QA lint not run: {e}"]
    return c


def parse_shared(text: str) -> list:
    """shared.txt -> [{count, indicator, rel, kb_wide, domains[]}]"""
    out, cur = [], None
    for line in text.splitlines():
        # indicator may contain spaces — an org prints its registrar spelling ('org:Company A Co., Ltd')
        m = re.match(r"\[(\d+)\]\s+(.+?)\s+\((\w+)\)(?:\s+\[KB-wide:\s*(\d+)\s+domains\])?\s*$", line)
        if m:
            cur = {"count": int(m.group(1)), "indicator": m.group(2), "rel": m.group(3),
                   "kb_wide": int(m.group(4)) if m.group(4) else None, "domains": []}
            out.append(cur)
        elif cur and line.startswith("     "):
            cur["domains"] += [d.strip() for d in line.split(",") if d.strip()]
    return out


def load_benign() -> set:
    vals = set()
    p = os.path.join(KB, "reference.jsonl")
    if not os.path.exists(p):
        return vals
    for line in open(p, encoding="utf-8"):
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("verdict") == "benign":
            vals.add(str(r.get("value", "")).lower())
    return vals


def load_operators(case: str, hosts: list) -> list:
    p = os.path.join(KB, "operators.jsonl")
    if not os.path.exists(p):
        return []
    hostset = set(hosts)
    out = []
    for line in open(p, encoding="utf-8"):
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("case") == case or hostset & set(r.get("domains") or []):
            out.append(r)
    out.sort(key=lambda r: (r.get("case") != case, -len(r.get("domains") or [])))
    return out


# --------------------------------------------------------------------------- analyst md
def split_sections(md: str) -> dict:
    """'## Heading' -> body text (the analyst file uses one '#' title then '##' sections)."""
    secs, cur, buf = {}, None, []
    for line in md.splitlines():
        if line.startswith("## "):
            if cur is not None:
                secs[cur] = "\n".join(buf).strip()
            cur, buf = line[3:].strip(), []
        elif line.startswith("# ") and cur is None:
            secs["_title"] = line[2:].strip()
        else:
            buf.append(line)
    if cur is not None:
        secs[cur] = "\n".join(buf).strip()
    return secs


def find_section(secs: dict, *needles: str) -> str:
    for k, v in secs.items():
        kl = k.lower()
        if any(n in kl for n in needles):
            return v
    return ""


_CODE_SPAN_RE = re.compile(r"(`+)(?:(?!\1).)+?\1")


def _escape_angles(text: str, gt: bool = False) -> str:
    """Pandoc reads `<word …>` as raw HTML and drops it from the PDF/DOCX. Escape every `<` OUTSIDE
    code spans — inside a code span pandoc already prints it literally and an entity would show as
    `&lt;`. `gt` also escapes `>` (single-line table cells only: in multi-line markdown a line-leading
    `>` is a blockquote marker and must survive)."""
    out, pos = [], 0
    for m in _CODE_SPAN_RE.finditer(text):
        out.append(text[pos:m.start()])
        out.append(m.group(0))
        pos = m.end()
    out.append(text[pos:])
    for i in range(0, len(out), 2):            # even slots = text outside code spans
        seg = out[i].replace("<", "&lt;")
        if gt:
            seg = seg.replace(">", "&gt;")
        out[i] = seg
    return "".join(out)


# --------------------------------------------------------------------------- evidence links
# IntelReport Rule 21: a claim is cited to a link a reader can re-open. Every public http(s) URL in
# the composed report becomes a numbered hyperlinked citation `[n]` and a row in the References
# section (report_citations.cite_urls). URLs are shielded from scrub() so the vendor/path rewrites
# never mangle a link; a loopback / private-address URL is internal working (Rule 12) and is never
# cited. The estate defaults to this case's own hosts.
def url_class(url: str, estate=None) -> str:
    """The public source CLASS of a cited link (Rule 12 wording for the Source column)."""
    return _rc.url_class(url, _HOSTS if estate is None else estate)


def url_label(url: str, estate=None) -> str:
    """A reader-facing label for a citation: source class, publisher host, capture date when known."""
    return _rc.url_label(url, _HOSTS if estate is None else estate)


def strip_urls(text: str) -> str:
    """The claim without its URLs and the separators that carried them."""
    t = _URL_RE.sub("", text)
    t = re.sub(r"\(\s*\)", "", t)
    prev = None
    while prev != t:
        prev = t
        t = re.sub(r"\s*[;,]\s*(?=[;,.]|$)", "", t)
    t = re.sub(r"\s+—\s*$", "", t)
    return re.sub(r"[ \t]{2,}", " ", t).strip()


def cited(claim: str, urls) -> str:
    """`claim. Source: <class> URL; …` — the citation pass turns each URL into a linked `[n]`."""
    urls = [u for u in dict.fromkeys(urls) if _is_public_url(u)]
    if not urls:
        return claim
    claim = claim.rstrip()
    if claim and claim[-1] not in ".!?":
        claim += "."
    return claim + " Source: " + "; ".join(f"{_md_escape(url_label(u))} {u}" for u in urls) + "."


def references_md(refs: dict) -> str:
    return _rc.references_md(refs, lambda url: _md_escape(url_label(url)))


def scrub(text: str, escape: bool = True) -> str:
    """Rule 12: drop collection-method tags, internal paths and vendor names; keep evidence values.
    `escape` (default): the result is house MARKDOWN — `<` is entity-escaped outside code spans so an
    attacker/analyst string like `Sign in to <Acme Bank>` survives pandoc. Pass escape=False for
    plain-text sinks (figure labels). URLs pass through untouched (Rule 21 citations)."""
    urls: list = []

    def _slot(m):
        urls.append(m.group(0))
        return f"\x00URL{len(urls) - 1}\x00"

    text = _URL_RE.sub(_slot, text)
    out = []
    for line in text.splitlines():
        if _DROP_LINE_RE.search(line):
            continue
        line = _TAG_RE.sub("", line)
        line = _TOOL_TICK_RE.sub("internal tooling", line)
        line = _UNITS_RE.sub("", line)
        line = _PATH_RE.sub("the case record", line)
        line = _PLAIN_PATH_RE.sub("the case record", line)
        out.append(scrub_vendors(line))
    text = "\n".join(out)
    for bad, good in (("→", "->"), ("≠", "!="), ("≤", "<="), ("≥", ">="), ("⇄", "<->")):
        text = text.replace(bad, good)   # Noto Serif has no glyph for these -> tofu in the PDF
    text = mask_third_parties(text)
    # a bare <!-- … --> is an HTML comment to pandoc and silently vanishes from PDF/DOCX
    text = re.sub(r"(?<!`)(<!--.*?-->)(?!`)", r"`\1`", text)
    if escape:
        text = _escape_angles(text)
    text = _URL_SLOT_RE.sub(lambda m: urls[int(m.group(1))], text)
    # collapse the blank runs the drops leave behind
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def demote_headings(text: str) -> str:
    """Embedded content lands inside a house '#' section: flatten every heading it carries to
    '###' so it can never open a new Roman-numbered section of its own."""
    return re.sub(r"^#{1,6} ", "### ", text, flags=re.M)


def _class_cell(src: str, host: str, hosts=()) -> str:
    """A source-class cell with the public page that re-checks it on `host` (report_citations
    source_links: RDAP, crt.sh, web archive, web-scan index, the page itself), else '(no public copy)'
    — passive DNS and live DNS answers have no public page to cite (Rule 21)."""
    host = str(host or "").strip("` ")
    links = _rc.source_links(f"{src} {host}", hosts) if host else []
    return f"{src} {links[0][0]}" if links else f"{src} (no public copy)"


def condense_timeline_ledger(md: str, events: dict | None = None, held: set | None = None) -> tuple:
    """case_timeline markdown -> (body correlations, appendix ledger table).

    Body: the non-empty temporal findings as tables with one judgment sentence each — never the
    tool's per-row guidance or its raw field dumps (house_report_correlations.temporal_correlations_md).
    Appendix: the dated rows minus our own collection provenance ('collected by us' is internal
    working, Rule 13) with the explanatory tail of each 'What' cell dropped."""
    if not md and not events:
        return "", ""
    tbl = ["| When (UTC) | Host | Observation | Source (grade) |", "|:-------:|:-------------|:------------------------|:--------------|"]
    for ln in md.splitlines():
        m = re.match(r"\|\s*(\d{4}-\d{2}-\d{2}[^|]*)\|\s*([^|]*)\|\s*([^|]*)\|\s*([^|]*)\|(?:\s*([^|]*)\|)?", ln)
        if not m or "collected by us" in m.group(3):
            continue
        what = m.group(3).split(" — ")[0].strip()
        src = m.group(4).strip()
        sm = re.fullmatch(r"([A-Za-z_][\w-]*)\s*\(([A-F][1-6])\)", src)
        if sm and sm.group(1).lower() in TIMELINE_SOURCE_CLASS:
            src = f"{TIMELINE_SOURCE_CLASS[sm.group(1).lower()]} ({sm.group(2)})"
        elif sm and "_" in sm.group(1):          # an unmapped internal key: never print it raw
            src = f"{sm.group(1).replace('_', ' ')} ({sm.group(2)})"
        # Rule 21: the timeline row's own evidence link when it is public, else the page that re-checks it
        own = [u for u in _URL_RE.findall(m.group(5) or "") if _is_public_url(u)]
        cell = f"{src} {own[0]}" if own else _class_cell(src, m.group(2))
        tbl.append(f"| {m.group(1).strip()[:10]} | {m.group(2).strip()} | {_md_escape(what)} | {_md_escape(cell)} |")
    ledger = "\n".join(tbl) if len(tbl) > 2 else ""
    return hrx.temporal_correlations_md(md, _md_escape, events, held), ledger


def parse_judgments(section: str) -> list:
    """Numbered '**Title** — body … (A1)' items -> [{title, body, grade, confidence}]."""
    items = re.split(r"\n(?=\d+\.\s+\*\*)", "\n" + section)
    out = []
    for it in items:
        it = it.strip()
        m = re.match(r"\d+\.\s+\*\*(.+?)\*\*\s*(.*)", it, re.S)
        if not m:
            continue
        title, body = m.group(1).strip(" .—-"), re.sub(r"^[\s—–-]+", "", " ".join(m.group(2).split()))
        g = grades_in_text(body, "(")           # a split grade keeps its labelled parts
        conf = re.search(r"(assessed|likely|possible|cannot rule out|unattributed)\s*/?\s*(high|moderate|low)?", title + " " + body, re.I)
        out.append({"title": scrub(title), "body": scrub(body), "grade": g[-1] if g else "",
                    "confidence": (conf.group(0) if conf else "").strip()})
    return out


# --------------------------------------------------------------------------- figures
def _run(cmd, timeout=None):
    try:
        return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=_floor(timeout))
    except Exception as e:  # noqa: BLE001
        class R:  # minimal stand-in
            returncode, stdout, stderr = 1, "", str(e)
        return R()


def fig_relationship(c: dict, rep_dir: str, title: str) -> list:
    """raw/*.json -> report/case_graph.json (no sibling ribbons, + operator persona node) ->
    report/case_diagram*.png via IntelGraph (Mermaid). Large estates render as a representative
    subset (IntelGraph --max-nodes); Appendix D carries the full enumeration."""
    if not c["raw"]:
        return []
    graph_json = os.path.join(rep_dir, "case_graph.json")
    cmd = [PY, GRAPH_BUILD, *c["raw"], "-o", graph_json, "--no-rank"]
    # the persona node the reference figures carry: the registrant record tied to its estate
    ops = c["operators"]
    if ops:
        persona = ops[0].get("operator", "")
        links = [d for d in (ops[0].get("domains") or []) if d in set(c["hosts"])]
        if persona and links:
            cmd += ["--operator", f"{persona} (persona)", "--operator-links", ",".join(links)]
    gb = _run(cmd, timeout=240)
    if gb.returncode != 0 or not os.path.exists(graph_json):
        # fall back to the pipeline's graph (has sibling ribbons; still better than nothing)
        if os.path.exists(c["graph"]):
            with open(c["graph"], encoding="utf-8") as src, open(graph_json, "w", encoding="utf-8") as dst:
                dst.write(src.read())
        else:
            return []
    _flatten_communities(graph_json, c)
    recipe = os.path.join(rep_dir, "figures.json")
    if not os.path.exists(recipe):
        json.dump({"figures": [{"raw_glob": "../raw/*.json", "graph": "case_graph.json",
                                "stem": "case_diagram", "title": title[:80], "direction": "LR",
                                "legend": True, "drop_types": FIGURE_DROP_TYPES,
                                "max_nodes": FIGURE_MAX_NODES}]},
                  open(recipe, "w", encoding="utf-8"), indent=2)
    stem = os.path.join(rep_dir, "case_diagram")
    r = _run([PY, GRAPH_TO_DIAGRAM, graph_json, stem, "--title", title[:80], "--legend",
              "--drop-types", ",".join(FIGURE_DROP_TYPES), "--max-nodes", str(FIGURE_MAX_NODES)], timeout=240)
    main = _page_safe_png(stem)
    if not main:
        sys.stderr.write(f"relationship figure skipped: {(r.stderr or r.stdout).strip()[:200]}\n")
        return []
    legend = _page_safe_png(stem + "_legend")
    return [main] + ([legend] if legend else [])


def _flatten_communities(graph_json: str, c: dict) -> None:
    """graph_to_diagram boxes nodes by Louvain `community` — on a case clusters.json judges as ONE
    operator cluster, five boxes read as five operators. Re-label communities from clusters.json."""
    g = _load_json(graph_json)
    if not g:
        return
    cl = [k for k in (c["clusters"].get("clusters") or []) if not k.get("singleton")]
    dom2cl = {d: i for i, k in enumerate(cl) for d in (k.get("domains") or [])}
    for n in g.get("nodes") or []:
        cid = dom2cl.get(n.get("id"), 0 if len(cl) <= 1 else n.get("community", 0))
        n["community"] = cid
        n["community_rank"] = cid
    json.dump(g, open(graph_json, "w", encoding="utf-8"), ensure_ascii=False)


_MAX_PX = 4000   # xelatex \\includegraphics chokes ("Dimension too large") well before this


def _page_safe_png(stem: str) -> str | None:
    """Pick the PNG a PDF engine can include; downscale the hi-res one if it is oversized."""
    try:
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = None
    except Exception:  # noqa: BLE001
        Image = None
    for cand in (stem + "_hires.png", stem + ".png", stem + "_thumb.png"):
        if not os.path.exists(cand):
            continue
        if Image is None:
            return cand
        try:
            im = Image.open(cand)
        except Exception:  # noqa: BLE001
            continue
        w, h = im.size
        if max(w, h) <= _MAX_PX:
            return cand
        k = _MAX_PX / max(w, h)
        fit = stem + "_report.png"
        im.convert("RGB").resize((max(1, int(w * k)), max(1, int(h * k))), Image.LANCZOS).save(fit, optimize=True)
        return fit
    return None


# Sector typology by domain tokens — the estate's own MO, used to give the §V figure ranks.
_SECTORS = [
    ("Medical", re.compile(r"benhvien|hospital|dental|medlatec|vnvc|vinmec|nhidong|kangnam|yhct|phusan|clinic|pharma|sanofi", re.I)),
    ("Recruitment / education", re.compile(r"tuyendung|^hr|career|edu|school|uni|kids|kinder|maplebear|greenwich|rmit|vnu|vinschool|hanoinational", re.I)),
]


_NO_SECTOR = "Corporate / consumer brands"


def _sector(domain: str) -> str:
    label = domain.split(".")[0]
    for name, rx in _SECTORS:
        if rx.search(label):
            return name
    return _NO_SECTOR


def registrar_names(records) -> dict:
    """{name as recorded: name to print}: registries and registrars write one company in different ways.
    Two names are one company when only case, punctuation or the legal form differs, or when one is a
    single-word code made of the other's letters and both records carry the same abuse mailbox. The
    spelling seen most often is printed; a shared mailbox alone never renames a registrar."""
    spelt: dict = {}                           # bare name -> Counter of its spellings
    boxes: dict = {}                           # abuse mailbox -> bare names
    codes = set()
    for w in records:
        name = str(w.get("registrar") or "")
        words, _forms = org_name_parts(name)
        bare = "".join(words)
        if bare:
            spelt.setdefault(bare, collections.Counter())[name] += 1
            boxes.setdefault(str(w.get("registrar_abuse_email") or "").lower(), set()).add(bare)
            codes |= {bare} if len(words) == 1 else set()
    boxes.pop("", None)

    def full(bare):
        def spelt_out(name):
            rest = iter(name)
            return all(ch in rest for ch in bare)              # the letters of the code, in their order
        return max((o for names in boxes.values() if bare in codes & names for o in names if spelt_out(o)), key=len, default=bare)

    printed = {b: max(names.items(), key=lambda kv: (kv[1], len(kv[0])))[0] for b, names in spelt.items()}
    return {n: printed[full(b)] for b, names in spelt.items() for n in names}


def _multi_clusters(c: dict) -> list:
    return [k for k in (c["clusters"].get("clusters") or []) if not k.get("singleton")]


_REL_LABELS = report_sections.load_ref(os.path.join(report_sections.KB_TOOLS, "references", "evidence_weights.json"),
                                       {"relation_labels": {"registered_by": "registrant record"}})["relation_labels"]


def _rel_word(rel: str) -> str:
    """What two domains share, in words: the label of the relation, else its name without the verb."""
    return _REL_LABELS.get(rel) or re.sub(r"^(?:uses|shares|shared|shows|same|serves|ships)_", "", rel).replace("_", " ")


def _listed(items) -> str:
    """'A', 'A and B', 'A, B and C'."""
    items = list(items)
    return " and ".join([", ".join(items[:-1]), items[-1]] if len(items) > 1 else items)


def _bound_by(c: dict) -> str:
    """What joined the clustered domains, in words, from the clusters' own binding indicators."""
    rels = [r for k in _multi_clusters(c) for b in (k.get("binding_indicators") or []) for r in (b.get("rels") or [])]
    return "shared " + (_listed(dict.fromkeys(_rel_word(r) for r in rels)) or "indicators")


# never named as left out: the registrant has its own, wider bound, and the report says once that the others are no link
_NO_LINK_RELS = {"registered_by", "uses_nameserver", "same_template", "same_inline_css", "same_comment", "same_bundle"}


def common_identifiers_md(c: dict) -> str:
    """The identifiers that sit on more domains than the partition counts (clusters.json max_prevalence).
    A report that says "no link" must name them, or it denies what its own register lists."""
    limit = c["clusters"].get("max_prevalence") or 0
    found = []
    for s in c["shared"] if limit else []:
        kind, value, excluded = _artifact(c, s)
        if (s["kb_wide"] or s["count"]) > limit and not excluded and s["rel"] not in _NO_LINK_RELS:
            value = re.sub(r"^\w+:(?:certificate )?", "", value) if kind == "indicator" else value
            found.append(f"the {_rel_word(s['rel'])} `{_md_escape(value)}` on {s['count']} domains")
    if not found:
        return ""
    return mask_third_parties(
        f" {'One identifier is' if len(found) == 1 else f'{len(found)} identifiers are'} too common for this count, which takes "
        f"only values seen on {limit} domains or fewer in all collected data: {_listed(found)}. Appendix A gives the grade.")


def _cluster_label(k: dict) -> str:
    """One group's box in the estate figure: how many domains, and the record that joins them."""
    b = (k.get("binding_indicators") or [{}])[0]
    kind, _, value = str(b.get("indicator") or "").replace("indicator:", "", 1).partition(":")
    rel = _listed(dict.fromkeys(_rel_word(r) for r in b.get("rels") or [])) or "shared indicator"
    value = re.sub(r"^certificate ", "", value) if kind in ("string", "cert") else ""   # never a name or a mailbox
    return f"{k.get('size', 0)} domains<br/>{rel}" + (f"<br/>{value if len(value) <= 30 else value[:29] + '…'}" if value else "")


def estate_groups(c: dict, domains: list) -> tuple:
    """(kind, [(label, [domain, …]), …]) — the middle rank of the estate figure. "sector" when the
    domain labels name one; otherwise "date": by registration day, week or month, the finest step
    that keeps the figure to eight groups."""
    by: dict = {}
    for d in domains:
        by.setdefault(_sector(d), []).append(d)
    made: dict = {}
    for d in domains:
        w = c["whois"].get(d) or c["whois"].get(_registrable_apex(d)) or {}
        try:
            made[d] = dt.date.fromisoformat(str(w.get("created") or "")[:10])
        except ValueError:                       # unknown, or in the registry's own form ("01-May-2024")
            made[d] = None
    if set(by) != {_NO_SECTOR} or not all(made.values()):
        return "sector", sorted(by.items(), key=lambda kv: -len(kv[1]))
    day = lambda x: x                                                                     # noqa: E731
    week = lambda x: x - dt.timedelta(days=x.weekday())                                   # noqa: E731
    month = lambda x: x.replace(day=1)                                                    # noqa: E731
    name = lambda x: f"{x.day} {MONTHS[x.month - 1][:3]} {x.year}"                        # noqa: E731
    for step, label in ((day, name), (week, lambda x: f"Week of {name(x)}"), (month, lambda x: f"{MONTHS[x.month - 1]} {x.year}")):
        groups: dict = {}
        for d in domains:
            groups.setdefault(step(made[d]), []).append(d)
        if len(groups) <= 8:
            break
    return "date", [(label(k), v) for k, v in sorted(groups.items())]


def fig_sector_graph(c: dict, rep_dir: str, title: str) -> str | None:
    """persona -> group -> domains: a three-rank figure the hub-and-spoke IntelGraph render cannot
    give (one hub -> N leaves is always one strip). Authored from clusters.json + the registration record;
    rendered by IntelGraph's Mermaid renderer so it shares the house theme."""
    domains = sorted(d for k in _multi_clusters(c) for d in (k.get("domains") or []))
    if len(domains) < 3:
        return None
    ops = [o for o in c["operators"] if o.get("case") == c["case"]] or c["operators"][:1]
    persona = (ops[0].get("operator") if ops else None) or "One operator"
    try:
        sys.path.insert(0, os.path.join(ROOT, "IntelGraph", "scripts"))
        from theme import mermaid_init  # noqa: WPS433
        init = mermaid_init({"nodeSpacing": 14 if len(domains) > 30 else 22, "rankSpacing": 26 if len(domains) > 30 else 70})
    except Exception:  # noqa: BLE001
        init = "%%{init: {\"flowchart\": {\"curve\": \"basis\", \"nodeSpacing\": 22, \"rankSpacing\": 70}}}%%"
    split = _multi_clusters(c) if len(_multi_clusters(c)) > 1 else []
    kind, groups = ("cluster", [(k, sorted(k.get("domains") or [])) for k in
                                sorted(split, key=lambda k: (c["seed"] not in (k.get("domains") or []), -k.get("size", 0)))]) \
        if split else estate_groups(c, domains)
    bound = _bound_by(c)
    wide = 5 if split else 4
    q = lambda t: t.replace('"', "'")  # noqa: E731
    lines = [init, "flowchart LR",
             # separate groups get no common root: a shared box would claim that one operator runs all of them
             *([] if split else [f'  P["{q(persona)}<br/>{len(domains)} domains"]']),
             "  classDef persona fill:#5a1a1a,stroke:#b00020,color:#ffffff,font-weight:bold;",
             "  classDef sector fill:#3b5566,stroke:#22333f,color:#ffffff;",
             "  classDef dom fill:#f2f2f2,stroke:#d9d3c7,color:#1f1d1a;",
             "  classDef seed fill:#b0790f,stroke:#8c6a0f,color:#ffffff,font-weight:bold;",
             *([] if split else ["  class P persona;", "  style P stroke-width:2px;"])]
    for si, (sector, ds) in enumerate(groups):
        sid = f"S{si}"
        lines.append(f'  {sid}["{q(_cluster_label(sector))}"]' if split else
                     f'  {sid}["{q(sector)}<br/>{len(ds)} domain{"s" if len(ds) > 1 else ""}"]')
        lines.append(f"  class {sid} {'persona' if split and c['seed'] in ds else 'sector'};")
        if not split:
            lines.append(f'  P -->|"{q(bound)}"| {sid}' if kind == "sector" or not si else f"  P --> {sid}")
        lines.append(f'  subgraph G{si}[" "]')
        lines.append("    direction TB")
        # grid the leaves: a 15-domain sector is 4 rows, not one 15-wide rank
        for ri in range(0, len(ds), wide):
            row = ds[ri:ri + wide]
            for d in row:
                nid = "D" + re.sub(r"[^A-Za-z0-9]", "_", d)
                lines.append(f'    {nid}["{q(d)}"]')
                lines.append(f"    class {nid} {'seed' if d == c['seed'] else 'dom'};")
            if ri:
                prev = ds[ri - wide:ri]
                for a_, b_ in zip(prev, row):
                    lines.append(f"    D{re.sub(r'[^A-Za-z0-9]', '_', a_)} ~~~ D{re.sub(r'[^A-Za-z0-9]', '_', b_)}")
        lines.append("  end")
        lines.append(f"  {sid} --> G{si}")
    mmd = os.path.join(rep_dir, "estate_sectors.mmd")
    open(mmd, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    stem = os.path.join(rep_dir, "estate_sectors")
    r = _run([PY, RENDER_MERMAID, mmd, stem, "--width", "1900", "--pdf"], timeout=240)
    png = _page_safe_png(stem)
    if not png:
        sys.stderr.write(f"sector figure skipped: {(r.stderr or r.stdout).strip()[:200]}\n")
    return png


def _dot_escape(s: str) -> str:
    """Escape quotes only — the \\n line breaks in labels are intentional DOT escapes."""
    return s.replace('"', '\\"')


def _wrap(s: str, width: int = 34) -> str:
    import textwrap
    return "\\n".join(textwrap.wrap(s, width=width)[:3])


def _alt_parts(alt) -> tuple[str, str, str]:
    """One assessment `alternatives` row -> (explanation, STATUS WORDS, why). The harness schema
    (harness/schemas.py Alternative) names the field `explanation` and spells status in snake case
    (`cannot_rule_out`); older hand-written rows use `hypothesis`. Plain strings pass through whole."""
    if isinstance(alt, str):
        return alt, "", ""
    head = alt.get("explanation") or alt.get("hypothesis") or ""
    status = str(alt.get("status") or "").replace("_", " ").upper()
    return str(head), status, str(alt.get("why") or "")


def fig_attribution_chain(c: dict, rep_dir: str) -> str | None:
    """Inference chain: seed -> supporting evidence (solid) / tested-and-rejected (dashed) -> verdict."""
    a = c["assessment"]
    if not a:
        return None
    seed = c["seed"]
    seed_w = c["whois"].get(seed, {})
    created = (seed_w.get("created") or "")[:10]
    seed_lbl = f"Seed: {seed}" + (f"\\nregistered {created}" if created else "")

    support = []
    for e in a.get("evidence") or []:
        if not isinstance(e, str):
            continue
        # keep the strongest rungs / grades; strip the source suffix and the id
        body = strip_urls(re.sub(r"^E\d+\s*\[[^\]]*\]\s*", "", e).split(" — ")[0])
        rung = re.search(r"rung (\d+)", e)
        strong = (rung and int(rung.group(1)) <= 8) or _evidence_grade(e)[:1] in ("A", "B")
        if strong and "rejected" not in e.lower():
            support.append("- " + _wrap(scrub(body, escape=False), 40))
    support = support[:6] or ["- (see Evidence ledger)"]

    rejected, open_alts = [], []
    for alt in a.get("alternatives") or []:
        head, status, _why = _alt_parts(alt)
        s = (status or head).upper()                          # a plain string carries its status in its text
        if "CANNOT RULE OUT" in s or "PARTIAL" in s:          # partly rejected is still open
            open_alts.append(_wrap(head, 34))
        elif "REJECTED" in s:
            rejected.append("x " + _wrap(head, 36))
    rejected = rejected[:5]

    verdict = (a.get("attribution_level") or "unattributed").split(";")[0].strip()
    verdict_lbl = f"{verdict.upper()}" + (f"\\nconfidence: {a['confidence']}" if a.get("confidence") else "")
    ops = [o.get("operator", "") for o in c["operators"]]
    if ops and "unattributed" not in verdict.lower():
        tail = "Operator record\\n" + _wrap(ops[0], 36) + "\\n(persona; principal not named)"
    else:
        tail = "Characterised, NOT named"

    lines = [
        "digraph chain {",
        f'  graph [rankdir=TB, bgcolor="{PAPER}", nodesep=0.6, ranksep=0.7, fontname="DejaVu Sans"];',
        f'  node  [shape=box, style="filled", fontname="DejaVu Sans", fontsize=11, color="{GRID}", penwidth=1.2, margin="0.25,0.14"];',
        f'  edge  [color="{MUTED}", arrowsize=0.7, fontname="DejaVu Sans", fontsize=10, fontcolor="{INK}"];',
        f'  seed    [label="{_dot_escape(seed_lbl)}", fillcolor="{STEEL}", fontcolor="{PAPER}"];',
        f'  support [label="{_dot_escape("SUPPORTING EVIDENCE" + chr(92) + "n" + (chr(92) + "n").join(support))}", fillcolor="{STEEL}", fontcolor="{PAPER}"];',
    ]
    if rejected:
        lines.append(f'  reject  [label="{_dot_escape("TESTED AND REJECTED" + chr(92) + "n" + (chr(92) + "n").join(rejected))}", '
                     f'style="filled,dashed", fillcolor="#f2f2f2", fontcolor="{MUTED}", color="{MUTED}"];')
    lines.append(f'  verdict [label="{_dot_escape(verdict_lbl)}", fillcolor="{BRICK}", fontcolor="{PAPER}"];')
    lines.append(f'  tail    [label="{_dot_escape(tail)}", style="filled,dashed", fillcolor="{PAPER}", fontcolor="{SLATE}", color="{STEEL}"];')
    lines.append("  seed -> support;")
    lines.append("  support -> verdict;")
    if rejected:
        lines.append("  reject -> verdict [style=dashed];")
        lines.append("  {rank=same; support; reject;}")
    if open_alts:
        lines.append(f'  open    [label="{_dot_escape("STILL OPEN" + chr(92) + "n" + (chr(92) + "n").join("? " + o for o in open_alts[:3]))}", '
                     f'style="filled,dashed", fillcolor="{PAPER}", fontcolor="{SLATE}", color="{STEEL}"];')
        lines.append("  open -> tail [style=dashed];")
        lines.append("  {rank=same; verdict; open;}")
    lines.append("  verdict -> tail;")
    lines.append("}")

    dot_path = os.path.join(rep_dir, "attribution_chain.dot")
    open(dot_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    stem = os.path.join(rep_dir, "attribution_chain")
    r = _run([PY, RENDER_GRAPHVIZ, dot_path, stem], timeout=120)
    _run(["dot", "-Tpdf", dot_path, "-o", stem + ".pdf"], timeout=60)
    safe = _page_safe_png(stem)
    if safe:
        return safe
    # last resort: dot directly
    r2 = _run(["dot", "-Tpng", "-Gdpi=170", dot_path, "-o", stem + ".png"], timeout=60)
    if os.path.exists(stem + ".png"):
        return stem + ".png"
    sys.stderr.write(f"attribution figure skipped: {(r.stderr or r2.stderr or '').strip()[:200]}\n")
    return None


def fig_timeline(c: dict, rep_dir: str, observed: str) -> tuple:
    """case_timeline.py -> temporal figure + its dated evidence ledger markdown."""
    if not c["raw"]:
        return None, ""
    # case_timeline reads artifacts.whois from each pivot JSON. The SIDECAR (whois/<host>.json) is the
    # case's authoritative WHOIS: siblings collected with the WHOIS layer off have their record only
    # there, and a purchased history (`--whois-history purchase`) lives only there — a raw file
    # collected in preview/off mode carries `history.records == []` and would erase the eras from the
    # timeline. Merge into a temp copy: missing whois -> sidecar; empty records + sidecar has them ->
    # sidecar's history.
    import tempfile
    tmpdir = tempfile.mkdtemp(prefix="house_tl_")
    merged = []
    for rp in c["raw"]:
        host = os.path.basename(rp)[:-5].lower()
        d = _load_json(rp, {}) or {}
        arts = d.setdefault("artifacts", {}) if isinstance(d.get("artifacts"), dict) else {}
        side = c["whois"].get(host) or {}
        if isinstance(arts.get("whois"), dict) and arts["whois"].get("registrar") in c["registrar_names"]:
            arts["whois"] = dict(arts["whois"], registrar=c["registrar_names"][arts["whois"]["registrar"]])
        if not arts.get("whois") and side:
            arts["whois"] = side
            d["artifacts"] = arts
        elif isinstance(arts.get("whois"), dict) and side:
            raw_recs = ((arts["whois"].get("history") or {}).get("records")) or []
            side_recs = ((side.get("history") or {}).get("records")) or []
            if side_recs and not raw_recs:
                arts["whois"] = dict(arts["whois"], history=side["history"])
                d["artifacts"] = arts
        out = os.path.join(tmpdir, os.path.basename(rp))
        json.dump(d, open(out, "w", encoding="utf-8"), ensure_ascii=False)
        merged.append(out)
    stem = os.path.join(rep_dir, "timeline")
    ledger = os.path.join(rep_dir, "timeline_ledger.md")
    r = _run([PY, CASE_TIMELINE, *merged, "--stem", stem, "--markdown", ledger,
              "--observed", observed, "--title", "Infrastructure lifecycle"], timeout=300)
    png = _page_safe_png(stem)
    md = open(ledger, encoding="utf-8").read() if os.path.exists(ledger) else ""
    if not png:
        sys.stderr.write(f"timeline figure skipped: {(r.stderr or r.stdout).strip()[:200]}\n")
    return png, scrub(md)


# --------------------------------------------------------------------------- tables
def _md_escape(s) -> str:
    """One table cell / inline value: `|` escaped, newlines folded, `<` (and `>` when the value
    carries a tag) entity-escaped outside code spans so pandoc cannot swallow it as raw HTML."""
    t = str(s if s is not None else "—").replace("|", "\\|").replace("\n", " ")
    return _escape_angles(t, gt=True) if "<" in t else t


def source_class(indicator: str) -> tuple:
    """indicator id -> (public source class, default Admiralty grade)."""
    kind = indicator.split(":")[0] if not indicator.startswith("indicator:") else indicator.split(":")[1]
    return {
        "email": ("WHOIS", "A1"), "person": ("WHOIS", "A2"), "phone": ("WHOIS", "A1"),
        "ip": ("passive DNS / IP", "B2"), "ns": ("DNS", "B3"), "favicon": ("live page", "B3"),
        "wp_theme": ("live page", "B3"), "css_hash": ("live page", "B3"), "js_bundle": ("live page", "B3"),
        "dom_skeleton": ("live page", "B3"), "comment": ("live page", "B3"), "structure": ("public web-scan data", "C3"),
        "social": ("live page", "B3"), "cert": ("certificate transparency", "B2"),
    }.get(kind, ("public web-scan data", "B3"))


def _imported_links(case: str) -> dict:
    """indicator -> the analyst's imported link record (relation, grade, rung, public source) of this case."""
    out: dict = {}
    try:
        with open(os.path.join(KB, "relationships", "edges.jsonl"), encoding="utf-8") as fh:
            for line in fh:
                e = json.loads(line) if line.strip() else {}
                if e.get("source") == "analyst_import" and e.get("admiralty") and case in (e.get("cases") or [e.get("case")]):
                    out.setdefault(str(e.get("dst")), e)
    except (OSError, ValueError):
        pass
    return out


def _artifact(c: dict, s: dict) -> tuple:
    """(kind, value, excluded) of one shared.txt row. Excluded (§2.5): marked benign, or far more common than this case."""
    ind = s["indicator"]
    value = ind.split(":", 1)[1] if ":" in ind else ind
    if value.startswith(("ip:", "ns:", "favicon:", "wp_theme:", "css_hash:", "js_bundle:", "dom_skeleton:", "comment:", "social:", "structure:")):
        kind, value = value.split(":", 1)
    else:
        kind = ind.split(":")[0]
    benign = ind.lower() in c["benign"] or value.lower() in c["benign"] or f"{kind}:{value}".lower() in c["benign"]
    return kind, value, bool(benign or (s["kb_wide"] and s["kb_wide"] > 2 * s["count"]))


def artifact_register(c: dict) -> str:
    """Shared artifacts with their source class and grade: the analyst's imported grade for the value
    (the graded link itself, or report_sections finding_grades, split parts kept) when there is one,
    else the class default.
    Rule 21: the Source cell carries the public page that re-checks the artifact on its first
    domain (`report_citations.source_links`: RDAP for registration data, crt.sh for certificates,
    the page itself for page artifacts); a class with no public copy (passive DNS, web-scan data)
    says "(no public copy)" rather than borrowing an unrelated link."""
    graded = (c.get("report_sections") or {}).get("finding_grades") or {}
    links = _imported_links(os.path.basename(os.path.normpath(c.get("dir") or "")))
    rows = ["| Artifact | Value | Source (public class) | Admiralty | Domains | Status |",
            "|:------|:----------------|:----------|:--:|:--:|:--------|"]
    for s in c["shared"]:
        ind = s["indicator"]
        kind, value, excluded = _artifact(c, s)
        cls, grade = source_class(ind)
        doms = [d for d in s.get("domains") or [] if d]
        src = _class_cell(cls, doms[0] if doms else "", c.get("hosts") or [])
        grade = graded.get(report_sections._norm(value)) or grade
        status = "excluded — shared / kit (§2.5)" if excluded else ("join key" if kind in ("email", "phone") else "corroborating")
        link = links.get(ind.split(":", 1)[1] if ind.startswith("indicator:") else ind)
        if link and not excluded:                       # the analyst graded this very link: its record beats the class default
            kind = _rel_word(link["rel"]) if link.get("rel") else kind
            value = re.sub(r"^string:(?:certificate )?", "", value)
            url = str(link.get("source_url") or "")
            src = f"{url_class(url)} {url}" if _is_public_url(url) else src
            grade = str(link["admiralty"])
            status = "join key" if link.get("rung") == "owner" else status
        rows.append(f"| {kind} | `{_md_escape(value)}` | {_md_escape(src)} | {_md_escape(grade)} | {s['count']} | {status} |")
    return "\n".join(rows) if len(rows) > 2 else "_No shared artifacts recorded._"


# `(B2)` is a grade where it closes a claim or its source; inside a sentence, or after "control", (C2) is not
_CLOSING_GRADE_RE = re.compile(r"(?<!ontrol )\([A-F][1-6](?: \([^()]*\))?\)(?=[\s.:;]*(?:$|[—–-] ))")


def _evidence_grade(e: str) -> str:
    """The Admiralty grade of one evidence line (a split grade keeps its labelled parts), or ''."""
    closing = _CLOSING_GRADE_RE.findall(strip_urls(e))
    return (grades_in_text(e, "[") or grades_in_text(closing[-1] if closing else "", "(") or [""])[0]


def evidence_ledger(c: dict) -> str:
    """Rule 21: every row carries its link (cited `[n]` by the composer's citation pass). A row whose
    text holds no public URL cites the public pages that re-check it, rebuilt from the selectors it
    names (`report_citations.source_links`: crt.sh, RDAP, urlscan, the web archive, the page itself);
    a row with neither says "no public link" instead of borrowing a neighbour's."""
    ev = c["assessment"].get("evidence") or []
    estate = _rc.case_estate(c.get("dir") or "", c.get("hosts") or [])
    rows = ["| # | Evidence | Grade | Source (public class) | Link |",
            "|:-:|:----------------------|:--:|:----------|:--|"]
    for i, e in enumerate(ev, 1):
        if not isinstance(e, str):
            e = json.dumps(e, ensure_ascii=False)
        grade = _evidence_grade(e)
        urls = [u for u in dict.fromkeys(_URL_RE.findall(e)) if _is_public_url(u)]
        body = strip_urls(re.sub(r"^E\d+\s*\[[^\]]*\]\s*", "", e))
        if grade:
            body = body.replace(f" ({grade})", "", 1)   # it has its own column
        claim, src = (body.rsplit(" — ", 1) + [""])[:2] if " — " in body else (body, "")
        rebuilt = [] if urls else _rc.source_links(strip_secrets(claim), estate)
        src = (scrub(src) or "; ".join(dict.fromkeys(url_class(u) for u in urls))
               or "; ".join(dict.fromkeys(cls for _u, cls in rebuilt)) or "case evidence")
        link = " ".join(urls or [u for u, _cls in rebuilt]) or "no public link"
        rows.append(f"| {i} | {_md_escape(scrub(claim))} | {_md_escape(grade) if grade else '—'} | "
                    f"{_md_escape(src)} | {link} |")
    return "\n".join(rows) if ev else "_No evidence ledger in the assessment._"


def domain_profiles(c: dict) -> str:
    """Rule 17: one Field · Value dossier per domain (status, registration, hosting, TLS, mail, stack, artifacts)."""
    return hrd.domain_profiles_md(c, _load_json, _md_escape)


def cluster_enumeration(c: dict) -> str:
    cl = c["clusters"].get("clusters") or []
    out = []
    for k in cl:
        if k.get("singleton"):
            continue
        n = k.get("binding_total", len(k.get("binding_indicators") or []))
        out.append(f"**Cluster {k.get('id')}** — {k.get('size')} domains, bound by "
                   f"{n} shared indicator{'' if n == 1 else 's'}.\n")
        out.append(", ".join(f"`{d}`" for d in k.get("domains") or []))
        out.append("")
    sidecars = (".indicators", ".impersonation")  # raw/ files that are lists, not sites
    singles = [d for k in cl if k.get("singleton") for d in (k.get("domains") or []) if "." in d and not d.endswith(sidecars)]
    if singles:
        out.append("Singletons (no same-operator edge): " + ", ".join(f"`{d}`" for d in singles))
    return "\n".join(out) or "_No cluster partition recorded._"


def era_start_of(c: dict, figs: dict, h: str):
    """The registration cutoff an archive capture is judged against for host `h`: the start of the
    LATEST registrant era from the timeline events (WHOIS history), falling back to the WHOIS
    `created` date when the host has a single era or no era data. A capture dated before this cutoff
    shows a previous registrant's page — a drop-catch/reactivation, not the operator's landing page.

    Deliberately the LATER of the two candidate dates. Era starts are dated by the first WHOIS
    history record of the new identity, which can lag a re-registration; using the (earlier) reset
    `created` date instead would recover a few operator captures but would also risk captioning a
    previous owner's page as the operator's — the attribution error the output rule forbids. The
    conservative cutoff mis-labels at most an early operator capture as prior-owner, never the
    reverse."""
    created = (c.get("whois", {}).get(h, {}) or {}).get("created")
    return hrx.era_start_of(figs.get("timeline_events") or {}, h, fallback=created)


def registration_waves(c: dict) -> str:
    by_month = {}
    for h in c["hosts"]:
        d = (c["whois"].get(h, {}).get("created") or "")[:7]
        if re.match(r"\d{4}-\d{2}", d):
            by_month.setdefault(d, []).append(h)
    if not by_month:
        return ""
    rows = ["| Month | Registrations | Domains |", "|:--:|:--:|:----------------------|"]
    for m in sorted(by_month):
        y, mo = m.split("-")
        rows.append(f"| {MONTHS[int(mo) - 1]} {y} | {len(by_month[m])} | {', '.join('`' + d + '`' for d in by_month[m])} |")
    return "\n".join(rows)


# --------------------------------------------------------------------------- compose
SCALES_MD = """| Reliability | Meaning | | Credibility | Meaning |
|:-:|:------------------|-|:-:|:------------------|
| A | Completely reliable | | 1 | Confirmed by other sources |
| B | Usually reliable | | 2 | Probably true |
| C | Fairly reliable | | 3 | Possibly true |
| D | Not usually reliable | | 4 | Doubtful |
| E | Unreliable | | 5 | Improbable |
| F | Reliability cannot be judged | | 6 | Truth cannot be judged |

Probability words follow ICD-203: *almost no chance* (01–05%), *very unlikely* (05–20), *unlikely*
(20–45), *roughly even chance* (45–55), *likely* (55–80), *very likely* (80–95), *almost certain*
(95–99%). Confidence (low / moderate / high) describes the strength of the evidence; a probability
word describes the event. We never combine the two in one clause."""


def method_md(c: dict, live_hosts: int, copies: bool) -> str:
    """The approach paragraph, written from what this case did: the source classes in its own query log
    (a step of the pipeline is no source, has no public class and is left out), whether a page was opened
    live or read from a public copy, and whether a leak source was asked."""
    names = {scrub_vendors(str(r.get("source_class"))) for r in c.get("sources_checked") or []
             if r.get("status") not in ("skipped", "error")}
    names &= {*report_sections.SOURCE_CLASSES.values(), *(cls for _, cls in _rc.PUBLIC_CLASS)}
    names |= {label for label, rx in (("certificate logs", r"//crt\.sh|certspotter\.com"), ("web archive", r"web\.archive\.org"))
              if re.search(rx, c["analyst_md"])}      # sources the analyst read and cites, outside the query log
    listed = ", ".join(sorted(names, key=str.lower))
    leaks = (_load_json(os.path.join(c["dir"], "enrichment", "leak_coverage.json"), {}) or {}).get("rows") or []
    asked = any(r.get("state") not in (None, "", "not_consulted") for r in leaks) or re.search(r"leak|breach|stealer", listed)
    return " ".join(x for x in (
        f"Collection used public sources only, among them: {listed}." if listed else "Collection used public sources only.",
        f"{live_hosts} of the {len(c['raw'])} hosts were opened as an ordinary visitor would see them." if live_hosts else
        "No suspect page was opened." + (" What a page showed comes from public scan or archive copies." if copies else ""),
        "Leak and paste sources were searched for the selectors of this case." if asked else "No leak or paste source was searched.",
        "Every artifact was tested against the false-positive controls before it could bind two domains.",
        "Shared or reseller hosting, managed name servers, commodity site templates and common favicons are recorded "
        "as information, never as operator links.",
        "A registrant name counts only where it appears together with the registrant e-mail or phone.",
        "Same-operator links are tagged with the rung of the pivot ladder they rest on (1 = registrant record … 10 = shared provider).") if x)


_HANDLING_RE = re.compile(r"[^.]*\b(internal-only|must be masked|shareable export|handling note)[^.]*\.\s*", re.I)


def _strip_handling_notes(text: str) -> str:
    """Analyst handling instructions belong to the case file, not to the printed decision statement."""
    return _HANDLING_RE.sub("", text or "").strip()


def _is_ip_name(name: str) -> bool:
    try:
        ipaddress.ip_address(str(name or "").strip())
        return True
    except ValueError:
        return False


def notices_md(c: dict) -> str:
    """Recommendations: the action notices drafted for this case (tools/notice_pack.py →
    notices/index.json) as a link table — file, class, status, subject count — so the report points
    at the notices instead of repeating their recipients and contacts. A `withdrawn` draft (the
    current assessment no longer supports it) is never linked. '' when there is nothing to link,
    so the section renders exactly as before."""
    idx = _load_json(os.path.join(c["dir"], "notices", "index.json"), {}) or {}
    rows = [n for n in (idx.get("notices") or []) if isinstance(n, dict) and n.get("file")
            and n.get("status") != "withdrawn"]
    if not rows:
        return ""
    L = ["Action notices for this case are drafted in its notices index (`notices/index.json`). Each "
         "notice names its recipient, the contact used and where that contact came from, and lists its "
         "evidence with capture time and hash; they are not repeated here. Hosts the evidence does not "
         "tie to the operator are excluded from every notice and listed in the index with the reason.",
         "", "| Notice | Class | Status | Subjects |", "|:--|:--|:--|:--|"]
    for n in rows:
        status = str(n.get("status") or "drafted")
        if n.get("sent_at"):
            status += f" {n['sent_at']}"
        if n.get("result"):
            status += f", result {n['result']}" + (f" {n['result_at']}" if n.get("result_at") else "")
        L.append(f"| `{n['file']}` | {_md_escape(str(n.get('class') or '—'))} | {_md_escape(status)} | "
                 f"{len(n.get('subjects') or [])} |")
    return "\n".join(L)


# public source CLASS per origin-history source (Rule 12: never the product name) and its grade
_ORIGIN_SOURCE_CLASS = {"live_dns": ("live DNS", "A2"), "urlscan_hostname": ("public web-scan data", "B2"),
                        "urlscan_scans": ("public web-scan data", "B2")}


def origin_hosting_md(c: dict) -> str:
    """The estate's NON-CDN hosting history — every origin address an estate host resolved to (CDN /
    WAF / parking / bogon edges and previous-owner eras excluded), dated, with the network, country
    and abuse contact read off the collected origin IP. Co-tenants are COUNTED, never named: they are
    third parties until an identity artifact ties one to the estate."""
    try:
        sys.path.insert(0, os.path.join(ROOT, "WebPivot", "tools"))
        import wp_origin_history as OH  # noqa: E402
    except Exception:  # noqa: BLE001
        return ""
    per_ip = {}
    for rp in c.get("raw") or []:
        _h, _reg, rows = OH.host_origins(_load_json(rp, {}) or {})
        for r in rows:
            if r["era"] == "previous_owner":
                continue
            e = per_ip.setdefault(r["ip"], {"hosts": set(), "sources": set(), "first": None, "last": None,
                                            "live": False, "era": r["era"], "asn": r.get("asn"), "org": r.get("org"),
                                            "ambiguous": False})
            e["ambiguous"] = e["ambiguous"] or r.get("status") == "ambiguous"
            e["hosts"].add(_h)
            e["sources"].update(r.get("sources") or ())
            if r.get("first_seen") and (e["first"] is None or r["first_seen"] < e["first"]):
                e["first"] = r["first_seen"]
            if r.get("last_seen") and (e["last"] is None or r["last_seen"] > e["last"]):
                e["last"] = r["last_seen"]
            e["live"] = e["live"] or bool(r.get("live"))
            if OH._ERA_RANK[r["era"]] < OH._ERA_RANK[e["era"]]:
                e["era"] = r["era"]
    if not per_ip:
        return ""
    L = ["Every address an estate domain has resolved to that is **not** a shared CDN / DDoS-protection "
         "edge or a parking service — the boxes the estate was actually served from, including ones now "
         "hidden behind a CDN. Eras that predate a domain's current registration belong to a previous "
         "owner and are omitted. Other sites on the same address are counted, not named: sharing a "
         "server is not evidence of a shared operator.", "",
         "| Address | Estate domains | Hosting window | Network | Abuse contact | Other sites | Source (grade) |",
         "|:--|:--|:--|:--|:--|:--|:--|"]
    for ip in sorted(per_ip, key=lambda i: (OH._ERA_RANK[per_ip[i]["era"]], -len(per_ip[i]["hosts"]), i)):
        e = per_ip[ip]
        ii = ((_load_json(c["ip_raw"][ip], {}) or {}).get("artifacts") or {}).get("ip_intel") or {} \
            if ip in (c.get("ip_raw") or {}) else {}
        info = ii.get("ipinfo") or {}
        net = " ".join(x for x in (info.get("asn") or e["asn"], info.get("org_name") or e["org"],
                                   f"({info['country']})" if info.get("country") else None) if x) or "—"
        if e["ambiguous"]:
            net += " — sells DDoS proxying and servers; other sites may sit behind the same edge"
        abuse = (info.get("abuse") or {}).get("email") or "—"
        others = {_registrable_apex(d) for d in ii.get("co_hosted_domains") or []} - \
                 {_registrable_apex(h) for h in c.get("hosts") or []}
        window = f"{e['first'] or '?'} → {'present' if e['live'] else (e['last'] or '?')}"
        classes = sorted({_ORIGIN_SOURCE_CLASS.get(s, ("passive DNS / IP", "B2")) for s in e["sources"]})
        src = "; ".join(f"{k} ({g})" for k, g in classes)
        # only the web-scan index keeps a public page for a hostname; live / passive DNS answers do not
        first_host = sorted(e["hosts"])[0] if e["hosts"] else ""
        scan = _rc.source_links(f"urlscan {first_host}", c.get("hosts") or []) \
            if first_host and any(str(s).startswith("urlscan") for s in e["sources"]) else []
        src = f"{src} {scan[0][0]}" if scan else f"{src} (no public copy)"
        L.append(f"| `{ip}` | {_md_escape(', '.join(sorted(e['hosts'])))} | {window} | {_md_escape(net)} | "
                 f"{_md_escape(abuse)} | {len(others) if ii else 'not examined'} | {src} |")
    return "\n".join(L)


# CT source → public source class (Rule 12): the deliverable names the class and its window, never
# the vendor. Several ~1-year mirrors share one class; their rows stay separate so a reader sees
# how many answered.
CT_SOURCE_CLASS = {"crt.sh": "CT log search (full history)", "shodan-ctl": "CT mirror",
                   "certspotter": "CT mirror", "certkit": "CT mirror", "certindex": "CT mirror",
                   "netlas": "certificate index (multi-year, sparse)",
                   "censys": "certificate index (sampled)",
                   "crt.name(aggregated)": "aggregated name index", "agniops(aggregated)": "aggregated name index"}

CT_STATUS_WORDS = {"empty": "nothing found", "failed": "no answer", "capped": "cut off at its limit", "skipped-quota": "not asked",
                   "skipped-no-key": "not asked", "skipped-free-only": "not asked"}      # the reader needs the result, not the setup


def ct_related_md(c: dict):
    """(certificate-transparency completeness md, related-hosts md) for the estate. CT: one line per
    host — never "no certificates" when the log search was unreachable. Related hosts: hosts sharing a
    certificate / favicon / tracking ID with an estate host, graded by agreeing origin checks; they
    are never hosting, never an abuse or takedown recipient (that is Historical origin hosting)."""
    try:
        sys.path.insert(0, os.path.join(ROOT, "WebPivot", "tools"))
        import evidence_report as ER  # noqa: E402
    except Exception:  # noqa: BLE001
        return "", ""
    results = [_load_json(rp, {}) or {} for rp in c.get("raw") or []]
    ct, related = ER.ct_and_related(results)
    if 2 * len(ct) < len(results):         # few hosts were asked: only a search that failed is news, the rest is in Sources checked
        ct = {h: s for h, s in ct.items() if s and s.get("completeness") not in ("full", "lag", None)}
    for s in ct.values():
        s["sources"] = {f"{CT_SOURCE_CLASS.get(k, 'certificate source')} [{i}]": {**v, "status": CT_STATUS_WORDS.get(v.get("status"), v.get("status"))}
                        for i, (k, v) in enumerate((s.get("sources") or {}).items(), 1)}
        s["completeness_line"] = scrub_vendors(s.get("completeness_line") or "")
    ct_md = "\n".join(ER.WR.ct_md(ct)).strip()
    rel_md = "\n".join(scrub_vendors(line) for line in ER.WR.related_md(related)).strip()
    return ct_md, mask_third_parties(rel_md) if rel_md else ""



def related_personas_md(mo: dict, masked: bool = False) -> str:
    """'Related personas on the same infrastructure' — the MO-neighbour deliverable, placed under
    Alternative analysis because that is what it is: the syndicate-vs-campaign question, unresolved.

    In clear by default (analyst decision): the persona identities are in _KEEP, so mask_third_parties
    leaves them; every other third-party value on the page is still masked. `masked=True`
    (--mask-personas) renders the aggregated form — one row per persona, identity replaced by an
    ordinal, domains and dates kept. Either way the rung-10 caveat is on the table, not in a footnote:
    the only link is a shared provider + the same registration play. Never estate membership."""
    L = ["## Related personas on the same infrastructure", ""]
    personas = mo.get("related_personas") or []
    est = mo.get("estate") or {}
    n_orig = len(mo.get("origins") or [])
    L += [f"**Candidate, single-indicator (rung 10).** {len(personas)} other registrant persona(s) run "
          f"domains from the estate's origin address(es) ({n_orig} origin(s) reversed) with the same "
          f"registration play — same registrar, created inside the estate's window"
          + (f" ({est['created_window'][0]} → {est['created_window'][1]})" if (est.get("created_window") or [None])[0] else "")
          + ", and either the estate's own naming tokens or a throwaway-handle mailbox. The only hard link is "
          "a shared provider: these are co-tenants who work the same way, NOT members of the estate. "
          "They never seeded collection, never joined a cluster, and carry no operator label in the "
          "knowledge base. Whether this is one syndicate or several look-alike campaigns is an open "
          "question the evidence here does not settle.", ""]
    if personas:
        L += ["| # | Persona | Domains | Registrar | Created span | Shared origin | Signals |",
              "|--:|:--------|:--------|:----------|:-------------|:--------------|:--------|"]
        for i, p in enumerate(personas, 1):
            ident = f"persona {i}" if masked else _md_escape(scrub(str(p.get("persona") or "?")))
            doms = ", ".join(_md_escape(d) for d in (p.get("domains") or [])[:6])
            if len(p.get("domains") or []) > 6:
                doms += f" (+{len(p['domains']) - 6})"
            span = p.get("created_span") or []
            span_s = (span[0] if span else "?") + (f" → {span[1]}" if len(span) == 2 and span[1] != span[0] else "")
            L.append(f"| {i} | {ident} | {doms} | {_md_escape(scrub(str(p.get('registrar') or '?')))} | {span_s} | "
                     f"{', '.join(p.get('origin_ips') or [])} | {_md_escape('; '.join(p.get('signals') or []))} |")
        L.append("")
    counts = (f"Also on those origins: {mo.get('unrelated_count', 0)} co-tenant(s) with an unrelated registration "
              f"profile (not enumerated) and {mo.get('unverifiable_count', 0)} whose registration could not be read"
              + (f"; {mo['unverified_count']} further co-tenant(s) were seen but not yet verified (verification cap)"
                 if mo.get("unverified_count") else "") + ".")
    L += [counts, ""]
    for b in mo.get("bulk_origins") or []:
        L.append(f"- Origin {b.get('origin_ip')} answers with ~{b.get('fan_out')} apexes — bulk hosting; its "
                 "co-tenants were not classified (a shared-hosting customer base is not a neighbourhood).")
    if mo.get("bulk_origins"):
        L.append("")
    return "\n".join(L).rstrip()


_NOMINEE_RE = re.compile(r"\b(nominee|front|proxy|straw)\b", re.I)
_CANNOT_RULE_OUT_RE = re.compile(r"cannot[\s_-]*rule[\s_-]*out", re.I)


def _nominee_uncertain(c: dict) -> bool:
    """True when assessment.json names a nominee/front/proxy/straw explanation the analyst marked
    'cannot rule out' — the registrant is then a WHOIS persona, not an asserted real-world operator
    (IntelAnalysis persona doctrine). Never assert 'the operator' in that case."""
    for alt in (c["assessment"].get("alternatives") or []):
        s = " ".join(_alt_parts(alt))
        if _NOMINEE_RE.search(s) and _CANNOT_RULE_OUT_RE.search(s):
            return True
    return False


def compose(c: dict, figs: dict, classification: str, observed: str) -> str:
    a = c["assessment"]
    secs = split_sections(c["analyst_md"]) if c["analyst_md"] else {}
    case = c["case"]
    seed = c["seed"]
    brand = c["scope"].get("brand") or ""
    title = secs.get("_title") or a.get("bluf", "")[:90] or f"Assessment — {seed}"
    title = re.sub(r"^Analyst Assessment \(ICD-203\)\s*[—-]\s*", "", title)
    # the cover title is plain text (render_report tex-escapes it): Rule 12 scrub, no markdown escape;
    # a title that is only the internal case id is no title at all (the cover never shows the case id)
    title = scrub(title, escape=False)
    if not title or re.fullmatch(r"CASE-[\w-]+", title, re.I) or title.lower() == case.lower():
        title = f"Assessment — {seed}"

    purpose = _strip_handling_notes(a.get("decision_supported") or "")
    purpose = scrub(purpose or
                    f"This report assesses whether {seed} and its related domains are operated by a single party, to support an abuse referral and blocklisting decision.")
    bluf = scrub(a.get("bluf") or find_section(secs, "bluf"))
    judgments = parse_judgments(find_section(secs, "key judgment"))
    conf = a.get("confidence", "—")
    attribution = a.get("attribution_level", "—")

    # Cover "Basis": a run that fetched live pages is not passive OSINT — say which it was; a host
    # with a live_error (fetch failed) or recovered_via (served from an archive) is NOT live, even
    # when the collector printed "ok" — never assert a retrieval that did not happen.
    live_hosts = archived_hosts = 0
    copies = any((e.get("source") or "live") != "live" for e in (figs.get("captures") or {}).values())
    for rp in c["raw"]:
        meta = (_load_json(rp, {}) or {}).get("meta") or {}
        if not meta.get("host"):
            continue
        copies = copies or bool(meta.get("recovered_via"))
        if meta.get("live_error") or meta.get("recovered_via"):
            archived_hosts += 1
        else:
            live_hosts += 1
    if live_hosts:
        basis = "OSINT incl. live retrieval"
    elif archived_hosts:
        basis = "Passive OSINT (archived captures)"
    else:
        basis = "Passive OSINT"

    L = []
    eng = (c.get("report_sections") or {}).get("engagement") or {}
    eng_meta = [f'{k}: "{scrub(str(eng[k]), escape=False).replace(chr(34), chr(39))}"'
                for k in ("author", "version", "created", "modified", "hours", "client")
                if eng.get(k) not in (None, "")]
    L += ["---", f'title: "{title[:140].replace(chr(34), chr(39))}"', f"case_id: {case}",
          f"classification: {classification}", f"date: {observed}", f'basis: "{basis}"', *eng_meta, "---", ""]

    # I — Executive summary
    L += ["# Executive Summary — Key Judgments", "", f"*{purpose}*", ""]
    L += ["| # | Key judgment | Confidence | Grade |", "|:-:|:----------------------------|:--------|:--:|"]
    if judgments:
        for i, j in enumerate(judgments, 1):
            L.append(f"| {i} | {_md_escape(j['title'])} | {_md_escape(j['confidence'] or conf)} | {j['grade'] or '—'} |")
    else:
        L.append(f"| 1 | {_md_escape(attribution)} | {conf} | — |")
    L += ["", f"> **Bottom line.** {bluf}", ""]
    L += [f"- **Attribution:** {_md_escape(attribution)}", f"- **Confidence:** {conf}"]
    if a.get("premise_verdict"):
        L.append(f"- **Stated premise:** {_md_escape(scrub(a.get('premise', '')))} — verdict **{a['premise_verdict']}**")
    # "Impersonated" is only true when the class says the seed is the imposter; on a benign_check /
    # victim_host / unknown run the brand is the entity in play, and the report must not say otherwise.
    brand_label = ("Impersonated brand"
                   if (c["scope"].get("target_class") or "") in ("confirmed_scam", "suspected_scam", "threat_actor_infra")
                   else "Brand / entity in play")
    if brand:
        L.append(f"- **{brand_label}:** {_md_escape(brand)}")
    L.append("")
    rs = hrs.render(c.get("report_sections") or {}, c.get("sources_checked") or [], scrub, _md_escape, cited,
                    show_sensitive=bool(c.get("show_sensitive")), warnings=c.get("qa_warnings") or [])
    if rs["key_questions"]:
        L += [rs["key_questions"], ""]
    if rs["identity_card"]:
        L += [rs["identity_card"], ""]
    if hrg.card_map_md(figs.get("card_maps"), "person", observed):
        L += [hrg.card_map_md(figs.get("card_maps"), "person", observed), ""]
    for key in ("risk_overall", "key_findings"):
        if rs[key]:
            L += [rs[key], ""]

    # II — Methodology
    L += ["# Methodology", "", "## Approach", "", method_md(c, live_hosts, copies), "",
          f"Findings are graded for the decision stated above: an *assessed* same-operator link is actionable; "
          f"a named individual is not asserted below *high confidence*. Current confidence: **{conf}**.", "",
          "## Confidence scales used", "", SCALES_MD, ""]
    charts = figs.get("charts") or {}
    if hrg.confidence_md(charts, observed):
        L += ["The case's own judgments, placed on both scales:", "", hrg.confidence_md(charts, observed), ""]
    if rs["counting_rules"]:
        L += [rs["counting_rules"], ""]
    if rs["key_counts"]:
        L += [rs["key_counts"], ""]
    if rs["rating_scales"]:
        L += [rs["rating_scales"], ""]
    if rs["client_details"]:
        L += [rs["client_details"], ""]
    if eng:
        L += ["## Document control", "", "| Field | Value |", "|:------|:----------------------------|"]
        for k, label in (("author", "Author"), ("version", "Version"), ("created", "Created"),
                         ("modified", "Last modified"), ("hours", "Analyst effort (hours)"), ("client", "Client")):
            if eng.get(k) not in (None, ""):
                L.append(f"| {label} | {_md_escape(scrub(str(eng[k])))} |")
        L.append("")

    # III — Scope and seed
    L += ["# Scope and the seed", ""]
    L += ["| Field | Value |", "|:------|:----------------------------|",
          f"| Seed | `{seed}` |", f"| {brand_label} | {_md_escape(brand or '—')} |",
          f"| Target class | {_md_escape((c['scope'].get('target_class') or '—').replace('_', ' '))} |",
          f"| Purpose | {_md_escape((c['scope'].get('purpose') or '—').replace('_', ' '))} |",
          f"| Claim under test | {_md_escape(scrub(c['scope'].get('claim') or a.get('premise') or '—'))} |",
          f"| Observed | {observed} |", ""]
    w = c["whois"].get(seed, {})
    if w:
        reg = " / ".join(_md_escape(x) for x in (w.get("registrant_name"), w.get("registrant_email"),
                                                  w.get("registrant_phone")) if x)
        L += [f"`{seed}` was registered {_md_escape((w.get('created') or '—')[:10])} through "
              f"{_md_escape(w.get('registrar') or 'an undisclosed registrar')}; "
              f"registrant record: {reg or 'privacy-redacted'}; "
              f"nameservers {_md_escape(', '.join((w.get('name_servers') or [])[:2]) or '—')}.", ""]

    # IV — Findings (analyst narrative, scrubbed)
    L += ["# Findings", ""]
    if hrg.card_map_md(figs.get("card_maps"), "threats", observed):
        L += [hrg.card_map_md(figs.get("card_maps"), "threats", observed), ""]
    if judgments:
        for i, j in enumerate(judgments, 1):
            L += [f"## {j['title']}", "", j["body"], ""]
    else:
        for e in a.get("evidence") or []:
            raw = e if isinstance(e, str) else json.dumps(e, ensure_ascii=False)
            L.append(f"- {cited(scrub(strip_urls(raw)), _URL_RE.findall(raw))}")
        L.append("")
    # the analyst's dated evidence table carries the per-claim source links (Rule 21) the summary
    # evidence list does not; without it those links never reach the report
    ev_table = find_section(secs, "evidentiary finding", "evidence detail")
    if ev_table:
        L += ["## Evidence detail", "", demote_headings(scrub(ev_table)), ""]
    if rs["findings_boundaries"]:
        L += [rs["findings_boundaries"], ""]
    if rs["affiliate_exposure"]:
        L += [rs["affiliate_exposure"], ""]
        if hrxc.charts_md(figs.get("exposure_charts"), observed):
            L += [hrxc.charts_md(figs.get("exposure_charts"), observed), ""]
    elif (figs.get("exposure_charts") or {}).get("_source") == "triage" \
            and hrxc.charts_md(figs.get("exposure_charts"), observed):
        # no affiliate rows: the stealer-log triage charts get their own heading instead of vanishing
        L += [hrs.EXPOSURE_TRIAGE_HEADING, "", hrs.EXPOSURE_TRIAGE_NOTE, "",
              hrxc.charts_md(figs.get("exposure_charts"), observed), ""]
    for key in ("leak_claims", "email_services", "threat_events"):
        if rs[key]:
            L += [rs[key], ""]
    if rs["actor_profile"]:          # the actor threat-profile chapter (report block), after Findings
        L += [rs["actor_profile"], ""]

    # V — The cluster
    L += ["# The cluster", ""]
    groups = _multi_clusters(c)
    n = sum(k.get("size", 0) for k in groups)
    own = next((k.get("size", 0) for k in groups if c["seed"] in (k.get("domains") or [])), 0)
    alone = len(c["hosts"]) - n
    common = common_identifiers_md(c)
    L += [(f"Same-operator links join **{n} of the {len(c['hosts'])} collected domains**"
           + (f" in {len(groups)} separate groups. " + (f"The group of the seed holds **{own} domains**, and no same-operator link joins "
                                                        "it to the others." if own else "The seed is in none of them.")
              if len(groups) > 1 else ".")
           + (f" {'The other domain has' if alone == 1 else f'The other {alone} domains have'} no such link." if alone > 0 else "")
           + " Shared name servers, registrars and page templates do not count as links." if groups else
           "No same-operator link was counted between the collected domains." if common else
           "No same-operator link joins the collected domains.") + common, ""]
    if c.get("related_hosts"):
        rel = c["related_hosts"]
        by_apex: dict = {}
        for h in rel:
            by_apex.setdefault(_registrable_apex(h), []).append(h)
        one = len(by_apex) == 1
        L += ["## Collected, not attributed", "",
              f"Collection also reached {_listed('`' + _md_escape(a) + '`' for a in sorted(by_apex))}, where it stopped. "
              f"{'It is' if one else 'Each is'} linked to a domain found one step earlier, and a link that far out can come from a "
              f"shared supplier, so {'it has' if one else 'they have'} no profile and no attribution in this report. Registrant "
              f"details are masked, because they may belong to third parties.", ""]
    if figs.get("relationship"):
        kind = estate_groups(c, sorted(d for k in _multi_clusters(c) for d in (k.get("domains") or [])))[0]
        cap = ((f"The {n} linked domains in {len(groups)} separate groups. The box on the left names the record that joins "
                f"each group; the seed is highlighted. Observed {observed}." if len(groups) > 1 else
                f"The estate by {'impersonated sector' if kind == 'sector' else 'registration date'} — {n} domains joined by the "
                f"{_bound_by(c)}; the seed is highlighted."
                + (" Sector is assigned from the domain label." if kind == "sector" else "") + f" Observed {observed}.")
               if figs.get("relationship_kind") == "sector" else
               f"Relationship graph — {n} domains; edges are same-operator and shared-infrastructure links. Observed {observed}.")
        L += [f"![{cap}]({os.path.basename(figs['relationship'])})", ""]
    if figs.get("legend"):
        L += [f"![Legend — edge classes.]({os.path.basename(figs['legend'])})", ""]
    if hrg.entity_map_md(charts, observed):
        L += [hrg.entity_map_md(charts, observed), ""]
    waves = registration_waves(c)
    if waves:
        L += ["## Registration waves", "", waves, ""]
    eras = hrx.registrant_eras_md(figs.get("timeline_events") or {}, _md_escape,
                                  is_privacy=_is_privacy, whois=c.get("whois") or {})
    if eras:
        # Previous registrants are third parties under the output rule; the operator's own join-key
        # identities survive the mask via _KEEP (>= 2-host registrant fields), prior owners do not.
        L += ["## Registrant eras", "", mask_third_parties(eras), ""]
    if figs.get("captures") or figs.get("captures_skipped"):
        L += [hrc.landing_pages_md(figs.get("captures") or {}, figs.get("capture_hosts") or c["hosts"], seed,
                                   figs.get("captures_skipped") or [], figs.get("rep_dir") or c["dir"],
                                   lambda h: _sector(h).replace(_NO_SECTOR, ""), _md_escape,
                                   created_of=lambda h: era_start_of(c, figs, h)), ""]

    # VI — Infrastructure lifecycle
    L += ["# Infrastructure and lifecycle", ""]
    if hrg.card_map_md(figs.get("card_maps"), "suppliers", observed):
        L += [hrg.card_map_md(figs.get("card_maps"), "suppliers", observed), ""]
    if figs.get("timeline"):
        L += [f"![The life of each domain in dated public records. Observed {observed}.]({os.path.basename(figs['timeline'])})", ""]
    if hrg.heatmaps_md(charts, observed):
        L += [hrg.heatmaps_md(charts, observed), ""]
    if charts and hrg.missing_md(charts):
        L += [hrg.missing_md(charts), ""]
    for key in ("incident_timeline", "attack_mapping"):
        if rs[key]:
            L += [rs[key], ""]
    held = {h for h in c["hosts"] if any("hold" in str(s).lower() for s in
            (c["whois"].get(h) or c["whois"].get(_registrable_apex(h)) or {}).get("status") or [])}
    corr, dated_ledger = condense_timeline_ledger(figs.get("timeline_md", ""), figs.get("timeline_events"), held)
    if corr:
        L += ["## Temporal correlations", "", corr, ""]
    origin_md = origin_hosting_md(c)
    if origin_md:
        L += ["## Historical origin hosting", "", origin_md, ""]
    ct_md, rel_md = ct_related_md(c)
    if ct_md:
        L += ["## Certificate transparency — completeness", "", ct_md, ""]
    if rel_md:
        L += ["## Related hosts (unverified)", "", rel_md, ""]
    excluded = find_section(secs, "excluded")
    if excluded:
        L += ["## Tested and excluded (false-positive control)", "", demote_headings(scrub(excluded)), ""]
    if rs["exposed_services"]:
        L += [rs["exposed_services"], ""]

    # VII — Attribution
    L += ["# Attribution", ""]
    if figs.get("attribution"):
        L += [f"![The inference chain. Solid lines are the evidence relied on; dashed boxes hold what was tested and excluded, and what is still open. Observed {observed}.]({os.path.basename(figs['attribution'])})", ""]
    nominee = _nominee_uncertain(c)
    L += [f"## {'The registrant' if nominee else 'The operator'}", ""]
    mine = [o for o in c["operators"] if o.get("case") == case] or c["operators"][:1]
    if mine:
        o = max(mine, key=lambda r: len(r.get("domains") or []))
        if nominee:
            L += [f"The estate is recorded against one registrant persona, **{_md_escape(o.get('operator'))}** — "
                  f"{len(o.get('domains') or [])} domains. A nominee/front explanation could not be ruled out "
                  "(see Alternative analysis); the operator behind this persona is NOT asserted.", ""]
        else:
            L += [f"The estate is recorded against one persona, **{_md_escape(o.get('operator'))}** — "
                  f"{len(o.get('domains') or [])} domains, attribution *{o.get('confidence', '—')}*. A persona is whoever controls the "
                  f"{_bound_by(c)}; it is not a verified real-world identity.", ""]
    elif nominee:
        L += ["A nominee/front explanation could not be ruled out (see Alternative analysis); the operator "
              "is not asserted.", ""]
    confs = find_section(secs, "confidence")
    if confs:
        L += [demote_headings(scrub(confs)), ""]
    if rs["roles"]:
        L += [rs["roles"], ""]

    # VIII — Alternative analysis
    L += ["# Alternative analysis", ""]
    alts = a.get("alternatives") or []
    if alts:
        L += ["| Alternative explanation | Status | Why |", "|:----------------------|:------|:------------------------|"]
        for alt in alts:
            if isinstance(alt, str):
                m = re.match(r"(.+?)\s+—\s+([A-Z][A-Z0-9_ ]+?):\s*(.*)", alt)
                head, status, why = (m.group(1), m.group(2), m.group(3)) if m else (alt, "", "")
            else:
                head, status, why = _alt_parts(alt)
            if status:
                L.append(f"| {_md_escape(scrub(head))} | **{status.strip().replace('_', ' ').lower()}** | {_md_escape(scrub(why))} |")
            else:
                L.append(f"| {_md_escape(scrub(head))} | | |")
        L.append("")
    else:
        L += ["_No alternative hypotheses recorded._", ""]
    mo = c.get("mo_neighbours") or {}
    if mo.get("related_personas") or mo.get("bulk_origins"):
        L += [related_personas_md(mo, masked=bool(c.get("mask_personas"))), ""]
    if rs["scenarios"]:
        L += [rs["scenarios"], ""]

    # IX — Gaps
    L += ["# Gaps and limitations", ""]
    gaps = [g for g in (a.get("gaps") or []) if isinstance(g, str)]
    gaps_md = find_section(secs, "collection gap")
    if gaps_md:
        L += [demote_headings(scrub(gaps_md)), ""]
    elif gaps:
        L += [f"- {scrub(g)}" for g in gaps] + [""]
    elif not rs["open_questions"] and not rs["missing_evidence"]:
        L += ["_None recorded._", ""]
    if rs["open_questions"]:
        L += [rs["open_questions"], ""]
    if rs["missing_evidence"]:
        L += [rs["missing_evidence"], ""]

    # X — Recommendations
    L += ["# Recommendations", ""]
    # the analyst's own recommendation text opens the section, so it never lands under a sub-heading
    rec = find_section(secs, "recommendation")
    if rec:
        L += [demote_headings(scrub(rec)), ""]
    if rs["roadmap"]:
        L += [rs["roadmap"], ""]
    if rs["usernames_to_reserve"]:
        L += [rs["usernames_to_reserve"], ""]
    notices = notices_md(c)
    if notices:
        L += ["## Action notices", "", notices, ""]
    nxt = [x for x in (a.get("next_pivots") or []) if isinstance(x, str)]
    if nxt:
        L += ["## Next pivots", ""] + [f"- {scrub(x)}" for x in nxt] + [""]

    # Appendices
    L += ["\\appendix", "", "# Artifact register", "", artifact_register(c), "",
          "# Evidence ledger", "", evidence_ledger(c), ""]
    if dated_ledger:
        L += ["## Dated observations", "", dated_ledger, ""]
    caps = hrc.captures_ledger_md(figs.get("captures") or {},
                                  created_of=lambda h: era_start_of(c, figs, h))
    if caps:
        L += ["## Captured pages", "", caps, ""]
    if rs["sources_checked"] or rs["nothing_found"]:
        L += ["# Sources checked", ""] + [x for k in ("sources_checked", "nothing_found") if rs[k] for x in (rs[k], "")]
    if rs["qa_warnings"]:
        L += ["# QA warnings", "", rs["qa_warnings"], ""]
    L += [
          "# Domain and infrastructure profiles", "", domain_profiles(c), "",
          "# Cluster enumeration", "", cluster_enumeration(c), ""]
    # A deliverable never carries a credential: every URL loses its key/token/apikey… parameters
    # (report_citations.json secret_query_keys) before it is cited or listed in References.
    body = strip_secrets("\n".join(L))
    # Rule 21: every public URL anywhere in the report -> hyperlinked [n] + a References section
    # closing the body, so a reader can open each source without the case store.
    refs: dict = {}
    body = cite_urls(body, refs)
    if refs:
        head, sep, tail = body.partition("\n\\appendix\n")
        body = head + "\n# References\n\n" + references_md(refs) + "\n" + sep + tail
    return body + "\n# Glossary\n\n" + hrd.glossary_md(body) + "\n"


def deliverable_lint(md: str, sections: dict | None, out_path: str) -> str:
    """Warn-only checks over the composed markdown: house prose (report_sections.lint_prose) and the
    summary-vs-key-judgments / unnamed-candidate / source / grading-key rules (lint_brief, the report
    against itself). Each warning goes to stderr; the set is saved beside the markdown. Never blocks."""
    try:
        res = {"prose": report_sections.lint_prose(md), "brief": report_sections.lint_brief(md, sections=sections)}
    except Exception as e:  # noqa: BLE001 — QA never blocks the report
        res = {"prose": [], "brief": [], "error": f"report lint not run: {e}"}
        sys.stderr.write(res["error"] + "\n")
    for kind in ("brief", "prose"):
        for w in res[kind]:
            sys.stderr.write(f"report lint ({kind}): {w}\n")
    try:
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2, ensure_ascii=False)
    except OSError as e:
        sys.stderr.write(f"report lint not saved: {e}\n")
    return f"{len(res['prose']) + len(res['brief'])} warning(s) -> {out_path}"


# --------------------------------------------------------------------------- main
def cluster_hosts(c: dict) -> list:
    """Seed first, then every non-singleton cluster member — the hosts whose landing pages the report shows."""
    members = {d for k in (c["clusters"].get("clusters") or []) if not k.get("singleton")
               for d in (k.get("domains") or []) if "." in d}
    members = members or set(c["hosts"])
    members.add(c["seed"])
    return [c["seed"]] + sorted(members - {c["seed"]})


def brief_stem(stem: str) -> str:
    """The executive brief's stem beside a full report: CTI-REPORT-… -> CTI-BRIEF-…, else <stem>-BRIEF."""
    return stem.replace("CTI-REPORT", "CTI-BRIEF", 1) if "CTI-REPORT" in stem else f"{stem}-BRIEF"


def _render(md_path: str, rep_dir: str, stem: str, case: str, classification: str, audience: str,
            no_figures: bool) -> tuple:
    """render_report.py -> ({pdf, docx: path}, error text or '')."""
    cmd = [PY, RENDER_REPORT, md_path, os.path.join(rep_dir, stem), "--case-id", case,
           "--classification", classification, "--audience", audience, "--pdf", "--docx"]
    if no_figures:
        cmd.append("--no-figures")
    r = _run(cmd, timeout=600)
    for line in (r.stderr or "").splitlines():       # e.g. a skipped Word layout: say so, the file is still written
        if line.startswith("WARNING"):
            sys.stderr.write(line + "\n")
    got = {ext: os.path.join(rep_dir, f"{stem}.{ext}") for ext in ("pdf", "docx")
           if os.path.exists(os.path.join(rep_dir, f"{stem}.{ext}"))}
    err = (r.stderr or r.stdout or "").strip()[-1200:] if (r.returncode != 0 or "pdf" not in got) else ""
    return got, err


def build_brief(md: str, rep_dir: str, stem: str, c: dict, classification: str, md_only: bool) -> dict:
    """The executive brief derived from the finished full markdown (report_brief), side by side with it:
    <brief stem>.house.md (+ .pdf/.docx at audience executive unless md_only). A failure is recorded as
    brief_error and never fails the full report."""
    out: dict = {}
    try:
        import report_brief  # noqa: E402 — sibling module
        bstem = brief_stem(stem)
        res = report_brief.write_brief(md, os.path.join(rep_dir, bstem + ".house.md"), full_name=stem,
                                       sections=c.get("report_sections"),
                                       lint_path=os.path.join(rep_dir, bstem + ".lint.json"))
        out["brief_markdown"] = res["markdown"]
        out["brief_lint"] = f"{len(res['warnings'])} warning(s) -> {res['lint']}"
        if not md_only:
            got, err = _render(res["markdown"], rep_dir, bstem, c["case"], classification, "executive", True)
            out.update({f"brief_{k}": v for k, v in got.items()})
            if err:
                out["brief_error"] = err
    except Exception as e:  # noqa: BLE001 — the brief never fails the full report
        out["brief_error"] = f"brief not built: {e}"
    return out


def build(case_arg: str, stem: str | None, classification: str, audience: str,
          no_figures: bool, md_only: bool, screenshots: bool = True,
          max_screenshots: int = 40, screenshot_timeout: int = 30, archives: bool = True,
          mask_personas: bool = False, show_sensitive: bool = False, brief: bool = True) -> dict:
    case_dir = _case_dir(case_arg)
    if not os.path.isdir(case_dir):
        sys.exit(f"case dir not found: {case_dir}")
    os.environ.setdefault("WP_CASE_DIR", case_dir)      # per-case memos (ipinfo etc.) span rebuilds
    c = load_case(case_dir, mask_personas=mask_personas)
    c["show_sensitive"] = bool(show_sensitive)
    for w in hrs.redact(c.get("qa_warnings"), c.get("report_sections"), show_sensitive):
        sys.stderr.write(f"QA warning: {w}\n")
    classification = classification or case_classification(case_dir) or "TLP:AMBER"
    rep_dir = os.path.join(case_dir, "report")
    os.makedirs(rep_dir, exist_ok=True)
    observed = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    stem = stem or f"CTI-REPORT-{c['case']}-{observed}"

    figs = {}
    if no_figures:
        # reuse whatever an earlier run left in report/ — never regenerate
        for key, stem_ in (("relationship", "estate_sectors"), ("attribution", "attribution_chain"),
                           ("timeline", "timeline")):
            for cand in (stem_ + "_report.png", stem_ + "_hires.png", stem_ + ".png"):
                if os.path.exists(os.path.join(rep_dir, cand)):
                    figs[key] = os.path.join(rep_dir, cand)
                    if key == "relationship":
                        figs["relationship_kind"] = "sector"
                    break
        ledger = os.path.join(rep_dir, "timeline_ledger.md")
        if os.path.exists(ledger):
            figs["timeline_md"] = scrub(open(ledger, encoding="utf-8").read())
    else:
        title = c["assessment"].get("bluf", "")[:80] or c["case"]
        sec = fig_sector_graph(c, rep_dir, title)
        rel = fig_relationship(c, rep_dir, title)
        if sec:
            figs["relationship"] = sec          # the §V figure: three ranks, no community boxes
            figs["relationship_kind"] = "sector"
        elif rel:
            figs["relationship"] = rel[0]
            if len(rel) > 1:
                figs["legend"] = rel[1]
        att = fig_attribution_chain(c, rep_dir)
        if att:
            figs["attribution"] = att
        tl, tl_md = fig_timeline(c, rep_dir, observed)
        if tl:
            figs["timeline"] = tl
        if tl_md:
            figs["timeline_md"] = tl_md
    ev = os.path.join(rep_dir, "timeline_events.json")
    if os.path.exists(ev):
        figs["timeline_events"] = _load_json(ev, {}) or {}

    # Landing-page captures (Rule 15a): reuse what the case holds; capture the rest through the egress policy.
    hosts = cluster_hosts(c)
    existing = hrc.existing_screenshots(case_dir)
    skipped: list = []
    if screenshots and not no_figures:
        new, skipped = hrc.capture_missing(case_dir, hosts, existing, max_hosts=max_screenshots,
                                           timeout=screenshot_timeout, archives=archives,
                                           created_of=lambda h: era_start_of(c, figs, h))
        existing.update(new)
        for h, why in skipped:
            sys.stderr.write(f"landing page not captured: {h} — {why}\n")
    figs["captures"] = {h: existing[h] for h in hosts if h in existing}
    figs["captures_skipped"] = skipped
    figs["capture_hosts"] = hosts
    figs["rep_dir"] = rep_dir
    # Analytic charts shared with the dashboard (confidence scatter, heatmaps, entity map).
    if not no_figures:
        figs["charts"] = hrg.build_figures(case_dir, rep_dir)
        for k, why in (figs["charts"].get("_notes") or {}).items():
            sys.stderr.write(f"analytic figure {k}: {why}\n")
        # Relationship card maps (person / threats / suppliers) — only when the case has the data.
        figs["card_maps"] = hrg.build_card_maps(c, rep_dir, observed, lambda s: scrub(s, escape=False))
        for k, why in figs["card_maps"]["_notes"].items():
            sys.stderr.write(f"card map {k}: {why}\n")
        figs["exposure_charts"] = hrxc.build_charts(case_dir, rep_dir, c.get("report_sections"))
        for k, why in (figs["exposure_charts"].get("_notes") or {}).items():
            sys.stderr.write(f"exposure chart {k}: {why}\n")
    else:
        figs["charts"] = {n: (os.path.join(rep_dir, n + ".png") if os.path.exists(os.path.join(rep_dir, n + ".png")) else None)
                          for n in hrg.FIGURES}
        figs["card_maps"] = hrg.existing_card_maps(rep_dir)
        figs["exposure_charts"] = hrxc.existing(case_dir, rep_dir, c.get("report_sections"))

    md = compose(c, figs, classification, observed)
    md = normalize_dashes(md)
    md_path = os.path.join(rep_dir, stem + ".house.md")
    open(md_path, "w", encoding="utf-8").write(md)
    out = {"markdown": md_path, **{k: v for k, v in figs.items() if k not in ("timeline_md", "timeline_events", "captures", "captures_skipped", "capture_hosts", "rep_dir", "charts")},
           "landing_pages": f"{len(figs['captures'])}/{len(hosts)} captured"
           + (f" ({sum(1 for e in figs['captures'].values() if (e.get('source') or 'live') != 'live')} from archives)" if figs["captures"] else ""),
           "analytic_charts": ", ".join(n for n in hrg.FIGURES if figs["charts"].get(n)) or "none"}
    out["report_lint"] = deliverable_lint(md, c.get("report_sections"), os.path.join(rep_dir, stem + ".lint.json"))
    if not md_only:
        got, err = _render(md_path, rep_dir, stem, c["case"], classification, audience, no_figures)
        out.update(got)
        if err:
            out["render_error"] = err
    if brief:   # full + executive brief side by side, same formats
        out.update(build_brief(md, rep_dir, stem, c, classification, md_only))
    return out


def main():
    import uuid
    os.environ.setdefault("INTEL_RUN_ID", uuid.uuid4().hex)   # wp_wayback_guard: one breaker per run
    ap = argparse.ArgumentParser(description="case dir -> IntelReport house-style PDF + DOCX (deterministic)")
    ap.add_argument("case", help="case id under cases/ or a case dir path")
    ap.add_argument("--stem", help="output filename stem (default CTI-REPORT-<case>-<date>); "
                    "the composed markdown is <stem>.house.md — PDF/DOCX keep <stem>.pdf/.docx")
    ap.add_argument("--classification", default=None,
                    help="handling caveat (default: the case's TLP from assessment.md / assessment.json / scope.json, else TLP:AMBER)")
    ap.add_argument("--audience", default="technical", choices=["technical", "executive", "le"])
    ap.add_argument("--no-figures", action="store_true", help="skip figure generation")
    ap.add_argument("--md-only", action="store_true", help="compose the markdown only; do not render")
    ap.add_argument("--no-screenshots", action="store_true",
                    help="do not capture missing landing pages (existing captures under the case are still embedded)")
    ap.add_argument("--max-screenshots", type=int, default=40, help="cap on hosts to capture in one build")
    ap.add_argument("--screenshot-timeout", type=int, default=30, help="per-page navigation timeout, seconds")
    ap.add_argument("--no-archive-fallback", action="store_true",
                    help="when a live page will not render, do NOT fall back to a public web-scan / web-archive copy")
    ap.add_argument("--mask-personas", action="store_true",
                    help="render the MO-neighbour 'Related personas' table in aggregated/masked form "
                         "(default: verified persona identities in clear with the rung-10 caveat)")
    ap.add_argument("--show-sensitive", action="store_true",
                    help="print client-provided details marked sensitive (default: rendered as "
                         "'provided by client — withheld' in the Client-provided details table and identity card)")
    ap.add_argument("--no-brief", action="store_true",
                    help="do not write the executive brief (<CTI-BRIEF-…> md/pdf/docx, derived from the full "
                         "report) beside the full report")
    a = ap.parse_args()
    out = build(a.case, a.stem, a.classification, a.audience, a.no_figures, a.md_only,
                screenshots=not a.no_screenshots, max_screenshots=a.max_screenshots,
                screenshot_timeout=a.screenshot_timeout, archives=not a.no_archive_fallback,
                mask_personas=a.mask_personas, show_sensitive=a.show_sensitive, brief=not a.no_brief)
    for k, v in out.items():
        print(f"  {k:14s} {chr(10) + v if k in ('render_error', 'brief_error') else v}")
    if "render_error" in out:
        sys.exit(1)
    if "brief_error" in out:     # the full report is written; the executive brief is not
        sys.stderr.write(f"ERROR: executive brief NOT written (full report kept): {out['brief_error']}\n")
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
