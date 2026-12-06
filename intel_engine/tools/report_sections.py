#!/usr/bin/env python3
"""report_sections.py — read the analyst's report sections and the case's sources-checked ledger.

    report_sections.py load <case>       # merged `report` blocks + findings boundaries (JSON)
    report_sections.py sources <case>    # one row per (source, selector), zero hits kept (JSON)
    report_sections.py lint <case>       # QA warnings over the merged sections (JSON)
    report_sections.py lint-brief <brief.md> [--report REPORT.md] [--case <case>]   # brief consistency
    report_sections.py lint-prose <report.md> [--lang en|vi]                         # house prose checks

load(case_dir) -> dict
    Merges the `report` blocks evidence_import stored under cases/<case>/evidence/imported/*.json.
    Imports are read oldest-first by file mtime, so a LATER import wins per row: rows with an `id`
    (KQ-nn, OQ-nn, SC-nn, Tnnn, MAP-nn) merge on it; roles / roadmap / counting_rules merge on a
    content key (references/report_sections.json `merge_keys`). Accepted findings that carry a
    `confirmation` level or a `not_proven` boundary are exposed as `findings_boundaries` (their grade
    is the split display `B2 (website: A1)` when the finding carries one); `finding_grades` maps each
    accepted finding's indicator value (normalised) to that grade, so the house report's artifact
    register shows the analyst's grade, split parts kept, instead of the source-class default.
    Every section key is always present (an empty list when nothing was imported) — a renderer
    prints nothing for an empty section and never invents one. `engagement` (one object, not a
    list) is the LATEST import's value ({} when none); so is `risk_assessment` (the C1 organisation
    risk object), which falls back to cases/<case>/exposure_organisation.json (written by
    exposure_score.py --model organisation --case) when no import carries one. key_findings sort
    by `n`, threat_events by `start`, leak_claims by `date`, negative_checks by `check`.
    `actor_profile` (one object) is the LATEST import's value ({} when none); when the case holds
    an actor-score file (references/report_sections.json `actor_profile.scores_file`) the entry
    keyed by its `threat_score_ref` (else its name) is attached as `threat_score` (score_keys only).
    playbook rows sort by ATT&CK tactic order (unknown tactics last, analyst order kept).
    `actor_refs` = {"tempo": tempo_ref_check(...)} resolves actor_profile.tempo_ref against the case
    ({} when none), so lint() can check it without touching the disk for the case.

attack_coverage(sections) -> list[dict]
    The actor chapter's ATT&CK coverage index, DERIVED (never imported): one row per technique id
    named by a playbook row or a hunt hypothesis — technique_id, tactics[], playbook (bool),
    hunts [HH-nn], mappings ["MAP-nn (status)"] cross-referencing the existing attack_mapping
    rows — in tactic order, then technique id.

lint(sections, findings=None, today=None) -> list[str]
    Pure QA warnings (never blocks): one identifier (e-mail, digits-only phone, platform:id,
    handle) on 2+ entities or under incompatible fields of one entity; alias / relative rows
    without basis or source; any profile row without source; near-duplicate handles (edit
    distance 1, or equal without . _ -); a client seed contradicting a confirmed single-valued
    profile row; a Critical/High key finding without a priority (or Critical with P4, a tier-matrix
    mismatch); an overall risk score that is
    not the mean of its domain scores; a threat event over before `today` (stale); a proven leak
    claim without evidence; an actor attribution without an ICD-203 likelihood term or a
    confidence; an actor intent with no evidence; a High claim_confidence row without sources; a
    hunt hypothesis without priority telemetry or behavioural signals; a playbook row naming an
    ATT&CK id with no evidence; a hunt_package_ref not in the hunt-package index (index missing ->
    one "unavailable" warning); a tempo_ref that is not the case's timeline ledger with an
    operator_tempo read, or a tempo_summary beside an `insufficient` read; a person held below the
    naming bar (`candidates`, named false) whose name / identifier sits on an identity-card or roles
    row. Rules: references/report_sections.json `lint` + `risk` + `actor_profile` (+ `pointers`).

lint_brief(brief_md, report_md=None, sections=None) -> list[str]
    A client brief (leadership / executive brief) — or a house report against itself — checked for:
    an ICD-203 likelihood / confidence that differs from the Key judgments row it restates (a
    bottom-line sentence whose polarity contradicts a judgment); a below-bar candidate named or
    identified (phone, e-mail, postal address); a source assertion ('appears in', 'according to',
    'commit metadata') with no link, citation or source class; a grading key whose Admiralty labels
    or ICD-203 bands are not canonical. references `lint.brief`, `lint.candidates`, `lint.grading_key`.

lint_prose(md, lang=None) -> list[str]
    House-style checks over rendered report markdown: a graded table without a Source column or with
    unlinked sources, over-long sentences (40 words, 70 in Vietnamese), abbreviations not spelled out
    and not in the glossary, a number word starting a sentence, the middle dot as a separator, a
    handling label in the body. references `lint.prose`.

sources_checked(case_dir) -> list[dict]
    One row per (source, selector) from the case's tool-call ledger (cases/<case>/tool_calls.jsonl,
    written by harness/audit.py) plus the licensed-API ledger rows tagged with this case
    ($API_USAGE_LOG, else <case store root>/MEMORY/api_usage.jsonl). Each row: source, kind
    (tool|api), source_class (public wording, IntelReport Rule 12), selector, calls, hits (int, or
    'unknown' when no result count was recorded), status (hit|zero|error|skipped|unknown —
    'unknown' = the call ran but its ledger row records no result count), errors, skipped,
    first / last (UTC). ZERO-HIT ROWS ARE KEPT: a source that returned nothing bounds the claim.

RULE 5: nothing here writes to the KB or turns a row into an attribution — roles are analyst
judgement for the report only. Stdlib only; read-only; never raises on a damaged file.
"""
from __future__ import annotations

import argparse
import datetime
import glob
import json
import os
import re
import sys
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
KB_TOOLS = os.path.join(HERE, "kb")
if KB_TOOLS not in sys.path:
    sys.path.insert(0, KB_TOOLS)

try:
    from kb_refs import load_ref  # noqa: E402 — the shared RULE 3 loader
except Exception:  # noqa: BLE001 — degrade, never block
    def load_ref(path, fallback):
        print("[report_sections] WARNING: kb_refs unavailable; report_sections.json not read — "
              "running on the minimal embedded fallback.", file=sys.stderr)
        return dict(fallback)

# Conservative minimum: id sections merge on id, the rest on their natural key; no class wording.
_REF_FALLBACK = {
    "merge_keys": {"key_questions": ["id"], "open_questions": ["id"], "scenarios": ["id"],
                   "incident_timeline": ["id"], "attack_mapping": ["id"],
                   "roles": ["entity", "role"], "roadmap": ["priority", "action"],
                   "counting_rules": ["metric"], "metrics": ["metric"],
                   "subject_profile": ["entity", "field", "value"], "client_seeds": ["type", "value"],
                   "key_findings": ["n"], "affiliate_exposure": ["org", "country"],
                   "leak_claims": ["actor", "venue", "claim"], "threat_events": ["event", "start"],
                   "usernames_to_reserve": ["platform", "handle"], "negative_checks": ["check", "scope"],
                   "email_services": ["email", "service"], "relationships": ["from", "to", "relation"],
                   "actors": ["name", "type"], "claim_confidence": ["claim"],
                   "pivot_opportunities": ["seed_artifact", "pivot_question"], "playbook": ["tactic", "behaviours"],
                   "hunt_hypotheses": ["id"], "telemetry_priorities": ["source"],
                   "candidates": ["id"], "exposed_services": ["source", "warning", "host"],
                   "missing_evidence": ["judgment", "record"]},
    # P4 still renders as untimed; the Critical-vs-P4 mismatch lint is off without the file.
    "risk": {"score_max": 10, "overall_tolerance": 0.06, "priority_required_severities": ["critical", "high"],
             "untimed_priorities": {"P4": "track only — no deadline"}, "priority_mismatch": {}},
    # Actor chapter: no tactic order (analyst order kept), the seven primary ICD-203 terms only.
    "actor_profile": {"tactic_order": [], "likelihood_terms": ["almost no chance", "very unlikely", "unlikely",
                                                               "roughly even chance", "likely", "very likely",
                                                               "almost certain"],
                      "confidence_terms": ["high", "moderate", "low"], "sources_required_confidence": ["high"],
                      "scores_file": "actor_scores.json", "score_keys": ["threat_score", "band"],
                      # no hunt index path: refs are reported unchecked; the tempo ledger contract is fixed
                      "pointers": {"hunt_index": "", "tempo_key": "operator_tempo",
                                   "tempo_ledger_suffix": "_events.json", "abstain_statuses": ["insufficient"]}},
    "selector_args": ["selector", "target", "indicator", "url", "domain", "query"],
    "hit_fields": ["hits", "results"],
    "error_fields": ["error"],
    "source_classes": {},
    # Lint: conservative minimum — only exact identifier matches across entities are checked.
    "lint": {"profile_fields": ["name", "alias", "dob", "birthplace", "email", "phone", "address",
                                "company", "account", "relative", "other"],
             "handle_fields": ["alias", "account"], "phone_fields": ["phone", "account", "other"],
             "compatible_fields": [["alias", "account"]], "wildcard_fields": ["other"],
             "basis_required_fields": ["alias", "relative"], "single_valued_fields": ["dob"],
             "date_fields": ["dob"], "date_formats": ["%Y-%m-%d"], "seed_type_fields": {},
             "platform_hosts": {}, "strip_host_prefixes": ["www."], "id_query_params": ["id"],
             "skip_path_segments": [], "basis_id_pattern": "(?!)", "min_id_digits": 5,
             "min_phone_digits": 8, "near_duplicate_min_length": 4, "finding_handle_types": [],
             # Unnamed candidates: name / e-mail / phone only, exact last-9-digit phone match.
             "candidates": {"identifier_fields": ["name", "email", "phone"], "phone_match_digits": 9},
             # Brief lint: the seven primary ICD-203 terms, stricter matching, no source-assertion check.
             "brief": {"key_judgment_headers": ["key judgment", "key judgement"],
                       "key_judgment_column_headers": ["judgment", "judgement"], "judgment_ref_pattern": "(?!)",
                       # no verdict vocabulary: the concept-inversion check is off on the fallback
                       "verdict_concepts": {}, "concept_negators": [],
                       "toc_markers": ["table of contents"],
                       "likelihood_canonical": {t: t for t in ("almost no chance", "very unlikely", "unlikely",
                                                               "roughly even chance", "likely", "very likely",
                                                               "almost certain")},
                       "likelihood_polarity": {"almost no chance": -1, "very unlikely": -1, "unlikely": -1,
                                               "roughly even chance": 0, "likely": 1, "very likely": 1,
                                               "almost certain": 1},
                       "negators": ["not", "no"], "negator_window": 2,
                       "confidence_patterns": ["(?i)\\b(high|moderate|low)[\\s-]+confidence\\b"],
                       "confidence_canonical": {"high": "high", "moderate": "moderate", "low": "low"},
                       "restate_min_overlap": 0.8, "restate_min_shared": 3, "polarity_min_overlap": 0.6,
                       "min_word_len": 3, "bottom_line_markers": ["bottom line"], "stopwords": [],
                       "source_assertion_patterns": [], "citation_patterns": ["https?://"],
                       "deictic_patterns": [], "source_class_terms": []},
             # Grading key: no key detected without the file (labels and bands unchecked).
             "grading_key": {"reliability_header": "reliability", "credibility_header": "credibility",
                             "key_heading_pattern": "(?!)", "reliability": {}, "credibility": {}, "bands": {}},
             # Prose: graded-table, sentence-length, separator and TLP checks only; no abbreviation check.
             "prose": {"max_sentence_words": {"en": 40, "vi": 70},
                       "grade_column_pattern": "(?i)\\b(?:admiralty|grade)\\b",
                       "source_column_pattern": "(?i)\\bsource\\b", "link_column_pattern": "(?!)",
                       "graded_table_exempt_headers": ["(?i)key judg(?:e)?ment"],
                       "no_copy_markers": ["no public copy", "no public link"], "abbreviation_pattern": "",
                       "abbreviations_known": [], "glossary_headings": ["glossary"], "number_words": {},
                       "separator_chars": {"·": "middle dot"},
                       "handling_label_patterns": ["\\bTLP\\s?:\\s?(?:CLEAR|WHITE|GREEN|AMBER(?:\\+STRICT)?|RED)\\b"],
                       "max_listed": 5}},
}
_REF = load_ref(os.path.join(KB_TOOLS, "references", "report_sections.json"), _REF_FALLBACK)
MERGE_KEYS = dict(_REF.get("merge_keys") or _REF_FALLBACK["merge_keys"])
SECTIONS = tuple(MERGE_KEYS)
SELECTOR_ARGS = list(_REF.get("selector_args") or _REF_FALLBACK["selector_args"])
HIT_FIELDS = list(_REF.get("hit_fields") or _REF_FALLBACK["hit_fields"])
ERROR_FIELDS = list(_REF.get("error_fields") or _REF_FALLBACK["error_fields"])
SOURCE_CLASSES = {str(k).lower(): v for k, v in (_REF.get("source_classes") or {}).items()}
LINT = dict(_REF_FALLBACK["lint"], **(_REF.get("lint") or {}))
RISK = dict(_REF_FALLBACK["risk"], **(_REF.get("risk") or {}))
ACTOR = dict(_REF_FALLBACK["actor_profile"], **(_REF.get("actor_profile") or {}))
ACTOR.pop("_comment", None)

IMPORT_SUBDIR = os.path.join("evidence", "imported")
ORG_RISK_FILE = "exposure_organisation.json"     # exposure_score.py --model organisation --case
_PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3}
_ROW_SORT = {   # section -> sort key over merged rows (analyst order otherwise)
    "key_findings": lambda r: (r.get("n") if isinstance(r.get("n"), (int, float)) else 1e9),
    "threat_events": lambda r: str(r.get("start") or ""),
    "leak_claims": lambda r: str(r.get("date") or ""),
    "negative_checks": lambda r: _norm(r.get("check")),
    "playbook": lambda r: tactic_rank(r.get("tactic")),
}


def _case_dir(case):
    """A path is used as given; a bare case ID resolves to ROOT/cases/<id> (never the CWD)."""
    c = str(case or "").strip()
    if os.path.isabs(c) or os.sep in c or (os.altsep and os.altsep in c):
        return os.path.abspath(c)
    return os.path.join(ROOT, "cases", c)


def _load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _norm(v) -> str:
    return re.sub(r"\s+", " ", str(v if v is not None else "")).strip().lower()


def _row_key(section, row):
    return tuple(_norm(row.get(k)) for k in MERGE_KEYS.get(section) or ["id"])


def _id_sort(v):
    """'KQ-02' < 'KQ-10'; 'T007' < 'T012' — numeric where the id ends in digits."""
    m = re.match(r"^(.*?)(\d+)$", str(v or ""))
    return (m.group(1), int(m.group(2))) if m else (str(v or ""), 0)


def _imports(case_dir):
    """Imported records oldest-first (mtime, then name) — so a later import wins on merge."""
    paths = glob.glob(os.path.join(case_dir, IMPORT_SUBDIR, "*.json"))

    def key(p):
        try:
            return (os.path.getmtime(p), os.path.basename(p))
        except OSError:
            return (0.0, os.path.basename(p))
    return sorted(paths, key=key)


def load(case_dir) -> dict:
    """Merged report sections + findings boundaries for one case dir. See the module doc."""
    case_dir = _case_dir(case_dir)
    merged = {s: {} for s in SECTIONS}
    bounds: dict = {}
    engagement: dict = {}
    risk: dict = {}
    actor: dict = {}
    grades: dict = {}
    used = []
    for path in _imports(case_dir):
        rec = _load_json(path)
        if not isinstance(rec, dict):
            continue
        rep = rec.get("report") if isinstance(rec.get("report"), dict) else {}
        took = False
        for section in SECTIONS:
            for row in rep.get(section) or []:
                if not isinstance(row, dict):
                    continue
                k = _row_key(section, row)
                merged[section].pop(k, None)          # re-insert: a later import moves to the end
                merged[section][k] = dict(row, import_record=os.path.basename(path))
                took = True
        if isinstance(rep.get("engagement"), dict) and rep["engagement"]:
            engagement = dict(rep["engagement"], import_record=os.path.basename(path))
            took = True
        if isinstance(rep.get("risk_assessment"), dict) and rep["risk_assessment"].get("domains"):
            risk = dict(rep["risk_assessment"], import_record=os.path.basename(path))
            took = True
        if isinstance(rep.get("actor_profile"), dict) and rep["actor_profile"]:
            actor = dict(rep["actor_profile"], import_record=os.path.basename(path))
            took = True
        for f in rec.get("accepted") or []:
            if not isinstance(f, dict):
                continue
            grade = f.get("admiralty_split") or f.get("admiralty") or ""
            for ind in f.get("indicators") or []:     # analyst grade per indicator (later import wins)
                val = ind.get("value") if isinstance(ind, dict) else ind
                if grade and _norm(val):
                    grades[_norm(val)] = grade
            if not (f.get("confirmation") or f.get("not_proven")):
                continue
            fid = f.get("id") or _norm(f.get("claim"))
            bounds.pop(fid, None)
            bounds[fid] = {"id": f.get("id") or "", "claim": f.get("claim") or "",
                           "admiralty": grade,
                           "confirmation": f.get("confirmation") or "",
                           "not_proven": f.get("not_proven") or "",
                           "source_url": f.get("source_url") or "",
                           "import_record": os.path.basename(path)}
            took = True
        if took:
            used.append(os.path.basename(path))
    out = {}
    for section in SECTIONS:
        rows = list(merged[section].values())
        if MERGE_KEYS.get(section) == ["id"]:
            if section == "incident_timeline":
                rows.sort(key=lambda r: (str(r.get("when") or ""), _id_sort(r.get("id"))))
            else:
                rows.sort(key=lambda r: _id_sort(r.get("id")))
        elif section == "roadmap":
            rows.sort(key=lambda r: _PRIORITY_ORDER.get(str(r.get("priority") or "").upper(), 9))
        elif section in _ROW_SORT:
            rows.sort(key=_ROW_SORT[section])
        out[section] = rows
    out["findings_boundaries"] = list(bounds.values())
    out["finding_grades"] = grades
    out["engagement"] = engagement
    if not risk:                    # the scorer's own case file when no import carries the object
        org = _load_json(os.path.join(case_dir, ORG_RISK_FILE))
        if isinstance(org, dict) and isinstance(org.get("domains"), list) and org["domains"]:
            risk = dict(org, import_record=ORG_RISK_FILE)
    out["risk_assessment"] = risk
    if actor:
        actor.pop("threat_score", None)          # only ever read from the case's actor-score file
        score = _actor_score(case_dir, actor.get("threat_score_ref") or actor.get("name"))
        if score:
            actor["threat_score"] = score
    out["actor_profile"] = actor
    # resolved against THIS case dir here, so lint() stays pure (a hand-authored REPORT.json has none)
    out["actor_refs"] = {"tempo": tempo_ref_check(case_dir, actor.get("tempo_ref"))} \
        if actor and _filled(actor.get("tempo_ref")) else {}
    out["imports"] = used
    return out


def priority_label(priority, priorities=None) -> str:
    """'P1 (7 days)' with the deadline from risk_assessment.priorities; an untimed priority (risk
    untimed_priorities — the tier matrix P4) as 'P4 (track only — no deadline)'; '' for none."""
    p = str(priority or "").strip().upper()
    if not p:
        return ""
    prio = priorities if isinstance(priorities, dict) else {}
    note = prio.get(p) or (RISK.get("untimed_priorities") or {}).get(p)
    return f"{p} ({note})" if note else p


# --------------------------------------------------------------------------- actor chapter
def tactic_rank(tactic) -> int:
    """Position of an ATT&CK tactic in references actor_profile.tactic_order (case/spacing/hyphen
    insensitive); an unknown tactic ranks after every known one (a stable sort keeps analyst order)."""
    order = [re.sub(r"[\s_\-]+", " ", _norm(t)) for t in ACTOR.get("tactic_order") or []]
    t = re.sub(r"[\s_\-]+", " ", _norm(tactic))
    return order.index(t) if t in order else len(order)


def _actor_score(case_dir, key):
    """{actor, <score_keys>, source} from the case's actor-score file for `key` (exact, then
    case-insensitive), or {} — a missing or damaged file is no score, never an error."""
    if not key:
        return {}
    doc = _load_json(os.path.join(case_dir, str(ACTOR.get("scores_file") or "actor_scores.json")))
    if isinstance(doc, dict) and isinstance(doc.get("actors"), dict):
        doc = doc["actors"]
    if not isinstance(doc, dict):
        return {}
    hit = doc.get(key)
    if not isinstance(hit, dict):
        hit = next((v for k, v in doc.items() if _norm(k) == _norm(key) and isinstance(v, dict)), None)
    if not isinstance(hit, dict):
        return {}
    kept = {k: hit[k] for k in ACTOR.get("score_keys") or [] if hit.get(k) not in (None, "")}
    return dict(kept, actor=str(key), source=str(ACTOR.get("scores_file"))) if kept else {}


def _ids(v) -> list:
    items = [v] if isinstance(v, str) else (v if isinstance(v, list) else [])
    return [str(x).strip().upper() for x in items if str(x).strip()]


def attack_coverage(sections: dict) -> list:
    """The actor chapter's ATT&CK coverage index — derived from playbook + hunt_hypotheses, with the
    attack_mapping rows that name the same technique cross-referenced (never duplicated). See the
    module doc for the row shape."""
    s = sections if isinstance(sections, dict) else {}
    rows: dict = {}

    def at(tid):
        return rows.setdefault(tid, {"technique_id": tid, "tactics": [], "playbook": False,
                                     "hunts": [], "mappings": []})

    for r in s.get("playbook") or []:
        if isinstance(r, dict):
            for tid in _ids(r.get("attack_ids")):
                row = at(tid)
                row["playbook"] = True
                if r.get("tactic") and r["tactic"] not in row["tactics"]:
                    row["tactics"].append(r["tactic"])
    for r in s.get("hunt_hypotheses") or []:
        if isinstance(r, dict):
            for tid in _ids(r.get("attack_ids")):
                if r.get("id") and r["id"] not in at(tid)["hunts"]:
                    rows[tid]["hunts"].append(r["id"])
    for r in s.get("attack_mapping") or []:
        if isinstance(r, dict) and str(r.get("technique_id") or "").strip().upper() in rows:
            row = rows[str(r["technique_id"]).strip().upper()]
            row["mappings"].append(f"{r.get('id')} ({r.get('status')})" if r.get("status") else str(r.get("id")))
            if r.get("tactic") and r["tactic"] not in row["tactics"]:
                row["tactics"].append(r["tactic"])
    for row in rows.values():
        row["tactics"].sort(key=tactic_rank)
    return sorted(rows.values(), key=lambda r: (min((tactic_rank(t) for t in r["tactics"]),
                                                    default=len(ACTOR.get("tactic_order") or []) + 1),
                                                r["technique_id"]))


# --------------------------------------------------------------------------- QA lint
# Identifier normalisation: one person's e-mail / phone / platform id / handle must compare equal
# however the analyst typed it, so a value recorded twice (on two entities, or under two
# incompatible fields) is caught. Rules + thresholds: references/report_sections.json `lint`.
def _url_parts(text):
    """(platform, id, vanity) from a platform profile URL inside `text`, else None."""
    s = str(text or "").strip()
    m = re.search(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(/[^\s]*)?", s, re.I)
    if not m:
        return None
    host = m.group(1).lower()
    for pre in LINT["strip_host_prefixes"]:
        if host.startswith(pre):
            host = host[len(pre):]
    platform = LINT["platform_hosts"].get(host)
    if not platform:
        return None
    url = urlparse("https://" + host + (m.group(2) or ""))
    pid = None
    q = parse_qs(url.query)
    for p in LINT["id_query_params"]:
        if q.get(p) and str(q[p][0]).isdigit():
            pid = q[p][0]
            break
    segs = [x for x in url.path.split("/") if x]
    for sg in segs:
        if pid is None and sg.isdigit() and len(sg) >= int(LINT["min_id_digits"]):
            pid = sg
    while segs and segs[0].lower() in LINT["skip_path_segments"]:
        segs = segs[1:]
    vanity = segs[0].lstrip("@").lower() if segs and not segs[0].isdigit() else None
    if vanity and vanity.endswith(".php"):
        vanity = None
    return platform, pid, vanity


def _digits(v) -> str:
    return re.sub(r"\D", "", str(v or ""))


def _phone_like(v) -> bool:
    s = str(v or "").strip()
    return bool(re.fullmatch(r"\+?[\d\s().\-]+", s)) and len(_digits(s)) >= int(LINT["min_phone_digits"])


def _handle(v) -> str:
    return str(v or "").strip().lstrip("@").lower()


def ident_keys(field, value, source="", basis="") -> set:
    """Normalised identifier keys of one value: email:<lower>, phone:<digits>, <platform>:<id>,
    handle:<lower>. Empty for a value that is not an identifier (a name, a date, an address)."""
    field = str(field or "").lower()
    v = str(value or "").strip()
    keys = set()
    if not v:
        return keys
    parts = _url_parts(v)
    if parts:
        platform, pid, vanity = parts
        if pid is None:
            m = re.search(LINT["basis_id_pattern"], str(basis or ""))
            pid = m.group(1) if m else None
        if pid:
            keys.add(f"{platform}:{pid}")
        if vanity:
            keys.add(f"handle:{vanity}")
        return keys
    if "@" in v and re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", v):
        return {f"email:{v.lower()}"}
    if field in LINT["phone_fields"] and _phone_like(v):
        return {f"phone:{_digits(v)}"}
    if field in LINT["handle_fields"]:
        src = _url_parts(source)
        if v.isdigit() and src:
            return {f"{src[0]}:{v}"}
        if re.fullmatch(r"@?[\w.\-]{2,}", v):
            return {f"handle:{_handle(v)}"}
    return keys


def _norm_date(v) -> str:
    s = str(v or "").strip()
    for fmt in LINT["date_formats"]:
        try:
            return datetime.datetime.strptime(s, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return _norm(s)


def _same_value(field, a, b) -> bool:
    if field in LINT["date_fields"]:
        return _norm_date(a) == _norm_date(b)
    ka, kb = ident_keys(field, a), ident_keys(field, b)
    return bool(ka & kb) if (ka and kb) else _norm(a) == _norm(b)


def seed_field(seed) -> str:
    """A client seed's `type` -> the subject_profile field it describes ('' when none)."""
    t = re.sub(r"[\s\-]+", "_", str((seed or {}).get("type") or "").strip().lower())
    return LINT["seed_type_fields"].get(t, t if t in LINT["profile_fields"] else "")


def client_seed_for(row, seeds):
    """The client seed a subject_profile row's value ORIGINATED from (same field, same normalised
    value), else None — so the identity card can tell findings apart from what the client gave."""
    f = str(row.get("field") or "")
    for s in seeds or []:
        if isinstance(s, dict) and seed_field(s) == f and _same_value(f, s.get("value"), row.get("value")):
            return s
    return None


def is_client_provided(row, seeds) -> bool:
    return client_seed_for(row, seeds) is not None


def _edit1(a, b) -> bool:
    """Levenshtein distance <= 1 (one insert / delete / substitute)."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la > lb:
        a, b, la, lb = b, a, lb, la
    i = j = diff = 0
    while i < la and j < lb:
        if a[i] != b[j]:
            diff += 1
            if diff > 1:
                return False
            if la == lb:
                i += 1
            j += 1
            continue
        i += 1
        j += 1
    return diff + (lb - j) + (la - i) <= 1


def lint(sections: dict, findings: list | None = None, today: str | None = None) -> list:
    """QA warnings over a report block (merged or one import). Pure; never raises, never blocks.

      (a) one identifier on 2+ different entities, or on one entity under incompatible fields;
      (b) alias / relative rows without basis or source;
      (c) any other subject_profile row without a source;
      (d) near-duplicate handles anywhere in the block (and in the findings' indicators):
          edit distance 1, or equal once . _ - are removed;
      (e) a client seed contradicting a CONFIRMED profile row of a single-valued field;
      (f) risk / threat sections — see _lint_risk (`today` = the report date, ISO; default UTC today);
      (g) actor threat-profile sections — see _lint_actor.
    """
    s = sections if isinstance(sections, dict) else {}
    prof = [r for r in (s.get("subject_profile") or []) if isinstance(r, dict)]
    seeds = [r for r in (s.get("client_seeds") or []) if isinstance(r, dict)]
    warns = []

    def who(r):
        return f"{r.get('entity') or 'subject'}/{r.get('field')}={r.get('value')!r}"

    # (a) identifier collisions
    by_key: dict = {}
    for r in prof:
        for k in ident_keys(r.get("field"), r.get("value"), r.get("source"), r.get("basis")):
            by_key.setdefault(k, []).append(r)
    seen_sig = set()
    compatible = [set(g) for g in LINT["compatible_fields"]]
    wild = set(LINT["wildcard_fields"])
    for k, rows in by_key.items():
        ents = sorted({str(r.get("entity") or "subject") for r in rows})
        sig = frozenset(id(r) for r in rows)
        if len(ents) > 1 and sig not in seen_sig:
            seen_sig.add(sig)
            warns.append(f"Identifier collision: {k} is attached to {len(ents)} different entities ("
                         + ", ".join(ents) + ") — rows " + "; ".join(who(r) for r in rows)
                         + ". One identifier, two people: confirm which entity owns it.")
            continue
        for ent in ents:
            fields = sorted({str(r.get("field")) for r in rows
                             if str(r.get("entity") or "subject") == ent} - wild)
            bad = [(a, b) for i, a in enumerate(fields) for b in fields[i + 1:]
                   if not any({a, b} <= g for g in compatible)]
            if bad and (sig, ent) not in seen_sig:
                seen_sig.add((sig, ent))
                warns.append(f"Identifier under incompatible fields: {k} is recorded for {ent} as "
                             + " and ".join(fields) + " — one of the rows is mis-filed.")
    # (b) + (c) sourcing
    strict = set(LINT["basis_required_fields"])
    for r in prof:
        if str(r.get("field")) in strict:
            missing = [x for x in ("basis", "source") if not str(r.get(x) or "").strip()]
            if missing:
                warns.append(f"Unsupported {r.get('field')}: {who(r)} has no " + " or ".join(missing)
                             + f" — an unsourced {r.get('field')} is how a wrong person enters a profile.")
        elif not str(r.get("source") or "").strip():
            warns.append(f"Unsourced profile row: {who(r)} has no source.")
    # (d) near-duplicate handles
    handles: dict = {}
    for r in prof:
        for k in ident_keys(r.get("field"), r.get("value"), r.get("source"), r.get("basis")):
            if k.startswith("handle:"):
                handles.setdefault(k[7:], str(r.get("value")))
    for sd in seeds:
        if seed_field(sd) in LINT["handle_fields"]:
            for k in ident_keys(seed_field(sd), sd.get("value")):
                if k.startswith("handle:"):
                    handles.setdefault(k[7:], str(sd.get("value")))
    for f in findings or []:
        for ind in (f.get("indicators") or []) if isinstance(f, dict) else []:
            if isinstance(ind, dict) and str(ind.get("type") or "").lower() in LINT["finding_handle_types"]:
                for k in ident_keys("account", ind.get("value")):
                    if k.startswith("handle:"):
                        handles.setdefault(k[7:], str(ind.get("value")))
    names = sorted(h for h in handles if len(h) >= int(LINT["near_duplicate_min_length"]))
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            if _edit1(a, b) or re.sub(r"[._\-]", "", a) == re.sub(r"[._\-]", "", b):
                warns.append(f"Possible typo or look-alike: {handles[a]} vs {handles[b]} — the same "
                             "account mistyped, or an impersonating look-alike; verify both.")
    # (e) client seeds vs confirmed single-valued rows
    single = set(LINT["single_valued_fields"])
    for sd in seeds:
        f = seed_field(sd)
        if f not in single:
            continue
        ent = str(sd.get("entity") or "subject")
        conf = [r for r in prof if r.get("field") == f and r.get("status") == "confirmed"
                and str(r.get("entity") or "subject") == ent]
        if conf and not any(_same_value(f, sd.get("value"), r.get("value")) for r in conf):
            shown = repr(sd.get("value"))      # renderers redact sensitive seeds (house --show-sensitive)
            warns.append(f"Client detail contradicts a confirmed finding: client-provided {f} {shown} vs "
                         f"confirmed {f} " + ", ".join(repr(r.get("value")) for r in conf)
                         + f" for {ent} — resolve before the report states either.")
    warns += _lint_risk(s, today)
    warns += _lint_actor(s)
    warns += _lint_candidates(s)
    return warns


def _lint_risk(s: dict, today: str | None = None) -> list:
    """(f) a Critical/High key finding with no priority; a key finding whose priority the tier
    matrix can never give its severity (risk priority_mismatch: Critical is never P4); an overall
    risk score that is not the mean of the listed domain scores; a threat event already over at the
    report date (stale); a leak claim marked proven with no evidence. Thresholds:
    references/report_sections.json `risk`."""
    warns = []
    today = str(today or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"))[:10]
    need = {str(x).lower() for x in RISK["priority_required_severities"]}
    mismatch = {str(k).lower(): {str(p).upper() for p in v} for k, v in (RISK.get("priority_mismatch") or {}).items()}
    for r in s.get("key_findings") or []:
        if not isinstance(r, dict):
            continue
        sev, prio = str(r.get("severity") or "").lower(), str(r.get("priority") or "").upper()
        if sev in need and not prio:
            warns.append(f"Key finding {r.get('n', '?')} is {r.get('severity')} but has no priority — "
                         "give it P1 / P2 / P3 so the reader knows the deadline.")
        elif prio and prio in mismatch.get(sev, ()):
            warns.append(f"Key finding {r.get('n', '?')} is {r.get('severity')} but priority {prio} — the "
                         "severity tier matrix never gives that severity this tier; re-check the severity, "
                         "the exposure rating or the priority.")
    ra = s.get("risk_assessment") if isinstance(s.get("risk_assessment"), dict) else {}
    scores = [d.get("score") for d in (ra.get("domains") or []) if isinstance(d, dict)
              and isinstance(d.get("score"), (int, float)) and not isinstance(d.get("score"), bool)]
    overall = (ra.get("overall") or {}).get("score") if isinstance(ra.get("overall"), dict) else None
    if scores and isinstance(overall, (int, float)) and not isinstance(overall, bool):
        mean = sum(scores) / len(scores)
        if abs(mean - overall) > float(RISK["overall_tolerance"]):
            warns.append(f"Overall risk score {overall} is not the mean of the {len(scores)} rated domain "
                         f"score(s) ({mean:.1f}) — re-run the scorer or correct the domain rows.")
    for r in s.get("threat_events") or []:
        if not isinstance(r, dict):
            continue
        last = str(r.get("end") or r.get("start") or "")[:10]
        if last and last < today:
            warns.append(f"Stale threat event: {r.get('event')!r} ended {last}, before the report date "
                         f"{today} — drop it or move it to the incident timeline.")
    for r in s.get("leak_claims") or []:
        if isinstance(r, dict) and r.get("proven") is True and not r.get("evidence"):
            warns.append(f"Leak claim by {r.get('actor')!r} on {r.get('venue')!r} is marked proven but cites "
                         "no evidence — cite it or mark it unproven.")
    return warns


def _filled(v) -> bool:
    if isinstance(v, list):
        return any(str(x).strip() for x in v)
    return bool(str(v or "").strip())


def _lint_actor(s: dict) -> list:
    """(g) an actor attribution without an ICD-203 likelihood term or a confidence (RULE 5: it
    renders with both); an intent judgement with no evidence; a claim_confidence row at a
    sources-required level with no sources; a hunt hypothesis without priority telemetry or
    behavioural signals; a playbook row naming an ATT&CK id with no evidence.
    Vocabulary: references/report_sections.json `actor_profile`."""
    warns = []
    ap = s.get("actor_profile") if isinstance(s.get("actor_profile"), dict) else {}
    name = ap.get("name") or "the actor"
    att = ap.get("attribution") if isinstance(ap.get("attribution"), dict) else {}
    if _filled(att.get("assessment")):
        terms = {_norm(t) for t in ACTOR.get("likelihood_terms") or []}
        confs = {_norm(t) for t in ACTOR.get("confidence_terms") or []}
        missing = []
        if _norm(att.get("likelihood")) not in terms:
            missing.append("an ICD-203 likelihood term" + (f" ({att.get('likelihood')!r} is not one)"
                                                           if _filled(att.get("likelihood")) else ""))
        if re.sub(r"\s+confidence$", "", _norm(att.get("confidence"))) not in confs:
            missing.append("a confidence level" + (f" ({att.get('confidence')!r} is not one)"
                                                   if _filled(att.get("confidence")) else ""))
        if missing:
            warns.append(f"Attribution of {name!r} states no " + " and no ".join(missing)
                         + " — an attribution renders with both (RULE 5); add them or withdraw it.")
    intent = ap.get("intent") if isinstance(ap.get("intent"), dict) else {}
    if _filled(intent.get("motivations")) and not _filled(intent.get("evidence")):
        warns.append(f"Intent of {name!r} is asserted with no evidence — an intent judgement must cite "
                     "what it rests on.")
    need = {_norm(x) for x in ACTOR.get("sources_required_confidence") or []}
    for r in s.get("claim_confidence") or []:
        if isinstance(r, dict) and _norm(r.get("confidence")) in need and not _filled(r.get("sources")):
            warns.append(f"Claim {r.get('claim')!r} is rated {r.get('confidence')} confidence but cites no "
                         "sources — cite them or lower the rating.")
    for r in s.get("hunt_hypotheses") or []:
        if not isinstance(r, dict):
            continue
        gaps = [label for k, label in (("priority_telemetry", "priority telemetry"),
                                       ("behavioural_signals", "behavioural signals")) if not _filled(r.get(k))]
        if gaps:
            warns.append(f"Hunt hypothesis {r.get('id', '?')} has no " + " and no ".join(gaps)
                         + " — a hunter cannot run it as written.")
    for r in s.get("playbook") or []:
        if isinstance(r, dict) and _filled(r.get("attack_ids")) and not _filled(r.get("evidence")):
            warns.append(f"Playbook row {r.get('tactic')!r} maps ATT&CK " + ", ".join(_ids(r.get("attack_ids")))
                         + " but cites no evidence — cite the observation or drop the mapping.")
    warns += _lint_pointers(s)
    warns += _lint_baseline_refs(s)
    return warns


def _pointers() -> dict:
    return dict(_REF_FALLBACK["actor_profile"]["pointers"], **(ACTOR.get("pointers") or {}))


def telemetry_baseline_keys():
    """Every setting key in the telemetry-baseline map (`settings`, minus _comment), or None when the
    map is missing / unreadable / not configured (pointers.telemetry_baselines_index)."""
    rel = str(_pointers().get("telemetry_baselines_index") or "")
    doc = _load_json(os.path.join(ROOT, rel)) if rel else None
    settings = doc.get("settings") if isinstance(doc, dict) else None
    if not isinstance(settings, dict):
        return None
    return {str(k) for k in settings if not str(k).startswith("_")} or None


_BASELINE_SETTINGS = []     # [settings dict | None] once loaded — one read of the baseline map per process


def telemetry_baseline_setting(ref):
    """The display string for one telemetry_priorities baseline_ref — the setting's name (else its
    subcategory) plus its key event IDs, e.g. 'PowerShell Script Block Logging (4104)'; None for an
    empty / unknown ref or when the baseline map is missing / unreadable / not configured."""
    if not _BASELINE_SETTINGS:
        rel = str(_pointers().get("telemetry_baselines_index") or "")
        doc = _load_json(os.path.join(ROOT, rel)) if rel else None
        settings = doc.get("settings") if isinstance(doc, dict) else None
        _BASELINE_SETTINGS.append(settings if isinstance(settings, dict) else None)
    settings, key = _BASELINE_SETTINGS[0], str(ref if ref is not None else "").strip()
    entry = settings.get(key) if settings and key and not key.startswith("_") else None
    if not isinstance(entry, dict):
        return None
    name = str(entry.get("name") or entry.get("subcategory") or "").strip()
    if not name:
        return None
    ids = ", ".join(str(i) for i in entry.get("event_ids") or [] if str(i).strip())
    return f"{name} ({ids})" if ids else name


def _lint_baseline_refs(s: dict) -> list:
    """(g, pointers) a telemetry_priorities baseline_ref that is not a setting key in the
    telemetry-baseline map; map unavailable -> ONE warning, refs unchecked."""
    refs = [(r.get("source", "?"), str(r.get("baseline_ref")).strip()) for r in s.get("telemetry_priorities") or []
            if isinstance(r, dict) and _filled(r.get("baseline_ref"))]
    if not refs:
        return []
    keys = telemetry_baseline_keys()
    if keys is None:
        return ["Telemetry baseline map unavailable — refs not checked "
                f"({len(refs)} baseline_ref value(s) left unverified)."]
    return [f"Priority telemetry {src!r} points at baseline setting {ref!r}, which is not in the telemetry "
            "baseline map — fix the key or drop the reference." for src, ref in refs if ref not in keys]


def hunt_package_ids():
    """Every valid hunt_package_ref across the hunt indexes in pointers.hunt_index (one path or a
    list, relative to intel_engine/): an `id` under a tactic group's `entries` (hunt_packages.json),
    a Sigma rule id under `sources.<repo>.rule_ids` or a Senrigan hunt id under `senrigan_hunts`
    (hunt_rules_yamato.json). None when none is configured or ANY listed index is missing /
    unreadable — a ref absent from the readable ones may live in the missing one, so the lint
    reports all refs unchecked once rather than flag them."""
    rels = _pointers().get("hunt_index") or []
    rels = [rels] if isinstance(rels, str) else list(rels)
    ids = set()
    for rel in (str(r) for r in rels if r):
        doc = _load_json(os.path.join(ROOT, rel))
        if not isinstance(doc, dict):
            return None
        ids |= {str(e["id"]) for g in doc.values() if isinstance(g, dict)
                for e in g.get("entries") or [] if isinstance(e, dict) and e.get("id")}
        src = doc.get("sources") if isinstance(doc.get("sources"), dict) else {}
        ids |= {str(i) for s in src.values() if isinstance(s, dict) for i in s.get("rule_ids") or []}
        ids |= {str(h["id"]) for h in doc.get("senrigan_hunts") or [] if isinstance(h, dict) and h.get("id")}
    return ids or None


def tempo_ref_check(case_dir, ref) -> dict:
    """Resolve an actor_profile.tempo_ref against the case: {ref, path, exists, has_key, status, error}.
    Grammar: '<case-relative ledger path>[#<tempo_key>]'; the path must stay inside the case dir and
    end with the ledger suffix case_timeline writes (<stem>_events.json)."""
    p = _pointers()
    key = str(p.get("tempo_key") or "operator_tempo")
    ref = str(ref or "").strip()
    out = {"ref": ref, "path": "", "exists": False, "has_key": False, "status": "", "error": ""}
    path, _, frag = ref.partition("#")
    base = os.path.realpath(_case_dir(case_dir))
    full = os.path.realpath(os.path.join(base, path.strip()))
    if frag and frag.strip() != key:
        out["error"] = f"fragment '#{frag}' is not '#{key}'"
    elif not path.strip().endswith(str(p.get("tempo_ledger_suffix") or "_events.json")) \
            or os.path.isabs(path.strip()) or not full.startswith(base + os.sep):
        out["error"] = (f"not a case-relative timeline ledger (<stem>{p.get('tempo_ledger_suffix')}, "
                        f"optionally #{key})")
    else:
        out["path"] = os.path.relpath(full, base)
        doc = _load_json(full)
        out["exists"] = os.path.isfile(full)
        tempo = doc.get(key) if isinstance(doc, dict) else None
        out["has_key"] = isinstance(tempo, dict)
        out["status"] = str(tempo.get("status") or "") if isinstance(tempo, dict) else ""
    return out


def _lint_pointers(s: dict) -> list:
    """(g, pointers) hunt_package_ref not in the hunt-package index (index unavailable -> ONE warning);
    a tempo_ref that does not resolve to a case timeline ledger carrying the tempo key; a tempo
    stated (tempo_summary) while that read abstained (status in abstain_statuses). The tempo check
    needs load()'s `actor_refs`; without it (a hand-authored report JSON) it is skipped."""
    warns = []
    refs = [(r.get("id", "?"), str(r.get("hunt_package_ref")).strip()) for r in s.get("hunt_hypotheses") or []
            if isinstance(r, dict) and _filled(r.get("hunt_package_ref"))]
    if refs:
        ids = hunt_package_ids()
        if ids is None:
            warns.append("Hunt package index unavailable — refs not checked "
                         f"({len(refs)} hunt_package_ref value(s) left unverified).")
        else:
            warns += [f"Hunt hypothesis {hid} points at hunt package {ref!r}, which is not in the hunt-package "
                      "index — fix the id or drop the reference." for hid, ref in refs if ref not in ids]
    ap = s.get("actor_profile") if isinstance(s.get("actor_profile"), dict) else {}
    tc = (s.get("actor_refs") or {}).get("tempo") if isinstance(s.get("actor_refs"), dict) else None
    if isinstance(tc, dict) and tc.get("ref"):
        key = _pointers().get("tempo_key")
        if tc.get("error"):
            warns.append(f"Tempo ref {tc['ref']!r}: {tc['error']} — point it at the case's timeline ledger.")
        elif not tc.get("exists"):
            warns.append(f"Tempo ref {tc['ref']!r}: ledger {tc.get('path')} is absent from the case — run "
                         "case_timeline with --tempo or drop the reference.")
        elif not tc.get("has_key"):
            warns.append(f"Tempo ref {tc['ref']!r}: ledger {tc.get('path')} has no {key!r} read — re-run "
                         "case_timeline with --tempo.")
        elif _norm(tc.get("status")) in {_norm(x) for x in _pointers().get("abstain_statuses") or []} \
                and _filled(ap.get("tempo_summary")):
            warns.append(f"Tempo of {ap.get('name') or 'the actor'!r} is stated as a finding, but the operator-tempo "
                         f"read it cites is {tc.get('status')!r} — withdraw the tempo summary or collect more events.")
    return warns


# --------------------------------------------------------------------------- deliverable text lint
# Checks over RENDERED markdown — a client brief against the report it restates (lint_brief) and a
# house report's prose (lint_prose). Warn only, never blocks; rules and thresholds:
# references/report_sections.json `lint` (candidates, brief, grading_key, prose).
def _cfg(name) -> dict:
    v = LINT.get(name)
    return dict(_REF_FALLBACK["lint"][name], **(v if isinstance(v, dict) else {}))


_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_TABLE_SEP_RE = re.compile(r"^\s*\|(?:\s*:?-+:?\s*\|)+\s*$")
_LIST_RE = re.compile(r"^\s*(?:[-*+•]|\d{1,3}[.)])\s+")
_LINK_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_CODE_SPAN_RE = re.compile(r"`+[^`]*`+")
_BARE_URL_RE = re.compile(r"https?://\S+")
_WORD_RE = re.compile(r"[^\W\d_]+")
_PHONE_TXT_RE = re.compile(r"\+?\d[\d\s().\-]{5,}\d")


def _frontmatter(md) -> dict:
    lines = str(md or "").splitlines()
    out = {}
    if lines and lines[0].strip() == "---":
        for ln in lines[1:]:
            if ln.strip() in ("---", "..."):
                break
            k, sep, v = ln.partition(":")
            if sep and k.strip():
                out[k.strip().lower()] = v.strip().strip("'\"")
    return out


def _body_lines(md) -> list:
    """[(line number, text)] outside the YAML frontmatter and fenced code blocks."""
    lines = str(md or "").splitlines()
    start = 0
    if lines and lines[0].strip() == "---":
        for j in range(1, len(lines)):
            if lines[j].strip() in ("---", "..."):
                start = j + 1
                break
    out, fence = [], False
    for n in range(start, len(lines)):
        if _FENCE_RE.match(lines[n]):
            fence = not fence
            continue
        if not fence:
            out.append((n + 1, lines[n]))
    return out


def _cells(line) -> list:
    s = line.strip()
    s = s[1:] if s.startswith("|") else s
    s = s[:-1] if s.endswith("|") and not s.endswith("\\|") else s
    return [c.strip() for c in re.split(r"(?<!\\)\|", s)]


def _tables(lines) -> list:
    """Markdown pipe tables: [{line, header [cells], rows [(line, [cells])], lines {all line numbers}}]."""
    out, i = [], 0
    while i < len(lines) - 1:
        n, ln = lines[i]
        if ln.lstrip().startswith("|") and _TABLE_SEP_RE.match(lines[i + 1][1]):
            t = {"line": n, "header": _cells(ln), "rows": [], "lines": {n, lines[i + 1][0]}}
            i += 2
            while i < len(lines) and lines[i][1].lstrip().startswith("|"):
                t["rows"].append((lines[i][0], _cells(lines[i][1])))
                t["lines"].add(lines[i][0])
                i += 1
            out.append(t)
            continue
        i += 1
    return out


def _plain(s, keep_code=True) -> str:
    """Markdown inline -> text: links to their text, citations / bare URLs dropped, emphasis removed."""
    s = _LINK_RE.sub(lambda m: "" if re.fullmatch(r"\s*\\?\[?\d{1,3}\\?\]?\s*", m.group(1)) else m.group(1), str(s or ""))
    s = re.sub(r"\[\d{1,3}\]", "", s)
    s = _BARE_URL_RE.sub("", s)
    s = _CODE_SPAN_RE.sub(lambda m: m.group(0).strip("`") if keep_code else " ", s)
    s = re.sub(r"\*\*|__|(?<!\w)\*|\*(?!\w)|(?<!\w)_|_(?!\w)", "", s)
    return re.sub(r"\s+", " ", s.replace("\\|", "|")).strip()


def _sentences(text) -> list:
    """Split on . ! ? followed by space and an upper-case letter or digit (any script)."""
    out, start = [], 0
    for m in re.finditer(r"[.!?]+[\"'”’)\]*_]*\s+", text):
        nxt = text[m.end():m.end() + 4].lstrip("\"'“‘([*_")
        if nxt[:1] and (nxt[0].isupper() or nxt[0].isdigit()):
            out.append(text[start:m.end()].strip())
            start = m.end()
    if text[start:].strip():
        out.append(text[start:].strip())
    return out


def _units(lines, tables=True, skip=()) -> list:
    """Prose units: [{line, raw, plain, heading, row}] — one per sentence of a paragraph or list item
    and (tables=True) one per table body row. Headings, images and table header rows are not units."""
    header_lines, row_lines = set(), set()
    for t in _tables(lines):
        header_lines |= t["lines"] - {r[0] for r in t["rows"]}
        row_lines |= {r[0] for r in t["rows"]}
    units, para, heading = [], [], ""

    def flush():
        if para:
            n0, raw = para[0][0], " ".join(x[1] for x in para)
            for s in _sentences(raw):
                units.append({"line": n0, "raw": s, "plain": _plain(s), "heading": heading, "row": False})
            para.clear()

    for n, ln in lines:
        h = _HEADING_RE.match(ln)
        if h or not ln.strip() or n in header_lines or n in skip or ln.strip().startswith(("![", "\\", "<!--")):
            flush()
            if h:
                heading = h.group(2)
            continue
        if n in row_lines:
            flush()
            if tables:
                raw = " — ".join(c for c in _cells(ln) if c)
                units.append({"line": n, "raw": raw, "plain": _plain(raw), "heading": heading, "row": True})
            continue
        text = re.sub(r"^\s*>\s?", "", ln)
        if _LIST_RE.match(text):
            flush()
            text = _LIST_RE.sub("", text, count=1)
        para.append((n, text.strip()))
    flush()
    return units


def _find_terms(text, phrases) -> list:
    """Non-overlapping [(start, end, phrase)] of `phrases` in `text`, longest phrase first, whole words."""
    low, taken, hits = str(text or "").lower(), [], []
    for p in sorted(phrases, key=len, reverse=True):
        for m in re.finditer(r"(?<![^\W_])" + re.escape(str(p).lower()) + r"(?![^\W_])", low):
            if not any(m.start() < e and s < m.end() for s, e in taken):
                taken.append((m.start(), m.end()))
                hits.append((m.start(), m.end(), p))
    return sorted(hits)


def _likelihoods(text) -> list:
    """ICD-203 likelihood phrases in `text`: [{phrase, canon, polarity, negated}] (a negator just
    before the phrase flips the polarity)."""
    B = _cfg("brief")
    canon_map = B["likelihood_canonical"]
    neg = {str(x).lower() for x in B["negators"]}
    out = []
    for s, _e, phrase in _find_terms(text, [k for k in canon_map if not str(k).startswith("_")]):
        canon = canon_map[phrase]
        pol = int(B["likelihood_polarity"].get(canon, 0))
        before = _WORD_RE.findall(text[:s].lower())[-int(B["negator_window"]):]
        negated = any(w in neg for w in before)
        out.append({"phrase": phrase, "canon": canon, "polarity": -pol if negated else pol, "negated": negated})
    return out


def _confidences(text) -> list:
    B = _cfg("brief")
    out = []
    for pat in B["confidence_patterns"]:
        for m in re.finditer(pat, str(text or "")):
            c = B["confidence_canonical"].get(m.group(1).lower())
            if c and c not in out:
                out.append(c)
    return out


def _concept_mentions(text, base=1) -> dict:
    """Verdict concepts (lint.brief verdict_concepts: 'fraud' <- fraud / scam / sham / fake company…)
    asserted in `text`: {concept: +1 asserted | -1 denied | None ambiguous}. Each mention takes the
    sign of the ICD-203 likelihood in its own clause (none = `base`, a bare assertion) and flips when
    a concept negator ('no', 'nothing', 'not'…) precedes it in that clause. A concept asserted in one
    clause and denied in another is ambiguous and never checked."""
    B = _cfg("brief")
    neg = {str(x).lower() for x in B["concept_negators"]}
    out = {}
    for clause in re.split(r"[;!?()]|[.](?=\s|$)|\s[—–]\s", str(text or "")):   # not inside a domain
        pols = {x["polarity"] for x in _likelihoods(clause) if x["polarity"]}
        if len(pols) > 1:
            continue
        sign = next(iter(pols)) if pols else base
        for concept, phrases in (B["verdict_concepts"] or {}).items():
            if str(concept).startswith("_"):
                continue
            for s, _e, _p in _find_terms(clause, [str(p).lower() for p in phrases]):
                v = -sign if any(w in neg for w in _WORD_RE.findall(clause[:s].lower())) else sign
                out[concept] = v if out.get(concept, v) == v else None
    return out


def _content_words(text) -> set:
    B = _cfg("brief")
    stop = {str(w).lower() for w in B["stopwords"]} | {str(w).lower() for w in B["negators"]}
    for phrase in list(B["likelihood_canonical"]) + list(B["confidence_canonical"]):
        stop |= set(_WORD_RE.findall(str(phrase).lower()))
    return {w for w in _WORD_RE.findall(_plain(text).lower())
            if len(w) >= int(B["min_word_len"]) and w not in stop}


def _kj_row(num, text, conf_cell, lik_cell, line, lines) -> dict:
    B = _cfg("brief")
    liks = _likelihoods(lik_cell) or _likelihoods(text) or _likelihoods(conf_cell)
    plain = [x for x in liks if not x["negated"]]
    conf = _confidences(text + " " + conf_cell)
    if not conf and conf_cell:
        bare = _find_terms(conf_cell, list(B["confidence_canonical"]))
        conf = [B["confidence_canonical"][bare[0][2]]] if bare else []
    return {"n": num, "text": _plain(text), "line": line, "lines": set(lines),
            "likelihood": plain[0]["canon"] if plain else "",
            "polarity": (plain or liks)[0]["polarity"] if liks else 0,
            "confidence": conf[0] if conf else "", "words": _content_words(text)}


def key_judgments(md) -> list:
    """The Key judgments of a report or brief: rows of a table whose header names a key-judgment column
    (references lint.brief key_judgment_headers), else the numbered items under a heading that does.
    Each: {n, text, likelihood (canonical ICD-203 term or ''), polarity, confidence, line}."""
    heads = [str(h).lower() for h in _cfg("brief")["key_judgment_headers"]]
    cols = [str(h).lower() for h in _cfg("brief")["key_judgment_column_headers"]]
    lines = _body_lines(md)
    under, cur = {}, ""                     # line -> the nearest heading above it
    for n, ln in lines:
        h = _HEADING_RE.match(ln)
        if h:
            cur = h.group(2).lower()
        under[n] = cur
    out = []
    for t in _tables(lines):
        hdr = [_plain(c).lower() for c in t["header"]]
        jcol = next((i for i, c in enumerate(hdr) if any(h in c for h in heads)), None)
        if jcol is None and any(h in under.get(t["line"], "") for h in heads):
            # A table under a "Key judgments" heading whose column is just "Judgment".
            jcol = next((i for i, c in enumerate(hdr) if any(h in c for h in cols)), None)
        if jcol is None:
            continue
        ccol = next((i for i, c in enumerate(hdr) if "confidence" in c or "độ tin cậy" in c), None)
        lcol = next((i for i, c in enumerate(hdr) if any(w in c for w in ("likelihood", "probability", "khả năng"))), None)
        ncol = next((i for i, c in enumerate(hdr) if c.strip().lstrip("\\") in ("#", "n", "no", "no.", "kj", "stt")), None)
        for idx, (n, cells) in enumerate(t["rows"], 1):
            def cell(i):
                return cells[i] if i is not None and i < len(cells) else ""
            num = int(_digits(cell(ncol))) if _digits(cell(ncol)) else idx
            out.append(_kj_row(num, cell(jcol), cell(ccol), cell(lcol), n, t["lines"]))
    if out:
        return out
    level, item = None, None
    for n, ln in lines:
        h = _HEADING_RE.match(ln)
        if h:
            if level is not None and len(h.group(1)) <= level:
                level = None
            if any(x in h.group(2).lower() for x in heads):
                level = len(h.group(1))
            continue
        if level is None:
            continue
        m = re.match(r"^\s*(\d{1,2})[.)]\s+(.*)", ln)
        if m:
            item = [int(m.group(1)), m.group(2), n, {n}]
            out.append(item)
        elif item is not None and ln.strip():
            item[1] += " " + ln.strip()
            item[3].add(n)
    return [_kj_row(num, text, "", "", n, lns) for num, text, n, lns in out]


def _match_kj(plain, kjs, min_overlap):
    B = _cfg("brief")
    ref = re.search(B["judgment_ref_pattern"], plain)
    if ref:
        hit = next((k for k in kjs if k["n"] == int(ref.group(1))), None)
        if hit:
            return hit
    words = _content_words(plain)
    best, score = None, 0.0
    for k in kjs:
        shared = words & k["words"]
        if len(shared) < int(B["restate_min_shared"]):
            continue
        ov = len(shared) / min(len(words), len(k["words"]))
        if ov > score:
            best, score = k, ov
    return best if best is not None and score >= float(min_overlap) else None


def _candidates(sections) -> list:
    s = sections if isinstance(sections, dict) else {}
    return [r for r in (s.get("candidates") or []) if isinstance(r, dict) and r.get("named") is not True]


def _candidate_probes(cand) -> list:
    """[(kind, matcher(text) -> bool)] for one below-bar candidate's name and identifiers."""
    probes = []
    tokens = _WORD_RE.findall(str(cand.get("name") or ""))
    if tokens:
        sep = r"[\s,._-]+"                  # also a URL slug: /veteran-joins-alice-example-team
        rx = [re.compile(r"(?<![^\W_])" + sep.join(map(re.escape, order)) + r"(?![^\W_])", re.I)
              for order in ([tokens, tokens[::-1]] if len(tokens) > 1 else [tokens])]
        probes.append(("name", lambda t, rx=rx: any(r.search(t) for r in rx)))
    keep = int(_cfg("candidates")["phone_match_digits"])
    for v in cand.get("identifiers") or []:
        v = str(v or "").strip()
        if not v:
            continue
        if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v):
            probes.append(("e-mail", lambda t, v=v.lower(): v in t.lower()))
        elif _phone_like(v):
            d = _digits(v)

            def phone(t, d=d):
                for m in _PHONE_TXT_RE.finditer(t):
                    x = _digits(m.group(0))
                    k = min(keep, len(d), len(x))
                    if len(x) >= int(LINT["min_phone_digits"]) and x[-k:] == d[-k:]:
                        return True
                return False
            probes.append(("phone", phone))
        elif len(v) >= 6:
            flat = re.sub(r"[\W_]+", " ", v.lower()).strip()
            probes.append(("address or identifier",
                           lambda t, flat=flat: flat in re.sub(r"[\W_]+", " ", t.lower())))
    return probes


def _lint_candidates(s: dict) -> list:
    """(h) a person held below the naming bar (report block `candidates`, named false) whose name or
    identifier is recorded on an identity-card / role row — the card would print it. The warning
    names the candidate id and the row, never the value."""
    fields = set(_cfg("candidates")["identifier_fields"])
    warns = []
    for cand in _candidates(s):
        probes = _candidate_probes(cand)
        for r in s.get("subject_profile") or []:
            if isinstance(r, dict) and str(r.get("field")) in fields:
                for kind, hit in probes:
                    if hit(str(r.get("value") or "")):
                        warns.append(f"Unnamed candidate {cand.get('id')} is held below the naming bar, but its "
                                     f"{kind} is recorded as identity row {r.get('entity') or 'subject'}/"
                                     f"{r.get('field')} — the identity card would print it; keep it on the "
                                     "candidates row only.")
        for r in s.get("roles") or []:
            if isinstance(r, dict) and any(kind == "name" and hit(str(r.get("entity") or "")) for kind, hit in probes):
                warns.append(f"Unnamed candidate {cand.get('id')} is held below the naming bar, but a roles row "
                             "names them as its entity — describe them by role instead.")
    return warns


def _norm_label(v) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", _plain(v).lower())).strip()


def _lint_grading_key(lines) -> list:
    """(d) grading-key text: Admiralty labels and ICD-203 bands must be the canonical ones."""
    G = _cfg("grading_key")
    B = _cfg("brief")
    scales = {**{str(k): v for k, v in (G.get("reliability") or {}).items() if not str(k).startswith("_")},
              **{str(k): v for k, v in (G.get("credibility") or {}).items() if not str(k).startswith("_")}}
    warns, seen = [], set()

    def check(code, label, n):
        accepted = scales.get(code)
        lab = _norm_label(label)
        if accepted and lab and not any(lab.startswith(_norm_label(a)) for a in accepted) and (code, lab) not in seen:
            seen.add((code, lab))
            warns.append(f"Grading key (line {n}): {code} is labelled {_plain(label)!r} — the canonical "
                         f"Admiralty label for {code} is {str(accepted[0])[:1].upper() + str(accepted[0])[1:]!r}.")

    if scales:
        for t in _tables(lines):
            hdr = " ".join(t["header"]).lower()
            if str(G["reliability_header"]).lower() in hdr or str(G["credibility_header"]).lower() in hdr:
                for n, cells in t["rows"]:
                    for i in range(len(cells) - 1):
                        code = cells[i].strip("*_ ")
                        if code in scales and cells[i + 1].strip():
                            check(code, cells[i + 1], n)
        in_key = False
        for n, ln in lines:
            h = _HEADING_RE.match(ln)
            if h:
                in_key = bool(re.search(G["key_heading_pattern"], h.group(2)))
                continue
            m = re.match(r"^\s*(?:[-*+•]\s*)?[*_]*\(?([A-F]|[1-6])\)?[*_]*\s*(?:[:=]|[-–—])\s*(.+)$", ln)
            if in_key and m and not ln.lstrip().startswith("|"):
                check(m.group(1), m.group(2), n)
    bands = {k: v for k, v in (G.get("bands") or {}).items() if not str(k).startswith("_")}
    canon = B["likelihood_canonical"]
    for n, ln in lines:
        for _s, e, phrase in _find_terms(ln, [k for k in canon if not str(k).startswith("_")]):
            m = re.match(r"[\s*_]*\(?\s*(\d{1,3})\s*%?\s*(?:[-–—]|to)\s*(\d{1,3})\s*%?", ln[e:e + 30])
            band = bands.get(canon[phrase])
            if m and band and [int(m.group(1)), int(m.group(2))] != [int(x) for x in band]:
                warns.append(f"Grading key (line {n}): {phrase!r} is given as {int(m.group(1))}-{int(m.group(2))}% "
                             f"— the ICD-203 band for {canon[phrase]!r} is {band[0]}-{band[1]}%.")
    return warns


def lint_brief(brief_md, report_md=None, sections=None) -> list:
    """Consistency warnings for a client brief (leadership / executive brief) — or a house report run
    against itself — never blocks:

      (a) a sentence that restates a Key judgment (named 'KJ 2' / 'judgment 2', or overlapping its
          wording) with a different ICD-203 likelihood term or confidence level; a bottom-line /
          assessment sentence whose polarity contradicts the judgment it matches;
      (b) a person held below the naming bar (sections `candidates`, named false) identified by name,
          phone, e-mail or postal address anywhere in the deliverable;
      (c) a sentence asserting a source ('appears in', 'according to', 'commit metadata') with no link,
          citation or source-class wording — or pointing at a source 'above' it does not carry;
      (d) a grading key whose Admiralty labels or ICD-203 bands differ from the canonical ones.

    Key judgments come from `report_md` (else the brief itself). `sections` = report_sections.load()."""
    B = _cfg("brief")
    warns = []
    same = report_md is None
    kjs = key_judgments(brief_md if same else report_md)
    lines = _body_lines(brief_md)
    skip = set().union(*(k["lines"] for k in kjs)) if same and kjs else set()
    if not kjs:
        warns.append(f"No Key judgments table found in the {'brief' if same else 'report'} — likelihood and "
                     "confidence restatements were not checked.")
    markers = [str(x).lower() for x in B["bottom_line_markers"]]
    terms = [str(t).lower() for t in B["source_class_terms"]] + [str(v).lower() for v in SOURCE_CLASSES.values()
                                                                 if isinstance(v, str)]
    gloss_heads = [str(g).lower() for g in _cfg("prose")["glossary_headings"]]
    kj_concepts = {}                        # concept -> [(kj n, likelihood, signed polarity)]
    for k in kjs:
        if k["polarity"]:
            for c, sign in _concept_mentions(k["text"], base=k["polarity"]).items():
                if sign:
                    kj_concepts.setdefault(c, []).append((k["n"], k["likelihood"], sign))
    for u in _units(lines, skip=skip):
        if any(g in u["heading"].lower() for g in gloss_heads):     # term definitions, not claims
            continue
        if u["plain"].lower().startswith(tuple(str(t).lower() for t in B["toc_markers"])):
            continue                                                 # a contents list, not prose
        liks = _likelihoods(u["plain"])
        confs = _confidences(u["plain"])
        bottom = any(m in u["plain"].lower()[:40] or m in u["heading"].lower() for m in markers)
        if bottom and kj_concepts:
            # A verdict on a named concept (fraud, scam…) with the opposite sign of the key judgment
            # on the same concept — the inversion word overlap cannot see.
            for c, said in _concept_mentions(u["plain"]).items():
                against = [f"{n} ({lik or 'stated'})" for n, lik, p in kj_concepts.get(c, ()) if said and p * said < 0]
                if against:
                    warns.append(f"Verdict inversion (line {u['line']}): this bottom line asserts {c!r} "
                                 f"{'is' if said > 0 else 'is not'} the case, the opposite of key judgment "
                                 f"{', '.join(against)} — restate the report's judgment.")
        if kjs and (liks or confs) and len(liks) <= 2:          # 3+ terms = a scale / definition line
            k = _match_kj(u["plain"], kjs, B["polarity_min_overlap"] if bottom else B["restate_min_overlap"])
            if k is not None:
                stated = {x["canon"] for x in liks if not x["negated"]}
                where = f"line {u['line']}"
                if len(stated) == 1 and k["likelihood"] and stated != {k["likelihood"]}:
                    said = next(iter(stated))
                    pol = int(B["likelihood_polarity"].get(said, 0))
                    verdict = ("inverts it" if pol * k["polarity"] < 0 else "restate the report's term")
                    warns.append(f"Likelihood mismatch ({where}): the brief says {said!r} for key judgment "
                                 f"{k['n']}, which the report grades {k['likelihood']!r} — {verdict}.")
                elif k["polarity"] and any(x["polarity"] * k["polarity"] < 0 for x in liks):
                    warns.append(f"Polarity contradiction ({where}): this {'bottom line' if bottom else 'sentence'} "
                                 f"reads the opposite way to key judgment {k['n']} "
                                 f"({k['likelihood'] or 'its stated likelihood'}).")
                if len(confs) == 1 and k["confidence"] and confs[0] != k["confidence"]:
                    warns.append(f"Confidence mismatch ({where}): the brief states {confs[0]} confidence for key "
                                 f"judgment {k['n']}, which the report holds at {k['confidence']} confidence.")
        trig = next((m for p in B["source_assertion_patterns"] for m in [re.search(p, u["raw"])] if m), None)
        if trig and not any(re.search(p, u["raw"]) for p in B["citation_patterns"]):
            low = u["plain"].lower()
            deictic = any(re.search(p, u["plain"]) for p in B["deictic_patterns"])
            if deictic or not any(t and t in low for t in terms):
                warns.append(f"Unsourced assertion (line {u['line']}): {trig.group(0)!r} "
                             + ("points at a source elsewhere in the document and carries no link or citation — "
                                "cite the source itself." if deictic else
                                "carries no link, citation or source class — cite the record or name its source class."))
    full = str(brief_md or "").splitlines()
    for cand in _candidates(sections):
        for kind, hit in _candidate_probes(cand):
            n = next((i for i, ln in enumerate(full, 1) if hit(ln)), None)
            if n:
                warns.append(f"Unnamed candidate {cand.get('id')} is held below the naming bar but is identified "
                             f"by {kind} on line {n} — describe them by role only "
                             f"({str(cand.get('described_as') or 'a candidate')!r}); names and identifiers stay "
                             "in the case notes.")
    warns += _lint_grading_key(lines)
    return warns


def lint_prose(md, lang=None) -> list:
    """House-style warnings over a rendered house-report markdown (never blocks): a graded table
    without a Source column, or whose Source cells carry neither a link nor a no-public-copy marker;
    sentences over the per-language word limit; an abbreviation not spelled out at first use and not
    in the glossary; a sentence starting with a number word; a middle dot used as a separator; a
    handling / classification label in the body. Em / en dashes are not checked here — the house
    composer rewrites them (cti_text_normalize.normalize_dashes)."""
    P = _cfg("prose")
    lang = str(lang or _frontmatter(md).get("lang") or "en").strip().lower()
    cap = int(P["max_listed"])
    lines = _body_lines(md)
    warns = []

    def listed(items):
        return ", ".join(items[:cap]) + (f" and {len(items) - cap} more" if len(items) > cap else "")

    # graded tables: a Source column, and a link (or no-public-copy marker) in every Source cell
    exempt = [re.compile(p) for p in P["graded_table_exempt_headers"]]
    markers = [str(m).lower() for m in P["no_copy_markers"]]
    tables = _tables(lines)
    for t in tables:
        hdr = t["header"]
        if not any(re.search(P["grade_column_pattern"], c) for c in hdr) or any(e.search(" | ".join(hdr)) for e in exempt):
            continue
        src = [i for i, c in enumerate(hdr) if re.search(P["source_column_pattern"], c)]
        if not src:
            warns.append(f"Graded table without a Source column (line {t['line']}: {' | '.join(hdr)[:90]}) — every "
                         "graded result needs the link to its source.")
            continue
        cols = src + [i for i, c in enumerate(hdr) if re.search(P["link_column_pattern"], c)]
        bad = [str(n) for n, cells in t["rows"]
               if not any(i < len(cells) and (re.search(r"https?://|\]\(|\[\d{1,3}\]", cells[i])
                                              or any(m in cells[i].lower() for m in markers)) for i in cols)]
        if bad:
            warns.append(f"Graded table at line {t['line']}: {len(bad)} of {len(t['rows'])} row(s) give a source with "
                         "neither a link nor a '(no public copy)' marker (lines " + listed(bad) + ").")
    units = _units(lines, tables=False)
    # sentence length
    limits = P["max_sentence_words"] if isinstance(P["max_sentence_words"], dict) else {"en": P["max_sentence_words"]}
    limit = int(limits.get(lang) or limits.get("en") or 40)
    long_ = [f"line {u['line']} ({len(u['plain'].split())} words)" for u in units if len(u["plain"].split()) > limit]
    if long_:
        warns.append(f"{len(long_)} sentence(s) longer than {limit} words — split them: " + listed(long_) + ".")
    # number word at a sentence start
    nums = {str(w).lower() for w in (P["number_words"] or {}).get(lang) or []}
    starts = []
    for u in units:
        w = _WORD_RE.match(u["plain"].lstrip("\"'“‘(*_ "))
        if w and w.group(0).lower() in nums:
            starts.append(f"line {u['line']} ({w.group(0)})")
    if starts:
        warns.append("Sentence starts with a number word — rephrase so the number is written in digits mid-sentence: "
                     + listed(starts) + ".")
    # separators
    for ch, name in (P["separator_chars"] or {}).items():
        if str(ch).startswith("_"):
            continue
        hits = [str(n) for n, ln in lines if ch in _CODE_SPAN_RE.sub("", ln)]
        if hits:
            warns.append(f"{name.capitalize()} ({ch}) used as a separator on {len(hits)} line(s) — use a comma, colon, "
                         "parentheses or separate fields (lines " + listed(hits) + ").")
    # handling / classification labels in the body
    for pat in P["handling_label_patterns"]:
        hits = [(n, m.group(0)) for n, ln in lines for m in [re.search(pat, _CODE_SPAN_RE.sub("", ln))] if m]
        if hits:
            warns.append(f"Handling label {hits[0][1].strip()!r} in the report body ({len(hits)} line(s), first line "
                         f"{hits[0][0]}) — the handling caveat belongs on the cover (frontmatter `classification`) only.")
    # abbreviations: spelled out at first use, or in the glossary
    if P["abbreviation_pattern"]:
        abbr = re.compile(P["abbreviation_pattern"])
        known = {str(x).upper() for x in P["abbreviations_known"]}
        gloss_heads = [str(g).lower() for g in P["glossary_headings"]]
        header_lines = {t["line"] for t in tables}
        gloss, first, in_gloss = set(), {}, False
        for n, ln in lines:
            h = _HEADING_RE.match(ln)
            if h:
                in_gloss = any(g in h.group(2).lower() for g in gloss_heads)
                continue
            text = _BARE_URL_RE.sub(" ", _CODE_SPAN_RE.sub(" ", re.sub(r"\]\([^)]*\)", "]", ln)))
            if in_gloss:
                gloss |= {m.group(1) for m in abbr.finditer(text)}
                continue
            words = _WORD_RE.findall(text)
            if n in header_lines or _TABLE_SEP_RE.match(ln) or \
                    (len(words) >= 3 and sum(w.isupper() for w in words) / len(words) > 0.6):
                continue
            for m in abbr.finditer(text):
                tok = m.group(1)
                if tok in first or tok in known or re.fullmatch(r"[IVXLCDM]+", tok):
                    continue
                before, after = text[:m.start()], text[m.end():]
                defined = bool((re.search(r"[^\W\d_]{2,}[\s-]+[^\W\d_]{2,}\s*\($", before) and re.match(r"s?\s*\)", after))
                               or re.match(r"s?\s*\(\s*[^\W\d_]{2,}[\s-]+[^\W\d_]{2,}[^)]*\)", after))
                first[tok] = (n, defined)
        undefined = [f"{tok} (line {n})" for tok, (n, d) in first.items() if not d and tok not in gloss]
        if undefined:
            warns.append(f"{len(undefined)} abbreviation(s) not spelled out at first use and not in the glossary: "
                         + listed(undefined) + ".")
    return warns


# --------------------------------------------------------------------------- sources checked
def _read_jsonl(path):
    rows = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue                          # a torn line never hides the rest
                if isinstance(r, dict):
                    rows.append(r)
    except OSError:
        pass
    return rows


def _short(v, limit=160) -> str:
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v[:5]) + (f" (+{len(v) - 5})" if len(v) > 5 else "")
    elif isinstance(v, dict):
        v = json.dumps(v, ensure_ascii=False, sort_keys=True)
    s = re.sub(r"\s+", " ", str(v)).strip()
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _selector(args) -> str:
    if not isinstance(args, dict):
        return "(case)"
    for k in SELECTOR_ARGS:
        v = args.get(k)
        if v not in (None, "", [], {}):
            return _short(v)
    return "(case)"


def _hits(rec):
    """int hits, or None when the record carries no result count."""
    for k in HIT_FIELDS:
        v = rec.get(k)
        if isinstance(v, bool):
            continue
        if isinstance(v, int):
            return v
        if isinstance(v, float) and v == v:
            return int(v)
        if isinstance(v, (list, dict)):
            return len(v)
    return None


def source_class(name: str) -> str:
    """Public source class for a tool / provider name (Rule 12 wording); the name itself, with
    underscores as spaces, when references/report_sections.json does not list it."""
    n = str(name or "").strip().lower()
    base = n.split(":", 1)[0]
    return SOURCE_CLASSES.get(n) or SOURCE_CLASSES.get(base) or base.replace("_", " ")


def _api_log(case_dir):
    env = os.environ.get("API_USAGE_LOG")
    if env:
        return env
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(case_dir))),
                        "MEMORY", "api_usage.jsonl")


def _observations(case_dir, case_id):
    """(source, kind, selector, ts, outcome, hits, reason) per ledger row of this case."""
    for r in _read_jsonl(os.path.join(case_dir, "tool_calls.jsonl")):
        if r.get("case") not in (None, "", case_id):
            continue
        tool = str(r.get("tool") or r.get("tool_fq") or "").strip()
        if not tool:
            continue
        if str(r.get("decision") or "").upper() == "DENY":
            outcome = "skipped"
        elif any(r.get(k) for k in ERROR_FIELDS):
            outcome = "error"
        else:
            outcome = "ran"
        yield (tool, "tool", _selector(r.get("args")), r.get("ts") or "", outcome, _hits(r),
               r.get("reason") or "")
    for r in _read_jsonl(_api_log(case_dir)):
        if r.get("case") != case_id:
            continue
        prov = str(r.get("provider") or "").strip()
        if not prov:
            continue
        src = prov + (f":{r['action']}" if r.get("action") else "")
        err = r.get("ok") is False or any(r.get(k) for k in ERROR_FIELDS)
        yield (src, "api", _short(r.get("query")) if r.get("query") else "(case)",
               r.get("ts") or "", "error" if err else "ran", _hits(r), "")


def sources_checked(case_dir) -> list:
    """One row per (source, selector); zero-hit rows kept. See the module doc for the row shape."""
    case_dir = _case_dir(case_dir)
    case_id = os.path.basename(os.path.normpath(case_dir))
    agg: dict = {}
    for src, kind, sel, ts, outcome, hits, reason in _observations(case_dir, case_id):
        row = agg.setdefault((src, sel), {
            "source": src, "kind": kind, "source_class": source_class(src), "selector": sel,
            "calls": 0, "_hits": [], "_unknown": 0, "errors": 0, "skipped": 0,
            "first": "", "last": "", "reason": ""})
        row["calls"] += 1
        if outcome == "skipped":
            row["skipped"] += 1
            row["reason"] = reason or row["reason"]
        elif outcome == "error":
            row["errors"] += 1
        elif hits is None:
            row["_unknown"] += 1
        else:
            row["_hits"].append(hits)
        if ts:
            row["first"] = min(row["first"] or ts, ts)
            row["last"] = max(row["last"] or ts, ts)
    out = []
    for row in agg.values():
        known = row.pop("_hits")
        unknown = row.pop("_unknown")
        total = sum(known)
        if total > 0:
            status = "hit"
        elif known:
            status = "zero"                       # a counted empty result outranks an error
        elif row["errors"]:
            status = "error"
        elif unknown:
            status = "unknown"
        else:
            status = "skipped"
        row["hits"] = total if known else "unknown"
        row["status"] = status
        if not row["reason"]:
            row.pop("reason")
        out.append(row)
    out.sort(key=lambda r: (r["source_class"], r["source"], r["selector"]))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Report sections + sources-checked reader for a case.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, hlp in (("load", "merged analyst report sections"),
                      ("sources", "sources checked (zero hits kept)"),
                      ("lint", "QA warnings over the merged sections (warn only)")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("case", help="case id under cases/ or a case dir path")
    p = sub.add_parser("lint-brief", help="a client brief vs the report's key judgments, unnamed candidates, "
                                          "source assertions and the grading key (warn only)")
    p.add_argument("brief", help="the brief markdown")
    p.add_argument("--report", help="the full report markdown it was derived from (default: the brief's own "
                                    "Key judgments)")
    p.add_argument("--case", help="case id or dir: its candidates held below the naming bar are checked")
    p = sub.add_parser("lint-prose", help="house-style prose checks over a rendered report markdown (warn only)")
    p.add_argument("markdown", help="the report markdown")
    p.add_argument("--lang", help="language of the sentence-length limit (default: frontmatter lang, else en)")
    a = ap.parse_args(argv)
    if a.cmd in ("lint-brief", "lint-prose"):
        paths = [a.brief, a.report] if a.cmd == "lint-brief" else [a.markdown]
        texts = []
        for path in paths:
            if path is None:
                texts.append(None)
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    texts.append(fh.read())
            except OSError as exc:
                print(json.dumps({"error": f"cannot read {path}: {exc}"}))
                return 1
        if a.cmd == "lint-prose":
            print(json.dumps({"markdown": a.markdown, "warnings": lint_prose(texts[0], a.lang)},
                             indent=2, ensure_ascii=False))
            return 0
        sections = None
        if a.case:
            cdir = _case_dir(a.case)
            if not os.path.isdir(cdir):
                print(json.dumps({"error": f"case directory not found: {cdir}"}))
                return 1
            sections = load(cdir)
        print(json.dumps({"brief": a.brief, "report": a.report, "case": a.case,
                          "warnings": lint_brief(texts[0], texts[1], sections)}, indent=2, ensure_ascii=False))
        return 0
    cdir = _case_dir(a.case)
    if not os.path.isdir(cdir):
        print(json.dumps({"error": f"case directory not found: {cdir}"}))
        return 1
    if a.cmd == "load":
        res = load(cdir)
    elif a.cmd == "lint":
        res = {"case": os.path.basename(os.path.normpath(cdir)), "warnings": lint(load(cdir))}
    else:
        res = {"case": os.path.basename(os.path.normpath(cdir)), "sources": sources_checked(cdir)}
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
