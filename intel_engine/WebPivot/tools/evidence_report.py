"""evidence_report — finished-intelligence reporting + a master evidence ledger for WebPivot.

Two independent capabilities, both operating on a `pivot_extract.py` result dict:

  render_cia_report(result, ...)   -> str   (Markdown intelligence assessment)
  append_master(result, path, ...) -> dict  (append this run's pivots to a master ledger)

REPORTING — US IC analytic tradecraft (ICD 203 "Analytic Standards" + CIA/ODNI style):
  * a classification banner (top and bottom of every product),
  * BLUF (Bottom Line Up Front),
  * Key Judgments, each carrying a word of estimative probability AND a calibrated
    analytic confidence level (high / moderate / low),
  * a clean split between REPORTED FACT (collected) and ANALYTIC ASSESSMENT (judged),
  * a source / collection summary,
  * neutral, precise, active-voice prose — no marketing adjectives, no hype.

LEDGER — one row per pivot, appended to a single master file so runs accumulate into a
  court-ready exhibit register. CSV by default (stdlib only); XLSX when the path ends in
  .xlsx and openpyxl is installed. Rows dedupe on a stable evidence_id, so re-running a
  host UPDATES its rows instead of duplicating them, and existing rows are never dropped.

Stdlib-only for the CSV path — consistent with the WebPivot "core needs nothing beyond
the Python 3 stdlib" contract. openpyxl is an optional accelerator for .xlsx output.
"""
from __future__ import annotations

import csv
import datetime
import hashlib
import ipaddress
import os
import sys
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # importable from anywhere
from wp_refs import ref_path, load_ref    # noqa: E402 — reference DATA in references/*.json
import wp_related as WR                    # noqa: E402 — CT completeness + "Related hosts (unverified)" contract
sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))), "scripts"))
from cti_case_meta import NO_MARKING, assessment_marking  # noqa: E402 — the ONE reader of a case's marking

# Standardized analyst Domain Summary table (domains/status/WHOIS/attribution) —
# auto-prepended to every assessment. Lives at the project-root tools/ dir.
try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))), "tools"))
    from domain_table import render_domain_table  # type: ignore
except Exception:                                  # degrade gracefully if unavailable
    render_domain_table = None

# CDN/cloud classifier — so the origin-IP section can label a shared edge (Cloudflare, CloudFront,
# GCP LB) and never call it a high-value origin. Fail-open (unknown) if unavailable.
try:
    from wp_analyze import classify_ip as _classify_ip  # type: ignore
except Exception:
    def _classify_ip(ip):
        return {"ip": ip, "cdn": None, "provider": None, "kind": "unknown"}

# The one wording for the drainer verdict (an untested heuristic, and every rendering says so).
try:
    from wp_extract import web3_verdict_label as _web3_label  # type: ignore
except Exception:
    def _web3_label(verdict):
        return ("suspected drainer pattern (untested heuristic)" if verdict == "suspected-drainer"
                else "web3 site (wallet-connect library only)")

# --------------------------------------------------------------------------- estimative language
# ICD 203 mandates a standard lexicon for likelihood ("words of estimative probability")
# and requires it be kept distinct from analytic CONFIDENCE (how solid the sourcing is).
# We map the extractor's internal pivot confidence (high/medium/low) to both.

# Base-rate control for the estimative scale. Above these per-source hit counts a reverse
# search stops being corroboration and becomes proof the artifact is shared infrastructure.
_RT_FALLBACK = {
    "saturation_ceilings": {"default": 500, "fofa": 500, "urlscan": 500},
    "informational_sources": ["fofa_ip_reverse", "pdns_ip_reverse"],
    "saturation_policy": {"invert_likelihood": True, "keep_confidence": True,
                          "exclude_from_bluf_lead": True},
}
_RT_REF = load_ref(ref_path(__file__, "reporting_thresholds.json"), _RT_FALLBACK)
_SAT_CEILINGS = _RT_REF["saturation_ceilings"]
_SAT_POLICY = _RT_REF["saturation_policy"]
# Sources that reverse something other than the artifact (the IP it happens to sit on), so a
# huge count is co-tenancy context and must not disqualify the artifact itself.
_INFO_SOURCES = frozenset(_RT_REF["informational_sources"])

# Likelihood that the pivot reflects a real, actionable infrastructure/ownership link.
_ESTIMATIVE = {
    "high":   "very likely",
    "medium": "likely",
    "low":    "roughly even chance",
}
# Analytic confidence = quality/corroboration of the underlying reporting.
_CONFIDENCE = {
    "high":   "high confidence",
    "medium": "moderate confidence",
    "low":    "low confidence",
}
# The full ICD 203 estimative scale, low→high, for reference and for the up-grade step.
_SCALE = ["remote", "very unlikely", "unlikely", "roughly even chance",
          "likely", "very likely", "almost certainly"]
# Analytic-confidence scale, low→high — same "bump one notch" idiom as _SCALE.
_CONF_SCALE = ["low confidence", "moderate confidence", "high confidence"]


def _bump(scale: list, value: str) -> str:
    """Climb one rung up an ordered term scale (capped at the top)."""
    idx = scale.index(value) if value in scale else 0
    return scale[min(idx + 1, len(scale) - 1)]


def _mirror(scale: list, value: str) -> str:
    """Reflect a term across an ordered scale — 'almost certainly' <-> 'remote'.

    Used when the proposition flips polarity: a saturated artifact is being assessed as
    NOT identifying an operator, so high certainty must map to the negative end, not to
    one notch lower on the positive end.
    """
    if value not in scale:
        return scale[len(scale) // 2]
    return scale[len(scale) - 1 - scale.index(value)]


def estimative_terms(confidence: str, live_corroborated: bool = False,
                     saturated: bool = False) -> dict:
    """Return {'likelihood', 'confidence'} in ICD 203 language for a pivot.

    Live corroboration (an independent source returned hits for the pivot) bumps the
    likelihood one notch up the estimative scale and lifts analytic confidence — this
    is the tradecraft rule that multiple independent sources raise confidence.

    `saturated` inverts that. Past `saturation_ceilings` a reverse search has not
    corroborated the artifact, it has shown the artifact is shared by so many unrelated
    hosts that it cannot single out an operator (a hosting platform's parking favicon or
    its default analytics ID). Saturation wins over corroboration: the count IS the
    corroboration signal, so a saturated artifact must never also be read as corroborated.
    The returned likelihood is then a statement about the NEGATIVE proposition — 'very
    unlikely to identify a specific operator' — while analytic confidence is deliberately
    NOT reduced, because a two-million-hit reverse search is strong sourcing for that call.
    """
    conf = (confidence or "low").lower()
    likelihood = _ESTIMATIVE.get(conf, "roughly even chance")
    analytic = _CONFIDENCE.get(conf, "low confidence")
    if saturated:
        if _SAT_POLICY.get("invert_likelihood", True):
            likelihood = _mirror(_SCALE, likelihood)
        if not _SAT_POLICY.get("keep_confidence", True):
            analytic = _CONFIDENCE.get("low", "low confidence")
    elif live_corroborated:
        likelihood = _bump(_SCALE, likelihood)
        analytic = _bump(_CONF_SCALE, analytic)
    return {"likelihood": likelihood, "confidence": analytic}


# --------------------------------------------------------------------------- shared helpers
def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_HIT_SOURCES = (("fofa", "FOFA"), ("urlscan", "urlscan"),
                ("crtsh", "crt.sh"), ("passivedns", "passive DNS"),
                ("pdns", "PDNS"), ("fofa_ip_reverse", "FOFA reverse-IP"),
                ("pdns_ip_reverse", "PDNS reverse-IP"),
                # Phase 6 backfill: engines that made real calls but never surfaced in the report.
                ("validin", "Validin"), ("validin_subs", "Validin subdomains"),
                ("validin_cert", "Validin cert-reverse"), ("validin_favicon", "Validin favicon-reverse"),
                ("hunterhow", "Hunter.how"),
                ("securitytrails", "SecurityTrails"), ("dnslytics", "DNSLytics"),
                # Vendor-wiring residue: keys that are NEW (a result under an existing key reuses its row).
                ("securitytrails_dns_history", "SecurityTrails DNS history"),
                ("securitytrails_reverse_whois", "SecurityTrails reverse-WHOIS"),
                ("dnslytics_reverseip", "DNSLytics reverse-IP"),
                ("censys_search", "Censys search"), ("shodan_search", "Shodan search"))


# Phase 10 cross-engine merge — the source label shown per discovered host. IP-reverse engines run
# on the domain pivot; artifact-reverse engines run on any (favicon/cert/tracker) pivot. A host
# found by several is listed with ALL its sources, so corroboration is visible, not collapsed.
# `dnslytics_reverseip` is an IP reverse (co-tenancy) and lives HERE, never in the artifact map —
# the frontier mirrors the split (case_state._cohost_candidates vs _HOST_YIELDING_SOURCES).
_IP_REVERSE_DISCOVERY = {"fofa_ip_reverse": "FOFA reverse-IP", "fofa": "FOFA", "urlscan": "urlscan",
                         "pdns": "PDNS", "pdns_ip_reverse": "PDNS reverse-IP",
                         "dnslytics_reverseip": "DNSLytics reverse-IP"}
_ARTIFACT_DISCOVERY = {"validin": "Validin", "validin_subs": "Validin subdomains",
                       "hunterhow": "Hunter.how", "censys_cert": "Censys cert",
                       "securitytrails": "SecurityTrails", "dnslytics": "DNSLytics",
                       "quake": "Quake", "zoomeye": "ZoomEye"}
# NOT in either discovery map, on purpose:
#  - `shodan_search`: a JARM hit is a shared TLS-stack fingerprint, not an owner link; the block is
#    shown as a hit count (_HIT_SOURCES) and the analyst reads its hosts in the pivot detail.
#  - `censys_search`: case-level (cases/<id>/censys_search.json), merged by the frontier on exact
#    cert SHA-256 — the report reads that file, not a per-pivot block.
#  - GrayHatWarfare: an open bucket carrying the brand label is EXPOSURE (a leak lead), not a
#    same-operator pivot — it gets its own report section, never a discovered host.
#  - every `webamon*` block: NOT in _HIT_SOURCES either. _live_hits() feeds `live_corroborated`
#    (estimative bump) and the `corroborated` cluster flag, and a same-kit count is same TEMPLATE, not
#    same operator — a resold kit fuses unrelated crews — while the seed's own scan/hosting/feed blocks
#    describe the seed, not a pivot. They reach the report as KB facts (ingest_webpivot `webamon_*`)
#    and the frontier lists same-kit hosts under related_leads (case_state._NON_OWNER_SOURCES).


def _discovered_host(h):
    """Normalize a discovered-infra row (string or engine dict) to a bare host, or ''."""
    hh = _norm(h.get("domain") or h.get("host") or h.get("name") if isinstance(h, dict) else h)
    return hh.split("//")[-1].split("/")[0]


def _ceiling(key: str) -> int:
    try:
        return int(_SAT_CEILINGS.get(key, _SAT_CEILINGS.get("default", 500)))
    except (TypeError, ValueError):
        return 500


def _saturated_sources(pivot: dict) -> list:
    """Sources whose hit count is so large the artifact cannot single out an operator.

    Returns ["FOFA: 2356412 hits (>= 500 — shared infrastructure)", ...]. An empty list
    means nothing about the pivot was saturated; it does NOT mean the pivot was corroborated.
    """
    lr = pivot.get("live_results") or {}
    out = []
    for key, label in _HIT_SOURCES:
        if key in _INFO_SOURCES:      # reverses the IP, not the artifact — co-tenancy context
            continue
        total = (lr.get(key) or {}).get("total")
        if total and int(total) >= _ceiling(key):
            out.append(f"{label}: {total} hits (>= {_ceiling(key)} — shared infrastructure)")
    for stk in ("reverse_whois_current", "reverse_whois_historic"):
        cnt = (lr.get(stk) or {}).get("count")
        if cnt and int(cnt) >= _ceiling(stk):
            out.append(f"{stk}: {cnt} domains (>= {_ceiling(stk)} — shared registrant contact)")
    return out


def _live_hits(pivot: dict) -> list:
    """Human-readable one-liners for whatever independent sources corroborated a pivot.

    A source past its saturation ceiling is deliberately NOT listed here — it is not
    corroboration. `_saturated_sources` reports it instead, as a base-rate finding.
    """
    lr = pivot.get("live_results") or {}
    out = []
    dns = lr.get("dns") or {}
    if dns.get("ips"):
        out.append("live DNS: " + ", ".join(dns["ips"]))
    for key, label in _HIT_SOURCES:
        blk = lr.get(key) or {}
        total = blk.get("total")
        if total and int(total) < _ceiling(key):
            out.append(f"{label}: {total} hits")
    for stk in ("reverse_whois_current", "reverse_whois_historic"):
        rw = lr.get(stk) or {}
        if rw.get("count") and int(rw["count"]) < _ceiling(stk):
            out.append(f"{stk}: {rw['count']} domains")
    return out


def _evidence_id(host: str, kind: str, value: str, case: str = "") -> str:
    """Stable 12-char id for a single artifact — the dedupe/merge key for the ledger.

    `case` is folded in so one shared master file can hold multiple cases without the
    same host+artifact in two cases colliding onto (and overwriting) one row.
    """
    raw = f"{(case or '').lower()}|{(host or '').lower()}|{(kind or '').lower()}|{str(value).strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:12]


def _banner(classification: Optional[str]) -> str:
    """The handling line on top and at the bottom: a given marking in the form cti_case_meta reads back
    from assessment.md, else NO_MARKING, which it does not take for one."""
    return f"Classification: {classification.strip().upper()}" if classification else NO_MARKING


# =========================================================================== 1. CIA-standard report
def render_cia_report(result: dict,
                      case: Optional[str] = None,
                      classification: Optional[str] = None,
                      analyst: Optional[str] = None) -> str:
    """Render a pivot-extract `result` as a finished-intelligence assessment (Markdown).

    Tone and structure follow ICD 203 / CIA analytic tradecraft: banner, BLUF, Key
    Judgments with estimative language and calibrated confidence, a fact/assessment
    split, and a collection summary. Facts are what collection returned; judgments are
    clearly labelled as analysis.
    """
    m = result.get("meta", {})
    art = result.get("artifacts", {})
    pivots = result.get("pivots", []) or []
    host = m.get("host") or m.get("source") or "unknown target"
    final_url = m.get("final_url") or m.get("source") or ""

    # Walk each pivot's live_results exactly once; everything below reads these.
    pivot_hits = [(p, _live_hits(p)) for p in pivots]
    # Artifacts whose reverse search saturated — shared infrastructure, not operator links.
    saturated_map = {id(p): _saturated_sources(p) for p in pivots}

    L: list = []
    banner = _banner(classification)
    L.append(banner)
    L.append("")
    L.append(f"# Intelligence Assessment — {host}")
    subject = [f"**Subject:** {final_url or host}"]
    if case:
        subject.append(f"**Case:** {case}")
    subject.append(f"**Date (UTC):** {_utc_now()}")
    # OPSEC: the analyst name is deliberately NOT stamped on the deliverable (attribution leak).
    L.append("  |  ".join(subject))
    L.append("")

    # ---- Noise suppression (Gap #3/#5): registrar-privacy emails, CDN edge IPs and
    # boilerplate must NEVER earn a Key Judgment. Split signal vs suppressed up front. ----
    signal = [(p, h) for (p, h) in pivot_hits
              if not _is_noise_value(p.get("kind", ""), p.get("value"))]
    suppressed = [p for (p, _h) in pivot_hits
                  if _is_noise_value(p.get("kind", ""), p.get("value"))]
    cdn_providers = set()
    for p, _h in pivot_hits:
        if p.get("kind") == "domain":
            for c in ((p.get("live_results") or {}).get("dns") or {}).get("ip_classification") or []:
                if c.get("cdn") is True and c.get("provider"):
                    cdn_providers.add(c["provider"])

    # ---- BLUF ---------------------------------------------------------------
    high = [p for (p, _h) in signal if (p.get("confidence") or "").lower() == "high"]
    corr = [p for (p, hits) in signal if hits]
    L.append("## Bottom Line Up Front")
    saturated = [p for (p, _h) in signal if saturated_map.get(id(p))]
    if signal:
        # A saturated artifact must never headline the BLUF: it is the most COMMON artifact in
        # the set, which reads as the strongest one only because nothing counted the hits.
        unsat = ([(p, h) for p, h in signal if not saturated_map.get(id(p))]
                 if _SAT_POLICY.get("exclude_from_bluf_lead", True) else list(signal))
        pool = unsat or list(signal)
        lead, lead_hits = next(((p, h) for p, h in pool
                                if (p.get("confidence") or "").lower() == "high"), pool[0])
        terms = estimative_terms(lead.get("confidence"), bool(lead_hits),
                                 bool(saturated_map.get(id(lead))))
        L.append(
            f"Collection against {host} yielded {len(signal)} pivot artifact(s) of analytic value"
            + (f" ({len(suppressed)} suppressed as registrar/CDN boilerplate)" if suppressed else "")
            + f", of which {len(high)} carry high extraction confidence and {len(corr)} were "
            f"independently corroborated by live sourcing. We assess with {terms['confidence']} that "
            f"the strongest indicator — {lead.get('kind')} `{lead.get('value')}` — {terms['likelihood']} "
            f"reflects a genuine, pivotable link to the operator's wider infrastructure."
        )
        if saturated:
            L.append("")
            L.append(
                f"**Base-rate caution.** {len(saturated)} of these artifact(s) returned a reverse "
                "search so large that the artifact cannot single out an operator — it is shared "
                "platform infrastructure. Those are downgraded below and must not be used to "
                "cluster: "
                + "; ".join(f"{p.get('kind')} `{p.get('value')}`" for p in saturated[:5])
                + ("…" if len(saturated) > 5 else "") + "."
            )
    else:
        L.append(
            f"Collection against {host} returned no high-value pivot artifacts"
            + (f" ({len(suppressed)} registrar/CDN boilerplate item(s) suppressed)" if suppressed else "")
            + ". We are unable to assess operator infrastructure from this collection alone; "
            "additional collection is required."
        )
    if cdn_providers:
        L.append(f"_The host is fronted by a shared CDN/cloud edge ({', '.join(sorted(cdn_providers))}); "
                 f"its hosting IP carries low attribution value and is excluded from judgments._")
    if m.get("redirect_destination"):
        L.append(f"The subject redirects to **{m['redirect_destination']}**, which we assess "
                 f"is the operative destination and should anchor further collection.")
    if m.get("live_error"):
        L.append(f"_Collection note: the live target was unreachable ({m['live_error']}); "
                 f"findings rest on {m.get('recovered_via') or 'passive sourcing'}._")
    L.append("")

    # ---- Domain Summary (standardized table: status / WHOIS / attribution) ---
    if render_domain_table is not None:
        try:
            tbl = render_domain_table([result], case=case)
            if tbl:
                L += [tbl, ""]
        except Exception:
            pass

    # ---- Key Judgments ------------------------------------------------------
    L.append("## Key Judgments")
    L.append("")
    L.append("_Estimative language and confidence per ICD 203. Likelihood describes whether the "
             "link is real; confidence describes the strength of the underlying sourcing._")
    L.append("")
    if signal:
        # Saturated artifacts sort last: the report should lead with what discriminates.
        ordered = ([x for x in signal if not saturated_map.get(id(x[0]))]
                   + [x for x in signal if saturated_map.get(id(x[0]))])
        for i, (p, hits) in enumerate(ordered[:15], 1):
            sat = saturated_map.get(id(p)) or []
            terms = estimative_terms(p.get("confidence"), bool(hits), bool(sat))
            if sat:
                L.append(f"- **KJ-{i}.** The {p.get('kind')} artifact `{p.get('value')}` is "
                         f"**shared infrastructure** and is **{terms['likelihood']}** to identify "
                         f"a specific operator (*{terms['confidence']}*). Do not cluster on it.")
            else:
                L.append(f"- **KJ-{i}.** The {p.get('kind')} artifact `{p.get('value')}` "
                         f"**{terms['likelihood']}** links the subject to related infrastructure "
                         f"(*{terms['confidence']}*).")
            if p.get("note"):
                L.append(f"    - Basis: {p['note']}")
            if sat:
                L.append(f"    - Base rate: {'; '.join(sat)}.")
            L.append(f"    - Corroboration: {'; '.join(hits)}." if hits
                     else "    - Corroboration: none returned this collection; single-source.")
        if len(signal) > 15:
            L.append(f"- _({len(signal) - 15} additional lower-priority artifacts recorded in "
                     f"the evidence ledger.)_")
    else:
        L.append("- No judgments supported by current collection.")
    if suppressed:
        L.append(f"- _Suppressed as noise (not judged): {len(suppressed)} registrar-privacy / CDN / "
                 f"boilerplate artifact(s) — e.g. {', '.join(str(p.get('value'))[:40] for p in suppressed[:3])}._")
    L.append("")

    # ---- Reported facts (collected, not judged) -----------------------------
    L.append("## Reported Facts (Collection)")
    L.append("")
    L.append(f"- Target host: `{host}`")
    if final_url:
        L.append(f"- Final URL observed: {final_url}")
    if art.get("title"):
        L.append(f"- Page title: \"{art['title']}\"")
    fav = art.get("favicon") or {}
    if fav.get("shodan_mmh3") is not None:
        L.append(f"- Favicon MurmurHash3 (Shodan): `{fav['shodan_mmh3']}`")
    if art.get("emails"):
        L.append(f"- Email address(es) observed: {', '.join(art['emails'][:10])}")
    if art.get("crypto"):
        flat = [f"{k}: {v}" for k, vs in art["crypto"].items() for v in (vs if isinstance(vs, list) else [vs])]
        L.append(f"- Cryptocurrency address(es): {', '.join(flat[:8])}")
    tp = art.get("third_party_hosts") or []
    if tp:
        L.append(f"- Third-party infrastructure hosts: {', '.join(tp[:10])}")
    if m.get("crawled"):
        L.append(f"- Pages collected in this run: {len(m['crawled'])}")
    L.append("")

    # ---- Registrant identity (WHOIS) ---------------------------------------
    w = art.get("whois") or {}
    if w and not w.get("error"):
        L.append("## Registrant Identity (WHOIS — Reported)")
        L.append("")
        for label, key in (("Registrant email", "registrant_email"),
                           ("Registrant name", "registrant_name"),
                           ("Registrant org", "registrant_org"),
                           ("Registrant country", "registrant_country"),
                           ("Registrant phone", "registrant_phone"),
                           ("Registrant address", "registrant_address"),
                           ("Registrar", "registrar")):
            if w.get(key):
                L.append(f"- {label}: {w[key]}")
        hist = w.get("history") or {}
        if hist.get("registrant_emails"):
            L.append(f"- Current registration — email(s) seen across history: "
                     f"{', '.join(hist['registrant_emails'][:8])}")
        if hist.get("registrant_names"):
            L.append(f"- Current registration — name(s) seen across history: "
                     f"{', '.join(hist['registrant_names'][:8])}")
        prior = hist.get("prior_registrants") or []
        if prior:
            # whois_eras.py: a domain that dropped and was re-registered has every earlier
            # registrant recorded here as a FACT, never as if it were the current operator.
            parts = []
            for p in prior[:8]:
                bits = [b for b in (p.get("email"), p.get("name")) if b]
                label = " / ".join(bits) if bits else "(no contact recorded)"
                parts.append(f"{label} (era {p.get('created') or 'unknown date'})")
            L.append(f"- Previous owner(s) — NOT linked to the current registrant: "
                     f"{'; '.join(parts)}")
        L.append("")

    # ---- Source / collection summary ---------------------------------------
    L.append("## Source & Collection Summary")
    L.append("")
    L.append(f"- Collection method: {m.get('fetched_with', 'unknown')}"
             + (" (rendered DOM)" if m.get('rendered') else ""))
    if m.get("enriched_with"):
        L.append(f"- Enrichment sources queried: {', '.join(m['enriched_with'])}")
    if m.get("archived_via_wayback"):
        L.append("- Recovered from Internet Archive (Wayback) — historical snapshot.")
    L.append(f"- Independently corroborated artifacts: {len(corr)} of {len(signal)} "
             f"(after suppressing {len(suppressed)} registrar/CDN/boilerplate item(s)).")
    L.append("- Confidence handling: single-source artifacts are reported as such; "
             "confidence is raised only where an independent source corroborates.")
    L.append("")

    # ---- Analyst comment / next collection ---------------------------------
    ct_sum, related = ct_and_related([result])
    if ct_sum:
        L += ["## Certificate Transparency — completeness", ""] + WR.ct_md(ct_sum)
    if related:
        L += ["## Related hosts (unverified)", ""] + WR.related_md(related)
    L += _tradecraft_section([result])

    L.append("## Intelligence Gaps & Recommended Collection")
    L.append("")
    for g in WR.ct_gap_lines(ct_sum):
        L.append(f"- {g}")
    if high:
        L.append(f"- Run reverse lookups on the {len(high)} high-confidence artifact(s) to "
                 f"enumerate the operator's wider domain set.")
    if any((p.get("kind") or "").startswith("whois") for p in pivots):
        L.append("- Pull WHOIS history (registrant phone + address) for reverse-WHOIS pivots.")
    L.append("- Corroborate single-source judgments with a second independent collection pass.")
    L.append("")

    L.append(banner)
    return "\n".join(L)


# =========================================================================== 1b. Cluster report
# Registrant/contact emails that are registrar-privacy or abuse boilerplate, NOT the operator.
# A shared value from this set is noise — it must never drive a same-operator judgment.
# Registrant-name placeholders that registrar privacy proxies emit — not real people.
# DATA: references/registrant_noise.json (shared with whois_enrich.py).
_RN_FALLBACK = {
    "noise_email_substrings": ("whoisguard", "whoisprivacy", "privacyprotect", "domainsbyproxy",
                               "withheldforprivacy", "redacted", "abuse@", "proxy@"),
    "noise_name_substrings": ("redacted", "privacy", "domain admin", "whois", "proxy",
                              "not disclosed", "withheld", "data protected"),
}
_RN_REF = load_ref(ref_path(__file__, "registrant_noise.json"), _RN_FALLBACK)
_NOISE_EMAIL_SUBSTR = tuple(_RN_REF["noise_email_substrings"])
_NOISE_NAME_SUBSTR = tuple(_RN_REF["noise_name_substrings"])
# Registrar/proxy/placeholder phone numbers — a shared one of these must never bind domains.
# Substring match is on the DIGITS-ONLY form (see _is_noise_value phone branch).
_NOISE_PHONE_SUBSTR = tuple(_RN_REF.get("noise_phone_substrings",
                            ("14806242599", "4806242599", "15555555555", "5555555555",
                             "15551234567", "1234567890", "0000000000", "9999999999",
                             "11111111111")))


def _norm(v) -> str:
    return "" if v is None else str(v).strip().lower()


# Managed-DNS nameserver domains + verification-token shapes that appear in passive DNS
# but are NOT operator infrastructure — keep them out of Discovered Infrastructure.
# DATA: references/third_party_noise.json -> managed_ns_substrings
_NS_NOISE = tuple(load_ref(ref_path(__file__, "third_party_noise.json"),
                           {"managed_ns_substrings": ("ns.cloudflare.com", "awsdns",
                                                      "domaincontrol.com",
                                                      "registrar-servers.com")}
                           )["managed_ns_substrings"])


def ct_and_related(results: list):
    """({host: CT summary}, [related-host rows]) for a set of pivot_extract results — the shared
    reporting contract (wp_related), so every renderer reads CT completeness and pivot hits alike."""
    hosts = [_norm((r.get("meta") or {}).get("host") or "") for r in results]
    case_hosts = {h for h in hosts if h}
    ct, rel = {}, []
    for h, r in zip(hosts, results):
        if not h or (r.get("meta") or {}).get("kind") == "ip":
            continue
        s = WR.ct_summary(WR.ct_of(r))
        if s:
            ct[h] = s
        rel += WR.related_hosts(r, case_hosts, skip=_is_infra_noise_host)
    return ct, rel


def _is_infra_noise_host(h: str) -> bool:
    """True for a discovered host that is DNS-provider plumbing or a verification token,
    not a pivotable operator asset."""
    h = _norm(h)
    if not h or "_" in h:                       # verification tokens (mandrill_verify.*, etc.)
        return True
    return any(ns in h for ns in _NS_NOISE)


def _is_identity_pivot(kind: str) -> bool:
    """Kinds that, when shared across hosts, indicate common OPERATOR control —
    the backbone of a same-operator cluster (favicon, analytics/verif/SaaS tokens,
    exact TLS cert). Excludes co_san (handled separately) and low-value hosts/emails."""
    return (kind in ("favicon_hash", "tls_cert:fingerprint_sha256",
                     "whois:registrant_email", "whois:registrant_phone")
            or kind.startswith(("tracker:", "verification:", "saas:")))

# Rung-1 hard identifiers: a single one shared across hosts is decisive for same-operator
# control on its own (unlike a favicon/kit, which needs a second independent type). Registrant
# NAME is deliberately excluded — a common name can false-merge unrelated domains (RULE 5).
_DECISIVE_KINDS = {"whois:registrant_email", "whois:registrant_phone"}


def _is_decisive_pivot(kind: str) -> bool:
    return kind in _DECISIVE_KINDS


# A registrant value binding more than this many domains KB-wide is a bulk/reseller/registrar
# SERVICE, not one operator — so it must not fire a "confirmed operator cluster" BLUF. This is the
# reverse-WHOIS reseller cap (whois_enrich uses the same 150), NOT the generic indicator prevalence
# cap (query.py --max-prevalence 8): a favicon/kit shared by 9 domains is noise, but a real operator
# estate legitimately holds dozens of domains under one registrant, so the registrant threshold is
# deliberately far higher.
_REVERSE_CAP = int(os.environ.get("EVIDENCE_REGISTRANT_CAP", "150"))


def _registrant_prevalence(value: str, kb_dir: Optional[str]) -> int:
    """KB-wide count of DISTINCT domains registered_by `value`. Returns 0 when unknown (no kb_dir
    or unreadable KB) — and a real estate on a fresh KB also reads its own in-case count — so 0 or a
    small count NEVER demotes; only a genuinely large KB-wide spread does."""
    if not kb_dir:
        return 0
    try:
        _kbtools = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), "tools", "kb")
        if _kbtools not in sys.path:
            sys.path.insert(0, _kbtools)
        from knowledge_base import KB  # noqa: E402
        kb = KB(kb_dir)
        etype = "email" if "@" in value else "phone"
        return len({v for (t, v, rel, _c) in kb.neighbors(etype, value)
                    if rel == "registered_by" and t == "domain"})
    except Exception:  # noqa: BLE001 — prevalence is an ENHANCEMENT; never break the render
        return 0


def _registrant_ok(value: str, kb_dir: Optional[str]) -> bool:
    """A decisive registrant value survives only if it is NOT a bulk service — it binds
    <= _REVERSE_CAP domains KB-wide. Complements _is_noise_value (KNOWN privacy-proxy strings):
    this catches an ordinary-looking mailbox reused across hundreds of unrelated domains."""
    return _registrant_prevalence(value, kb_dir) <= _REVERSE_CAP


def _is_noise_value(kind: str, value: str) -> bool:
    """True if a shared artifact is registrar/CDN/privacy boilerplate, not operator signal."""
    v = _norm(value)
    if not v:
        return True
    if kind == "email" or kind.endswith("registrant_email"):
        return any(s in v for s in _NOISE_EMAIL_SUBSTR)
    if kind.endswith("registrant_name") or kind == "person":
        return any(s in v for s in _NOISE_NAME_SUBSTR)
    if kind.endswith("registrant_phone") or kind == "phone":
        digits = "".join(ch for ch in v if ch.isdigit())
        if len(digits) < 7:                         # too short to be a real number
            return True
        if len(set(digits)) <= 1:                   # all-same-digit placeholder (000…, 111…)
            return True
        return any(s in digits for s in _NOISE_PHONE_SUBSTR)
    return False


def _kb_registrant_edges(case_hosts: set, kb_dir: Optional[str]) -> dict:
    """(kind, value) -> set(hosts) for KB `registered_by` email/phone edges scoped to this
    case's hosts — the SAME join key clusters.json partitions same-operator components on
    (tools/kb/query.py._components / tools/intel.py._write_clusters), so the renderer's
    registrant binding never disagrees with the case's own cluster file. Registrant NAME
    edges are excluded (RULE 5: a common name alone must not bind a cluster — see
    _DECISIVE_KINDS). Filtered by the renderer's OWN noise/bulk-cap checks (_is_noise_value,
    _registrant_ok), so a registrar-privacy or reseller mailbox never creates a cluster here
    either. Returns {} on any failure or missing kb_dir/hosts — an ENHANCEMENT that must
    never break the render."""
    out: dict = {}
    if not kb_dir or not case_hosts:
        return out
    try:
        _kbtools = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), "tools", "kb")
        if _kbtools not in sys.path:
            sys.path.insert(0, _kbtools)
        from knowledge_base import KB  # noqa: E402
        kb = KB(kb_dir)
        _KIND = {"email": "whois:registrant_email", "phone": "whois:registrant_phone"}
        for e in kb.edges():
            if e.get("rel") != "registered_by" or e.get("src_type") != "domain":
                continue
            kind = _KIND.get(e.get("dst_type") or "")
            if not kind:
                continue
            src = _norm(e.get("src"))
            if src not in case_hosts:
                continue
            val = _norm(e.get("dst"))
            if not val or _is_noise_value(kind, val) or not _registrant_ok(val, kb_dir):
                continue
            out.setdefault((kind, val), set()).add(src)
    except Exception:  # noqa: BLE001 — KB registrant merge is an ENHANCEMENT; never break render
        return {}
    return out


def _kb_dispute_lines(case_hosts: set, kb_dir: Optional[str]) -> list:
    """The `Conflicting Evidence (disputed facts)` section for this case's hosts
    (knowledge_base.disputes_markdown — single-valued facts whose sources disagree and the newer
    claim did not outrank the standing one). [] when none, no kb_dir, or the KB layer is
    unavailable — an ENHANCEMENT that must never break the render."""
    if not kb_dir or not case_hosts:
        return []
    try:
        _kbtools = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), "tools", "kb")
        if _kbtools not in sys.path:
            sys.path.insert(0, _kbtools)
        from knowledge_base import disputes_markdown  # noqa: E402
        return disputes_markdown(kb_dir, case_hosts)
    except Exception:  # noqa: BLE001 — never break the render
        return []


def _cluster_confidence(n_types: int, live_corroborated: bool, decisive: bool = False) -> str:
    """Analytic confidence for a same-operator sub-cluster (ICD 203).

    Independent artifact TYPES that co-occur across the same hosts are themselves
    independent sources — a favicon AND a GSC token AND a GA4 ID shared by the same
    domains corroborate each other. So >=3 independent types => high confidence even
    without a live reverse-lookup; 2 types => high only if also live-corroborated,
    else moderate; a single shared artifact => low (or moderate if live-corroborated)."""
    if decisive or n_types >= 3 or (n_types >= 2 and live_corroborated):
        return "high confidence"
    if n_types >= 2:
        return "moderate confidence"
    return "moderate confidence" if live_corroborated else "low confidence"


class _UF:
    """Tiny union-find to group hosts that share any backbone artifact into sub-clusters."""
    def __init__(self, items):
        self.p = {x: x for x in items}

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        self.p[self.find(a)] = self.find(b)

    def groups(self):
        g: dict = {}
        for x in self.p:
            g.setdefault(self.find(x), []).append(x)
        return list(g.values())


def _is_ipaddr(s):
    try:
        ipaddress.ip_address((s or "").strip())
        return True
    except ValueError:
        return False


def _epoch_day(v):
    """passive-DNS time_first/time_last -> 'YYYY-MM-DD' (unix epoch int/str, or ISO)."""
    if v in (None, ""):
        return None
    try:
        return datetime.datetime.fromtimestamp(int(float(v)), datetime.timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, TypeError, OSError):
        return str(v)[:10] or None


def _origin_ip_groups(results):
    """Group case domains by the ORIGIN IP they resolve to (CDN/cloud edges excluded), reading only
    collected data — no live calls. Returns (groups, tenant_total, ip_meta):
      groups[ip]       = {host: hosting_window_str}   (only IPs with >= 2 case hosts)
      tenant_total[ip] = FOFA ip= reverse count (dedicated box vs shared hosting)
      ip_meta[ip]      = {'asn','org'} when an IPPivot result for that IP is in the set."""
    ip_hosts, tenant_total, ip_meta = {}, {}, {}
    for r in results:
        meta = r.get("meta") or {}
        host = _norm(meta.get("host") or "")
        if meta.get("kind") == "ip":                       # IPPivot result → ASN/org for that IP
            ii = ((r.get("artifacts") or {}).get("ip_intel") or {}).get("ipinfo") or {}
            if _is_ipaddr(host):
                ip_meta[host] = {"asn": ii.get("asn"), "org": ii.get("org_name")}
            continue
        dp = next((p for p in r.get("pivots") or [] if p.get("kind") == "domain"), None)
        if not dp:
            continue
        lr = dp.get("live_results") or {}
        dns = lr.get("dns") or {}
        cls = {c.get("ip"): c for c in dns.get("ip_classification") or []}
        win = {}
        for rec in (lr.get("pdns") or {}).get("records") or []:
            if rec.get("rrtype") in ("A", "AAAA") and _is_ipaddr(rec.get("rdata")):
                win[rec["rdata"].strip()] = (_epoch_day(rec.get("time_first")),
                                             _epoch_day(rec.get("time_last")))
        for ip in dns.get("ips") or []:
            ip = (ip or "").strip()
            if not _is_ipaddr(ip) or (cls.get(ip) or {}).get("cdn") is True:
                continue
            w = win.get(ip)
            ip_hosts.setdefault(ip, {})[host] = (
                f"{w[0]}..{w[1]}" if w and w[0] and w[1] else "current (live DNS)")
        fr = lr.get("fofa_ip_reverse") or {}
        q = fr.get("query") or ""
        if 'ip="' in q and fr.get("total") is not None:
            fip = q.split('ip="', 1)[1].split('"', 1)[0]
            if _is_ipaddr(fip):
                tenant_total[fip] = max(tenant_total.get(fip, 0), fr.get("total") or 0)
    groups = {ip: hosts for ip, hosts in ip_hosts.items() if len(hosts) >= 2}
    return groups, tenant_total, ip_meta


def _origin_ip_section(results):
    """Markdown for the origin-IP shared-hosting sub-clusters, gated by tenant count."""
    groups, tenant_total, ip_meta = _origin_ip_groups(results)
    if not groups:
        return []
    L = ["## Shared-Hosting (Origin-IP) Sub-Clusters", "",
         "Case domains resolving to the same **origin IP** (CDN/cloud edges excluded). A "
         "**dedicated** box (few other tenants) is a strong same-operator/deployment link; a "
         "**shared** IP (many tenants) is common hosting — shown for completeness, low attribution "
         "value. Hosting window from passive DNS when available.", ""]

    def _rank(ip):
        t = tenant_total.get(ip)
        return (t if t is not None else 10 ** 9, -len(groups[ip]))

    for ip in sorted(groups, key=_rank):
        t = tenant_total.get(ip)
        m = ip_meta.get(ip) or {}
        cl = _classify_ip(ip) or {}
        prov = cl.get("provider") or (m.get("org") if m.get("asn") else None)
        asn = f" · {m['asn']} {m.get('org') or ''}".rstrip() if m.get("asn") else (
            f" · {prov}" if prov else "")
        # A CDN/managed-edge or known cloud provider IP is NOT the operator's origin — never "strong",
        # regardless of how few tenants FOFA happens to index for it.
        if cl.get("cdn") is True or cl.get("kind") in ("cdn", "cloud"):
            note = (f"shared CDN/cloud edge ({prov or cl.get('kind')}) → NOT an origin, low "
                    f"attribution" + (f"; ~{t:,} tenants" if t else ""))
        elif t is None:
            note = "tenant count not collected — reverse `ip=\"%s\"` to judge dedicated vs shared" % ip
        elif t <= 25:
            note = f"**dedicated** (~{t} tenants) → strong same-operator link"
        elif t <= 250:
            note = f"small shared host (~{t} tenants) → moderate, corroborate"
        else:
            note = f"shared hosting (~{t:,} tenants) → low attribution / likely noise"
        L.append(f"### {ip} — {len(groups[ip])} case domains{asn}")
        L.append(f"_{note}_")
        for host, w in sorted(groups[ip].items()):
            L.append(f"- `{host}`  (hosted: {w})")
        L.append("")
    return L


_MAX_ORIGIN_PAIRS = 10   # host pairs printed per shared historical origin (overlapping first)


def _origin_history_section(results):
    """Markdown: every NON-CDN address the case's hosts ever resolved to (wp_origin_history — passive
    DNS, DNS history, Validin, urlscan, Webamon, passive SSL), dated and era-classified, joined to the
    IPPivot evidence collected on each. Offline — reads collected data only."""
    try:
        import wp_origin_history as OH
    except Exception:  # noqa: BLE001
        return []
    per_ip, suppressed, ipdata = {}, {}, {}
    for r in results:
        meta = r.get("meta") or {}
        host = _norm(meta.get("host") or "")
        if meta.get("kind") == "ip":
            ipdata[host] = (r.get("artifacts") or {}).get("ip_intel") or {}
            continue
        dp = next((p for p in r.get("pivots") or [] if p.get("kind") == "domain"), None)
        if not dp:
            continue
        blk = OH.block_for(dp.get("live_results") or {}, r, host)
        for row in blk.get("ips") or []:
            if row.get("status") not in OH.COLLECTABLE:
                suppressed[row.get("status")] = suppressed.get(row.get("status"), 0) + 1
        _h, _reg, rows = OH.host_origins(r)
        for row in rows:
            e = per_ip.setdefault(row["ip"], {"hosts": {}, "sources": set(), "asn": row.get("asn"),
                                              "org": row.get("org")})
            e["hosts"][host] = row
            e["sources"].update(row.get("sources") or ())
    if not per_ip:
        return []
    L = ["## Historical Origin IPs (non-CDN hosting history)", "",
         "Every address the case's hosts have resolved to that is **not** a CDN / WAF / DDoS-protection "
         "edge, a parking farm or a non-routable answer — merged from passive DNS, DNS-history and "
         "web-scan indexes. A CDN-fronted host's earlier or forgotten origin is where its real hosting "
         "provider, abuse contact, ports and sibling sites live. `previous_owner` rows predate the "
         "current registration and are not this operator's. Co-tenants of a `historical`/`undated` "
         "origin may postdate our host's tenancy, and co-tenants of an `ambiguous` network (sells "
         "DDoS proxying AND servers) may be other customers behind one edge — both are leads, never "
         "siblings."
         + (" Suppressed as shared edge / parking / bogon: "
            + ", ".join(f"{n} {k}" for k, n in sorted(suppressed.items())) + "." if suppressed else ""), "",
         "| IP | Case host(s) | Window | Era | Network | Seen by | IP intel |", "|---|---|---|---|---|---|---|"]
    shared = []

    def _rank(ip):
        rows = per_ip[ip]["hosts"].values()
        return (min(OH._ERA_RANK[x["era"]] for x in rows), -len(per_ip[ip]["hosts"]), ip)

    for ip in sorted(per_ip, key=_rank):
        e = per_ip[ip]
        rows = list(e["hosts"].values())
        first = min((x.get("first_seen") for x in rows if x.get("first_seen")), default=None)
        last = "now" if any(x.get("live") for x in rows) else max(
            (x.get("last_seen") for x in rows if x.get("last_seen")), default=None)
        era = min((x["era"] for x in rows), key=lambda v: OH._ERA_RANK[v])
        if any(x.get("status") == "ambiguous" for x in rows):
            era += " · ambiguous"
        ii = ipdata.get(ip) or {}
        info = ii.get("ipinfo") or {}
        net = " ".join(x for x in (info.get("asn") or e.get("asn"), info.get("org_name") or e.get("org"),
                                   f"({info['country']})" if info.get("country") else None) if x) or "—"
        bits = []
        if ii.get("ports"):
            bits.append("ports " + ",".join(ii["ports"][:8]))
        if ii.get("ptr"):
            bits.append(f"PTR `{ii['ptr']}`")
        if (info.get("abuse") or {}).get("email"):
            bits.append(f"abuse {info['abuse']['email']}")
        if ii.get("co_hosted_domains"):
            bits.append(f"{len(ii['co_hosted_domains'])} co-hosted")
        intel = "; ".join(bits) if ii else "not collected yet"
        L.append(f"| `{ip}` | {', '.join(sorted(e['hosts']))} | {first or '?'} → {last or '?'} | {era} | "
                 f"{net} | {', '.join(sorted(e['sources']))} | {intel} |")
        # a previous owner's era is not this operator's: it never makes two hosts share a box
        mine = {h: x for h, x in e["hosts"].items() if x["era"] != "previous_owner"}
        if len(mine) >= 2:
            shared.append((ip, mine))
    L.append("")
    if shared:
        L.append("**Shared historical origins** — two or more case hosts served from the same non-CDN box. "
                 "A same-operator link only when their windows OVERLAP and the box is not shared hosting "
                 "(check co-hosted count); a disjoint pair is two tenants of one address, years apart:")
        for ip, hosts in shared:
            names = sorted(hosts)
            pairs = []
            for i, a in enumerate(names):
                for b in names[i + 1:]:
                    verdict, detail = OH._overlap(hosts[a], hosts[b])
                    pairs.append(f"{a} ↔ {b}: {verdict}" + (f" ({detail})" if detail else ""))
            # one VPS serving 30 hosts would print 435 pairs: overlapping pairs first, capped
            pairs.sort(key=lambda p: (": overlapping" not in p, p))
            more = len(pairs) - _MAX_ORIGIN_PAIRS
            L.append(f"- `{ip}` — " + "; ".join(pairs[:_MAX_ORIGIN_PAIRS])
                     + (f"; +{more} more pair(s)" if more > 0 else ""))
        L.append("")
    return L


def _tradecraft_section(results) -> list:
    """Markdown: kit siblings NAMED by their kit signature, and the wallet-drainer heuristic.

    Neither is a judgment (SKILL.md RULE 5). Hosts that match one named kit are kit siblings —
    kits are sold, shared and cloned — so the rows name the kit and never an operator; a commodity
    kit is labelled noise context. The drainer verdict is an untested heuristic and reads so."""
    kits, drainers = {}, []
    for r in results:
        host = _norm((r.get("meta") or {}).get("host") or "")
        art = r.get("artifacts") or {}
        for m in art.get("kit_matches") or []:
            if not isinstance(m, dict) or not m.get("rule_id"):
                continue
            k = kits.setdefault(m["rule_id"], {"name": m.get("name") or m["rule_id"],
                                               "kind": m.get("kind") or "kit",
                                               "prevalence": m.get("prevalence") or "commodity",
                                               "hosts": set()})
            k["hosts"].add(host)
        w3 = art.get("web3")
        if isinstance(w3, dict) and w3.get("verdict") == "suspected-drainer":
            drainers.append((host, w3))
    L = []
    if kits:
        L += ["## Kit Siblings — named kit signatures (same KIT, not same operator)", "",
              "Hosts in one row share a named kit. A kit is lineage: it is sold, shared and cloned, "
              "so a row never names an operator. A commodity kit is noise context, not a pivot.", "",
              "| Kit | Kind | Prevalence | Kit siblings |", "|---|---|---|---|"]
        for rid, k in sorted(kits.items(), key=lambda kv: (-len(kv[1]["hosts"]), kv[0])):
            prev = k["prevalence"] + (" — noise context, not a pivot"
                                      if k["prevalence"] == "commodity" else "")
            L.append(f"| {k['name']} (`{rid}`) | {k['kind']} | {prev} | "
                     f"{', '.join(sorted(k['hosts']))} |")
        L.append("")
    if drainers:
        L += ["## Web3 Surface — wallet-drainer heuristic", "",
              "| Host | Verdict | Why |", "|---|---|---|"]
        for host, w3 in drainers:
            why = "; ".join(str(x) for x in (w3.get("reasons") or [])[:6]).replace("|", "\\|")
            L.append(f"| {host} | {_web3_label('suspected-drainer')} | {why} |")
        L.append("")
    return L


def _md_link(url: str, width: int = 90) -> str:
    """A table-safe markdown link: pipes/spaces escaped, the destination in <> so parentheses survive."""
    u = str(url or "").replace("|", "%7C").replace(" ", "%20").replace(">", "%3E")
    shown = u if len(u) <= width else u[:width - 1] + "…"
    return f"[{shown.replace('[', '%5B').replace(']', '%5D')}](<{u}>)"


def _ghw_state(blk) -> Optional[str]:
    """Why a GrayHatWarfare block has no rows to show, or None when it does."""
    if not isinstance(blk, dict):
        return "not run"
    if blk.get("error"):
        return f"query failed ({blk['error']}) — retry"
    if blk.get("skipped"):
        return str(blk["skipped"]) + (f" — dork: `{blk['dork']}`" if blk.get("dork") else "")
    return None


def _ghw_lines(doc: Optional[dict], case: Optional[str] = None, max_urls: int = 12) -> list:
    """The GrayHatWarfare part of the Exposure section (tools/ghw_exposure.py document). Every row is
    a thing to READ, never a same-operator link."""
    if not isinstance(doc, dict) or not (doc.get("apexes") or doc.get("lookups")):
        return []
    tier = doc.get("tier")
    L = [f"GrayHatWarfare{f' ({tier} account)' if tier and tier != 'unknown' else ''} — open buckets, the "
         "shortener corpus (long URLs public link shorteners expanded to; discovered 2017–2025, so a row "
         "proves the URL existed and was shared, not that it is live) and the public-git corpus "
         "(author e-mails are self-asserted). None of these rows is a same-operator link.", ""]
    for apex, blk in sorted((doc.get("apexes") or {}).items()):
        blk = blk if isinstance(blk, dict) else {}
        L += [f"### {apex}", ""]
        b = blk.get("buckets")
        label = (b or {}).get("keyword") or apex.split(".")[0]
        st = _ghw_state(b)
        rows = (b or {}).get("buckets") or []
        if st:
            L.append(f"- Open buckets matching `{label}`: {st}.")
        elif rows:
            L.append(f"- Open buckets matching `{label}` ({b.get('results', len(rows))} indexed; the label "
                     "match may be the brand's own, a squatter's or an unrelated tenant's): "
                     + ", ".join(f"`{x.get('bucket')}` ({x.get('fileCount') or '?'} files)" for x in rows[:10]))
        else:
            L.append(f"- Open buckets matching `{label}`: none indexed.")
        s = blk.get("short_subdomains")
        st = _ghw_state(s)
        subs = (s or {}).get("subdomains") or []
        if st:
            L.append(f"- Shortener-corpus hosts under `{apex}`: {st}.")
        elif subs:
            L.append(f"- Shortener-corpus hosts under `{apex}` ({len(subs)}): "
                     + ", ".join(f"`{x['host']}` ({x.get('urls')})" for x in subs[:12])
                     + (" …" if len(subs) > 12 else ""))
        else:
            L.append(f"- Shortener-corpus hosts under `{apex}`: none — no short link ever pointed here.")
        u = blk.get("short_urls")
        st = _ghw_state(u)
        urls = (u or {}).get("urls") or []
        if st:
            L.append(f"- Historical short-link URLs: {st}.")
        elif urls:
            L += [f"- {len(urls)} historical short-link URL(s) on those hosts "
                  f"({u.get('results', len(urls))} indexed), newest first — hidden paths, documents and "
                  "invite/ref parameters to read:", "",
                  "| Discovered | URL | Short link |", "|---|---|---|"]
            for x in urls[:max_urls]:
                L.append(f"| {x.get('discovered') or '?'} | {_md_link(x.get('url'))} | "
                         f"{_md_link(x['short'], 40) if x.get('short') else '—'} |")
            L.append("")
            L.append(f"  Kit-path analysis over all of them: url_paths mode='patterns' "
                     f"paths='cases/{case or '<case>'}/grayhatwarfare/short_urls.json'.")
        else:
            L.append("- Historical short-link URLs on the estate's hosts: none indexed.")
        g = blk.get("git_committers")
        st = _ghw_state(g)
        com = (g or {}).get("committers") or []
        if st:
            L.append(f"- Git committers on `@{apex}`: {st}.")
        elif com:
            L.append(f"- {len(com)} git committer(s) with an `@{apex}` author e-mail (self-asserted — a LEAD; "
                     "confirm each account with github_harvest): "
                     + ", ".join(f"`{c['email']}` ({c.get('name') or '—'}, {c.get('repos') or 0} repos)"
                                 for c in com[:10]) + (" …" if len(com) > 10 else ""))
        else:
            L.append(f"- Git committers on `@{apex}`: none indexed.")
        L.append("")
    looks = doc.get("lookups") or {}
    if looks:
        L += ["### On-demand GrayHatWarfare lookups", ""]
        for key, res in sorted(looks.items()):
            res = res if isinstance(res, dict) else {}
            mode, _, sel = key.partition("|")
            st = _ghw_state(res)
            if st:
                L.append(f"- {mode} `{sel}`: {st}.")
            elif mode == "git_secrets":
                fl = res.get("files") or []
                if not res.get("indexed", True):
                    L.append(f"- git_secrets `{sel}`: repository not in the index.")
                else:
                    L.append(f"- git_secrets `{sel}`: {len(fl)} file(s) TruffleHog flagged (detector tags only, "
                             "never the secret): " + ", ".join(
                                 f"{_md_link(f.get('link') or f.get('path'), 60)} ({', '.join(f.get('tags') or [])})"
                                 for f in fl[:8]))
            elif mode == "git_code":
                fl = res.get("files") or []
                ver = [f for f in fl if f.get("verified")]
                L.append(f"- git_code `{sel}`: {res.get('results', len(fl))} indexed hit(s), {len(ver)} verified "
                         "in the raw file (same KIT, not same operator): "
                         + (", ".join(_md_link(f.get("link") or f.get("repo"), 70) for f in ver[:8]) or "none verified"))
            elif mode in ("short_handle", "short_urls"):
                fl = res.get("urls") or []
                L.append(f"- {mode} `{sel}`: {len(fl)} short link(s)"
                         + (": " + ", ".join(f"{_md_link(x.get('short') or x.get('url'), 40)} ({x.get('discovered') or '?'})"
                                             for x in fl[:8]) if fl else "."))
            elif mode == "git_committers":
                fl = res.get("committers") or []
                L.append(f"- git_committers `{sel}`: {len(fl)} identity(ies) (self-asserted): "
                         + (", ".join(f"`{c['email']}` ({c.get('repos') or 0} repos)" for c in fl[:8]) or "none"))
            else:
                n = next((len(res[k]) for k in ("buckets", "files", "subdomains") if isinstance(res.get(k), list)), 0)
                L.append(f"- {mode} `{sel}`: {n} row(s).")
        L.append("")
    return L


def render_cluster_report(results: list,
                          case: Optional[str] = None,
                          classification: Optional[str] = None,
                          analyst: Optional[str] = None,
                          graph: Optional[dict] = None,
                          kb_dir: Optional[str] = None,
                          whois_history: str = "off",
                          whois_history_for: Optional[set] = None,
                          free_only: bool = False,
                          ghw: Optional[dict] = None) -> str:
    """Render ONE ICD-203 assessment across a whole case (many pivot_extract results).

    Rolls per-host artifacts up into cluster-level Key Judgments: hosts sharing >=2
    INDEPENDENT identity artifacts (favicon / analytics / SaaS token / exact TLS cert)
    are assessed 'almost certainly one operator' (high confidence); one shared artifact
    is 'likely' (moderate). Registrar-privacy emails, CDN edge IPs, and privacy-proxy
    registrant placeholders are filtered out FIRST and disclosed in a transparency
    section, so boilerplate never earns an estimative judgment. Also surfaces
    infrastructure DISCOVERED via origin-IP reverse (hosts not in the input set)."""
    results = [r for r in results if (r.get("meta") or {}).get("host")]
    case_hosts = {(_norm(r["meta"]["host"])) for r in results}
    live = [r for r in results if (r.get("meta") or {}).get("host")]
    n_total = len(results)

    # --- 1. aggregate backbone artifacts across hosts ------------------------
    shared: dict = {}        # (kind, value) -> set(hosts)
    corroborated: set = set()
    suppressed_emails: set = set()
    suppressed_ips: dict = {}   # ip -> provider (CDN edge = noise)
    discovered: dict = {}       # external host -> set of source labels (Phase 10 cross-engine merge)
    per_host: dict = {}         # host -> {status, ipclass, top}

    for r in results:
        host = _norm(r["meta"]["host"])
        top_art = None
        ipclass = None
        for p in r.get("pivots", []) or []:
            kind, val = p.get("kind", ""), p.get("value")
            # registrant/email noise -> suppress + record for transparency
            if _is_noise_value(kind, val):
                if kind == "email" or kind.endswith("registrant_email"):
                    suppressed_emails.add(_norm(val))
                continue
            # CDN-edge IPs from the domain pivot's classification = noise
            if kind == "domain":
                dns = ((p.get("live_results") or {}).get("dns") or {})
                for c in dns.get("ip_classification") or []:
                    if c.get("cdn") is True:
                        suppressed_ips[c["ip"]] = c.get("provider") or "cdn"
                # discovered infra from origin-IP reverse (only ran on origin candidates)
                for lr_key, label in _IP_REVERSE_DISCOVERY.items():
                    blk = (p.get("live_results") or {}).get(lr_key) or {}
                    for h in (blk.get("results") or blk.get("domains") or []):
                        hh = _discovered_host(h)
                        if (hh and hh not in case_hosts and "." in hh
                                and not hh.replace(".", "").isdigit()
                                and not _is_infra_noise_host(hh)):
                            discovered.setdefault(hh, set()).add(label)
            # Phase 10: artifact-reverse discoveries on ANY pivot (favicon/cert/tracker), merged
            # into the same per-host source set so a host seen by N engines lists all N.
            for lr_key, label in _ARTIFACT_DISCOVERY.items():
                blk = (p.get("live_results") or {}).get(lr_key) or {}
                for h in (blk.get("hosts") or blk.get("domains") or blk.get("names") or []):
                    hh = _discovered_host(h)
                    if (hh and hh not in case_hosts and "." in hh
                            and not hh.replace(".", "").isdigit()
                            and not _is_infra_noise_host(hh)):
                        discovered.setdefault(hh, set()).add(label)
            if _is_identity_pivot(kind) and val is not None:
                key = (kind, _norm(val))
                shared.setdefault(key, set()).add(host)
                if _live_hits(p):
                    corroborated.add(key)
                if top_art is None:
                    top_art = f"{kind}={val}"
        # IP class summary for the host
        for p in r.get("pivots", []) or []:
            if p.get("kind") == "domain":
                ic = ((p.get("live_results") or {}).get("dns") or {}).get("ip_classification")
                if ic:
                    ipclass = ",".join(sorted({c.get("provider") or c.get("kind") for c in ic}))
        per_host[host] = {"top": top_art, "ipclass": ipclass}


    # --- 1b. fold in KB `registered_by` edges (RULE 5-safe join key) ------------
    # clusters.json partitions THIS case's hosts using the KB's `registered_by` edges
    # (tools/kb/query.py._components), not just this run's own pivots — a domain whose
    # current-WHOIS parse dropped the registrant, or that was only ever confirmed via a
    # sibling's reverse-WHOIS hit, still shows up there. Merge the same edges here so the
    # BLUF/Key Judgments/Cluster sections never disagree with the case's own cluster file.
    # A key with NO pivot-derived host at all is purely KB-sourced (current-era history or a
    # cross-domain reverse-WHOIS hit, never this run's own live parse) — caveat it explicitly
    # rather than render it as an equal-footing live artifact.
    kb_reg = _kb_registrant_edges(case_hosts, kb_dir)
    historical_keys = set()
    registrant_kb_by_host: dict = {}
    for key, kbhosts in kb_reg.items():
        kbhosts = {h for h in kbhosts if h in case_hosts}
        if not kbhosts:
            continue
        if key not in shared:
            historical_keys.add(key)
        shared.setdefault(key, set())
        shared[key] |= kbhosts
        for h in kbhosts:
            registrant_kb_by_host.setdefault(h, []).append(key[1])
    registrant_kb_by_host = {h: " / ".join(dict.fromkeys(vals))
                             for h, vals in registrant_kb_by_host.items()}

    backbone = {k: hosts for k, hosts in shared.items() if len(hosts) >= 2}

    # --- 2. group hosts into sub-clusters via shared backbone ---------------
    uf = _UF(case_hosts)
    for (kind, val), hosts in backbone.items():
        hl = list(hosts)
        for h in hl[1:]:
            uf.union(hl[0], h)
    subclusters = []
    for grp in uf.groups():
        arts = [(k, v, hosts) for (k, v), hosts in backbone.items()
                if hosts & set(grp)]
        if len(grp) < 2 or not arts:
            continue
        kinds = {k.split(":")[0] for (k, v, _h) in arts}   # distinct artifact TYPES
        subclusters.append({"hosts": sorted(grp), "arts": arts, "types": kinds,
                            "decisive": any(_is_decisive_pivot(k) and _registrant_ok(v, kb_dir)
                                            for (k, v, _h) in arts),
                            "corr": any((k, v) in corroborated for (k, v, _h) in arts)})
    subclusters.sort(key=lambda c: (-len(c["types"]), -len(c["hosts"])))

    # --- 3. render ----------------------------------------------------------
    banner = _banner(classification)
    L = [banner, "", f"# Cluster Intelligence Assessment — {case or 'case'}"]
    subj = [f"**Domains assessed:** {n_total}"]
    if case:
        subj.append(f"**Case:** {case}")
    subj.append(f"**Date (UTC):** {_utc_now()}")
    # OPSEC: the analyst name is deliberately NOT stamped on the deliverable (attribution leak).
    L += ["  |  ".join(subj), ""]

    confirmed = [c for c in subclusters if len(c["types"]) >= 2 or c.get("decisive")]
    L.append("## Bottom Line Up Front")
    if confirmed:
        big = confirmed[0]
        _dec_only = big.get("decisive") and len(big["types"]) < 2
        _dec_arts = [(k, v) for (k, v, _h) in big["arts"] if _is_decisive_pivot(k)]
        _dec_hist = _dec_only and any(a in historical_keys for a in _dec_arts)
        basis = ("a decisive shared registrant identifier (registrant email/phone)"
                 if _dec_only else "two or more independent identity artifacts")
        shared_desc = (f"registrant identity `{_dec_arts[0][1]}`" if _dec_only and _dec_arts
                      else ", ".join(sorted(big["types"])))
        caveat = (" (registrant identifier from the knowledge base's registration records)"
                  if _dec_hist else "")
        L.append(
            f"Collection covered {n_total} domain(s). We assess with high confidence that "
            f"{sum(len(c['hosts']) for c in confirmed)} of them resolve to common operator "
            f"control, on the basis of {len(confirmed)} sub-cluster(s) each sharing {basis}. "
            f"The strongest — {', '.join(big['hosts'])} — almost certainly share a single "
            f"operator (shared {shared_desc}){caveat}.")
    elif backbone:
        L.append(f"Collection covered {n_total} domain(s). We assess with moderate confidence "
                 f"that subsets are commonly operated, but no subset yet meets the two-independent-"
                 f"artifact threshold for high confidence; corroboration is recommended.")
    else:
        L.append(f"Collection covered {n_total} domain(s) but surfaced no shared identity "
                 f"artifact across two or more hosts; common control is not established from "
                 f"this collection.")
    if discovered:
        L.append(f"Origin-IP reverse lookups surfaced **{len(discovered)}** external host(s) not "
                 f"in the input set — candidate additional infrastructure (see Discovered Infrastructure).")
    L.append("")

    # Domain Summary table — standardized at-a-glance grid (status / WHOIS dates /
    # registrar+NS / registrant / IP·ASN / attribution / analyst context) so the
    # analyst can judge the whole cluster before reading the narrative.
    if render_domain_table is not None:
        try:
            # WHOIS-history spend on the sidecar is the CALLER's decision (posture + seed/cluster
            # scope); the default reproduces the historical current-WHOIS-only behaviour.
            # `kb`/`kb_registrant` let the Registrant column fall back to the SAME KB
            # registered_by binding the cluster judgment above uses (caveated), instead of
            # disagreeing with it by showing '—' for a host clusters.json already attributes.
            _dt_kb_kwargs = {"kb": kb_dir} if kb_dir else {}
            tbl = render_domain_table(results, case=case, history_mode=whois_history,
                                      history_for=whois_history_for, free_only=free_only,
                                      kb_registrant=registrant_kb_by_host, **_dt_kb_kwargs)
            if tbl:
                L += [tbl, ""]
        except Exception:
            pass

    # Key Judgments
    L += ["## Key Judgments", "",
          "_ICD 203: likelihood = whether the link is real; confidence = strength of sourcing. "
          "Two or more independent shared artifacts raise both._", ""]
    if confirmed or subclusters:
        for i, c in enumerate(subclusters[:12], 1):
            two = len(c["types"]) >= 2 or c.get("decisive")
            like = "almost certainly" if two else "likely"
            conf = _cluster_confidence(len(c["types"]), c["corr"], c.get("decisive", False))
            arts_str = "; ".join(
                f"{k}=`{v}` [{len(h)} hosts]"
                + (" (from KB registrant edge)" if (k, v) in historical_keys else "")
                for (k, v, h) in c["arts"][:4])
            L.append(f"- **KJ-{i}.** {', '.join(c['hosts'])} — **{like}** one operator "
                     f"(*{conf}*); shared: {arts_str}.")
    else:
        L.append("- No cluster-level judgment supported by shared artifacts this collection.")
    L.append("")

    # Confirmed sub-clusters table
    if subclusters:
        L += ["## Confirmed Sub-Clusters", "",
              "| Domains | Shared identity artifacts | Independent types | Verdict |",
              "|---|---|---|---|"]
        for c in subclusters:
            conf = _cluster_confidence(len(c["types"]), c["corr"])
            verdict = {"high confidence": "**one operator** (high)",
                       "moderate confidence": "one operator (moderate)",
                       "low confidence": "possible link (low)"}[conf]
            arts_str = "<br>".join(
                f"{k}=`{v}`"
                + (" *(from KB registrant edge)*" if (k, v) in historical_keys else "")
                for (k, v, _h) in c["arts"][:5])
            L.append(f"| {', '.join(c['hosts'])} | {arts_str} | {len(c['types'])} | {verdict} |")
        L.append("")

    # Shared-hosting (origin-IP) sub-clusters — domains on the same origin box, tenant-count gated
    L += _origin_ip_section(results)
    # Historical origin IPs — the non-CDN hosting history of every host, with IP intel when collected
    L += _origin_history_section(results)

    # Certificate transparency — completeness per host, never "no certificates" on an outage
    ct_sum, related = ct_and_related(results)
    if ct_sum:
        L += ["## Certificate Transparency — completeness", ""] + WR.ct_md(ct_sum)
    # Pivot hits: hosts sharing a cert / favicon / tracking ID — graded, never hosting or abuse
    if related:
        L += ["## Related hosts (unverified)", ""] + WR.related_md(related)
    # Kit siblings named by their kit signature + the drainer heuristic (facts, never judgments)
    L += _tradecraft_section(results)

    # Discovered infrastructure
    if discovered:
        L += ["## Discovered Infrastructure (cross-engine reverse — not in input set)", "",
              "Frontier seeds. Hosts found by sharing a value with the target are graded under "
              "*Related hosts (unverified)*; none is the target's hosting.", ""]
        for h, srcs in sorted(discovered.items()):
            L.append(f"- `{h}` — seen by {', '.join(sorted(srcs))}"
                     + (f" ({len(srcs)}\u00d7 corroborated)" if len(srcs) >= 2 else ""))
        L.append("")

    # Per-host reported facts
    L += ["## Reported Facts — Per Host (Collection)", "",
          "| Host | Live | IP class | Top identity artifact |", "|---|---|---|---|"]
    for r in results:
        host = _norm(r["meta"]["host"])
        ph = per_host.get(host, {})
        L.append(f"| {host} | yes | {ph.get('ipclass') or '—'} | {ph.get('top') or '—'} |")
    L.append("")

    # Conflicting evidence — sources disagree on a single-valued fact (KB reconcile); never silent
    L += _kb_dispute_lines(case_hosts, kb_dir)

    # Suppressed-noise transparency
    if suppressed_emails or suppressed_ips:
        L += ["## Suppressed as Noise (transparency — excluded from judgments)", ""]
        if suppressed_emails:
            L.append(f"- {len(suppressed_emails)} registrar-privacy/abuse email(s): "
                     f"{', '.join(sorted(suppressed_emails)[:6])}"
                     + (" …" if len(suppressed_emails) > 6 else ""))
        if suppressed_ips:
            L.append(f"- {len(suppressed_ips)} shared CDN/cloud edge IP(s) (low attribution value): "
                     + ", ".join(f"{ip} ({prov})" for ip, prov in list(suppressed_ips.items())[:6]))
        L.append("")

    # Exposure — leak surface, NEVER attribution. GrayHatWarfare (wp_buckets via tools/ghw_exposure.py,
    # persisted at cases/<case>/grayhatwarfare/exposure.json): open buckets for the brand label, the
    # shortener corpus's historical long URLs on the estate's hosts, git committers on the apex mail
    # domain, plus any on-demand lookup. Deliberately not "discovered infrastructure": a bucket carrying
    # the label may be the brand's own, a squatter's or an unrelated tenant's; a short link says a URL
    # existed and was shared; a git author e-mail is self-asserted — all things to READ.
    apexes = []
    for r in results:
        host = _norm(r["meta"]["host"])
        try:
            from wp_common import _registrable as _reg   # noqa: WPS433 — same dir; PSL-aware apex
            apex = _reg(host) or host
        except Exception:  # noqa: BLE001
            apex = host
        if apex and apex not in apexes and not _is_infra_noise_host(host):
            apexes.append(apex)
    L += ["## Exposure (leak surface — not attribution)", ""]
    L += _ghw_lines(ghw, case)
    checked = set(((ghw or {}).get("apexes") or {}))
    todo = [x for x in apexes if x not in checked]
    if todo:
        L.append("- GrayHatWarfare check (open buckets, shortener corpus, git committers; keyless dork "
                 "fallback) still open for: " + ", ".join(f"`{x}`" for x in todo[:8])
                 + " — graded EXPOSURE when it returns, never a same-operator link.")
        L.append("")

    # Gaps
    L += ["## Intelligence Gaps & Recommended Collection", ""]
    if discovered:
        L.append(f"- Pivot the {len(discovered)} discovered host(s) as new seeds.")
    for g in WR.ct_gap_lines(ct_sum):
        L.append(f"- {g}")
    unconfirmed = [r for r in related if len(r["passed"]) < 2]
    if unconfirmed:
        L.append(f"- {len(unconfirmed)} related host(s) have fewer than two agreeing origin checks — "
                 "do not name any as the target's origin, hosting or takedown recipient.")
    if any(len(c["types"]) < 2 for c in subclusters):
        L.append("- Corroborate single-artifact sub-clusters with a second independent artifact.")
    L.append("- Passive-source (urlscan / Wayback) any input domain that failed live collection.")
    L.append("")
    L.append(banner)
    return "\n".join(L)


# =========================================================================== 2. Master evidence ledger
# Fixed column order — a stable schema the user can hand to a court/evidence workflow.
MASTER_COLUMNS = [
    "evidence_id", "first_collected", "last_collected", "case", "host", "final_url",
    "pivot_kind", "pivot_value", "extraction_confidence",
    "estimative_likelihood", "analytic_confidence",
    "corroborated", "live_hits", "note", "source_file",
]


def _rows_from_result(result: dict, case: Optional[str], source_file: Optional[str]) -> list:
    """Flatten a result into one ledger row per pivot (first/last collected both = now;
    append_master carries the earlier first_collected forward on an update)."""
    m = result.get("meta", {})
    host = m.get("host") or ""
    final_url = m.get("final_url") or m.get("source") or ""
    now = _utc_now()
    rows = []
    for p in result.get("pivots", []) or []:
        kind = p.get("kind", "")
        value = "" if p.get("value") is None else str(p.get("value"))
        hits = _live_hits(p)
        corr = bool(hits)
        terms = estimative_terms(p.get("confidence"), corr)
        rows.append({
            "evidence_id": _evidence_id(host, kind, value, case or ""),
            "first_collected": now,
            "last_collected": now,
            "case": case or "",
            "host": host,
            "final_url": final_url,
            "pivot_kind": kind,
            "pivot_value": value,
            "extraction_confidence": (p.get("confidence") or "").lower(),
            "estimative_likelihood": terms["likelihood"],
            "analytic_confidence": terms["confidence"],
            "corroborated": "yes" if corr else "no",
            "live_hits": " | ".join(hits),
            "note": (p.get("note") or "").replace("\n", " ").strip(),
            "source_file": source_file or "",
        })
    return rows


def _read_existing_csv(path: str) -> "dict[str, dict]":
    existing = {}
    if not os.path.isfile(path):
        return existing
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            eid = row.get("evidence_id")
            if eid:
                existing[eid] = row
    return existing


def _write_csv(path: str, rows_by_id: "dict[str, dict]") -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        # extrasaction="ignore" drops stray keys; restval="" fills any missing column.
        writer = csv.DictWriter(f, fieldnames=MASTER_COLUMNS, extrasaction="ignore",
                                restval="")
        writer.writeheader()
        for row in rows_by_id.values():
            writer.writerow(row)
    os.replace(tmp, path)  # atomic — never leave a half-written ledger


def _write_xlsx(path: str, rows_by_id: "dict[str, dict]") -> bool:
    try:
        from openpyxl import Workbook
    except Exception:
        return False
    wb = Workbook()
    ws = wb.active
    ws.title = "evidence"
    ws.append(MASTER_COLUMNS)
    for row in rows_by_id.values():
        ws.append([row.get(c, "") for c in MASTER_COLUMNS])
    ws.freeze_panes = "A2"
    wb.save(path)
    return True


def append_master(result: dict,
                  path: str = "evidence/master_pivots.csv",
                  case: Optional[str] = None,
                  source_file: Optional[str] = None) -> dict:
    """Append this run's pivots to a master evidence ledger, deduping on evidence_id.

    - Existing rows are read, merged with this run's rows (this run wins on collision so
      the latest collection state is reflected), and the whole file is rewritten. No row
      is ever silently dropped.
    - CSV via stdlib. If `path` ends in .xlsx and openpyxl is installed, an XLSX is
      written (a sibling .csv is always maintained too, so the ledger survives without
      openpyxl). Returns a small summary dict.
    """
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)

    new_rows = _rows_from_result(result, case, source_file)
    new_by_id = {r["evidence_id"]: r for r in new_rows}

    want_xlsx = path.lower().endswith(".xlsx")
    csv_path = (path[:-5] + ".csv") if want_xlsx else path

    merged = _read_existing_csv(csv_path)
    added = sum(1 for k in new_by_id if k not in merged)
    updated = sum(1 for k in new_by_id if k in merged)
    # This run's state wins on a repeat artifact, but preserve the ORIGINAL first_collected
    # (chain-of-custody: when the artifact was first observed) — only last_collected moves.
    for eid, row in new_by_id.items():
        prior = merged.get(eid)
        if prior and prior.get("first_collected"):
            row["first_collected"] = prior["first_collected"]
    merged.update(new_by_id)

    _write_csv(csv_path, merged)

    xlsx_written = False
    xlsx_path = None
    if want_xlsx:
        xlsx_written = _write_xlsx(path, merged)
        if xlsx_written:
            xlsx_path = path

    return {
        "csv": csv_path,
        "xlsx": xlsx_path,
        "xlsx_written": xlsx_written,
        "xlsx_requested": want_xlsx,
        "rows_added": added,
        "rows_updated": updated,
        "rows_total": len(merged),
    }


# =========================================================================== 3. MISP IOC bundle
_MISP_IDS_TYPES = {"domain", "ip-dst", "url", "x509-fingerprint-sha256", "btc", "xmr", "email-src"}


def render_misp_event(results, event_info: Optional[str] = None) -> dict:
    """Build a shareable MISP-event IOC bundle from one or many pivot_extract results.

    Maps artifacts to MISP attribute types (domain / ip-dst / x509-fingerprint-sha256 /
    btc / email-src / text / link), deduped, with registrar-privacy/boilerplate noise
    filtered out. Importable into MISP or convertible to STIX by MISP's own exporters."""
    if isinstance(results, dict):
        results = [results]
    attrs, seen = [], set()

    def add(t, v, cat, comment=""):
        v = str(v).strip().rstrip(".")
        if not v:
            return
        k = (t, v.lower())
        if k in seen:
            return
        seen.add(k)
        attrs.append({"type": t, "category": cat, "value": v,
                      "to_ids": t in _MISP_IDS_TYPES, "comment": comment})

    for r in results:
        host = (r.get("meta") or {}).get("host") or ""
        for p in r.get("pivots", []) or []:
            kind, val = p.get("kind", ""), p.get("value")
            if val is None or _is_noise_value(kind, val):
                continue
            if kind in ("domain", "urlscan_related_domain"):
                add("domain", val, "Network activity", f"{kind} ({host})")
            elif kind in ("urlscan_ip", "ip"):
                add("ip-dst", val, "Network activity", f"{kind} ({host})")
            elif kind == "tls_cert:fingerprint_sha256":
                add("x509-fingerprint-sha256", val, "Network activity", f"TLS cert ({host})")
            elif kind == "tls_cert:co_san":
                for apex in str(val).split(","):
                    add("domain", apex.strip(), "Network activity", f"co-SAN with {host}")
            elif kind == "favicon_hash":
                add("other", f"favicon-mmh3:{val}", "Payload delivery", f"favicon mmh3 ({host})")
            elif kind.startswith(("tracker:", "verification:", "saas:")):
                add("text", str(val), "External analysis", f"{kind} ({host})")
            elif kind.startswith("crypto:"):
                coin = kind.split(":", 1)[1]
                add({"btc": "btc", "xmr": "xmr"}.get(coin, "other"), val, "Financial fraud",
                    f"{kind} ({host})")
            elif kind == "email":
                add("email-src", val, "Payload delivery", f"contact/registrant ({host})")
            elif kind == "app:apk":
                add("url", val, "Payload delivery", f"APK download ({host})")
            elif kind == "app:signing_sha256":
                add("x509-fingerprint-sha256", val, "Payload delivery", f"APK signing cert ({host})")
            elif kind in ("app:android_package", "app:ios_app_id"):
                add("text", val, "Payload delivery", f"{kind} ({host})")
            elif kind.startswith("social:"):
                add("link", val, "External analysis", f"{kind} ({host})")

    hosts = sorted({(r.get("meta") or {}).get("host") for r in results
                    if (r.get("meta") or {}).get("host")})
    info = event_info or ("WebPivot IOCs — " + ", ".join(hosts[:5])
                          + (" …" if len(hosts) > 5 else ""))
    return {"Event": {"info": info, "date": _utc_now()[:10], "threat_level_id": "2",
                      "analysis": "2", "distribution": "0",
                      "Tag": [{"name": "source:WebPivot"}], "Attribute": attrs}}


# =========================================================================== CLI
def main():
    import argparse
    import glob
    import json
    import sys
    ap = argparse.ArgumentParser(
        description="Render an ICD-203 intelligence assessment from saved pivot_extract JSON.")
    ap.add_argument("json", nargs="+",
                    help="one host JSON (single-host report) or many/globbed JSONs (cluster report)")
    ap.add_argument("--cluster", action="store_true",
                    help="force the cluster report even for one file")
    ap.add_argument("--misp", metavar="PATH",
                    help="write a MISP-event IOC bundle (JSON) instead of a Markdown report")
    ap.add_argument("--case", default=None)
    ap.add_argument("--analyst", default=None,
                    help="accepted for backward compat but IGNORED — the analyst name is never "
                         "stamped on a deliverable (opsec / attribution leak)")
    ap.add_argument("--classification", default=None,
                    help="handling marking (default: the one already on --out, else TLP:AMBER)")
    ap.add_argument("-o", "--out", help="write the Markdown assessment here (else stdout)")
    a = ap.parse_args()

    paths = []
    for p in a.json:
        paths.extend(sorted(glob.glob(p)) if any(c in p for c in "*?[") else [p])
    results = []
    for p in paths:
        try:
            results.append(json.load(open(p, encoding="utf-8")))
        except Exception as e:
            print(f"[!] skip {p}: {e}", file=sys.stderr)
    if not results:
        sys.exit("no readable JSON inputs")

    if a.misp:
        event = render_misp_event(results, event_info=(f"WebPivot IOCs — {a.case}" if a.case else None))
        with open(a.misp, "w", encoding="utf-8") as f:
            json.dump(event, f, indent=2, ensure_ascii=False)
        print(f"[+] wrote MISP IOC bundle ({len(event['Event']['Attribute'])} attributes) -> {a.misp}",
              file=sys.stderr)
        return

    marking = a.classification or assessment_marking(a.out or "")
    if a.cluster or len(results) > 1:
        md = render_cluster_report(results, case=a.case, classification=marking, analyst=a.analyst)
    else:
        md = render_cia_report(results[0], case=a.case, classification=marking, analyst=a.analyst)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"[+] wrote assessment -> {a.out}", file=sys.stderr)
    else:
        print(md)


if __name__ == "__main__":
    main()
