#!/usr/bin/env python3
"""
ingest_webpivot.py — adapter: pivot_extract.py JSON  ->  attributed facts in the KB.

Turns one WebPivot collection into atomic, provenance-carrying facts and edges:
  * each shared artifact (favicon, GA4/GTM, verification token, registrant, name
    server) becomes an `indicator`/`email`/`person` entity, and the domain gets an
    attributed edge to it. Domains that share an indicator are thus auto-linked.
  * FOFA / urlscan / reverse-WHOIS live_results become edges from the DISCOVERED
    sibling domains to the same indicator, sourced to the engine that found them.
  * the raw pivot_extract JSON is copied to evidence/ so every fact is re-openable.

Idempotent: re-ingesting the same collection updates rather than duplicates.

Usage:
  python3 ingest_webpivot.py --kb knowledge cases/<case>/raw/*.json
"""
import os
import re
import sys
import json
import hashlib
import argparse
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kb_refs  # noqa: E402 — reference DATA lives in references/*.json (RULE 3)
from knowledge_base import KB, case_of_path  # noqa: E402
from noise_filters import (is_managed_dns, is_parking_favicon, is_noise_email,  # noqa: E402
                           is_noise_indicator, is_noise_tracker, is_saturated_reverse,
                           is_noise_social_handle, is_bulk_registrant, is_noise_phone,
                           is_boilerplate_comment, is_shared_infra_apex, DOM_SKELETON_MIN_TAGS,
                           is_shared_hosting_ip, social_handle, is_whois_notice,
                           canonical_org_key, is_noise_org)

# reuse the collector's validator so bad wallets — checksum failures, spec test vectors and token
# CONTRACTS (wp_crypto_refs) — can't enter via a stale raw file either. Imported from wp_extract, not
# the pivot_extract facade: one broken sibling collector must not silently fail this gate open.
try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "WebPivot", "tools"))
    from wp_extract import valid_crypto_address as _valid_wallet  # noqa: E402
except Exception:
    def _valid_wallet(label, value):   # fail-open if collector not importable
        return True
# the collectors' registrable-apex reducer: a subdomain and its apex are ONE registration, and the
# `apex:<registrable>` indicator they share is the rung-1 join that clusters them (see ingest_file)
try:
    from wp_common import _registrable  # noqa: E402
except Exception:
    def _registrable(host):
        parts = (host or "").lower().strip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "")
# the single place WHOIS history becomes OWNER links (whois_eras.py — RULE 5): a domain that
# dropped and was re-registered has every earlier registrant's contacts recorded as facts, never
# as a `registered_by` edge. Fail-open falls back to the LIVE registrant field only (no history
# correlation) rather than ever risk a prior owner becoming a clustering edge.
try:
    import whois_eras as _whois_eras  # noqa: E402
except Exception:
    class _whois_eras:
        _LIVE = {"email": "registrant_email", "name": "registrant_name",
                 "phone": "registrant_phone", "org": "registrant_org"}

        @staticmethod
        def owner_values(whois, kind):
            v = (whois or {}).get(_whois_eras._LIVE.get(kind, ""))
            return [v] if v else []

        @staticmethod
        def prior_values(whois, kind):
            return []
# CLD verdict parser — reuse the collector's one implementation (RULE 4); fail-open to a no-op
try:
    from wp_cld import verdict_of as _cld_verdict_of  # noqa: E402
except Exception:
    def _cld_verdict_of(_block):
        return None


def _cld_list_count(block):
    """Host-matched Shield rows only. A bare API count is a substring page, not a hit."""
    if not isinstance(block, dict) or block.get("error"):
        return 0
    if "matched" in block:
        return int(block["matched"] or 0)
    for key in ("items", "data", "results", "victims"):
        if isinstance(block.get(key), list):
            return len(block[key])
    return 0

# The document/image metadata base-rate filter, reused from the collector so BOTH paths agree on
# what is a tool and what is an operator. It must be re-applied here and not merely trusted from
# the pivot list, because ingest reads the raw `artifacts.docmeta` block directly: without it a PDF
# whose Producer is "Microsoft Word" would edge together every unrelated domain that ever hosted a
# Word-made document — the exact false-cluster class this repo's noise layer exists to prevent.
# Fails CLOSED (drop the value) rather than open: a missed edge costs a lead, a false edge costs
# an investigation.
try:
    from wp_docmeta import is_generic as _doc_generic  # noqa: E402
except Exception:
    def _doc_generic(key, value):
        print("[ingest] WARNING: wp_docmeta not importable — document/image metadata will NOT be "
              "ingested (cannot tell a tool string from an operator).", file=sys.stderr)
        return True

# CDN/cloud classifier — a domain's Cloudflare/Fastly edge IP is NOT its operator host, so a
# `hosted_on` edge to it would be noise. Reused from WebPivot; fail-open (treat unknown as origin —
# --strong prevalence gating still drops any IP shared by too many domains).
try:
    from wp_analyze import classify_ip as _classify_ip  # noqa: E402
except Exception:
    def _classify_ip(ip):
        return {"ip": ip, "cdn": None, "provider": None, "kind": "unknown"}


# Tradecraft layers (named kits, bank accounts, wallet drainers) — every one is KIT rung (RULE 5):
# written with add_fact only. The rung table decides, so the class is read through rung_for; the
# bank-account KB key comes from selector_types so a selector, a fact and the cross-case index
# all spell one account the same way. Fail CLOSED: no key, no fact; unknown rung -> kit.
try:
    from wp_kitsig import cld_family_matches as _cld_family_matches, offer_pivot as _kit_offer  # noqa: E402
except Exception:
    def _cld_family_matches(_block):
        return []

    def _kit_offer(_m):
        return False
try:
    from wp_extract import web3_verdict_label as _web3_label  # noqa: E402 — the one wording
    from wp_extract import drainer_contracts as _drainer_contracts  # noqa: E402 — the one rule
except Exception:
    def _web3_label(verdict):
        return ("suspected drainer pattern (untested heuristic)" if verdict == "suspected-drainer"
                else "web3 site (wallet-connect library only)")

    def _drainer_contracts(web3):
        w3 = web3 if isinstance(web3, dict) else {}
        if w3.get("verdict") != "suspected-drainer":
            return set()
        return {str(c).lower() for c in (w3.get("contracts") or []) if c}
try:
    _TOOLS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _TOOLS_DIR not in sys.path:
        sys.path.append(_TOOLS_DIR)
    from selector_types import bank_account_key as _bank_key, rung_for as _rung_for  # noqa: E402
except Exception:
    def _bank_key(_value, country="", bank_id=""):
        return None

    def _rung_for(_rc):
        return "kit"


def _is_ipaddr(s):
    """True only for a real IPv4/IPv6 literal — guards against pdns records whose A/AAAA rdata is a
    hostname (CNAME chains / mislabeled rrtype), which must never become an `ip:<domain>` node."""
    try:
        ipaddress.ip_address((s or "").strip())
        return True
    except ValueError:
        return False


def _ip_is_cdn(ip):
    try:
        return _classify_ip(ip).get("cdn") is True
    except Exception:
        return False


def _epoch_day(v):
    """A passive-DNS time_first/time_last → 'YYYY-MM-DD'. Accepts unix epoch (int/str) or ISO."""
    if v is None or v == "":
        return None
    try:
        return datetime.fromtimestamp(int(float(v)), timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, TypeError, OSError):
        return str(v)[:10] or None

COLLECTOR = "webpivot/pivot_extract"

_IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:[:_]\d+)?$")

# ---------------------------------------------------------------- reference data (RULE 3)
# Every registrant-noise denylist below is DATA in references/registrant_noise.json — the SAME
# file clean_kb.py, hypothesize.py and ingest_report.py read. Before it existed these lists were
# pasted into each of those modules and drifted, so a proxy one module knew about kept slipping
# through another. Add a value there; never re-paste a list into a module.
_RN_FALLBACK = {
    "org_suffixes": (" ltd", " llc", " inc", " corp", " gmbh", " limited", " group", " company"),
    "name_junk": ("registrant state", "registrant country", "reactivation period",
                  "pending delete", "redemption period"),
    "role_name_placeholders": ("domain admin", "domain administrator", "registrant", "admin",
                               "administrator", "hostmaster", "not available", "unknown"),
    "privacy_markers": ("privacy", "redacted", "whoisguard", "data protected", "withheld",
                        "not disclosed", "domains by proxy"),
    "proxy_email_domains": ("godaddy.com", "namecheap.com", "domainsbyproxy.com",
                            "withheldforprivacy.com", "privacyprotect.org"),
}
_RN = kb_refs.load_ref(kb_refs.ref_path(__file__, "registrant_noise.json"), _RN_FALLBACK)
# BinaryPivot labels that stay facts on the sample, never clustering edges (rungs.json).
_BIN_FACT_ONLY_FALLBACK = {"binary_fact_only_trackers": [
    "app_backend_host", "app_c2_endpoint",
    "rea_go_module", "rea_dart_package", "rea_flutter_libapp", "rea_managed_mvid",
    "rea_btc_wallet", "rea_eth_wallet", "rea_tron_wallet", "rea_firebase_host", "rea_s3_bucket",
    "rea_google_api_key", "rea_telegram", "rea_whatsapp", "rea_email", "rea_onion"]}
BINARY_FACT_ONLY_TRACKERS = frozenset(kb_refs.load_ref(
    kb_refs.ref_path(__file__, "rungs.json"), _BIN_FACT_ONLY_FALLBACK)["binary_fact_only_trackers"])

# corporate suffixes → the registrant is an ORG, not a natural person (route to type 'org')
_ORG_SUFFIX = tuple(_RN["org_suffixes"])
# WHOIS field-label / status junk mis-captured as a registrant name
_NAME_JUNK = tuple(_RN["name_junk"])


def _is_ip_host(host):
    return bool(_IP_HOST_RE.match((host or "").strip()))


def _host_of(url):
    """Bare lowercase hostname of a URL (asset-layer backends arrive as full URLs).
    Tolerates protocol-relative '//host/path' and a bare host with no scheme."""
    u = (url or "").strip()
    if not u:
        return ""
    if u.startswith("//"):
        u = "https:" + u
    elif "://" not in u:
        u = "https://" + u
    try:
        netloc = urlparse(u).netloc
    except Exception:
        return ""
    host = netloc.split("@")[-1].split(":")[0].strip().lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


_NAME_MISPARSE_RE = re.compile(r"@|\+?\d[\d .()-]{6,}\d|\|")   # an e-mail, a phone, a `VALUE|DOMAIN` field


def _name_kind(nm):
    """Classify a registrant name → 'org' | 'person' | None(junk). Whitespace is collapsed before
    the junk-label match ('REACTIVATION  PERIOD'), and a value carrying an e-mail address, a phone
    number or a `|` is a mis-split WHOIS line, never a name."""
    s = " ".join((nm or "").split()).lower()
    if not s or any(j in s for j in _NAME_JUNK) or _NAME_MISPARSE_RE.search(s):
        return None
    if any(suf in " " + s for suf in _ORG_SUFFIX):
        return "org"
    return "person"

# artifact class -> (relationship, confidence)  — encodes attribution weight
REL = {
    "google_analytics_ga4": ("uses_analytics", "high"),
    "google_analytics_ua":  ("uses_analytics", "high"),   # Universal Analytics (historical, owner-tied)
    "google_tag_manager":   ("uses_analytics", "high"),
    "adsense":              ("uses_adsense",   "high"),
    "facebook_pixel":       ("uses_pixel",     "high"),
    "yandex_metrica":       ("uses_analytics", "high"),
}
# DATA: references/registrant_noise.json -> privacy_markers / proxy_email_domains
_PRIV = tuple(_RN["privacy_markers"])
_PROXY_DOM = tuple(_RN["proxy_email_domains"])

# Generic registrant ROLE placeholders. Distinct from _PRIV, which matches privacy-SIGNALLING
# words ("privacy", "redacted", "withheld"). These strings contain no such word, so _PRIV misses
# them — yet they are boilerplate emitted by registrars in place of a registrant, shared across
# unrelated customers. Left unfiltered, `Domain Admin` becomes a high-confidence
# `registered_by -> person` edge and merges every domain whose registrar used that placeholder.
#
# Matched on the NORMALISED form (lowercased, punctuation stripped, whitespace collapsed) and
# EXACTLY, never as a substring — a substring rule would eat legitimate registrant orgs such as
# "Admin Solutions GmbH" or "Domain Manager Services Ltd". Exactness is the safety property here:
# over-filtering silently destroys real attribution, which is the costlier direction.
# DATA: references/registrant_noise.json -> role_name_placeholders
_ROLE_NAME_PLACEHOLDERS = frozenset(_RN["role_name_placeholders"])


def _norm_name(v):
    """Lowercase, drop punctuation, collapse whitespace — so 'Domain Admin.', 'DOMAIN  ADMIN'
    and 'domain-admin' all normalise to 'domain admin'."""
    s = (v or "").lower()
    s = "".join(c if (c.isalnum() or c.isspace()) else " " for c in s)
    return " ".join(s.split())


def _is_role_placeholder(v):
    """True if a WHOIS registrant NAME is a generic role/boilerplate placeholder rather than an
    identity. Such a name must never become a `registered_by` clustering edge."""
    return _norm_name(v) in _ROLE_NAME_PLACEHOLDERS


# DATA: references/registrant_noise.json -> name_honorifics (leading courtesy tokens)
_NAME_HONORIFICS = frozenset(str(x).lower() for x in (_RN.get("name_honorifics") or ()))


def canonical_person(nm):
    """ONE person node per registrant across the forms different registrars emit: strip leading
    honorifics ('Ông Trần Văn Example' → 'Trần Văn Example'), collapse whitespace, Title-Case the
    result so 'TRẦN VĂN EXAMPLE' and 'trần văn example' key the same node as 'Trần Văn Example'.
    Before this the same registrant was three KB nodes and its estate shattered into components."""
    toks = " ".join(str(nm or "").split()).split(" ")
    while len(toks) > 1 and toks[0].lower().rstrip(".") in _NAME_HONORIFICS:
        toks = toks[1:]
    s = " ".join(toks)
    if len(toks) == 1 and s.isupper():
        return s                            # a single ALL-CAPS token is an acronym/brand, keep it
    return s.title() if s else s


def _is_privacy(v):
    s = (v or "").strip().lower()
    if not s or s.startswith("http"):
        return True
    if any(m in s for m in _PRIV):
        return True
    if s.startswith(("abuse@", "hostmaster@", "noc@", "postmaster@")):
        return True
    if "@" in s and s.split("@", 1)[1] in _PROXY_DOM:
        return True
    if any(0x80 <= ord(c) <= 0x9f for c in s):  # mojibake
        return True
    return False


def _day(iso):
    return (iso or "")[:10] or datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _resolved_ip_edges(kb, host, lr, observed, ev, approved=None):
    """Emit `domain host --hosted_on--> indicator ip:<ip>` for the domain's resolved IPs, so a
    domain graph-links to the IP box (and thus to its co-tenants). Carries the hosting time window
    when passive DNS supplies it. CDN/cloud edge IPs are dropped (not the operator's host). Merges
    live-DNS ('now') and CIRCL passive-DNS (historical, time-windowed) into one edge per IP.

    `lr` is the `domain` pivot's live_results: dns.ips (+ip_classification), pdns.records
    (rrtype/rdata/time_first/time_last), passivedns.ips."""
    today = (observed or "")[:10]
    ips = {}   # ip -> {first, last, via:set}

    def _note(ip, first, last, via):
        m = ips.setdefault(ip, {"first": None, "last": None, "via": set()})
        for f in (first,):
            if f and (m["first"] is None or f < m["first"]):
                m["first"] = f
        for l in (last,):
            if l and (m["last"] is None or l > m["last"]):
                m["last"] = l
        m["via"].add(via)

    # live A/AAAA records — classification already computed by enrich_live
    dns = lr.get("dns") or {}
    cls = {c.get("ip"): c for c in (dns.get("ip_classification") or [])}
    for ip in dns.get("ips") or []:
        ip = (ip or "").strip()
        if not _is_ipaddr(ip) or (cls.get(ip) or {}).get("cdn") is True:
            continue
        _note(ip, today, today, "live_dns")

    # CIRCL passive DNS — historical hosting with a real time window
    for rec in ((lr.get("pdns") or {}).get("records") or []):
        if rec.get("rrtype") not in ("A", "AAAA"):
            continue
        ip = (rec.get("rdata") or "").strip()
        if not _is_ipaddr(ip) or _ip_is_cdn(ip):   # A/AAAA rdata can still be a CNAME target — reject non-IPs
            continue
        _note(ip, _epoch_day(rec.get("time_first")) or today,
              _epoch_day(rec.get("time_last")) or today, "pdns")

    # HackerTarget passive DNS — origin IPs, no timing
    for ip in ((lr.get("passivedns") or {}).get("ips") or []):
        ip = (ip or "").strip()
        if not _is_ipaddr(ip) or _ip_is_cdn(ip):
            continue
        _note(ip, today, today, "passivedns")
    # MERGED ORIGIN HISTORY (enrich_live → wp_origin_history): SecurityTrails / Validin / urlscan
    # hostname index / Webamon / passive-SSL / keyless urlscan scans, already classified. Its `origin`
    # rows add dated hosting windows; its cdn / parking / bogon verdicts (ASN- and org-aware, so they
    # catch Akamai / Imperva / DDoS-Guard / parking farms the CIDR index misses) veto an edge any
    # other source above proposed. A raw collected before the sweep existed has no stored block — it
    # is computed from the same raw blocks (wp_origin_history.block_for), so older cases keep the
    # ASN/org-aware veto too. `undetermined` (no CDN range cache) and `invalid` never veto: an
    # unavailable classifier is not evidence that an address is shared.
    try:
        import wp_origin_history  # noqa: WPS433
        oh = wp_origin_history.block_for(lr, None, host)
    except Exception:  # noqa: BLE001
        oh = lr.get("origin_history") if isinstance(lr.get("origin_history"), dict) else {}
    not_origin = set()
    for row in oh.get("ips") or []:
        ip = str(row.get("ip") or "").strip()
        if not _is_ipaddr(ip):
            continue
        if row.get("status") != "origin":
            if row.get("status") in ("cdn", "parking", "bogon", "ambiguous"):
                not_origin.add(ip)
            continue
        _note(ip, row.get("first_seen"), row.get("last_seen"),
              "history:" + "+".join(s for s in row.get("sources") or [] if s != "live_dns"))

    # SHARED HOSTING: the same pivot's IP-reverse blocks (FOFA / passive-DNS / DNSLytics) say how many
    # apexes answer on each IP. Above the shared-hosting bound the IP is a landlord — co-tenancy, not
    # ownership — so it is recorded as a FACT on the domain (kept as evidence, never a cluster edge).
    # Same number the frontier uses to hold co-tenants back (noise_filters.SHARED_HOSTING_MAX_COHOSTS).
    # an edge the analyst's approval covers (this host is an approved co-tenant, or a case host of an
    # approved box) is not held back by the landlord rule — the approval is the evidence
    _ok = lambda ip: False  # noqa: E731
    if approved:
        try:
            import wp_origin_history  # noqa: WPS433
            _ok = lambda ip: wp_origin_history.approval_allows(approved, host, ip)  # noqa: E731
        except Exception:  # noqa: BLE001
            pass
    landlords = {k: v for k, v in _shared_hosting_ips_from_lr(lr).items() if not _ok(k)}
    n = 0
    for ip, m in ips.items():
        if ip in not_origin:
            continue
        if ip in landlords:
            kb.add_fact("domain", host, "shared_hosting_ip",
                        f"{ip} ({landlords[ip]} co-tenant apexes) — shared/bulk hosting, not an owner link",
                        "webpivot", "webpivot/dns", observed, "low", ev)
            continue
        attrs = {"first_seen": m["first"] or today, "last_seen": m["last"] or today,
                 "via": ",".join(sorted(m["via"]))}
        kb.add_edge("domain", host, "hosted_on", "indicator", f"ip:{ip}",
                    "webpivot", "webpivot/dns", observed, "medium", ev, attrs=attrs,
                    valid_from=attrs["first_seen"], valid_until=attrs["last_seen"])
        n += 1
    return n


def _shared_hosting_ips_from_lr(lr):
    """{ip: cohost_count} for every IP-reverse block on a domain pivot whose distinct-apex count (or
    truncated total) exceeds the shared-hosting bound. Row shapes: FOFA results (host/ip/domain),
    passive-DNS hosts, DNSLytics domains; the IP comes from the block, a row, or the query term."""
    out = {}
    for key in ("fofa_ip_reverse", "pdns_ip_reverse", "dnslytics_reverseip"):
        blk = lr.get(key) or {}
        if not isinstance(blk, dict):
            continue
        rows = blk.get("results") or blk.get("hosts") or blk.get("domains") or []
        if not rows:
            continue
        ip = str(blk.get("ip") or "").strip()
        for row in rows:
            if ip:
                break
            if isinstance(row, dict) and row.get("ip"):
                ip = str(row["ip"]).strip()
        if not ip:
            m = re.search(r'ip="?([0-9a-fA-F:.]+)"?', str(blk.get("query") or ""))
            ip = m.group(1) if m else ""
        if not ip:
            continue
        names = set()
        for row in rows:
            raw = (row.get("domain") or row.get("host") or "") if isinstance(row, dict) else row
            nd = _norm_domain(str(raw).split(":", 1)[0])
            if nd and not _is_ip_host(nd):
                names.add(_registrable(nd))
        total = blk.get("total") if isinstance(blk.get("total"), int) else 0
        count = max(len(names), total if total > len(rows) else 0)
        if is_shared_hosting_ip(count):
            out[ip] = count
    return out


def _norm_domain(hd):
    """Normalize a co-tenant host to a bare registrable-ish domain: drop scheme/port/path/www."""
    hd = (hd or "").strip().lower()
    hd = re.sub(r"^[a-z]+://", "", hd).split("/")[0].split(":")[0]
    return hd[4:] if hd.startswith("www.") else hd


def _ingest_ip(kb, d, meta, ip, observed, day):
    """Ingest an IPPivot result (meta.kind=='ip'). The IP becomes an `indicator` node `ip:<ip>`;
    co-hosted domains get a `hosted_on` edge to it, so domains sharing an origin IP auto-cluster
    exactly like a shared favicon (union-find keys on domain→indicator edges). For a NOISE provider
    (shared CDN/cloud/hosting) co-tenancy is NOT ownership, so those are recorded as facts only —
    never clustering edges. ASN/org/ports/PTR/git-servers/provenance are attached as facts."""
    art = (d.get("artifacts") or {}).get("ip_intel") or {}
    ev = kb.save_evidence("webpivot-ip", ip, d, day)
    ind = f"ip:{ip}"
    kb.touch("indicator", ind, observed)
    n = 1

    ii = art.get("ipinfo") or {}
    # rotating cloud address (wp_origin_history.rotating_cloud_verdict): ports/services and labels a
    # scan corpus saw here may be another customer's — only labels seen with a certificate naming a
    # case host bind; the rest stay low-confidence facts
    rotating = art.get("rotating_cloud") or {}
    rot_bound = set(rotating.get("bound_labels") or [])
    for attr, val, conf in (("asn", ii.get("asn"), "high"), ("org", ii.get("org_name"), "high"),
                            ("ptr", art.get("ptr"), "medium"),
                            ("ports", ",".join(art.get("ports") or []), "low" if rotating else "medium"),
                            ("services", ", ".join(art.get("services") or []), "low")):
        if val:
            kb.add_fact("indicator", ind, attr, val, "webpivot", COLLECTOR, observed, conf, ev)
            n += 1
    if rotating:
        kb.add_fact("indicator", ind, "rotating_cloud",
                    f"{rotating.get('provider')}: {'bound' if rotating.get('bound') else 'not bound'} "
                    f"— {rotating.get('why') or ''}"[:400],
                    "webpivot", COLLECTOR, observed, "medium", ev)
        n += 1
    if meta.get("provenance"):
        kb.add_fact("indicator", ind, "provenance", meta["provenance"][:400],
                    "webpivot", COLLECTOR, observed, "high", ev)
        n += 1
    # exposed operator git servers (case-specific, high attribution value)
    for label, g in (art.get("git_servers") or {}).items():
        detail = " ".join(x for x in (g.get("url"),
                          ("%s/%s" % (g.get("owner"), g.get("repo"))) if g.get("repo") else None,
                          ("fronted_by=%s" % g["fronted_by"]) if g.get("fronted_by") else None) if x)
        kb.add_fact("indicator", ind, f"git_server:{label}", detail,
                    "webpivot", COLLECTOR, observed, "high", ev)
        n += 1

    noise = bool(art.get("noise"))
    # co-hosted / historical co-tenant domains (FOFA reverse + urlscan history)
    cohosts, seen = [], set()
    for hd in (list(art.get("co_hosted_domains") or []) + list(art.get("urlscan_cotenants") or [])):
        nd = _norm_domain(hd)
        if nd and not _is_ip_host(nd) and nd not in seen:
            seen.add(nd)
            cohosts.append(nd)
    # Two more reasons co-tenancy is not ownership: more distinct apexes than the shared-hosting bound
    # (the same number the frontier uses), and origin_context's hold flag — a box the case's hosts used
    # only HISTORICALLY (today's tenants may have moved in after ours left) or a DDoS-proxy-or-host
    # network (`ambiguous`: the tenants may be other customers behind one protection edge).
    ctx = meta.get("origin_context") or {}
    stale = bool(ctx.get("hold_cotenants", ctx.get("stale")) or ctx.get("ambiguous"))
    # second look with the box's OWN network (the IP lookup's ASN/org): an edge, parking or
    # proxy-or-host network that history sources could not name never links its tenants
    try:
        import wp_origin_history  # noqa: WPS433
        if wp_origin_history.collected_verdict(ip, art).get("status") in ("cdn", "parking", "bogon", "ambiguous"):
            stale = True
        # a case ORIGIN on a cloud/VPS network the IP lookup flags as hosting: with a recent tenancy
        # and no more than vps_auto_max_cotenants other apexes its tenants ARE linked (the analyst's
        # rule); above that they stay facts until approved. Same count as the frontier.
        if noise and ctx and not stale and wp_origin_history.is_vps_origin(ip, art):
            _apx, count = wp_origin_history.cotenant_count(
                art, cohosts, exclude=ctx.get("hosts") or (),
                is_noise=lambda a: is_shared_infra_apex(a) or is_managed_dns(a))
            if count <= wp_origin_history.VPS_AUTO_MAX_COTENANTS:
                noise = False
    except Exception:  # noqa: BLE001 — optional classifier: degrade to the flags above
        pass
    landlord = is_shared_hosting_ip(len({_registrable(c) for c in cohosts}))
    # the analyst approved THESE co-tenants (state.json approved_cohosts): link exactly them, past the
    # VPS and shared-hosting bounds — never past a stale / ambiguous / edge verdict. Every other site
    # on the box keeps the rules above (the automatic decision was made on the WHOLE tenant set).
    ok_domains = set(meta.get("cohost_approved_domains") or []) if not stale else set()
    try:
        import wp_origin_history  # noqa: WPS433
        _unit = wp_origin_history._apex       # the approval record's own reduction (tenant-aware)
    except Exception:  # noqa: BLE001
        _unit = _registrable
    if ctx:
        kb.add_fact("indicator", ind, "origin_of",
                    f"{', '.join(ctx.get('hosts') or [])} ({ctx.get('era')}, "
                    f"{ctx.get('first_seen') or '?'}..{'now' if ctx.get('live') else ctx.get('last_seen') or '?'}"
                    f"; via {', '.join(ctx.get('sources') or [])})",
                    "webpivot", COLLECTOR, observed, "medium", ev,
                    valid_from=ctx.get("first_seen"),
                    valid_until=None if ctx.get("live") else ctx.get("last_seen"))
        n += 1
    for nd in cohosts:
        if rotating and nd not in rot_bound:
            # another tenant's label on a rotating cloud address — never an edge, never approvable
            kb.add_fact("indicator", ind, "co_tenant", nd, "webpivot", COLLECTOR, observed, "low", ev)
        elif _unit(nd) in ok_domains or not (noise or stale or landlord):
            # origin box (or an approved co-tenant) — cluster it on the ip: indicator
            kb.add_edge("domain", nd, "hosted_on", "indicator", ind,
                        "fofa/urlscan", "webpivot/ip", observed, "medium", ev)
        else:
            # shared provider / stale tenancy / landlord — co-tenancy is not ownership; keep as a fact
            kb.add_fact("indicator", ind, "co_tenant", nd, "webpivot", COLLECTOR, observed, "low", ev)
        n += 1

    # self-hosted mail domain (managed providers already filtered out in build_ip_result)
    mail = art.get("mail") or {}
    if mail and mail.get("mx") and not mail.get("managed"):
        for md in mail.get("mail_domains") or []:
            nd = _norm_domain(md)
            if nd and not _is_ip_host(nd):
                kb.add_edge("domain", nd, "hosted_on", "indicator", ind,
                            "webpivot", COLLECTOR, observed, "medium", ev)
                n += 1
    return n


def _ingest_paths(kb, d, meta, host, observed, ev):
    """The URL PATH as a clustering indicator — `path_kit:<kit>`.

    Standard clustering hangs off the hostname. An operator who has noticed that buys a pool of
    disposable hosts and selects which branded template a victim sees by the URL PATH instead:
    `host-a/<kit>/`, `host-b/<kit>/`, `host-c/<kit>/`. Nothing at host level connects those, so
    without this edge they ingest as three unrelated one-domain cases. With it they land in one
    cluster keyed on the kit directory — the one string the operator cannot randomise without
    rebuilding their own routing.

    Weight is deliberately MEDIUM and the relation is `serves_kit`, not `same_operator`: a shared
    kit directory is SAME-KIT evidence, exactly like a shared white-label platform artifact. Two
    resellers of one kit have the same directory names. It is a strong collection lead; the
    operator claim needs a second, independent artifact class.

    A generic path emits nothing — `wp_paths.kit_segment()` applies the base-rate denylist, so
    `/login` and `/assets` never become an edge. That guard is the whole reason this is safe."""
    kit = (meta.get("kit") or "").strip().lower()
    if not kit:
        return 0
    ind = f"path_kit:{kit}"
    kb.touch("indicator", ind, observed)
    kb.add_fact("indicator", ind, "kind", "url_path_kit", "webpivot", COLLECTOR, observed,
                "high", ev)
    kb.touch("domain", host, observed)
    kb.add_edge("domain", host, "serves_kit", "indicator", ind, "webpivot", COLLECTOR,
                observed, "medium", ev)
    n = 1
    # The full path is a FACT on the domain, not an edge: two hosts serving the same kit at
    # different depths are still the same kit, and clustering on the deep path would split them.
    if meta.get("url_path"):
        kb.add_fact("domain", host, "url_path", meta["url_path"], "webpivot", COLLECTOR,
                    observed, "high", ev)
    if meta.get("path_template"):
        kb.add_fact("domain", host, "path_template", meta["path_template"], "webpivot",
                    COLLECTOR, observed, "medium", ev)
    # Which market the template was localised for — target-selection evidence, never a cluster key
    # (every kit in a country shares its locale segment).
    if meta.get("locale"):
        kb.add_fact("domain", host, "path_locale", meta["locale"], "webpivot", COLLECTOR,
                    observed, "low", ev)
    return n


def _ingest_tradecraft(kb, d, art, host, observed, ev):
    """Named kits, ChongLuaDao PhaaS families, receiving bank accounts and the web3 drainer surface.

    Every row here is KIT rung (SKILL.md RULE 5): add_fact only — never an edge, never a cluster
    member, never an operator lead. A named kit is lineage (kits are sold and cloned); a `commodity`
    match is stored as noise context (`kit_signature_context`) and never offered as a pivot. A bank
    account is rented and shared by mule networks, so two hosts sharing one stay in DIFFERENT
    clusters; its `bank:` key is written as a fact so the cross-case index and the KB name one
    account the same way. The drainer verdict is an untested heuristic and is stored with its
    label saying so; the contracts beside approval calls are drainer-contract candidates (rung
    wallet.drainer_contract). The account-holder name never reaches the KB."""
    n = 0
    kits = [m for m in (art.get("kit_matches") or []) if isinstance(m, dict) and m.get("rule_id")]
    for piv in d.get("pivots") or []:
        if piv.get("kind") == "domain" and piv.get("value") == host:
            cld = (piv.get("live_results") or {}).get("cld")
            if isinstance(cld, dict):
                kits += _cld_family_matches(cld.get("phaas"))
            break
    for m in kits:
        offer = _kit_offer(m)
        val = {"rule_id": m["rule_id"], "name": m.get("name") or m["rule_id"],
               "kind": m.get("kind") or "kit", "prevalence": m.get("prevalence") or "commodity",
               "matched": [str(x) for x in (m.get("matched") or [])][:12],
               "rung_class": "kit_link", "offer_pivot": offer}
        kb.add_fact("domain", host, "kit_signature" if offer else "kit_signature_context", val,
                    "cld" if m.get("source") == "cld" else "webpivot", COLLECTOR, observed,
                    "medium" if offer else "low", ev)
        n += 1
    for acct in art.get("payment_accounts") or []:
        if not isinstance(acct, dict):
            continue
        key = _bank_key(acct.get("account") or "", country=acct.get("country") or "",
                        bank_id=acct.get("bank_id") or "")
        if not key:
            continue
        kb.add_fact("domain", host, "payment_account", key, "webpivot", COLLECTOR, observed,
                    "medium", ev)
        kb.add_fact("indicator", key, "kind", "bank_account", "webpivot", COLLECTOR, observed,
                    "high", ev)
        kb.add_fact("indicator", key, "seen_on", host, "webpivot", COLLECTOR, observed, "medium", ev)
        for attr in ("rail", "bank_name"):
            if acct.get(attr):
                kb.add_fact("indicator", key, attr, str(acct[attr]), "webpivot", COLLECTOR,
                            observed, "medium", ev)
        n += 1
    w3 = art.get("web3") if isinstance(art.get("web3"), dict) else {}
    if w3.get("verdict") in ("web3-site", "suspected-drainer"):
        kb.add_fact("domain", host, "web3_verdict", w3.get("label") or _web3_label(w3["verdict"]),
                    "webpivot", COLLECTOR, observed, "low", ev)
        for reason in (w3.get("reasons") or [])[:20]:
            kb.add_fact("domain", host, "web3_reason", str(reason)[:200], "webpivot", COLLECTOR,
                        observed, "low", ev)
        n += 1
    _dc = _drainer_contracts(w3)              # only a suspected-drainer page has drainer contracts
    for addr in [a for a in (w3.get("contracts") or []) if str(a).lower() in _dc][:20]:
        kb.add_fact("domain", host, "drainer_contract_candidate",
                    {"chain": "eth", "address": str(addr), "rung_class": "wallet.drainer_contract"},
                    "webpivot", COLLECTOR, observed, "low", ev)
        n += 1
    return n


def _ingest_cloud_lb(kb, art, host, observed, ev):
    """A CNAME from a collected host to a cloud load balancer whose leading label the customer chose
    (`<name>-<digits>.<region>.elb.amazonaws.com`; wp_origin_history.lb_owner_label) is an
    owner-chosen string about the subject: recorded as a `cloud_lb_name` FACT, never an edge — the
    provider's suffix is shared by every customer and another customer may pick the same name."""
    try:
        import wp_origin_history  # noqa: WPS433
    except Exception:  # noqa: BLE001 — optional classifier: nothing recorded
        return 0
    n, seen = 0, set()
    for entry in art.get("cnames") or []:
        for hop in (entry or {}).get("chain") or []:
            lb = wp_origin_history.lb_owner_label(hop)
            if not lb or lb["host"] in seen:
                continue
            seen.add(lb["host"])
            via = str((entry or {}).get("host") or host)
            kb.add_fact("domain", host, "cloud_lb_name",
                        f"{lb['provider']}:{lb['name']} region={lb['region'] or '?'} "
                        f"(CNAME {via} -> {lb['host']})",
                        "webpivot", COLLECTOR, observed, "medium", ev)
            n += 1
    return n


def _ingest_ads(kb, d, meta, host, observed, ev):
    """The ADVERTISING layer as clustering indicators — `ads_advertiser:<AR…>`, `ads_campaign:<id>`.

    An advertiser id is the only artifact in this collector that identifies a PAYER. To run Google
    ads the operator passed identity verification and put a card on file, so `ads_advertiser:` is a
    verified, billed account — and unlike a favicon or a template, it is not something a second
    operator can copy off the first. Every domain that account advertised gets an edge to the same
    indicator, which is what makes them cluster.

    Two guards, both of which fail toward LOSING a link rather than inventing one:

      - `agency_shaped` (from `clustering_policy.agency_domain_threshold`) marks an advertiser whose
        creatives point at many unrelated domains. That is a media buyer or affiliate network buying
        traffic FOR others, and fusing its clients into one operator would be the same mistake as
        clustering on a shared white-label platform. Those co-advertised domains are recorded as
        FACTS on the indicator, never as edges, so they stay visible as leads without joining a
        cluster.
      - the campaign OBJECT ids (`campaignid`/`adgroupid`/`creative`) are short integers, so they get
        the medium weight their base rate deserves.

    Cloaking is deliberately NOT an indicator. It is a property of one page — this host serves paid
    clicks a different page than everyone else — so it lands as a high-confidence FACT on the domain.
    It is evidence of intent, not of identity, and an indicator would cluster every cloaking site on
    the internet into one operator."""
    n = 0
    adv_block = d.get("advertising") or {}
    for adv in adv_block.get("advertisers") or []:
        aid = (adv.get("advertiser_id") or "").strip()
        if not aid:
            continue
        agency = bool(adv.get("agency_shaped"))
        ind = f"ads_advertiser:{aid}"
        kb.touch("indicator", ind, observed)
        kb.add_fact("indicator", ind, "kind", "google_ads_advertiser", "webpivot", COLLECTOR,
                    observed, "high", ev)
        if adv.get("advertiser"):
            # The verified legal name — the string that takes this out of infrastructure and into a
            # corporate registry. Kept on the indicator so every domain in the cluster inherits it.
            kb.add_fact("indicator", ind, "funded_by", adv["advertiser"], "webpivot", COLLECTOR,
                        observed, "high", ev)
        for k in ("first_shown", "last_shown"):
            if adv.get(k):
                kb.add_fact("indicator", ind, k, adv[k], "webpivot", COLLECTOR, observed,
                            "medium", ev)
        kb.add_edge("domain", host, "advertised_by", "indicator", ind, "webpivot", COLLECTOR,
                    observed, "medium" if agency else "high", ev,
                    valid_from=adv.get("first_shown"), valid_until=adv.get("last_shown"))
        n += 1
        if agency:
            kb.add_fact("indicator", ind, "agency_shaped",
                        adv.get("agency_note") or "many unrelated target domains", "webpivot",
                        COLLECTOR, observed, "high", ev)
        for peer in adv.get("target_domains") or []:
            peer = _norm_domain(peer)
            if not peer or peer == host or _is_ip_host(peer):
                continue
            if agency:
                kb.add_fact("indicator", ind, "co_advertised", peer, "webpivot", COLLECTOR,
                            observed, "low", ev)
            else:
                kb.touch("domain", peer, observed)
                kb.add_edge("domain", peer, "advertised_by", "indicator", ind, "webpivot",
                            COLLECTOR, observed, "medium", ev)
            n += 1

    # Campaign object ids come through as pivots (`ads:campaignid` and friends) rather than as a
    # block, because they are read off the URL and exist even when no key resolved an advertiser.
    for piv in d.get("pivots") or []:
        # str(): a pivot value is not always a string (favicon_hash is an int), and this loop sees
        # every pivot before it filters down to the `ads:` ones.
        kind, val = (piv.get("kind") or ""), str(piv.get("value") or "").strip()
        if not val or not kind.startswith("ads:") or kind in ("ads:paid_arrival", "ads:cloaking",
                                                              "ads:advertiser", "ads:advertiser_id",
                                                              "ads:co_advertised_domain"):
            continue
        ind = f"ads_campaign:{kind.split(':', 1)[1]}={val}"
        kb.touch("indicator", ind, observed)
        kb.add_fact("indicator", ind, "kind", "google_ads_campaign_object", "webpivot", COLLECTOR,
                    observed, "medium", ev)
        kb.add_edge("domain", host, "ran_campaign", "indicator", ind, "webpivot", COLLECTOR,
                    observed, "medium", ev)
        n += 1

    cloak = (meta.get("cloaking") or {})
    if cloak.get("verdict") == "divergent":
        kb.add_fact("domain", host, "cloaking", "click_keyed: serves paid-click traffic different "
                    "content than plain visitors", "webpivot", COLLECTOR, observed, "high", ev)
        if cloak.get("unlock_url"):
            kb.add_fact("domain", host, "cloaking_unlock_url", cloak["unlock_url"], "webpivot",
                        COLLECTOR, observed, "high", ev)
        n += 1
    elif cloak.get("verdict") in ("dynamic", "identical"):
        # Recorded so a later reader knows the probe RAN and what it found — an absent fact and a
        # negative result must not look the same.
        kb.add_fact("domain", host, "cloaking_probe", cloak["verdict"], "webpivot", COLLECTOR,
                    observed, "medium", ev)
        n += 1
    return n


def _ingest_impersonation(kb, d, meta, host, observed, day):
    """Ingest an ImpersonationHunt result (meta.kind=='impersonation'). The seed's brand keyword
    becomes an `indicator brand:<label>`; the seed and every CONFIRMED lookalike get an edge to it,
    so a brand and its typosquats/TLD-swaps cluster together (union-find keys on domain→indicator
    edges, exactly like a shared favicon). Resolved lookalikes also get a `hosted_on` edge to their
    IP indicator, reusing the same IP-clustering IPPivot uses. The unregistered watchlist is NOT
    ingested — non-existent NRDs aren't infrastructure yet, so they'd only add noise nodes."""
    art = (d.get("artifacts") or {}).get("impersonation") or {}
    label = art.get("brand_label")
    if not label:
        return 0
    ev = kb.save_evidence("webpivot", host, d, day)
    ind = f"brand:{label}"
    kb.touch("indicator", ind, observed)
    kb.add_fact("indicator", ind, "kind", "brand_keyword", "webpivot", COLLECTOR, observed, "high", ev)
    # the seed anchors the brand indicator
    kb.touch("domain", host, observed)
    kb.add_edge("domain", host, "is_brand", "indicator", ind, "webpivot", COLLECTOR, observed, "high", ev)
    n = 1
    for p in d.get("pivots") or []:
        if p.get("kind") != "impersonation:candidate":
            continue
        look = _norm_domain(p.get("value"))
        if not look or _is_ip_host(look):
            continue
        kb.touch("domain", look, observed)
        kb.add_edge("domain", look, "impersonates", "indicator", ind,
                    "webpivot", COLLECTOR, observed, p.get("confidence", "low"), ev)
        n += 1
        for ip in ((p.get("live_results") or {}).get("resolves") or []):
            kb.add_edge("domain", look, "hosted_on", "indicator", f"ip:{ip}",
                        "webpivot", COLLECTOR, observed, "medium", ev)
            n += 1
    return n


def _ingest_github(kb, d, meta, observed, day):
    """Ingest a wp_github harvest (meta.kind=='github'). The GitHub account is the subject
    (`indicator` node `social:github:<login>`); every committer identity harvested from the
    account's OWN repositories becomes an `email` entity it `commits_as`, so a commit address
    that later shows up as a WHOIS registrant or an on-page contact joins on the same node.

    Rails: fork-only identities (upstream authors) and bot accounts never enter; a no-reply
    address is an `indicator` (`github_noreply:<id>+<login>`), not a mailbox; a former login
    recovered from the no-reply form is an alias edge, graded high — GitHub itself wrote it."""
    prof = d.get("profile") or {}
    login = (prof.get("login") or d.get("owner") or "").strip()
    if not login:
        return 0
    ev = kb.save_evidence("webpivot", f"github.com/{login}", d, day)
    subj = f"social:github:{login}"
    kb.touch("indicator", subj, observed)
    kb.add_fact("indicator", subj, "kind", "github_org" if d.get("is_org") else "github_user",
                "webpivot", COLLECTOR, observed, "high", ev)
    n = 1
    for k in ("id", "name", "company", "location", "blog", "created_at", "bio"):
        if prof.get(k):
            kb.add_fact("indicator", subj, f"github_{k}", str(prof[k]), "webpivot", COLLECTOR, observed, "high", ev)
            n += 1
    for e in prof.get("emails") or []:
        em = e.strip().lower()
        if em and not _is_privacy(em):
            kb.add_edge("indicator", subj, "shows_email", "email", em, "webpivot", COLLECTOR, observed, "high", ev)
            n += 1
    for s_url in prof.get("socials") or []:
        kb.add_fact("indicator", subj, "profile_link", s_url, "webpivot", COLLECTOR, observed, "medium", ev)
        n += 1
    for m in d.get("public_members") or []:
        kb.add_edge("indicator", subj, "has_member", "indicator", f"social:github:{m}",
                    "webpivot", COLLECTOR, observed, "high", ev)
        n += 1
    for ident in d.get("identities") or []:
        if ident.get("kind") == "bot" or not ident.get("own_repo"):
            continue
        em = (ident.get("email") or "").strip().lower()
        if not em:
            continue
        conf = "high" if ident.get("logins") else "medium"
        if ident.get("kind") == "noreply":
            ind = f"github_noreply:{em.split('@', 1)[0]}"
            kb.add_edge("indicator", subj, "commits_as", "indicator", ind, "webpivot", COLLECTOR, observed, conf, ev)
            kb.add_fact("indicator", ind, "kind", "github_noreply", "webpivot", COLLECTOR, observed, conf, ev)
        else:
            kb.add_edge("indicator", subj, "commits_as", "email", em, "webpivot", COLLECTOR, observed, conf, ev)
        n += 1
        for nm in ident.get("names") or []:
            kb.add_fact("email" if ident.get("kind") != "noreply" else "indicator",
                        em if ident.get("kind") != "noreply" else f"github_noreply:{em.split('@', 1)[0]}",
                        "commit_author_name", nm, "webpivot", COLLECTOR, observed, "medium", ev)
            n += 1
    for p in d.get("pivots") or []:
        if p.get("kind") == "username" and p.get("value"):
            kb.add_edge("indicator", subj, "alias_of", "indicator", f"social:github:{p['value']}",
                        "webpivot", COLLECTOR, observed, "high", ev)
            n += 1
    return n


def _ingest_binary(kb, d, path, meta, observed, day, sha):
    """File identifiers belong to the sample, not its potentially shared download host."""
    art = d.get("artifacts") or {}
    host = meta.get("host")
    parent = os.path.dirname(os.path.abspath(path))
    case_dir = (os.path.dirname(os.path.dirname(parent))
                if os.path.basename(parent) == "analysis" else os.path.dirname(parent))
    ev = kb.save_evidence("binarypivot_" + sha, sha + "_" + os.path.basename(case_dir), d, day)
    kb.touch("file_hash", sha, observed)
    n = 0
    if isinstance(host, str) and host and not host.startswith("artifact:"):
        kb.add_fact("file_hash", sha, "served_from", host, "binarypivot",
                    "binarypivot/analyze_artifact", observed, "low", ev)
        n += 1

    # Only a collected, self-hosted web seed may own an indicator also found in its binary.
    # A download from a CDN/storage provider is co-tenancy, never an operator join.
    raw = os.path.join(case_dir, "raw", host + ".json") if isinstance(host, str) and \
        re.fullmatch(r"[a-zA-Z0-9.-]+", host) else None
    owner = False
    if (raw and os.path.basename(os.path.dirname(os.path.dirname(os.path.abspath(path)))) == "bin"
            and not _is_ip_host(host) and not is_shared_infra_apex(host)):
        try:
            with open(raw, encoding="utf-8") as f:
                owner = (json.load(f).get("meta") or {}).get("host", "").lower() == host.lower()
        except (OSError, ValueError, AttributeError):
            pass
    for label, vals in (art.get("trackers") or {}).items():
        rel, conf = REL.get(label, ("uses_tracker", "medium"))
        fact_only = label in BINARY_FACT_ONLY_TRACKERS
        for v in vals:
            if fact_only:
                # an embedded host can be a shared backend/SaaS/kit default: a cited lead on the
                # sample and its own download domain, never an edge two unrelated apps cluster on
                kb.add_fact("file_hash", sha, label, str(v), "binarypivot",
                            "binarypivot/analyze_artifact", observed, conf, ev)
                n += 1
                if owner:
                    kb.add_fact("domain", host, label, str(v), "binarypivot",
                                "binarypivot/analyze_artifact", observed, conf, ev)
                    n += 1
                continue
            if is_noise_tracker(v):
                kb.add_fact("file_hash", sha, "platform_tracker", str(v), "binarypivot",
                            "binarypivot/analyze_artifact", observed, "low", ev)
                n += 1
                continue
            ind = f"{label}:{v}"
            kb.add_edge("file_hash", sha, rel, "indicator", ind, "binarypivot",
                        "binarypivot/analyze_artifact", observed, conf, ev)
            kb.add_fact("indicator", ind, "kind", label, "binarypivot",
                        "binarypivot/analyze_artifact", observed, conf, ev)
            n += 1
            if owner:
                kb.add_edge("domain", host, rel, "indicator", ind, "binarypivot",
                            "binarypivot/analyze_artifact", observed, conf, ev)
                n += 1
    return n


def _case_approvals(path):
    """approved_cohosts ({ip: {domains, hosts}}) of the case a raw file belongs to
    (cases/<id>/raw/<x>.json), else empty."""
    rawdir = os.path.dirname(os.path.abspath(path))
    if os.path.basename(rawdir) != "raw":
        return {}
    try:
        import wp_origin_history  # noqa: WPS433
        return wp_origin_history.approved_cohosts(os.path.dirname(rawdir))
    except Exception:  # noqa: BLE001
        return {}


def ingest_file(kb, path):
    """Ingest one collection file. Every fact/edge it writes carries the case the file belongs to
    (cases/<id>/raw/<x>.json → <id>; a file outside a case dir keeps the KB's default)."""
    with kb.for_case(case_of_path(path)):
        return _ingest_file(kb, path)


def _ingest_file(kb, path):
    d = json.load(open(path, encoding="utf-8"))
    meta = d.get("meta") or {}
    host = meta.get("host")
    # observed_at: file mtime as ISO (collections don't carry their own timestamp)
    observed = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).isoformat()
    day = _day(observed)
    if str(meta.get("collector", "")).startswith("binarypivot/"):
        sha = ((((d.get("artifacts") or {}).get("binary") or {}).get("hashes") or {})
               .get("sha256"))
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            return 0
        return _ingest_binary(kb, d, path, meta, observed, day, sha)
    if not host:
        return 0
    # GitHub committer harvest → account-shaped ingest (identities join on the email node)
    if meta.get("kind") == "github":
        return _ingest_github(kb, d, meta, observed, day)
    # IPPivot result → IP-shaped ingest (co-hosted domains cluster on the ip: indicator)
    if meta.get("kind") == "ip" or _is_ip_host(host):
        _rec = _case_approvals(path).get(host)
        if _rec:
            meta = dict(meta, cohost_approved_domains=sorted(_rec["domains"]))
        if not meta.get("origin_context"):
            # an IP raw collected without WP_CASE_DIR carries no stamp — recompute it from the case's
            # own raws (cases/<id>/raw/<ip>.json), so a stale tenancy can never write co-tenant edges
            _rawdir = os.path.dirname(os.path.abspath(path))
            if os.path.basename(_rawdir) == "raw":
                try:
                    import wp_origin_history  # noqa: WPS433
                    _ctx = wp_origin_history.origin_context(os.path.dirname(_rawdir), host)
                except Exception:  # noqa: BLE001
                    _ctx = None
                if _ctx:
                    meta = dict(meta, origin_context=_ctx)
        return _ingest_ip(kb, d, meta, host, observed, day)
    art = d.get("artifacts") or {}
    ev = kb.save_evidence("webpivot", host, d, day)
    n = 0

    kb.touch("domain", host, observed)
    # Same REGISTRATION: a subdomain and its apex share one registrant by construction, so both carry
    # the `apex:<registrable>` indicator and cluster together (rung 1). Recorded for every host — on
    # the apex itself too — so the join exists as soon as either side is collected. A hoster/SaaS
    # platform apex is skipped by the same shared-infra rule the frontier uses (a tenant of pages.dev
    # must not fuse with every other tenant).
    apex = _registrable(host)
    if apex and "." in apex and apex != host and not is_shared_infra_apex(apex):
        ind = f"apex:{apex}"
        kb.add_edge("domain", host, "subdomain_of", "indicator", ind, "webpivot", COLLECTOR, observed, "high", ev)
        kb.add_fact("indicator", ind, "kind", "registrable_apex", "webpivot", COLLECTOR, observed, "high", ev)
        n += 1
    elif apex and apex == host:
        kb.add_edge("domain", host, "is_apex", "indicator", f"apex:{apex}", "webpivot", COLLECTOR, observed, "high", ev)
        n += 1
    # URL-path kit FIRST: on a path-routed estate this is the only edge that survives the host
    # rotation, so it must land even if the rest of the page yielded nothing clusterable.
    n += _ingest_paths(kb, d, meta, host, observed, ev)
    # The advertising layer next, for the same reason: an advertiser account is the one artifact
    # here that identifies a PAYER rather than a configuration, and it survives the re-skin that
    # invalidates the favicon and DOM facts collected below.
    n += _ingest_ads(kb, d, meta, host, observed, ev)
    if art.get("title"):
        kb.add_fact("domain", host, "title", art["title"], "webpivot", COLLECTOR, observed, "high", ev)
        n += 1
    for tf in art.get("tech_fingerprint") or []:
        kb.add_fact("domain", host, "tech", tf, "webpivot", COLLECTOR, observed, "medium", ev)
        n += 1
    n += _ingest_cloud_lb(kb, art, host, observed, ev)

    # --- ChongLuaDao reputation (facts only — a verdict clusters nothing) ---
    # The CLD block rides on the domain pivot's live_results; read it back and record the verdict
    # with its evidence-consistency flag. A denylist listing is evidence; a bare label on empty
    # evidence is recorded AS inconsistent so the analyst never adopts it as a finding.
    for piv in d.get("pivots") or []:
        if piv.get("kind") != "domain" or piv.get("value") != host:
            continue
        cld = (piv.get("live_results") or {}).get("cld")
        if not isinstance(cld, dict):
            continue
        try:
            v = _cld_verdict_of(cld)
        except Exception:
            v = None
        if v and v.get("verdict"):
            kb.add_fact("domain", host, "cld_verdict", str(v["verdict"]),
                        "chongluadao", COLLECTOR, observed, "high" if v.get("has_evidence") else "low", ev)
            n += 1
            if v.get("denylisted"):
                kb.add_fact("domain", host, "cld_denylisted", v.get("checkurl_details") or "listed",
                            "chongluadao", COLLECTOR, observed, "high", ev)
                n += 1
            if v.get("score") is not None:
                kb.add_fact("domain", host, "cld_reputation_score", str(v["score"]),
                            "chongluadao", COLLECTOR, observed, "medium", ev)
                n += 1
            if not v.get("has_evidence"):
                kb.add_fact("domain", host, "cld_verdict_note",
                            "label on empty evidence — not adopted as a finding",
                            "chongluadao", COLLECTOR, observed, "low", ev)
                n += 1
        for fact, block in (("cld_ransomware_victim", cld.get("ransomware")),
                            ("cld_clickfix", cld.get("clickfix"))):
            n_hits = _cld_list_count(block)
            if n_hits:
                kb.add_fact("domain", host, fact, str(n_hits),
                            "chongluadao", COLLECTOR, observed, "high", ev)
                n += 1
        # Brand-label denylist search (wp_cld.cld_domain page_title=…): `estate` rows are denylist
        # hits on THIS apex (reputation facts); `leads` are name-similar apexes — facts only (RULE 5:
        # a similar name is not a link), never an edge, never a frontier seed, never an IOC.
        dl = cld.get("denylist")
        if isinstance(dl, dict):
            for row in (dl.get("estate") or [])[:25]:
                url = str((row or {}).get("url") or "").strip()
                if url:
                    kb.add_fact("domain", host, "cld_denylist_url",
                                f"{url} [{(row or {}).get('url_type') or 'listed'}] {(row or {}).get('created_at') or ''}".strip(),
                                "chongluadao", COLLECTOR, observed, "high", ev)
                    n += 1
            for row in (dl.get("leads") or [])[:25]:
                apex = str((row or {}).get("_matched_apex") or (row or {}).get("domain") or "").strip().lower()
                if apex and apex != host:
                    kb.add_fact("domain", host, "cld_denylist_name_similar_lead",
                                f"{apex} (name-similar denylisted apex — lead, not a link)",
                                "chongluadao", COLLECTOR, observed, "low", ev)
                    n += 1
        break

    # --- Webamon scan corpus (facts only — nothing here is an owner link) ---
    # `webamon` = the seed's own latest scan (risk score, first NRD feed day, kit fingerprints);
    # `webamon_same_kit` = other deployments of the SAME KIT — recorded as a fact naming the sibling
    # and the agreeing fingerprint keys, never as an edge: KB.shared_indicators() clusters on edges,
    # and a resold phishing template would fuse unrelated crews into one operator. Infostealer
    # exposure is a victim-side COUNT (privacy bucket), servers are IP eras for the timeline.
    for piv in d.get("pivots") or []:
        if piv.get("kind") != "domain" or piv.get("value") != host:
            continue
        lr = piv.get("live_results") or {}
        wa = lr.get("webamon")
        if isinstance(wa, dict) and wa.get("report_id"):
            if wa.get("risk_score") is not None:
                kb.add_fact("domain", host, "webamon_risk_score", str(wa["risk_score"]),
                            "webamon", COLLECTOR, observed, "medium", ev)
                n += 1
            if wa.get("page_title"):
                kb.add_fact("domain", host, "webamon_title", str(wa["page_title"])[:200],
                            "webamon", COLLECTOR, observed, "medium", ev)
                n += 1
            for k, v in (wa.get("fingerprint") or {}).items():
                val = v[-1] if isinstance(v, list) and v else v
                if val:
                    kb.add_fact("domain", host, f"webamon_fingerprint_{k}", str(val)[:80],
                                "webamon", COLLECTOR, observed, "medium", ev)
                    n += 1
        feeds = lr.get("webamon_feeds")
        if isinstance(feeds, dict):
            for k in ("registered", "removed"):
                if feeds.get(k):
                    kb.add_fact("domain", host, f"webamon_feed_{k}", str(feeds[k]),
                                "webamon", COLLECTOR, observed, "high", ev)
                    n += 1
        kit = lr.get("webamon_same_kit")
        if isinstance(kit, dict):
            if kit.get("boilerplate"):
                kb.add_fact("domain", host, "webamon_same_kit_note",
                            f"fingerprint shared by {kit.get('total')} hosts — template boilerplate, siblings not recorded",
                            "webamon", COLLECTOR, observed, "low", ev)
                n += 1
            for sib in kit.get("domains") or []:
                keys = sorted(k for k, doms in (kit.get("matched") or {}).items() if sib in doms)
                kb.add_fact("domain", host, "webamon_same_kit_sibling",
                            f"{sib} ({', '.join(keys) or 'fingerprint'})",
                            "webamon", COLLECTOR, observed, "low", ev)
                n += 1
        stl = lr.get("webamon_infostealers")
        if isinstance(stl, dict) and isinstance(stl.get("total"), int):
            kb.add_fact("domain", host, "webamon_infostealer_rows", str(stl["total"]),
                        "webamon", COLLECTOR, observed, "medium", ev)
            n += 1
        srv = lr.get("webamon_servers")
        for s in (srv.get("servers") or []) if isinstance(srv, dict) else []:
            if s.get("ip"):
                kb.add_fact("domain", host, "webamon_hosting_ip",
                            f"{s['ip']} AS{s.get('asn') or '?'} {s.get('first_seen') or '?'}..{s.get('last_seen') or '?'}",
                            "webamon", COLLECTOR, observed, "medium", ev,
                            valid_from=s.get("first_seen"), valid_until=s.get("last_seen"))
                n += 1
        break

    # --- trackers -> indicators ---
    for label, vals in (art.get("trackers") or {}).items():
        rel, conf = REL.get(label, ("uses_tracker", "medium"))
        for v in vals:
            if is_noise_tracker(v):
                # the hosting platform's own ID on its parking/default page — record it as a fact
                # about this domain, but never as a clustering hub (mirrors parking_favicon)
                kb.add_fact("domain", host, "platform_tracker", str(v),
                            "webpivot", COLLECTOR, observed, "low", ev)
                n += 1
                continue
            kb.add_edge("domain", host, rel, "indicator", f"{label}:{v}",
                        "webpivot", COLLECTOR, observed, conf, ev)
            kb.add_fact("indicator", f"{label}:{v}", "kind", label, "webpivot", COLLECTOR, observed, conf, ev)
            n += 1
    # --- CSS / template indicators (same-kit) ---
    for theme in art.get("wp_themes") or []:
        kb.add_edge("domain", host, "uses_theme", "indicator", f"wp_theme:{theme}",
                    "webpivot", COLLECTOR, observed, "medium", ev)
        n += 1
    for h in art.get("inline_style_sha256") or []:
        kb.add_edge("domain", host, "same_inline_css", "indicator", f"css_hash:{h[:16]}",
                    "webpivot", COLLECTOR, observed, "medium", ev)
        n += 1
    if art.get("dom_skeleton_sha1"):
        kb.add_edge("domain", host, "same_template", "indicator",
                    f"dom_skeleton:{art['dom_skeleton_sha1'][:16]}",
                    "webpivot", COLLECTOR, observed, "medium", ev)
        n += 1
    # distinctive HTML comments (shared builder tell — boilerplate filtered).
    # DATA: references/noise_filters.json -> comment_boilerplate / comment_min_length
    for c in art.get("html_comments") or []:
        cl = " ".join((c or "").split()).lower()
        if is_boilerplate_comment(cl):
            continue
        ch = hashlib.sha1(cl.encode("utf-8", "ignore")).hexdigest()[:16]
        kb.add_edge("domain", host, "same_comment", "indicator", f"comment:{ch}",
                    "webpivot", COLLECTOR, observed, "medium", ev)
        n += 1

    # --- favicon ---
    fav = art.get("favicon") or {}
    if fav.get("shodan_mmh3") is not None:
        if is_parking_favicon(fav["shodan_mmh3"]):
            # parking/for-sale favicon — record as a fact, but never as a clustering hub
            kb.add_fact("domain", host, "parking_favicon", str(fav["shodan_mmh3"]),
                        "webpivot", COLLECTOR, observed, "low", ev)
            n += 1
        else:
            ind = f"favicon:{fav['shodan_mmh3']}"
            kb.add_edge("domain", host, "uses_favicon", "indicator", ind, "webpivot", COLLECTOR, observed, "high", ev)
            kb.add_fact("indicator", ind, "md5", fav.get("md5"), "webpivot", COLLECTOR, observed, "high", ev)
            n += 1
    # --- verification tokens (owner-tied) ---
    for label, tok in (art.get("verifications") or {}).items():
        ind = f"verification:{label}:{tok}"
        kb.add_edge("domain", host, "uses_verification", "indicator", ind, "webpivot", COLLECTOR, observed, "high", ev)
        n += 1
    # --- socials: the ACCOUNT behind the link (noise_filters.social_handle), never the last path
    #     word — `github.com/x/core-js` is the user x, `youtube.com/embed/<id>` is nobody's account ---
    for net, handles in (art.get("socials") or {}).items():
        for h in handles:
            leaf = social_handle(net, h)
            if not leaf:
                continue        # a share widget, a player/thumbnail, a bare host or a bundle's `{u}` placeholder
            ind = f"social:{net}:{leaf}"
            kb.add_edge("domain", host, "uses_contact", "indicator", ind, "webpivot", COLLECTOR, observed, "medium", ev)
            n += 1

    # --- money trail: crypto wallets (attribution-grade — a reused wallet = the same payee) ---
    # On a page whose verdict is `suspected-drainer`, an address the scan listed beside an
    # approval-harvest call is rung wallet.drainer_contract (kit): drainer services share contracts
    # across affiliates, so it is a fact (_ingest_tradecraft), never a uses_wallet edge — unless the
    # rung table says owner. On any other verdict it may be the payee wallet and keeps its edge.
    _drainer = _drainer_contracts(art.get("web3"))
    _drainer_kit = _rung_for("wallet.drainer_contract") != "owner"
    crypto = art.get("crypto") or {}
    for kind, vals in crypto.items():
        for v in (vals if isinstance(vals, list) else [vals]):
            if not v or not _valid_wallet(kind, v):   # checksum-reject md5/hash false-positives
                continue
            if _drainer_kit and str(v).lower() in _drainer:
                continue
            ind = f"wallet:{kind}:{v}"
            kb.add_edge("domain", host, "uses_wallet", "indicator", ind, "webpivot", COLLECTOR, observed, "high", ev)
            kb.add_fact("indicator", ind, "kind", f"wallet_{kind}", "webpivot", COLLECTOR, observed, "high", ev)
            n += 1
    # Token CONTRACTS (USDT-TRC20 …, rung wallet.token_contract → kit): a public constant on every
    # site accepting the token — payment METHOD, not payee. A domain fact only: never an edge, so
    # two sites sharing it never cluster and it never reaches crypto_balance as a wallet node.
    for tc in (art.get("crypto_token_contracts") or []):
        if isinstance(tc, dict) and tc.get("address"):
            kb.add_fact("domain", host, "payment_token_contract",
                        f"{tc.get('label') or 'token'}:{tc.get('chain') or ''}:{tc['address']}",
                        "webpivot", COLLECTOR, observed, "medium", ev)
            n += 1
    # --- tradecraft: named kits, bank accounts, drainer surface (kit rung — facts only) ---
    n += _ingest_tradecraft(kb, d, art, host, observed, ev)
    # --- money trail: on-page contact emails (how the operator gets reached to close the fraud) ---
    _GENERIC_EMAIL = ("support@", "info@", "admin@", "contact@", "hello@", "sales@",
                      "noreply@", "no-reply@", "office@")
    for em in (art.get("emails") or []):
        em = (em or "").strip().lower()
        if not em or "@" not in em or _is_privacy(em):
            continue
        conf = "low" if em.startswith(_GENERIC_EMAIL) else "medium"
        kb.add_edge("domain", host, "shows_email", "email", em, "webpivot", COLLECTOR, observed, conf, ev)
        n += 1

    # --- SaaS / no-code operator tokens (GHL location, backend Sheet, automation webhooks) ---
    # attribution-grade: a private, owner-controlled account/automation id. Same token = same operator.
    _SAAS_IND = {"gohighlevel_location": "ghl_location", "google_sheet": "google_sheet",
                 "make_webhook": "webhook", "integromat_webhook": "webhook",
                 "zapier_webhook": "webhook", "apps_script": "webhook"}
    for label, vals in (art.get("saas_ids") or {}).items():
        if label == "trustedform":   # lead-gen tell, not an operator id
            for v in vals:
                kb.add_fact("domain", host, "tech", f"trustedform:{v}", "webpivot", COLLECTOR, observed, "low", ev)
                n += 1
            continue
        pref = _SAAS_IND.get(label)
        if not pref:
            continue
        for v in vals:
            ind = f"{pref}:{v}"
            kb.add_edge("domain", host, "uses_saas", "indicator", ind, "webpivot", COLLECTOR, observed, "high", ev)
            kb.add_fact("indicator", ind, "kind", label, "webpivot", COLLECTOR, observed, "high", ev)
            n += 1

    # --- ASSET LAYER (wp_assets): JS bundles, source maps, build config, policy files ---
    # These are the artifacts that survive a re-skin. The front end is rebuilt per brand; the
    # backend host, the build-time tenant token, the developer's machine and the operator's
    # monetization account behind it are not. A shared-platform backend is filtered by the one
    # noise policy (is_noise_indicator) so a white-label BaaS never becomes a same-operator edge.
    assets = art.get("assets") or {}
    _api = assets.get("api") or {}

    for base in (_api.get("api_bases") or [])[:10]:
        bh = _host_of(base)
        if not bh or _is_ip_host(bh):
            continue
        ind = f"api_endpoint:{bh}"
        if is_noise_indicator(ind):
            kb.add_fact("domain", host, "backend_platform", bh,
                        "webpivot", COLLECTOR, observed, "low", ev)
            n += 1
            continue
        kb.add_edge("domain", host, "uses_backend", "indicator", ind,
                    "webpivot", COLLECTOR, observed, "high", ev)
        kb.add_fact("indicator", ind, "kind", "api_endpoint", "webpivot", COLLECTOR,
                    observed, "high", ev)
        n += 1

    for ws in (_api.get("websockets") or [])[:6]:
        wh_host = _host_of(ws)
        if not wh_host or _is_ip_host(wh_host):
            continue
        ind = f"websocket:{wh_host}"
        if is_noise_indicator(ind):
            continue
        kb.add_edge("domain", host, "uses_backend", "indicator", ind,
                    "webpivot", COLLECTOR, observed, "medium", ev)
        kb.add_fact("indicator", ind, "kind", "websocket", "webpivot", COLLECTOR,
                    observed, "medium", ev)
        n += 1

    # Build-time tenant/brand tokens. Clustering keys on KEY *and* value: the same KEY with a
    # DIFFERENT value means the same white-label PLATFORM (a same-kit link), not one operator.
    _BRANDY = ("BRAND", "TENANT", "SITE", "NAME", "PROJECT", "CLIENT", "MERCHANT",
               "PLATFORM", "COMPANY", "AGENT", "CHANNEL")
    for key, vals in list((_api.get("build_env") or {}).items())[:20]:
        if not any(b in key.upper() for b in _BRANDY):
            continue
        for v in vals[:3]:
            ind = f"build_tenant:{key}={v}"
            kb.add_edge("domain", host, "same_build_tenant", "indicator", ind,
                        "webpivot", COLLECTOR, observed, "high", ev)
            kb.add_fact("indicator", ind, "kind", "build_env", "webpivot", COLLECTOR,
                        observed, "high", ev)
            n += 1

    # A compiled bundle digest — same build artifact deployed twice. Same KIT; only an operator
    # link once corroborated, so it lands at medium like the other template/DOM hashes.
    for f in (assets.get("collected") or [])[:8]:
        if f.get("sha256"):
            ind = f"js_bundle:{f['sha256'][:32]}"
            kb.add_edge("domain", host, "same_bundle", "indicator", ind,
                        "webpivot", COLLECTOR, observed, "medium", ev)
            n += 1

    # --- DOCUMENT / IMAGE METADATA (artifacts.docmeta) -------------------------------------
    # What is embedded in the files the site HOSTS. wp_docmeta already dropped the generic
    # values (Word / Photoshop / "Windows User"), so anything reaching here is non-generic —
    # but the EDGE STRENGTH still differs by what the value actually identifies:
    #   author / copyright / GPS / XMP DocumentID  -> a PERSON or one specific source file (high)
    #   producer / editing software / camera / file hash -> the SHOP or the KIT (medium), which
    #   only becomes same-operator once an owner-tied artifact corroborates it.
    for f in (art.get("docmeta") or {}).get("files", [])[:12]:
        fm = f.get("meta") or {}
        for key, prefix, rel, conf in (
                ("author", "doc_author", "authored_by", "high"),
                ("artist", "doc_author", "authored_by", "high"),
                ("xp_author", "doc_author", "authored_by", "high"),
                ("last_modified_by", "doc_author", "authored_by", "high"),
                ("company", "doc_company", "names_company", "high"),
                ("manager", "doc_company", "names_company", "high"),
                ("copyright", "doc_copyright", "claims_copyright", "high"),
                ("xmp_document_id", "doc_xmp_docid", "same_source_document", "high"),
                ("gps", "doc_gps", "photographed_at", "high"),
                ("producer", "doc_producer", "same_document_shop", "medium"),
                ("creator_tool", "doc_producer", "same_document_shop", "medium"),
                ("software", "doc_software", "same_editor", "medium")):
            val = str(fm.get(key) or "").strip()
            if not val or len(val) < 3 or _doc_generic(key, val):
                continue
            ind = f"{prefix}:{val.lower()[:120]}"
            kb.add_edge("domain", host, rel, "indicator", ind,
                        "webpivot", COLLECTOR, observed, conf, ev)
            kb.add_fact("indicator", ind, "kind", prefix, "webpivot", COLLECTOR,
                        observed, conf, ev)
            n += 1
        cam = " ".join(str(fm.get(k) or "").strip()
                       for k in ("camera_make", "camera_model")).strip()
        if len(cam) > 3:
            ind = f"doc_camera:{cam.lower()[:80]}"
            kb.add_edge("domain", host, "shot_with", "indicator", ind,
                        "webpivot", COLLECTOR, observed, "medium", ev)
            kb.add_fact("indicator", ind, "kind", "doc_camera", "webpivot", COLLECTOR,
                        observed, "medium", ev)
            n += 1
        # Only a SAME-SITE file: a third-party image the page hot-links is the other site's
        # asset, and hashing it would cluster on someone else's stock photo.
        if f.get("sha256") and f.get("same_site"):
            ind = f"media:{f['sha256'][:32]}"
            kb.add_edge("domain", host, "serves_file", "indicator", ind,
                        "webpivot", COLLECTOR, observed, "medium", ev)
            n += 1

    for sm in (assets.get("source_maps") or [])[:4]:
        for user in (sm.get("usernames") or [])[:4]:
            ind = f"dev_user:{user.lower()}"
            kb.add_edge("domain", host, "built_by", "indicator", ind,
                        "webpivot", COLLECTOR, observed, "high", ev)
            kb.add_fact("indicator", ind, "kind", "dev_username", "webpivot", COLLECTOR,
                        observed, "high", ev)
            n += 1
        for root in (sm.get("project_roots") or [])[:5]:
            ind = f"dev_project:{root.lower()}"
            kb.add_edge("domain", host, "same_codebase", "indicator", ind,
                        "webpivot", COLLECTOR, observed, "high", ev)
            kb.add_fact("indicator", ind, "kind", "dev_project", "webpivot", COLLECTOR,
                        observed, "high", ev)
            n += 1

    # SPA route inventory. The signature is a same-KIT edge (medium, like the DOM/template
    # hashes): an identical compiled routing table survives a cosmetic re-skin, but a shared
    # white-label platform gives every tenant the same routes — so it clusters the KIT, and
    # only an owner-tied artifact promotes that to same-OPERATOR.
    _routes = assets.get("routes") or {}
    if _routes.get("signature"):
        ind = f"spa_routes:{_routes['signature'][:32]}"
        kb.add_edge("domain", host, "same_route_table", "indicator", ind,
                    "webpivot", COLLECTOR, observed, "medium", ev)
        kb.add_fact("indicator", ind, "kind", "spa_route_signature", "webpivot", COLLECTOR,
                    observed, "medium", ev)
        kb.add_fact("domain", host, "spa_router", str(_routes.get("router") or "unknown"),
                    "webpivot", COLLECTOR, observed, "low", ev)
        kb.add_fact("domain", host, "spa_route_count", str(_routes.get("count") or 0),
                    "webpivot", COLLECTOR, observed, "low", ev)
        n += 3
    # Admin/funnel routes are recorded as FACTS about this domain, never as clustering edges:
    # '/admin' is universal and would false-cluster the entire internet.
    for _r in (_routes.get("admin_routes") or [])[:12]:
        kb.add_fact("domain", host, "admin_route", _r, "webpivot", COLLECTOR, observed, "low", ev)
        n += 1
    for _r in (_routes.get("funnel_routes") or [])[:12]:
        kb.add_fact("domain", host, "funnel_route", _r, "webpivot", COLLECTOR, observed, "low", ev)
        n += 1

    # ads.txt / app-ads.txt publisher accounts — owner-registered monetization ids. A stranger
    # cannot declare your publisher id on their own domain, so this is Tier-A like a GSC token.
    _wk = assets.get("well_known") or {}
    for _which in ("ads_txt", "app_ads_txt"):
        for pub in ((_wk.get(_which) or {}).get("publishers") or [])[:15]:
            pid = pub.get("publisher_id")
            if not pid:
                continue
            ind = f"adstxt_pub:{pub.get('exchange', '')}:{pid}"
            kb.add_edge("domain", host, "uses_publisher_account", "indicator", ind,
                        "webpivot", COLLECTOR, observed, "high", ev)
            kb.add_fact("indicator", ind, "kind", "adstxt_publisher", "webpivot", COLLECTOR,
                        observed, "high", ev)
            n += 1

    _aasa = _wk.get("apple_app_site_association") or {}
    for team in (_aasa.get("team_ids") or [])[:5]:
        ind = f"apple_team:{team}"
        kb.add_edge("domain", host, "signed_by", "indicator", ind,
                    "webpivot", COLLECTOR, observed, "high", ev)
        kb.add_fact("indicator", ind, "kind", "apple_team_id", "webpivot", COLLECTOR,
                    observed, "high", ev)
        n += 1
    for bid in (_aasa.get("bundle_ids") or [])[:6]:
        ind = f"ios_bundle:{bid.lower()}"
        kb.add_edge("domain", host, "ships_app", "indicator", ind,
                    "webpivot", COLLECTOR, observed, "high", ev)
        kb.add_fact("indicator", ind, "kind", "ios_bundle_id", "webpivot", COLLECTOR,
                    observed, "high", ev)
        n += 1

    for contact in ((_wk.get("security_txt") or {}).get("contacts") or [])[:4]:
        if "@" in contact and not is_noise_email(contact):
            kb.add_edge("domain", host, "shows_email", "email", contact.lower(),
                        "webpivot", COLLECTOR, observed, "medium", ev)
            n += 1

    # --- apex TXT verification tokens (wp_recon.classify_txt_verifications) ---
    # Rung txt.verification is owner ONLY when the collector checked the provider's own zone and
    # the token is absent there. A token present in the provider zone is a provider-wide constant
    # (never emitted); a token the collector could not check is a lead fact, never an edge.
    for tv in ((art.get("mail") or {}).get("txt_verifications") or [])[:12]:
        tok = str((tv or {}).get("token") or "").strip().lower()
        if not tok:
            continue
        check = (tv or {}).get("check")
        if check == "owner":
            ind = f"txt_verification:{tok}"
            kb.add_edge("domain", host, "uses_txt_verification", "indicator", ind,
                        "webpivot", COLLECTOR, observed, "high", ev)
            kb.add_fact("indicator", ind, "kind", "txt_verification", "webpivot", COLLECTOR,
                        observed, "high", ev)
            if tv.get("provider_zone"):
                kb.add_fact("indicator", ind, "provider_zone_checked", str(tv["provider_zone"]),
                            "webpivot", COLLECTOR, observed, "high", ev)
            n += 1
        elif check != "provider_constant":
            kb.add_fact("domain", host, "txt_verification_lead", tok, "webpivot", COLLECTOR,
                        observed, "low", ev)
            n += 1

    # --- WHOIS ---
    wh = art.get("whois") or {}
    if wh:
        # Validity (knowledge_base valid_from/valid_until): the CURRENT registration's values hold
        # from its creation date; a previous-owner value held from its era's creation and can no
        # longer hold once the current registration began.
        era_start = wh.get("created")
        for k in ("registrar", "created", "updated", "expires", "registrant_country"):
            if wh.get(k) and not _is_privacy(wh[k]):
                vf = era_start if k in ("registrar", "registrant_country") else None
                kb.add_fact("domain", host, f"whois_{k}", wh[k], "whoisxml", "webpivot/whois_enrich",
                            observed, "high", ev, valid_from=vf)
                n += 1
        # Ownership eras (whois_eras.py): only the CURRENT registration's contacts are owner
        # links (registered_by edges, frontier seeds, cluster indicators). A domain that dropped
        # and was re-registered has every earlier registrant recorded as a previous_registrant_*
        # FACT instead — never an edge (SKILL.md RULE 5). `registrar_contact_email` (the
        # registrar's own abuse mailbox) is never read here at all, so it is never ingested as
        # a registrant.
        emails = _whois_eras.owner_values(wh, "email")
        for em in emails:
            if em and is_whois_notice(em):   # RDDS notice text in the email slot — not a contact
                continue
            if em and not _is_privacy(em) and not is_noise_email(em):
                kb.add_edge("domain", host, "registered_by", "email", em.lower(),
                            "whoisxml", "webpivot/whois_enrich", observed, "high", ev,
                            valid_from=era_start)
                n += 1
            elif em and is_noise_email(em):   # registrar/abuse role email — keep as fact only
                kb.add_fact("domain", host, "whois_role_email", em.lower(),
                            "whoisxml", "webpivot/whois_enrich", observed, "low", ev)
                n += 1
        for prior in _whois_eras.prior_values(wh, "email"):
            pv = str(prior.get("value") or "").strip()
            if pv and not is_noise_email(pv):
                kb.add_fact("domain", host, "previous_registrant_email",
                            f"{pv.lower()} (era {prior.get('era_created')})",
                            "whoisxml", "webpivot/whois_enrich", observed, "low", ev,
                            valid_from=prior.get("era_created"), valid_until=era_start)
                n += 1
        names = list(dict.fromkeys(_whois_eras.owner_values(wh, "name") +
                                    _whois_eras.owner_values(wh, "org")))
        for nm in names:
            if nm and is_whois_notice(nm):   # RDDS notice text in the name slot — not a contact
                continue
            if nm and not _is_privacy(nm) and not _is_role_placeholder(nm):
                kind = _name_kind(nm)          # org / person / None(junk label — skip)
                if not kind:
                    continue
                if kind == "org":
                    # ONE org node per legal entity: the canonical key is the identity/join key
                    # ('Company A Co., Ltd' == 'Company A Co. Ltd'); the registrar's spelling is
                    # kept as a display fact. A privacy/redaction org never becomes a node.
                    key = canonical_org_key(nm)
                    if not key or is_noise_org(nm):
                        continue
                    kb.add_edge("domain", host, "registered_by", "org", key,
                                "whoisxml", "webpivot/whois_enrich", observed, "high", ev,
                                attrs={"display": nm.strip()}, valid_from=era_start)
                    kb.add_fact("org", key, "display_name", nm.strip(),
                                "whoisxml", "webpivot/whois_enrich", observed, "high", ev)
                    n += 1
                    continue
                kb.add_edge("domain", host, "registered_by", kind, canonical_person(nm),
                            "whoisxml", "webpivot/whois_enrich", observed, "high", ev,
                            valid_from=era_start)
                n += 1
            elif nm and _is_role_placeholder(nm):   # generic role boilerplate — fact, never an edge
                kb.add_fact("domain", host, "whois_role_name", nm.strip(),
                            "whoisxml", "webpivot/whois_enrich", observed, "low", ev)
                n += 1
        for prior in (_whois_eras.prior_values(wh, "name") + _whois_eras.prior_values(wh, "org")):
            pv = str(prior.get("value") or "").strip()
            if pv and not _is_privacy(pv) and not _is_role_placeholder(pv) and not is_whois_notice(pv):
                kb.add_fact("domain", host, "previous_registrant_name",
                            f"{pv} (era {prior.get('era_created')})",
                            "whoisxml", "webpivot/whois_enrich", observed, "low", ev,
                            valid_from=prior.get("era_created"), valid_until=era_start)
                n += 1
        # Registrant PHONE — a strong correlatable selector (like email), so it must be a
        # queryable KB entity, not just a per-domain fact. Digits-only normalisation matches the
        # orchestrator's reverse-WHOIS key. Gated by is_noise_phone: a privacy/proxy provider
        # publishes ONE phone across every domain it fronts, so an unfiltered edge would merge
        # thousands of unrelated domains (see noise_filters.json §registrant-phone).
        phones = _whois_eras.owner_values(wh, "phone")
        _seen_ph = set()
        for ph in phones:
            if not ph:
                continue
            digits = "".join(c for c in str(ph) if c.isdigit())
            if len(digits) < 7 or digits in _seen_ph:
                continue
            _seen_ph.add(digits)
            if is_noise_phone(ph, wh.get("registrant_email"), wh.get("registrant_org")):
                kb.add_fact("domain", host, "whois_role_phone", digits,
                            "whoisxml", "webpivot/whois_enrich", observed, "low", ev)
            else:
                kb.add_edge("domain", host, "registered_by", "phone", digits,
                            "whoisxml", "webpivot/whois_enrich", observed, "high", ev,
                            valid_from=era_start)
            n += 1
        for prior in _whois_eras.prior_values(wh, "phone"):
            pv = str(prior.get("value") or "").strip()
            digits = "".join(c for c in pv if c.isdigit())
            if digits and not is_noise_phone(pv, wh.get("registrant_email"), wh.get("registrant_org")):
                kb.add_fact("domain", host, "previous_registrant_phone",
                            f"{digits} (era {prior.get('era_created')})",
                            "whoisxml", "webpivot/whois_enrich", observed, "low", ev,
                            valid_from=prior.get("era_created"), valid_until=era_start)
                n += 1
        # Privacy-service CUSTOMER id ("Contact Privacy Inc. Customer <digits>", whois_eras kind
        # privacy_customer; rung whois.privacy_customer → owner). The proxy NAME is noise and is
        # filtered above; the digits are one customer account, so domains sharing an id link.
        # Current era only (prior-era ids are facts). Its population cannot be measured —
        # reverse-WHOIS tokenises the term — so it is never reversed (see rungs.json caveats).
        for cid in _whois_eras.owner_values(wh, "privacy_customer"):
            ind = f"whois_privacy_customer:{cid}"
            kb.add_edge("domain", host, "registered_via_privacy_customer", "indicator", ind,
                        "whoisxml", "webpivot/whois_enrich", observed, "high", ev,
                        valid_from=era_start)
            kb.add_fact("indicator", ind, "kind", "whois_privacy_customer",
                        "whoisxml", "webpivot/whois_enrich", observed, "high", ev)
            kb.add_fact("indicator", ind, "population_caveat",
                        "unmeasurable: reverse-WHOIS tokenises the term; never reverse it",
                        "whoisxml", "webpivot/whois_enrich", observed, "high", ev)
            n += 1
        for prior in _whois_eras.prior_values(wh, "privacy_customer"):
            kb.add_fact("domain", host, "previous_privacy_customer",
                        f"{prior.get('value')} (era {prior.get('era_created')})",
                        "whoisxml", "webpivot/whois_enrich", observed, "low", ev,
                        valid_from=prior.get("era_created"), valid_until=era_start)
            n += 1
        for ns in wh.get("name_servers") or []:
            if is_managed_dns(ns):
                # managed/registrar/parking DNS (Cloudflare, NameSilo, GoDaddy…) — shared by
                # millions of unrelated domains. Record as a fact, never a clustering edge.
                kb.add_fact("domain", host, "nameserver", ns.lower(),
                            "whoisxml", "webpivot/whois_enrich", observed, "low", ev)
            else:
                kb.add_edge("domain", host, "uses_nameserver", "indicator", f"ns:{ns.lower()}",
                            "whoisxml", "webpivot/whois_enrich", observed, "low", ev)
            n += 1

    # --- externally-discovered siblings (FOFA / urlscan / reverse-WHOIS) ---
    for piv in d.get("pivots") or []:
        lr = piv.get("live_results") or {}
        kind = piv.get("kind", "")
        # map the pivot back to the indicator id used above
        # The noise checks must be repeated HERE, not only at the seed's own artifact above: this
        # loop turns a reverse-search result set into one edge per hit, so a platform artifact
        # (a parking favicon, a host's own analytics ID) lands thousands of unrelated domains on a
        # single indicator and makes it the largest cluster in the KB.
        ind = None
        if kind == "favicon_hash":
            if is_parking_favicon(piv["value"]):
                continue
            ind = f"favicon:{piv['value']}"
        elif kind.startswith("tracker:"):
            if is_noise_tracker(piv["value"]):
                continue
            ind = f"{kind.split(':',1)[1]}:{piv['value']}"
        elif kind.startswith("verification:"):
            ind = f"verification:{kind.split(':',1)[1]}:{piv['value']}"
        # FOFA / urlscan hits
        for engine, block in (("fofa", lr.get("fofa")), ("urlscan", lr.get("urlscan"))):
            if not block or block.get("error") or not ind:
                continue
            # BASE RATE: an artifact this widely carried is shared infrastructure, and fanning its
            # hits out into edges is what makes a hosted platform's default favicon the largest
            # "cluster" in the KB. The seed's own artifact is still recorded above; only the
            # reverse-search fan-out is suppressed. Catches values no denylist has enumerated.
            if is_saturated_reverse(block.get("total")):
                kb.add_fact("domain", host, "saturated_indicator",
                            f"{ind} ({engine}: {block.get('total')} hits)",
                            engine, f"webpivot/{engine}", observed, "low", ev)
                n += 1
                continue
            hits = [r.get("domain") or r.get("host") for r in block.get("results", [])] \
                if engine == "fofa" else block.get("domains", [])
            rel = ("uses_favicon" if kind == "favicon_hash"
                   else "uses_verification" if kind.startswith("verification:")
                   else "uses_analytics")
            for hd in filter(None, hits):
                if hd == host or _is_ip_host(hd):   # FOFA indexes IP:port — not a domain entity
                    continue
                kb.add_edge("domain", hd, rel, "indicator", ind, engine, f"webpivot/{engine}",
                            observed, "medium", ev)
                n += 1
        # reverse-WHOIS hits (share a registrant)
        # The collector already refuses to emit a privacy-proxied registrant, but this ingest is
        # also fed by older raw files and by other collectors, and one registrar role mailbox
        # reversed here writes a `registered_by` edge per hit — hundreds of unrelated domains on
        # a shared abuse address. Re-check here, and apply the same base-rate cap as above.
        # Era gate: a registrant-email pivot is only an OWNER selector when that email is in the
        # host's current-era WHOIS (whois_eras.owner_values). Older raw files still carry pivots the
        # collector built from the flat history — a previous owner's mailbox — and reversing it
        # writes `registered_by` edges to that stranger's whole estate. Record it as a fact instead.
        if kind == "whois:registrant_email" and piv.get("value"):
            _own = {v.lower() for v in _whois_eras.owner_values(art.get("whois") or {}, "email")}
            if art.get("whois") and piv["value"].lower() not in _own:
                kb.add_fact("domain", host, "previous_registrant_email_pivot_skipped",
                            f"{piv['value']} — not the current-era registrant; reverse-WHOIS results "
                            f"not ingested as owner links", "whoisxml", "webpivot/whois_enrich",
                            observed, "low", ev)
                n += 1
                continue
        if kind == "whois:registrant_email" and not is_noise_email(piv.get("value") or ""):
            # CLD ioc/email returns leak EXPOSURE (data.breaches / data.pastes), never a verdict —
            # record the exposure as a fact (never an edge); a verified breach is high confidence.
            _ce = lr.get("cld_email") or {}
            if isinstance(_ce, dict) and not _ce.get("error"):
                _cd = _ce.get("data") or {}
                _breaches = _cd.get("breaches") or []
                _pastes = _cd.get("pastes") or []
                _tb = _cd.get("total_breaches") if _cd.get("total_breaches") is not None else len(_breaches)
                _tp = _cd.get("total_pastes") if _cd.get("total_pastes") is not None else len(_pastes)
                _ekey = (piv.get("value") or "").lower()
                if _breaches or _pastes:
                    _names = ", ".join(str(b.get("name") or b.get("domain") or "breach")
                                       for b in _breaches[:6] if isinstance(b, dict))
                    _val = (f"{_names} ({_tb} breach(es), {_tp} paste(s))" if _names
                            else f"{_tb} breach(es), {_tp} paste(s)")
                    _conf = "high" if any(isinstance(b, dict) and b.get("is_verified") for b in _breaches) else "medium"
                else:
                    # CLD asked and found no exposure — a low-confidence fact keeps "asked, clean"
                    # distinct from "never asked" (the distinction wp_exhaust defends)
                    _val, _conf = "none (0 breach(es), 0 paste(s))", "low"
                kb.add_fact("email", _ekey, "cld_email_exposure", _val,
                            "chongluadao", COLLECTOR, observed, _conf, ev)
                n += 1
            for stk in ("reverse_whois_current", "reverse_whois_historic"):
                blk = lr.get(stk) or {}
                # A registrant CONTACT gets the tighter bulk-registrant bound, not the artifact
                # cap: it is a much weaker hub, and this is the same number ingest_reverse_whois
                # enforces — they used to disagree (200 vs 500) and a reseller fell between them.
                _cnt = blk.get("count") or blk.get("total")
                if is_bulk_registrant(_cnt):
                    kb.add_fact("domain", host, "bulk_registrant",
                                f"registrant {piv.get('value')} ({stk}: {_cnt} domains) "
                                f"— shared registration service, not an owner",
                                "whoisxml", "webpivot/whois_enrich", observed, "low", ev)
                    n += 1
                    continue
                for hd in blk.get("domains", []) or []:
                    if hd and hd != host and not _is_ip_host(hd):
                        kb.add_edge("domain", hd, "registered_by", "email", piv["value"].lower(),
                                    "whoisxml", "webpivot/whois_enrich", observed, "medium", ev)
                        n += 1

    # --- resolved IPs: domain hosted_on ip:<ip> (+ hosting time window) — links domain ↔ IP box ---
    for piv in d.get("pivots") or []:
        if piv.get("kind") == "domain":
            lr = piv.get("live_results") or {}
            n += _resolved_ip_edges(kb, host, lr, observed, ev, approved=_case_approvals(path))
            # urlscan Pro structure-similarity → cluster re-skinned kits on a structure:<host> anchor
            sim = (lr.get("urlscan_similar") or {}).get("similar_domains") or []
            if sim:
                ind = f"structure:{host}"
                kb.add_edge("domain", host, "similar_structure", "indicator", ind,
                            "urlscan", "webpivot/urlscan", observed, "medium", ev)
                for sd in sim:
                    nd = _norm_domain(sd)
                    if nd and nd != host and not _is_ip_host(nd):
                        kb.add_edge("domain", nd, "similar_structure", "indicator", ind,
                                    "urlscan", "webpivot/urlscan", observed, "medium", ev)
                        n += 1
            break
    return n


def main():
    ap = argparse.ArgumentParser(description="Ingest WebPivot JSON into the knowledge base.")
    ap.add_argument("--kb", required=True, help="knowledge/ directory")
    ap.add_argument("inputs", nargs="+", help="pivot_extract JSON files")
    args = ap.parse_args()
    kb = KB(args.kb)
    total = 0
    for p in args.inputs:
        try:
            c = ingest_file(kb, p)
            total += c
            print(f"  [{c:3d} facts] {p}")
        except Exception as e:
            print(f"  [skip] {p}: {e}", file=sys.stderr)
    print(f"ingested {total} facts/edges from {len(args.inputs)} collection(s) -> {args.kb}")


if __name__ == "__main__":
    main()
