"""wp_recon — external recon API clients (FOFA, urlscan, TLS cert, crt.sh/CT, passive DNS)."""
import sys
import os
import re
import json
import base64
import hashlib
import argparse
import collections
import functools
import gzip
import itertools
import zlib
import socket
import ipaddress
import ssl
import datetime
import shutil
import subprocess
import concurrent.futures
from urllib.parse import urljoin, urlparse, urlencode, quote, parse_qsl, unquote
# ------------------------------------------------------------------ optional deps
try:
    import requests  # noqa
    HAVE_REQUESTS = True
except Exception:
    HAVE_REQUESTS = False

import urllib.request
import urllib.error
from wp_common import *  # noqa
from wp_refs import ref_path, load_ref  # noqa — reference DATA lives in references/*.json
import wp_http  # noqa: E402 — the one transport
import wp_respcache  # noqa: E402 — cross-case reuse of the few answers that are safe to reuse
import wp_dns  # noqa: E402 — with a proxy, names go over DoH through it, never the local resolver
try:
    import api_usage                      # licensed-API credit ledger
except Exception:
    api_usage = None


def fofa_search(query: str, size: int = 100,
                fields: str = "host,ip,domain,title", timeout: int = 30,
                full: bool = False):
    """Query the FOFA API for a raw query string (e.g. 'icon_hash="123"').

    Returns {'query','total','results':[{host,ip,domain,title}]} or {'error':...},
    or None if no FOFA key is configured. Needs FOFA_KEY (classic API also FOFA_EMAIL).

    full=True sets FOFA's `full=true` so the search spans ALL historical data
    instead of the default ~1-year window — catches assets (favicon hash, tracker
    body) that were live in the past and later scrubbed. Requires a FOFA tier that
    permits full/historical search; on lower tiers FOFA ignores or rejects it.
    """
    try:
        import wp_quarry_reuse as _qr
        _hit = _qr.get(_qr.fofa_key(query))
        if _hit is not None:
            return dict(_hit, query=query)
    except Exception:  # noqa: BLE001 — a reuse miss must never block the real call
        pass
    key = _secret("FOFA_KEY", "FOFA_API_KEY")
    if not key:
        return None
    params = {"key": key,
              "qbase64": base64.b64encode(query.encode()).decode(),
              "size": str(size), "fields": fields}
    if full:
        params["full"] = "true"
    email = _secret("FOFA_EMAIL")
    if email:
        params["email"] = email
    url = "https://fofa.info/api/v1/search/all?" + urlencode(params)
    r = wp_http.request(url, timeout=timeout)
    err = r.failure
    if err is None:
        try:
            data = json.loads(r.body)
        except Exception as e:
            err = str(e)
    if err is not None:
        # the key/email ride in the query string; never let them survive into a persisted error field
        msg = re.sub(r"([?&](key|email)=)[^&\s]+", r"\1***", err)
        return {"query": query, "error": msg}
    if data.get("error"):
        if api_usage:
            api_usage.record("fofa", "search", credits=0, query=query, ok=False)
        return {"query": query, "error": data.get("errmsg", "fofa error")}
    cols = fields.split(",")
    rows = [dict(zip(cols, row)) for row in data.get("results", [])]
    if api_usage:
        api_usage.record("fofa", "search", credits=1, query=query, results=len(rows))
    return {"query": query, "total": data.get("size", len(rows)), "results": rows}


# --------------------------------------------------------------------------- misconfig triage (passive)
# Two tells that a FOFA/Shodan/Censys row exposes a MISCONFIGURED, operator-run box: an RFC-reserved
# address leaking into a public result (a dual-homed box exposing its internal topology) and an FTP
# banner that grants anonymous login (kit / victim-log / builder-config triage lead). Read straight
# from the passive index — no packet is sent. The tunable markers/classes live in references, and the
# analyst note carries the DON'T-AUTO-CONNECT rule (see misconfig_signals.json _comment + SKILL §).
_MISCONFIG_FALLBACK = {
    "anon_ftp_markers": ["230 anonymous", "230 login successful", "anonymous ftp", "anonymous login"],
    "ftp_protocol_markers": ["ftp", "220 "],
    "leak_classes": {"private": True, "loopback": True},
}
_MISCONFIG = load_ref(ref_path(__file__, "misconfig_signals.json"), _MISCONFIG_FALLBACK)
ANON_FTP_MARKERS = tuple(str(m).lower() for m in _MISCONFIG["anon_ftp_markers"])
FTP_PROTOCOL_MARKERS = tuple(str(m).lower() for m in _MISCONFIG["ftp_protocol_markers"])
LEAK_CLASSES = _MISCONFIG["leak_classes"]
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_EXTRA_RESERVED = []
for _c in _MISCONFIG.get("extra_reserved_cidrs", []):   # optional group; empty unless an analyst adds it
    try:
        _EXTRA_RESERVED.append(ipaddress.ip_network(str(_c), strict=False))
    except ValueError:
        pass
# IPv4 literal embedded in free-text banner (redirect Location, cert SAN, config echo)
_BANNER_IP_RX = re.compile(r'(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])')


def _reserved_leak_class(addr: str):
    """(leak_class, True) if `addr` is an RFC-reserved address whose class is ENABLED in
    leak_classes (or falls in extra_reserved_cidrs); ('', False) for a public address or a
    non-address. Loopback/link-local/CGNAT are tested before the generic private check so each
    can be silenced independently (stdlib is_private is a superset of all of them)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "", False
    if LEAK_CLASSES.get("loopback") and ip.is_loopback:
        return "loopback", True
    if LEAK_CLASSES.get("link_local") and ip.is_link_local:
        return "link_local", True
    if ip.version == 4 and ip in _CGNAT_NET:
        return ("cgnat", True) if LEAK_CLASSES.get("cgnat") else ("", False)
    if LEAK_CLASSES.get("private") and ip.is_private and not ip.is_loopback and not ip.is_link_local:
        return "private", True
    for net in _EXTRA_RESERVED:
        if ip.version == net.version and ip in net:
            return "extra_reserved", True
    return "", False


def _bare_host(v: str) -> str:
    """Reduce an ip/host field ('http://10.0.0.1:8080/x', '[::1]:21') to the bare address."""
    v = (v or "").strip().split("://")[-1].split("/")[0].strip("[]")
    if v.count(":") == 1:                       # host:port — not a bracketless IPv6
        v = v.split(":")[0]
    return v


def scan_misconfig(rows, self_ip: str = None) -> list:
    """Passively flag misconfiguration tells in FOFA/Shodan-shaped result ROWS (no network I/O).

    Each row is a dict that may carry ip / host / protocol / port / banner / server. Returns a
    list of findings, each a dict:
      {"type": "internal_ip_leak", "address": "192.168.1.10", "leak_class": "private",
       "field": "banner", "port": "80", "excerpt": "...Location: http://192.168.1.10/..."}
      {"type": "anon_ftp", "address": "<ip>", "port": "21", "protocol": "ftp",
       "excerpt": "230 Anonymous access granted."}
    self_ip, when the rows came from a fofa ip="<self_ip>" query, is never itself a leak — only a
    DISTINCT reserved address that also appears is. Findings dedupe on (type, address, port)."""
    findings, seen = [], set()
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        banner = str(row.get("banner") or "")
        low_banner = banner.lower()
        proto = str(row.get("protocol") or "").lower()
        port = str(row.get("port") or "").strip()
        row_ip = str(row.get("ip") or "").strip()

        # (1) anonymous FTP — recognise the service, then look for an anon-login success banner
        is_ftp = ("ftp" in proto) or (port == "21") or low_banner[:4] in ("220 ", "220-")
        if is_ftp and any(m in low_banner for m in ANON_FTP_MARKERS):
            key = ("anon_ftp", row_ip, port or "21")
            if key not in seen:
                seen.add(key)
                findings.append({"type": "anon_ftp", "address": row_ip or None,
                                 "port": port or "21", "protocol": proto or "ftp",
                                 "excerpt": banner[:240]})

        # (2) internal-IP leak — the explicit ip/host fields, plus any IPv4 literal in the banner
        candidates = [("ip", _bare_host(row_ip)), ("host", _bare_host(str(row.get("host") or "")))]
        candidates += [("banner", m) for m in _BANNER_IP_RX.findall(banner)]
        for field, addr in candidates:
            if not addr or (self_ip and addr == self_ip):
                continue
            klass, leaked = _reserved_leak_class(addr)
            if not leaked:
                continue
            key = ("internal_ip_leak", addr, port)
            if key in seen:
                continue
            seen.add(key)
            f = {"type": "internal_ip_leak", "address": addr, "leak_class": klass,
                 "field": field, "port": port}
            if field == "banner":
                f["excerpt"] = banner[:240]
            findings.append(f)
    return findings


def urlscan_search(query: str, limit: int = 100, timeout: int = 30, max_results: int = None,
                   free_only: bool = False):
    """Authenticated urlscan.io search for an arbitrary query (content/tracker/token).

    Sends the API-Key header when URLSCAN_API_KEY is set — that unlocks the content-index searches
    anonymous search returns empty, higher rate limits, and (on Pro) the full result window. With a
    key this **paginates via `search_after`** to pull far more than one page — free/keyless returns
    a single page. Returns {'query','total','domains':[...],'pages'} or {'error':...}.

    max_results caps how many domains to accumulate (default 1000 with a key, 100 keyless).
    `free_only=True` FORBIDS spending the credential (urlscan is a metered index): no API-Key,
    single anonymous page — analytically keyless."""
    try:
        import wp_quarry_reuse as _qr
        _hit = _qr.get(_qr.urlscan_key(query))
        if _hit is not None:
            return dict(_hit, query=query)
    except Exception:  # noqa: BLE001
        pass
    headers = {}
    key = None if free_only else _secret("URLSCAN_API_KEY")
    if key:
        headers["API-Key"] = key
    if max_results is None:
        max_results = 1000 if key else limit
    doms, seen, total, search_after, pages, more = [], set(), None, None, 0, False
    rem = lim = None
    while len(doms) < max_results and pages < 20:
        pages += 1
        size = min(100, max_results - len(doms))
        api = f"https://urlscan.io/api/v1/search/?q={quote(query)}&size={size}"
        if search_after:
            api += f"&search_after={quote(search_after)}"
        r = wp_http.request(api, headers=headers, timeout=timeout)
        err = r.failure
        if err is None:
            try:
                if api_usage:
                    rem, lim = api_usage.rl_headers(r)
                data = json.loads(r.body)
            except Exception as e:
                err = str(e)
        if err is not None:
            if doms:
                break                       # keep the partial page(s) already gathered
            if api_usage:
                api_usage.record("urlscan", "search", credits=pages - 1 or 0, query=query, ok=bool(doms))
            return {"query": query, "error": err}
        results = data.get("results", []) or []
        if not results:
            break
        total = data.get("total", total)
        for res in results:
            d = res.get("page", {}).get("domain")
            if d and d not in seen:
                seen.add(d)
                doms.append(d)
        more = bool(data.get("has_more"))
        if not more:
            break
        sort = results[-1].get("sort")         # cursor for the next page
        if not sort:
            break
        search_after = ",".join(str(x) for x in sort)
    if api_usage:
        api_usage.record("urlscan", "search", credits=pages, query=query,
                         results=len(doms), remaining=rem, limit=lim)
    # `truncated` = the index had more pages than we read; `total` counts SCANS (not domains), so a
    # consumer must never read it as a domain count unless truncated is True.
    return {"query": query, "total": total if total is not None else len(doms),
            "domains": doms[:max_results], "pages": pages, "truncated": more}


# --------------------------------------------------------------------------- urlscan field query / count
# Lucene field builder for Pro content-index pivots (page.title, text.content, filename, …).
# Escaping is conservative: every Lucene reserved character is backslash-escaped so a selector
# that happens to contain `:` or `"` cannot rewrite the query. urlscan_count is the cheap
# size=1 probe the cross-type proposer uses before deciding auto-vs-approval.
_LUCENE_SPECIAL_RE = re.compile(r'([+\-&|!(){}\[\]^"~*?:\\/])')


def _lucene_escape(value: str) -> str:
    """Escape Lucene special characters inside a urlscan field value."""
    return _LUCENE_SPECIAL_RE.sub(r"\\\1", str(value or ""))


def urlscan_field_query(field: str, value: str) -> str:
    """Build a Lucene `field:"value"` (or `field:value` for bare hashes) query string.

    Returns "" when field or value is empty. Does not validate that `field` is a known Pro
    index key — that lives in references/urlscan_endpoints.json field_search.fields."""
    f = (field or "").strip()
    v = str(value or "").strip()
    if not f or not v:
        return ""
    esc = _lucene_escape(v)
    # Hash / identifier bare tokens are safer unquoted (urlscan accepts both); quoted form
    # still works for title/text/filename which may contain spaces.
    if f in ("hash", "dom.hash", "text.hash") or f.endswith(".hash"):
        return f"{f}:{esc}"
    return f'{f}:"{esc}"'


def urlscan_count(query: str, timeout: int = 30, free_only: bool = False, case_dir: str = None,
                  cache_above: int = None):
    """Cheap hit-count probe: size=1 search, read `total`. Returns int or None. Never raises.

    `free_only=True` forces the keyless path (no API-Key header) so a no-spend posture never
    burns a Pro search credit on a count probe. Each call is ledgered via api_usage.

    `cache_above=N` lets a count be reused across cases (wp_respcache, policy `urlscan.count`),
    but ONLY a count greater than N, where N is the caller's auto-run threshold. A count at or
    below it decides that a pivot runs without approval, so it is always asked fresh; a larger
    one only sends the pivot to approval, and a stale large count can err that way alone. A hit
    makes no request and is ledgered with zero credits and `cached`. `case_dir` scopes the cache
    for a caller with no $WP_CASE_DIR. Without `cache_above` nothing is cached."""
    q = str(query or "").strip()
    if not q:
        return None
    headers = {}
    key = None if free_only else _secret("URLSCAN_API_KEY")
    if key:
        headers["API-Key"] = key
    variant = wp_respcache.variant_for(key)          # a key can see scans the keyless index hides
    reuse = isinstance(cache_above, int) and not isinstance(cache_above, bool)
    hit = wp_respcache.lookup("urlscan", "count", q, variant=variant, case_dir=case_dir) if reuse else None
    if hit is not None and isinstance(hit.value, int) and hit.value > cache_above:
        if api_usage:
            api_usage.record("urlscan", "count", credits=0, query=q, results=hit.value, cached=True)
        return hit.value
    api = f"https://urlscan.io/api/v1/search/?q={quote(q)}&size=1"
    rem = lim = None
    r = wp_http.request(api, headers=headers, timeout=timeout)
    ok = r.ok
    if ok:
        try:
            if api_usage:
                rem, lim = api_usage.rl_headers(r)
            data = json.loads(r.body)
        except Exception:  # noqa: BLE001 — count probe must never raise
            ok = False
    if not ok:
        if api_usage:
            api_usage.record("urlscan", "count", credits=0, query=q, ok=False)
        return None
    total = data.get("total") if isinstance(data, dict) else None
    exact = isinstance(total, int) and not isinstance(total, bool)
    if not exact:
        try:
            total = int(total)
            exact = True
        except (TypeError, ValueError, OverflowError):
            results = (data or {}).get("results") if isinstance(data, dict) else None
            total = len(results) if isinstance(results, list) else None   # a floor, not a count
    if api_usage:
        api_usage.record("urlscan", "count", credits=1, query=q, results=total,
                         remaining=rem, limit=lim)
    if reuse and exact and total > cache_above:
        wp_respcache.store("urlscan", "count", q, total, variant=variant, case_dir=case_dir)
    return total


def urlscan_similar(host: str, timeout: int = 30, limit: int = 60, free_only: bool = False):
    """urlscan **Pro** 'Similar' — pages structurally like the host's latest scan (DOM structure),
    clustering re-skinned kits even when favicon/analytics/wallet all differ.

    Needs a Pro URLSCAN_API_KEY (the /pro/ endpoint 402/403s on the free tier). Returns
    {'uuid','similar_domains':[...]} or {'skipped':...}/{'error':...} — always safe to call; a
    non-Pro key just degrades to skipped. Two steps: find the host's most recent scan UUID, then
    ask urlscan for structurally-similar results."""
    if free_only:
        return {"skipped": "--free-only (urlscan Pro not spent)"}
    key = _secret("URLSCAN_API_KEY")
    if not key:
        return {"skipped": "no URLSCAN_API_KEY"}
    headers = {"API-Key": key}
    # 1) most-recent scan uuid for the host
    api = f"https://urlscan.io/api/v1/search/?q=page.domain:{quote(host)}&size=1"
    r = wp_http.request(api, headers=headers, timeout=timeout)
    err = r.failure
    if err is None:
        try:
            hits = (json.loads(r.body).get("results") or [])
        except Exception as e:
            err = str(e)
    if err is not None:
        return {"error": err}
    if api_usage:
        api_usage.record("urlscan", "search", credits=1, query=f"page.domain:{host}")
    uuid = (hits[0].get("_id") if hits else None)
    if not uuid:
        return {"skipped": "no prior urlscan scan for host"}
    # 2) structurally-similar pages (Pro-only endpoint)
    api = f"https://urlscan.io/api/v1/pro/result/{uuid}/similar/"
    r = wp_http.request(api, headers=headers, timeout=timeout)
    if r.status is None:
        return {"error": r.error, "uuid": uuid}
    if not r.ok:
        if r.status in (401, 402, 403):
            return {"skipped": "urlscan similarity needs a Pro key", "uuid": uuid}
        return {"error": f"HTTP {r.status}", "uuid": uuid}
    try:
        data = json.loads(r.body)
    except Exception as e:
        return {"error": str(e), "uuid": uuid}
    doms = []
    for res in (data.get("results") or data.get("similar") or []):
        d = (res.get("page") or {}).get("domain") if isinstance(res, dict) else None
        if d and d != host and d not in doms:
            doms.append(d)
    if api_usage:
        api_usage.record("urlscan", "similar", credits=1, query=host, results=len(doms))
    return {"uuid": uuid, "similar_domains": doms[:limit]}


# --- SAN extension OID (2.5.29.17) as DER: OBJECT IDENTIFIER, len 3, 55 1D 11 ------

_SAN_OID = b"\x06\x03\x55\x1d\x11"

def _der_read_len(der: bytes, i: int):
    """Read an ASN.1/DER length at offset i. Returns (length, next_offset)."""
    n = der[i]
    if n < 0x80:
        return n, i + 1
    cnt = n & 0x7F
    return int.from_bytes(der[i + 1:i + 1 + cnt], "big"), i + 1 + cnt

def _der_sans(der: bytes):
    """Extract dNSName SANs from a DER certificate with a stdlib-only scan.

    Locates the SAN extension (OID 2.5.29.17), unwraps its OCTET STRING → SEQUENCE
    of GeneralName, and collects context-tag [2] (0x82) dNSName entries. Best-effort:
    returns [] if the structure isn't found (never raises). Used only when the
    validating handshake failed and getpeercert() gave us nothing.
    """
    names = []
    try:
        pos = der.find(_SAN_OID)
        if pos < 0:
            return []
        i = pos + len(_SAN_OID)
        n = len(der)
        # the extension value is an OCTET STRING (0x04); a critical flag (BOOLEAN) may precede it
        if i < n and der[i] == 0x01:          # BOOLEAN critical — skip it
            _, i = _der_read_len(der, i + 1)
            i += 1
        if i >= n or der[i] != 0x04:
            return []
        _, i = _der_read_len(der, i + 1)
        if i >= n or der[i] != 0x30:          # SEQUENCE of GeneralName
            return []
        seq_len, i = _der_read_len(der, i + 1)
        end = min(i + seq_len, n)
        while i < end:
            tag = der[i]
            ln, j = _der_read_len(der, i + 1)
            if j + ln > n:                    # truncated/malformed — stop, keep what we have
                break
            val = der[j:j + ln]
            if tag == 0x82:                   # [2] dNSName (IA5String, implicit)
                try:
                    names.append(val.decode("ascii").strip().lstrip("*.").lower())
                except UnicodeDecodeError:
                    pass
            i = j + ln
    except Exception:
        pass                                  # best-effort scanner — never raise
    return uniq([n for n in names if n])

def fetch_tls_cert(host: str, port: int = 443, timeout: int = 15):
    """Read the LIVE TLS certificate served by host:port and pull pivot fields.

    Returns {host, port, fingerprint_sha256, sans:[...], issuer, subject,
    serial, not_before, not_after, validated} — or {host, error} on a socket
    failure. Two passes so hostile certs still yield data:
      1. validating context → rich getpeercert() dict (the common valid-LE case),
      2. on SSLCertVerificationError, an unverified context that still returns the
         DER, so we keep fingerprint_sha256 + DER-scanned SANs even for a
         mismatched / expired / self-signed cert (all interesting signals).
    fingerprint_sha256 is the SHA-256 of the DER — the standard cert fingerprint
    Censys/Validin index on. Pure stdlib (ssl + socket + hashlib).
    """
    def _dict_fields(cert: dict):
        out = {}
        sans = [v for (t, v) in cert.get("subjectAltName", ()) if t.lower() == "dns"]
        out["sans"] = uniq([s.strip().lstrip("*.").lower() for s in sans if s])
        def _flat(seq):  # ((('commonName','x'),),) → {'commonName':'x'}
            d = {}
            for rdn in seq or ():
                for k, v in rdn:
                    d[k] = v
            return d
        iss, subj = _flat(cert.get("issuer")), _flat(cert.get("subject"))
        out["issuer"] = iss.get("organizationName") or iss.get("commonName")
        out["subject"] = subj.get("commonName")
        out["serial"] = cert.get("serialNumber")
        out["not_before"] = cert.get("notBefore")
        out["not_after"] = cert.get("notAfter")
        return out

    # pass 1 — validating: yields the parsed dict when the cert chains + matches
    try:
        ctx = ssl.create_default_context()
        sock = None
        _cp = None
        try:
            import cti_proxy as _cp
        except Exception:
            _cp = None
        if _cp is not None:
            try:
                sock = _cp.proxied_connection(host, port, timeout)  # None => go direct
            except Exception as _e:
                return {"host": host, "port": port, "error": f"proxy tunnel failed: {_e}"}
        if sock is None:
            sock = socket.create_connection((host, port), timeout=timeout)
        with sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                der = ss.getpeercert(binary_form=True)
        # sha1 alongside sha256, from the SAME DER bytes (no extra connection): Censys and CT are
        # sha256-keyed, but CIRCL passive SSL indexes leaf certificates by SHA-1, and that is the
        # only source that answers cert -> the IPs that served it. Without this the pSSL layer
        # would have to open its own handshake to the target just to re-derive a hash we hold.
        res = {"host": host, "port": port, "validated": True,
               "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
               "fingerprint_sha1": hashlib.sha1(der).hexdigest()}
        res.update(_dict_fields(cert or {}))
        return res
    except ssl.SSLCertVerificationError as e:
        verr = str(e)
    except Exception as e:                    # socket/SSL/parse — never propagate
        return {"host": host, "port": port, "error": str(e)}

    # pass 2 — unverified: cert is present but didn't validate; keep DER-derived facts
    try:
        ctx = ssl._create_unverified_context()
        sock = None
        _cp = None
        try:
            import cti_proxy as _cp
        except Exception:
            _cp = None
        if _cp is not None:
            try:
                sock = _cp.proxied_connection(host, port, timeout)
            except Exception:
                return {"host": host, "port": port, "validated": False,
                        "validation_error": verr}
        if sock is None:
            sock = socket.create_connection((host, port), timeout=timeout)
        with sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
        return {"host": host, "port": port, "validated": False,
                "validation_error": verr,
                "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
                "fingerprint_sha1": hashlib.sha1(der).hexdigest(),   # CIRCL pSSL is sha1-keyed
                "sans": _der_sans(der)}
    except Exception as e:                    # never propagate to the caller
        return {"host": host, "port": port, "error": str(e),
                "validated": False, "validation_error": verr}

def fetch_jarm(host: str, port: int = 443, timeout: int = 8):
    """Active JARM fingerprint of host:port — a hash of the TLS *server stack +
    config* that survives re-branding/domain rotation (great against the
    self-rotating infra scam apps use). Returns {target, ip, jarm, empty} or
    {host, error}. Pure stdlib: delegates to the vendored Salesforce algorithm in
    `jarm.py`, so the 62-hex value byte-matches Shodan `ssl.jarm:` / Censys
    `services.jarm.fingerprint` / ZoomEye and is directly pivotable. This is an
    ACTIVE probe (10 TLS handshakes) — the caller gates it to the primary live
    host and suppresses it under --proxy (a raw socket can't use an HTTP proxy,
    so a direct probe would leak the analyst's real IP)."""
    try:
        from jarm import jarm_fingerprint
        return jarm_fingerprint(host, port, timeout=timeout)
    except Exception as e:                    # never propagate to the caller
        return {"host": host, "port": port, "error": str(e)}

def passivedns_search(domain: str, timeout: int = 25):
    """Passive-DNS subdomain/IP lookup via HackerTarget (keyless).

    Returns {'query','total','hosts':[{host,ip}],'ips':[...]} or {'error':...}.
    HackerTarget replies in plaintext CSV (`host,ip`) — 'no results'/'API count
    exceeded' come back as prose, so they are treated as errors, not parsed.

    `domain` is normalized to a bare hostname first: HackerTarget's hostsearch answers
    'error invalid host' for ANY query that is not a bare host — a scheme prefix, a
    path/trailing slash after the host, a port suffix, or stray whitespace all trip it
    (measured live 2026-09) — so a caller that hands over a URL or a whitespace-padded
    value would otherwise fail on every domain, not just a malformed one.
    """
    q_host = str(domain or "").strip()
    if "://" in q_host:
        q_host = urlparse(q_host).netloc or q_host.split("://", 1)[-1]
    q_host = q_host.split("/", 1)[0].split(":", 1)[0].strip()
    if not q_host:
        return {"query": domain, "error": "empty host"}
    api = "https://api.hackertarget.com/hostsearch/?" + urlencode({"q": q_host})
    r = wp_http.request(api, timeout=timeout)
    err = r.failure
    if err is not None:
        return {"query": q_host, "error": err}
    body = r.body.decode("utf-8", "ignore").strip()
    if not body or "," not in body or "error" in body.lower() or "no results" in body.lower():
        return {"query": q_host, "error": body[:120] or "no results"}
    hosts, ips = [], set()
    for line in body.splitlines():
        parts = line.split(",")
        if len(parts) >= 2:
            host, ip = parts[0].strip().lower(), parts[1].strip()
            hosts.append({"host": host, "ip": ip})
            if ip:
                ips.add(ip)
    return {"query": q_host, "total": len(hosts),
            "hosts": hosts[:80], "ips": sorted(ips)[:40]}

def reverseip_search(ip: str, timeout: int = 25):
    """Reverse-IP via HackerTarget (keyless, rate-limited): hostnames whose A record pointed at `ip`.

    Returns {'query','total','domains':[...]} or {'error':...}. Like hostsearch, quota exhaustion
    and empty answers come back as prose ('API count exceeded', 'No DNS A records found'), so any
    line with a space or no dot is treated as an error/note, never as a hostname."""
    q = str(ip or "").strip()
    if not q:
        return {"query": ip, "error": "empty ip"}
    api = "https://api.hackertarget.com/reverseiplookup/?" + urlencode({"q": q})
    r = wp_http.request(api, timeout=timeout)
    err = r.failure
    if err is not None:
        return {"query": q, "error": err}
    body = r.body.decode("utf-8", "ignore").strip()
    lines = [ln.strip().lower().rstrip(".") for ln in body.splitlines() if ln.strip()]
    names = [ln for ln in lines if "." in ln and " " not in ln and ln != q]
    if not names:
        return {"query": q, "error": body[:120] or "no results"}
    return {"query": q, "total": len(names), "domains": sorted(set(names))[:200]}

def pdns_search(query: str, timeout: int = 25):
    """Passive-DNS lookup via a CIRCL-style COF endpoint (HTTP Basic auth).

    The `PDNS_USERNAME` + `PDNS_PASSWORD` credential pair is the CIRCL / Passive-DNS
    Common Output Format (COF) convention; CIRCL and most self-hosted / commercial COF
    instances answer at `<base>/<query>` with HTTP Basic auth and reply in newline-
    delimited JSON (one record per line). Base URL comes from `PDNS_URL` (default CIRCL).

    `query` is a domain OR an IP. Returns
      {'query','total','records':[{rrname,rrtype,rdata,time_first,time_last,count}],
       'ips':[...], 'domains':[...]}   (historical IPs a name used + names seen on an IP)
    or {'error':...}, or None if no PDNS credentials are configured.
    """
    user = _secret("PDNS_USERNAME")
    pw = _secret("PDNS_PASSWORD")
    if not (user and pw):
        return None
    base = (_secret("PDNS_URL") or "https://www.circl.lu/pdns/query").rstrip("/")
    url = f"{base}/{quote(query)}"
    auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
    r = wp_http.request(url, headers={"Accept": "application/json",
                                      "Authorization": "Basic " + auth}, timeout=timeout)
    if r.status is None:
        return {"query": query, "error": r.error}
    if not r.ok:
        return {"query": query, "error": f"HTTP {r.status} {r.reason}"}
    body = r.body.decode("utf-8", "ignore").strip()
    if not body:
        return {"query": query, "total": 0, "records": [], "ips": [], "domains": []}
    # COF is usually newline-delimited JSON; tolerate a single JSON array too.
    lines = []
    if body[0] == "[":
        try:
            lines = json.loads(body)
        except Exception:
            lines = []
    else:
        for ln in body.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                lines.append(json.loads(ln))
            except Exception:
                continue
    records, ips, domains = [], set(), set()
    q = query.strip().rstrip(".").lower()

    def _looks_ip(v: str) -> bool:
        return bool(_IPV4_RE.fullmatch(v)) or (":" in v and " " not in v)

    for rec in lines:
        if not isinstance(rec, dict):
            continue
        rrtype = str(rec.get("rrtype", "")).upper()
        rrname = str(rec.get("rrname", "")).rstrip(".").lower()
        rdata = str(rec.get("rdata", "")).rstrip(".").lower()
        records.append({"rrname": rec.get("rrname"), "rrtype": rrtype, "rdata": rec.get("rdata"),
                        "time_first": rec.get("time_first"), "time_last": rec.get("time_last"),
                        "count": rec.get("count")})
        # COF field order varies by instance (CIRCL stores the IP in rrname, the domain in
        # rdata). Route each side by what the VALUE looks like, not which field it sits in,
        # so we harvest historical IPs + co-resolved domains regardless of direction.
        for v in (rrname, rdata):
            if not v or v == q or " " in v:        # skip empty, the query itself, SOA/TXT blobs
                continue
            if _looks_ip(v):
                ips.add(v)
            elif "." in v and not v.replace(".", "").isdigit():
                domains.add(v)
    return {"query": query, "total": len(records), "records": records[:100],
            "ips": sorted(ips)[:60], "domains": sorted(domains)[:80]}

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def resolve_live_dns(host: str, timeout: int = 6) -> dict:
    """Resolve a host's CURRENT authoritative A records, live, right now.

    This is the ground-truth anchor for every IP pivot: passive sources (FOFA,
    HackerTarget, urlscan) report the IP a host was *last seen* on, which lags live
    DNS and misleads badly for infra that IP-hops or migrates hosts. Resolve live
    first, then reverse-search FOFA on the live IP — never the other way round.

    Tries, in order: `nslookup` (real DNS query, as requested), then socket
    (getaddrinfo, uses the OS resolver), then `ping` (last resort — proves nothing
    beyond the A record but works when the others are missing). Returns
    {'host','ips':[...],'method':...} or {'host','ips':[],'error':...}.
    """
    host = strip_www(host or "").strip()
    if not host:
        return {"host": host, "ips": [], "error": "no host"}
    if not wp_dns.local_ok(host):
        a = wp_dns.query(host, "A", timeout=timeout)
        if a.status == "ok":
            return {"host": host, "ips": a.values, "method": "doh"}
        if a.known:
            return {"host": host, "ips": [], "error": "unresolved", "method": "doh"}
        # no answer through the proxy: unknown, never "unresolved"
        return {"host": host, "ips": [], "error": a.detail, "unknown": True, "method": "doh"}

    def _via_nslookup():
        exe = shutil.which("nslookup")
        if not exe:
            return None
        try:
            out = subprocess.run([exe, "-type=A", host], capture_output=True,
                                 text=True, timeout=timeout).stdout
        except Exception:
            return None
        # The resolver-server preamble ("Server:/Address:" up to the first "Name:")
        # names the DNS server, not the host — collect those IPs and exclude them so
        # a reply without the blank-line separator can't leak the resolver's own
        # address as a bogus A record (which would then get FOFA-reversed as noise).
        resolver = set()
        for ln in out.splitlines():
            low = ln.lower().lstrip()
            if low.startswith("name:"):
                break
            if low.startswith(("server:", "address:")):
                resolver.update(_IPV4_RE.findall(ln))
        body = out.split("\n\n", 1)[-1]
        ips = [ip for ip in _IPV4_RE.findall(body)
               if not ip.startswith("0.") and ip not in resolver]
        return uniq(ips)

    def _via_socket():
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET)
        except Exception:
            return None
        return uniq([i[4][0] for i in infos])

    def _via_ping():
        exe = shutil.which("ping")
        if not exe:
            return None
        # -c on macOS/Linux; one echo is enough to force resolution.
        try:
            out = subprocess.run([exe, "-c", "1", "-W", str(timeout * 1000), host],
                                 capture_output=True, text=True, timeout=timeout + 2).stdout
        except Exception:
            try:  # some ping builds want -w seconds, not -W ms
                out = subprocess.run([exe, "-c", "1", host], capture_output=True,
                                     text=True, timeout=timeout + 2).stdout
            except Exception:
                return None
        m = re.search(r"\(((?:\d{1,3}\.){3}\d{1,3})\)", out)
        return [m.group(1)] if m else None

    for method, fn in (("nslookup", _via_nslookup),
                       ("socket", _via_socket),
                       ("ping", _via_ping)):
        ips = fn()
        if ips:
            return {"host": host, "ips": ips, "method": method}
    return {"host": host, "ips": [], "error": "unresolved"}


# --- Mail-server / provider detection (dig MX) -------------------------------------
# BEFORE spending time on recon, learn what mail infra a domain actually uses — its MX
# records name the provider (Google Workspace, Microsoft 365, Proofpoint, …) or, when
# self-hosted, a custom mail host that is itself operator infrastructure to pivot on.
# Three signals matter for a fraud/scam investigation:
#   * a MANAGED provider (Google/M365/Zoho/…) → attribution context, not a host pivot
#     (millions of tenants share aspmx.l.google.com) — EXCEPT M365, whose MX host
#     `<routing>.mail.protection.outlook.com` encodes the tenant's own domain (a pivot).
#   * a CUSTOM MX host (matches no known provider) → self-hosted / small-VPS mail = real
#     infrastructure; reverse-IP + crt.sh it to find sibling domains on the same mail box.
#   * NO MX at all → the domain is not configured to receive mail — a common throwaway /
#     parked-scam-domain tell (they only need to serve a page, not run a mailbox).
# All of this is a recursive-resolver query (dig, nslookup fallback) — passive, no target
# contact, no API cost.

# DATA: references/mail_providers.json. Add a provider there — order in the file is the match
# order (first hit wins), so a specific signature must sit above a broader one.
_MAIL_FALLBACK = {
    "mx_providers": {
        "Google Workspace": ["aspmx.l.google.com", ".google.com", ".googlemail.com"],
        "Microsoft 365": [".mail.protection.outlook.com", ".outlook.com"],
        "Zoho Mail": [".zoho.com"],
        "Amazon WorkMail/SES": [".awsapps.com", ".amazonses.com"],
        "GoDaddy (Secureserver)": [".secureserver.net"],
    },
    "spf_esp_hosts": ["_spf.google.com", "spf.protection.outlook.com", "sendgrid.net",
                      "amazonses.com", "mailgun.org"],
    "dmarc_report_vendors": ["dmarcian.com", "easydmarc.com", "valimail.com", "mxtoolbox.com"],
}
_MAIL_REF = load_ref(ref_path(__file__, "mail_providers.json"), _MAIL_FALLBACK)

# (provider display name, MX hostname signatures). '.'-prefixed signature = suffix match.
MAIL_PROVIDERS = tuple((name, tuple(sigs)) for name, sigs in _MAIL_REF["mx_providers"].items())

def _mx_records(host: str, timeout: int = 8):
    """Return [(pref:int, exchange:str), …] sorted by preference, via dig then nslookup.
    Under a proxy: DoH through it; raises wp_dns.DNSUnknown when no resolver answered."""
    out = []
    if not wp_dns.local_ok(host):
        a = wp_dns.query(host, "MX", timeout=timeout)
        if not a.known:
            raise wp_dns.DNSUnknown(a.detail)
        for v in a.values:
            m = re.match(r"(\d+)\s+(\S+)$", v)
            if m:
                out.append((int(m.group(1)), m.group(2)))
        return sorted(uniq(out), key=lambda x: x[0])
    dig = shutil.which("dig")
    if dig:
        try:
            txt = subprocess.run([dig, "+short", "MX", host], capture_output=True,
                                 text=True, timeout=timeout).stdout
            for ln in txt.splitlines():
                m = re.match(r"\s*(\d+)\s+(\S+?)\.?\s*$", ln.strip())
                if m:
                    out.append((int(m.group(1)), m.group(2).lower()))
        except Exception:
            pass
    if not out and shutil.which("nslookup"):
        try:
            txt = subprocess.run([shutil.which("nslookup"), "-type=MX", host],
                                 capture_output=True, text=True, timeout=timeout).stdout
            for m in re.finditer(r"mail exchanger\s*=\s*(\d+)\s+(\S+?)\.?\s*$",
                                 txt, re.I | re.M):
                out.append((int(m.group(1)), m.group(2).lower()))
        except Exception:
            pass
    return sorted(uniq(out), key=lambda x: x[0])

def _classify_mx(exchange: str):
    """('Google Workspace' | … | None) for one MX exchange hostname."""
    h = exchange.lower().rstrip(".")
    for name, sigs in MAIL_PROVIDERS:
        for s in sigs:
            if (h.endswith(s) if s.startswith(".") else (h == s or h.endswith("." + s))):
                return name
    return None

# SPF include hosts that belong to a big ESP / mail SaaS — context, not an operator pivot.
# DATA: references/mail_providers.json -> spf_esp_hosts
SPF_ESP = tuple(_MAIL_REF["spf_esp_hosts"])

# DMARC aggregate/forensic report SINKS (rua/ruf) run by monitoring vendors — noise, not a pivot.
# DATA: references/mail_providers.json -> dmarc_report_vendors
DMARC_VENDORS = tuple(_MAIL_REF["dmarc_report_vendors"])

def _txt_records(name: str, timeout: int = 8):
    """TXT records for `name` via dig then nslookup (255-char chunks re-joined).
    Under a proxy: DoH through it; raises wp_dns.DNSUnknown when no resolver answered."""
    out = []
    if not wp_dns.local_ok(name):
        a = wp_dns.query(name, "TXT", timeout=timeout)
        if not a.known:
            raise wp_dns.DNSUnknown(a.detail)
        return uniq(a.values)
    dig = shutil.which("dig")
    if dig:
        try:
            txt = subprocess.run([dig, "+short", "TXT", name], capture_output=True,
                                 text=True, timeout=timeout).stdout
            for ln in txt.splitlines():
                s = re.sub(r'"\s+"', "", ln.strip()).strip().strip('"')  # join split chunks
                if s:
                    out.append(s)
        except Exception:
            pass
    if not out and shutil.which("nslookup"):
        try:
            txt = subprocess.run([shutil.which("nslookup"), "-type=TXT", name],
                                 capture_output=True, text=True, timeout=timeout).stdout
            out += [m.group(1) for m in re.finditer(r'text\s*=\s*"(.*)"', txt)]
        except Exception:
            pass
    return uniq(out)

def parse_spf(records):
    """Parse the v=spf1 record out of a TXT record list → dict, or None if absent."""
    spf = next((r for r in records if r.lower().startswith("v=spf1")), None)
    if not spf:
        return None
    inc, ip4, ip6, redirect = [], [], [], None
    all_mech = None
    for tok in spf.split():
        low = tok.lower()
        if low.startswith("include:"):
            inc.append(tok[8:])
        elif low.startswith("ip4:"):
            ip4.append(tok[4:])
        elif low.startswith("ip6:"):
            ip6.append(tok[4:])
        elif low.startswith("redirect="):
            redirect = tok.split("=", 1)[1]
        elif low.endswith("all"):
            all_mech = tok[-4:]  # -all / ~all / ?all / +all
    return {"raw": spf, "includes": uniq(inc), "ip4": uniq(ip4), "ip6": uniq(ip6),
            "redirect": redirect, "all": all_mech}

def parse_dmarc(records):
    """Parse the v=DMARC1 record out of a TXT record list → dict, or None if absent."""
    d = next((r for r in records if r.lower().startswith("v=dmarc1")), None)
    if not d:
        return None
    tags = {k.lower(): v.strip() for k, v in re.findall(r'(\w+)\s*=\s*([^;]+)', d)}
    def _addrs(k):
        return uniq([a.strip().lower() for a in re.findall(r'mailto:([^,\s;]+)',
                                                           tags.get(k, ""), re.I)])
    return {"raw": d, "p": tags.get("p") or None, "sp": tags.get("sp") or None,
            "rua": _addrs("rua"), "ruf": _addrs("ruf")}

# Apex TXT verification tokens (rung class txt.verification). DATA: references/txt_verification.json.
# Fallback is the conservative minimum: UUID tokens only, one known provider zone — fewer tokens
# extracted and more of them left "unchecked" (lead facts), never more owner edges.
_TXTV_FALLBACK = {
    "token_shapes": [r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"],
    "provider_zones": {"spacemail": "spacemail.com"},
    "ignored_prefixes": ["v=spf1", "v=dmarc1"],
}
_TXTV_REF = load_ref(ref_path(__file__, "txt_verification.json"), _TXTV_FALLBACK)
TXT_TOKEN_SHAPES = tuple(re.compile(p, re.I) for p in _TXTV_REF["token_shapes"])
TXT_PROVIDER_ZONES = {str(k).lower(): str(v).lower() for k, v in _TXTV_REF["provider_zones"].items()}
TXT_IGNORED_PREFIXES = tuple(str(p).lower() for p in _TXTV_REF["ignored_prefixes"])


def classify_txt_verifications(records, mx_hosts=(), lookup=None, timeout: int = 8):
    """Verification tokens in a domain's apex TXT records, each judged against its provider's
    OWN zone: [{"record", "token", "provider_zone", "check"}] where check is
      "owner"             — the provider zone resolved and does NOT carry the token (owner link);
      "provider_constant" — the provider zone carries the same token (provider-wide, never emitted);
      "unchecked"         — no provider zone known, or it returned nothing (a lead fact, not an edge).
    The provider is the record label's keyword (`spacemail-verification=…`), else an MX host under
    a listed provider zone. `lookup(name) -> [txt, …]` is the resolver seam (default _txt_records)."""
    lookup = lookup or (lambda name: _txt_records(name, timeout=timeout))
    mx = [str(h).lower().rstrip(".") for h in (mx_hosts or ())]
    zone_txt, out, seen = {}, [], set()
    for rec in records or ():
        low = str(rec or "").strip().lower()
        if not low or low.startswith(TXT_IGNORED_PREFIXES):
            continue
        toks = uniq([m.group(0).lower() for p in TXT_TOKEN_SHAPES for m in p.finditer(low)])
        if not toks:
            continue
        segs = set(re.split(r"[^a-z0-9]+", low.split("=", 1)[0])) if "=" in low else set()
        zones = uniq([z for k, z in TXT_PROVIDER_ZONES.items() if k in segs])
        if not zones:
            zones = uniq([z for z in TXT_PROVIDER_ZONES.values()
                          if any(h == z or h.endswith("." + z) for h in mx)])
        for z in zones:
            if z not in zone_txt:
                try:
                    zone_txt[z] = [str(r).lower() for r in (lookup(z) or [])]
                except Exception:  # noqa: BLE001 — an unresolvable zone leaves the token unchecked
                    zone_txt[z] = []
        for tok in toks:
            if tok in seen:
                continue
            seen.add(tok)
            checked = [z for z in zones if zone_txt.get(z)]
            if any(tok in r for z in checked for r in zone_txt[z]):
                check = "provider_constant"
            elif checked:
                check = "owner"
            else:
                check = "unchecked"
            out.append({"record": str(rec)[:300], "token": tok,
                        "provider_zone": ",".join(zones) or None, "check": check})
    return out

def _classify_spf_include(host: str):
    """Return an ESP name (via the MX map) for a known SPF include, else None (=custom)."""
    h = host.lower().rstrip(".")
    for s in SPF_ESP:
        if (h.endswith(s) if s.startswith(".") else (h == s or h.endswith("." + s))):
            return "ESP"
    return _classify_mx(h)  # reuse the MX provider map (google/m365/zoho/…)

def detect_mail_provider(host: str, timeout: int = 8):
    """Resolve a domain's MX and classify its mail provider. Returns a dict or None.

    None only when we couldn't query at all (no dig/nslookup). An empty MX set is a
    RESULT ({'mx': [], 'provider': None, 'no_mx': True}), not a failure — 'no mail' is
    itself a signal. `custom_mx_hosts` are exchanges matching no known provider (pivots);
    `m365_tenant` is the routing domain a Microsoft-365 MX host encodes.
    """
    host = strip_www(host or "").strip().rstrip(".")
    if not host or not (wp_dns.proxied() or shutil.which("dig") or shutil.which("nslookup")):
        return None
    try:
        recs = _mx_records(host, timeout=timeout)
    except wp_dns.DNSUnknown:
        return None                     # no resolver answered through the proxy: not "no MX"
    dns_unknown = []

    def _txt(name):
        try:
            return _txt_records(name, timeout=timeout)
        except wp_dns.DNSUnknown:
            dns_unknown.append(name)
            return []
    mx_hosts = uniq([ex for _, ex in recs])
    providers = uniq([p for ex in mx_hosts if (p := _classify_mx(ex))])
    seed_reg = _registrable(host)
    custom = [ex for ex in mx_hosts if not _classify_mx(ex)]
    # a custom exchange that is just this domain's own subdomain is self-hosted mail;
    # one on a different registrable domain is third-party (possibly shared) mail infra.
    self_hosted = any(_registrable(ex) == seed_reg for ex in custom)
    m365_tenant = None
    for ex in mx_hosts:
        if ex.endswith(".mail.protection.outlook.com"):
            m365_tenant = ex[: -len(".mail.protection.outlook.com")] or None
            break
    # --- SPF (apex TXT) + DMARC (_dmarc TXT): authorized senders + reporting contacts ---
    apex_txt = _txt(host)
    spf = parse_spf(apex_txt)
    if spf:
        # an include matching no big ESP is the operator's own / bespoke sending infra
        spf["custom_includes"] = [i for i in spf["includes"] if not _classify_spf_include(i)]
        spf["esp"] = uniq([_classify_spf_include(i) for i in spf["includes"]
                           if _classify_spf_include(i) not in (None, "ESP")]) or None
    dmarc = parse_dmarc(_txt("_dmarc." + host))
    if dmarc:
        # rua/ruf addresses NOT at a monitoring vendor are operator-controlled attribution
        contacts = uniq(dmarc["rua"] + dmarc["ruf"])
        dmarc["custom_contacts"] = [
            a for a in contacts
            if (dom := a.split("@")[-1]) and not any(dom == v or dom.endswith("." + v)
                                                     for v in DMARC_VENDORS)]
    out = {
        "mx": [f"{p} {ex}" for p, ex in recs],
        "mx_hosts": mx_hosts,
        "provider": providers[0] if len(providers) == 1 else (providers or None),
        "custom_mx_hosts": custom,
        "self_hosted": self_hosted,
        "m365_tenant": m365_tenant,
        "no_mx": not mx_hosts,
        "spf": spf,
        "dmarc": dmarc,
        # apex TXT verification tokens, each checked against its provider's own zone
        # (owner | provider_constant | unchecked) — ingest edges only "owner"
        "txt_verifications": classify_txt_verifications(apex_txt, mx_hosts, timeout=timeout),
        # raw apex TXT values, kept for the supplier map (wp_suppliers: short-form vendor tokens
        # such as MS=ms…). Context only — no ingester or scorer reads this key, so it never
        # becomes a KB edge or a correlation signal.
        "txt_records": apex_txt,
    }
    if dns_unknown:
        out["dns_unknown"] = dns_unknown   # TXT names DoH got no answer for: SPF/DMARC unknown
    return out

# CNAME chains for the supplier map (wp_suppliers reads artifacts.cnames). DATA:
# references/suppliers.json -> cname_probe_labels / cname_limits. Resolver lookups are visible
# to the target's authoritative NS; guessed labels are restricted to organisation cases.
# A CNAME target is CONTEXT about who serves a name: no ingester, scorer or frontier source reads
# artifacts.cnames, so a shared SaaS/CDN target can never become an edge or a seed (RULE 5).
_CNAME_FALLBACK = {"cname_probe_labels": ["www", "sso"], "cname_limits": {"max_hops": 8, "timeout": 4}}
_CNAME_REF = load_ref(ref_path(__file__, "suppliers.json"), _CNAME_FALLBACK)
CNAME_PROBE_LABELS = tuple(str(x).lower() for x in _CNAME_REF["cname_probe_labels"])
_CNAME_LIMITS = _CNAME_REF["cname_limits"]


def _cname_record(name: str, timeout: int = 4):
    """The one CNAME target of `name` (lowercase, no trailing dot) or None, via dig then nslookup.
    Under a proxy: DoH through it; raises wp_dns.DNSUnknown when no resolver answered."""
    if not wp_dns.local_ok(name):
        a = wp_dns.query(name, "CNAME", timeout=timeout)
        if not a.known:
            raise wp_dns.DNSUnknown(a.detail)
        return a.values[0] if a.values else None
    dig = shutil.which("dig")
    if dig:
        try:
            txt = subprocess.run([dig, "+short", "CNAME", name], capture_output=True,
                                 text=True, timeout=timeout).stdout
            for ln in txt.splitlines():
                if ln.strip() and not ln.lstrip().startswith(";"):
                    return ln.strip().rstrip(".").lower()
            return None
        except Exception:
            pass
    if shutil.which("nslookup"):
        try:
            txt = subprocess.run([shutil.which("nslookup"), "-type=CNAME", name],
                                 capture_output=True, text=True, timeout=timeout).stdout
            m = re.search(r"canonical name\s*=\s*(\S+?)\.?\s*$", txt, re.I | re.M)
            if m:
                return m.group(1).lower()
        except Exception:
            pass
    return None


def cname_chain(name: str, lookup=None, max_hops: int | None = None, timeout: int | None = None):
    """Follow `name`'s CNAME chain → [target1, target2, …] (empty when `name` is not an alias).
    `lookup(name) -> target|None` is the resolver seam (default _cname_record). Loops stop."""
    hops = int(max_hops or _CNAME_LIMITS.get("max_hops") or 8)
    t = int(timeout or _CNAME_LIMITS.get("timeout") or 4)
    lookup = lookup or (lambda n: _cname_record(n, timeout=t))
    chain, cur = [], str(name or "").lower().rstrip(".")
    while cur and len(chain) < hops:
        nxt = lookup(cur)
        if not nxt or nxt == cur or nxt in chain or nxt == name:
            break
        chain.append(nxt)
        cur = nxt
    return chain


def _cname_organisation_case():
    """Collector scope comes from WP_CASE_DIR (also derived by pivot_extract from -o .../raw/).
    The intake's organisation flag is subject_type=org, not target_class (scam/victim/etc.).
    Missing or unreadable scope never authorises guessed-label queries."""
    cdir = os.environ.get("WP_CASE_DIR")
    if not cdir:
        return False
    try:
        with open(os.path.join(cdir, "scope.json"), encoding="utf-8") as fh:
            scope = json.load(fh)
        return isinstance(scope, dict) and scope.get("subject_type") == "org"
    except (OSError, ValueError, TypeError):
        return False


def detect_cnames(host: str, lookup=None, timeout: int | None = None):
    """CNAME chains for the actual collected host → [{"host", "chain": [...]}] (aliases only).
    Only an organisation case's apex also resolves cname_probe_labels. Resolver queries may
    reach the target's authoritative NS. None means no resolver (not 'no CNAMEs')."""
    host = (host or "").strip().split(":")[0].rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return None  # an IP has no CNAME
    except ValueError:
        pass
    if not host or (lookup is None and not (wp_dns.proxied() or shutil.which("dig")
                                            or shutil.which("nslookup"))):
        return None
    names = [host] + ([f"{lbl}.{host}" for lbl in CNAME_PROBE_LABELS]
                      if _registrable(host) == host and _cname_organisation_case() else [])

    def _chain(n):
        try:
            return cname_chain(n, lookup=lookup, timeout=timeout)
        except wp_dns.DNSUnknown:
            return []                   # unknown through the proxy: no chain reported
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        chains = list(ex.map(_chain, names))
    return [{"host": n, "chain": c} for n, c in zip(names, chains) if c]


__all__ = [_n for _n in dir() if not _n.startswith("__")]
