#!/usr/bin/env python3
"""wp_netguard — stops a hostile page steering our fetchers into private addresses.

Adapted from getdeadrecon/deadrecon (MIT).

A scam page can redirect the collector, or publish links, to addresses only this machine can
reach: loopback services, the LAN, and above all a cloud metadata service that hands out
credentials. The rules, applied to every fetcher of target-controlled pages:

  * A metadata or link-local address is never contacted, unless the analyst sets
    CTI_ALLOW_INTERNAL=1 to test one on purpose.
  * A public page may not lead (redirect or link) to a non-public address.
  * An analyst-supplied private target still works, and so do hops between private hosts.

Classification never leaks a name. With a proxy active the request leaves from the proxy's
network, so a hostname is NOT resolved locally to classify it (that would tell the local resolver
what is being investigated). Only IP literals and local names are judged then — localhost,
*.localhost, *.local, *.internal, single-label names and the NO_PROXY entries — which are exactly
the names that would go direct. Without a proxy the fetch resolves the name anyway, so the guard
resolves it too and judges every address it returns.

Known limit: a name that resolves public when checked and private when the fetch connects (DNS
rebinding) is not caught; the connection itself is not pinned.

Public surface:
  classify_ip(value) / classify_host(host, proxied=None) -> "public" | "private" | "metadata"
  refusal(origin_url, target_url, proxied=None) -> reason str | None
  check_hop(origin_url, target_url, proxied=None)  raises BlockedDestination
  link_allowed(origin_url, link_url, proxied=None) -> bool
  GuardedRedirectHandler(sink=None, proxied=None, on_hop=None)  urllib handler
  guarded_session(proxied=None, on_hop=None)  requests.Session that refuses bad hops
  proxy_active(proxy=None) -> bool

Stdlib only at module level; `requests` is imported only by guarded_session().
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import os
import re
import socket
import sys
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

try:
    from wp_refs import load_ref, ref_path
except Exception:  # noqa: BLE001 — imported from a standalone BinaryPivot / Engage copy
    load_ref = ref_path = None

__all__ = ["PUBLIC", "PRIVATE", "METADATA", "BlockedDestination", "classify_ip", "classify_host",
           "refusal", "check_hop", "link_allowed", "GuardedRedirectHandler", "guarded_session",
           "proxy_active", "internal_allowed"]

PUBLIC, PRIVATE, METADATA = "public", "private", "metadata"

# RULE 3 — the conservative minimum. A missing reference file still refuses every metadata
# address the major clouds use and every local-name form; the file only adds names.
_FALLBACK = {
    "metadata_hosts": ["metadata.google.internal", "metadata.goog", "metadata", "instance-data"],
    "metadata_networks": ["169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128", "100.100.100.200/32"],
    "nat64_networks": ["64:ff9b::/96", "64:ff9b:1::/48"],
    "local_suffixes": ["localhost", "local", "internal"],
    "limits": {"resolve_timeout_seconds": 3, "max_redirects": 30},
}
_REF = (load_ref(ref_path(__file__, "netguard.json"), _FALLBACK)
        if load_ref else dict(_FALLBACK))

METADATA_HOSTS = frozenset(str(h).lower().rstrip(".") for h in _REF["metadata_hosts"])
METADATA_NETS = tuple(ipaddress.ip_network(n) for n in _REF["metadata_networks"])
NAT64_NETS = tuple(ipaddress.ip_network(n) for n in _REF["nat64_networks"])
LOCAL_SUFFIXES = tuple(str(s).lower().strip(".") for s in _REF["local_suffixes"])
_LIMITS = _REF.get("limits") or _FALLBACK["limits"]
RESOLVE_TIMEOUT = float(_LIMITS.get("resolve_timeout_seconds", 3))
MAX_REDIRECTS = int(_LIMITS.get("max_redirects", 30))

_PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
# Numeric IPv4 spellings a resolver accepts: 2130706433, 0x7f000001, 0177.0.0.1, 127.1.
_NUMERIC_V4 = re.compile(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", re.I)
_POOL = None


class BlockedDestination(urllib.error.URLError):
    """A request the guard refused. A URLError, so every existing `except URLError` / `except
    Exception` treats it as a failed fetch; `cti_blocked` lets the proxy failover tell it from a
    dead exit (a refusal is not the exit's fault and must not rotate or quarantine it)."""
    cti_blocked = True

    def __init__(self, reason, host=None):
        super().__init__(reason)
        self.host = host

    def __str__(self):
        return str(self.reason)


def internal_allowed() -> bool:
    """CTI_ALLOW_INTERNAL=1: the analyst deliberately tests a metadata / link-local address."""
    return str(os.environ.get("CTI_ALLOW_INTERNAL", "")).strip().lower() in ("1", "true", "yes", "on")


def _no_proxy():
    raw = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    return [e.strip().lower().lstrip(".") for e in raw.split(",") if e.strip()]


def proxy_active(proxy=None) -> bool:
    """True when this request leaves through a proxy: an explicit one, the proxy environment
    (cti_proxy.install() sets it), or cti_proxy's in-process SOCKS hook."""
    if proxy:
        return True
    if "*" in _no_proxy():
        return False
    return (any(os.environ.get(v) for v in _PROXY_VARS)
            or os.environ.get("CTI_PROXY_SOCKS_ACTIVE") == "1")


def _bypassed(host: str) -> bool:
    return any(host == e or host.endswith("." + e) for e in _no_proxy())


def _norm(host) -> str:
    return str(host or "").strip().strip("[]").rstrip(".").lower()


def _embedded_v4(ip):
    """The IPv4 address an IPv6 address routes to: mapped, 6to4, IPv4-compatible, NAT64."""
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if ip.sixtofour:
        return ip.sixtofour
    if int(ip) < 2 ** 32 or any(ip in n for n in NAT64_NETS):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def ip_literal(host):
    """An ipaddress object when `host` is an IP in any spelling a resolver accepts, else None.
    Parsed locally — no lookup."""
    h = _norm(host).split("%", 1)[0]
    if not h:
        return None
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    if _NUMERIC_V4.fullmatch(h):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(h))
        except OSError:
            return None
    return None


def classify_ip(value) -> str:
    ip = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) \
        else ip_literal(value)
    if ip is None:
        raise ValueError(f"not an IP address: {value!r}")
    if ip.version == 6:
        ip = _embedded_v4(ip) or ip
    if any(ip.version == n.version and ip in n for n in METADATA_NETS):
        return METADATA
    return PUBLIC if ip.is_global else PRIVATE


def _is_local_name(h: str) -> bool:
    if "." not in h:
        return True                          # single label: a search-domain / LAN name
    return any(h == s or h.endswith("." + s) for s in LOCAL_SUFFIXES)


def _resolve(host: str):
    global _POOL
    if _POOL is None:
        _POOL = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="netguard")
    fut = _POOL.submit(socket.getaddrinfo, host, None, 0, socket.SOCK_STREAM)
    return [i[4][0] for i in fut.result(timeout=RESOLVE_TIMEOUT)]


def classify_host(host, proxied=None, resolve=True) -> str:
    """The most sensitive class among `host`'s addresses. Under a proxy a name that is neither an
    IP literal, a local name nor a NO_PROXY entry is public (it is resolved by the proxy). A name
    that will not resolve counts as public: the connection fails on its own. `resolve=False`
    judges literals and names only (no lookup at all)."""
    h = _norm(host)
    if not h:
        return PUBLIC
    if h in METADATA_HOSTS:
        return METADATA
    ip = ip_literal(h)
    if ip is not None:
        return classify_ip(ip)
    if _is_local_name(h):
        return PRIVATE
    if proxied is None:
        proxied = proxy_active()
    if (proxied and not _bypassed(h)) or not resolve:
        return PUBLIC
    try:
        classes = {classify_ip(a) for a in _resolve(h)}
    except Exception:  # noqa: BLE001 — NXDOMAIN, timeout: the fetch fails by itself
        return PUBLIC
    for level in (METADATA, PRIVATE):
        if level in classes:
            return level
    return PUBLIC


def _host(url):
    try:
        return urlsplit(str(url)).hostname or ""
    except ValueError:
        return ""


def refusal(origin_url, target_url, proxied=None):
    """Why following `target_url` (reached from `origin_url`, None for an analyst-supplied URL)
    breaks a rule, or None when it may be fetched. An analyst-supplied URL is judged without a
    lookup (only a metadata literal or name can refuse it), so a plain fetch costs no extra DNS."""
    th = _host(target_url)
    tc = classify_host(th, proxied, resolve=bool(origin_url))
    if tc == METADATA and not internal_allowed():
        return f"refused: points to a private address ({th}: cloud metadata / link-local)"
    if origin_url and tc != PUBLIC:
        oh = _host(origin_url)
        if classify_host(oh, proxied) == PUBLIC:
            return f"refused: points to a private address ({th}, reached from public {oh})"
    return None


def check_hop(origin_url, target_url, proxied=None) -> None:
    """Raise BlockedDestination when `target_url` may not be fetched (see refusal)."""
    target_url = urljoin(origin_url, target_url) if origin_url else target_url
    why = refusal(origin_url, target_url, proxied)
    if why:
        raise BlockedDestination(why, _host(target_url))


def link_allowed(origin_url, link_url, proxied=None) -> bool:
    """Whether a link `origin_url` published may be fetched: a link is held to the redirect rules,
    since a page can steer a fetcher with either."""
    try:
        check_hop(origin_url, link_url, proxied)
    except (BlockedDestination, ValueError):
        return False
    return True


def _note(why: str) -> None:
    print(f"[netguard] {why}", file=sys.stderr)


class GuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib redirect handler applying the rules to every hop.

    A refused hop is NOT followed: urllib then raises HTTPError with the 3xx status, so the caller
    sees the site answer with a redirect (never a dead site). Each hop goes into `sink` as
    {from, status, to} and a refused one carries `blocked`. Every request this opener sends (first
    and redirected) is also checked for a metadata address. `proxied=None` reads the proxy env;
    `on_hop(url)` is told about each hop that is followed."""
    max_redirections = MAX_REDIRECTS

    def __init__(self, sink=None, proxied=None, on_hop=None):
        self._sink, self._proxied, self._on_hop = sink, proxied, on_hop

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        why = refusal(req.full_url, newurl, self._proxied)
        if why:
            _note(f"{why} — redirect not followed")
            if self._sink is not None:
                self._sink.append({"from": req.full_url, "status": code, "to": newurl,
                                   "blocked": why})
            return None
        if self._sink is not None:
            self._sink.append({"from": req.full_url, "status": code, "to": newurl})
        if self._on_hop:
            try:
                self._on_hop(newurl)
            except Exception:  # noqa: BLE001 — a ledger hook never breaks a fetch
                pass
        return super().redirect_request(req, fp, code, msg, headers, newurl)

    def http_request(self, req):
        check_hop(None, req.full_url, self._proxied)
        return req

    https_request = http_request


_SESSION_CLS = None


def guarded_session(proxied=None, on_hop=None):
    """A requests.Session whose redirects obey the rules. Everything else (method rewriting,
    header stripping, cookies, proxy rebuilding) is requests' own redirect logic, unchanged: the
    guard only answers "no further hop" for a refused target. Refused hops collect in
    `session.cti_blocked` as {from, status, to, blocked}; the 3xx response is then the result."""
    global _SESSION_CLS
    if _SESSION_CLS is None:
        import requests  # noqa: PLC0415 — optional dependency

        class _GuardedSession(requests.Session):
            def get_redirect_target(self, resp):
                loc = super().get_redirect_target(resp)
                if not loc:
                    return loc
                target = urljoin(resp.url, loc)
                why = refusal(resp.url, target, self.cti_proxied)
                if why:
                    _note(f"{why} — redirect not followed")
                    self.cti_blocked.append({"from": resp.url, "status": resp.status_code,
                                             "to": resp.headers.get("Location", ""),
                                             "blocked": why})
                    return None
                if self.cti_on_hop:
                    try:
                        self.cti_on_hop(target)
                    except Exception:  # noqa: BLE001
                        pass
                return loc

        _SESSION_CLS = _GuardedSession
    s = _SESSION_CLS()
    s.max_redirects = MAX_REDIRECTS
    s.cti_proxied, s.cti_on_hop, s.cti_blocked = proxied, on_hop, []
    return s
