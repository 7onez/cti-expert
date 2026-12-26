#!/usr/bin/env python3
"""wp_dns — the one gate between an investigated name and a resolver.

Adapted from getdeadrecon/deadrecon (MIT) — DNS-over-HTTPS through the proxy, failing closed.

A proxy hides this machine from the target, but `dig`, `nslookup`, `ping` and getaddrinfo still
hand every investigated name to the local resolver (the ISP, the office DNS), and recursive
lookups reach the target's own nameservers. So the resolver call sites ask this module first:

    if wp_dns.local_ok(name):      # no proxy: the call site's own dig / nslookup / socket code,
        ...                        # byte-for-byte as before (one ledger row is all that changes)
    else:
        ans = wp_dns.query(name, "A")   # a proxy is configured: DNS-over-HTTPS through it

With a proxy (HTTP, or SOCKS5 including cti_proxy's pool) a lookup is a DoH JSON query
(references/dns.json -> doh_endpoints: dns.google, then cloudflare-dns) sent through the proxy
exits in pool order. It never touches the local resolver, never goes direct, and never takes the
proxy layer's 'vendor direct fallback'. When no exit and no endpoint answers, the Answer is
status 'unknown' — never 'nxdomain' — and callers must not turn it into "does not resolve",
"dead" or "taken down".

Bulk callers (hundreds of names): each worker thread keeps one connection per (exit, endpoint)
alive and reuses it, at most `limits.max_inflight` queries run at once, and definitive answers are
cached for the life of the process.

    Answer(status, values, rcode, detail)
      status  'ok' | 'nodata' | 'nxdomain' | 'unknown'
      values  record data: A/AAAA addresses; NS/CNAME/PTR names (no trailing dot, lower case);
              MX 'pref exchange'; TXT with chunks joined and quotes removed; SOA as given
      rcode   'NOERROR' | 'NXDOMAIN' | 'SERVFAIL' | … | None when no resolver answered
"""
from __future__ import annotations

import base64
import collections
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
from urllib.parse import unquote, urlencode, urlsplit

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
from wp_refs import load_ref, ref_path  # noqa: E402
try:
    from wp_ua import DEFAULT_UA  # noqa: E402
except Exception:  # noqa: BLE001
    DEFAULT_UA = None
try:
    import wp_egress  # noqa: E402
except Exception:  # noqa: BLE001
    wp_egress = None

__all__ = ["Answer", "DNSUnknown", "use_proxy", "proxy_url", "proxied", "local_ok", "query",
           "query_many", "ptr_name", "clear_cache"]

# RULE 3 — the conservative minimum: one resolver, small bounds. The reference file adds the
# second resolver; a missing file still resolves through the proxy, never locally.
_FALLBACK = {
    "doh_endpoints": [{"url": "https://dns.google/resolve", "accept": "application/dns-json"}],
    "limits": {"timeout_seconds": 8, "max_inflight": 4, "cache_max": 20000},
}
_REF = load_ref(ref_path(__file__, "dns.json"), _FALLBACK)
ENDPOINTS = list(_REF["doh_endpoints"])
_LIMITS = _REF.get("limits") or _FALLBACK["limits"]
TIMEOUT = float(_LIMITS.get("timeout_seconds", 8))
MAX_INFLIGHT = max(1, int(_LIMITS.get("max_inflight", 4)))
CACHE_MAX = max(0, int(_LIMITS.get("cache_max", 20000)))

_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
_PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy")


class Answer(collections.namedtuple("Answer", "status values rcode detail")):
    __slots__ = ()

    @property
    def known(self) -> bool:
        return self.status != "unknown"


class DNSUnknown(Exception):
    """No resolver answered through the proxy. Not NXDOMAIN: the name may well exist."""


_explicit = None
_cache: dict = {}
_cache_lock = threading.Lock()
_inflight = threading.BoundedSemaphore(MAX_INFLIGHT)
_local = threading.local()
_noted = set()


def use_proxy(url) -> None:
    """Register a process-level proxy for DNS (a collector's --proxy). None clears it."""
    global _explicit
    _explicit = url or None


_POOL_CACHE = None


def _pool():
    """cti_proxy's exit pool (read once per process: the store is a file read)."""
    global _POOL_CACHE
    if _POOL_CACHE is None:
        _POOL_CACHE = _read_pool()
    return _POOL_CACHE


def _read_pool():
    cp = sys.modules.get("cti_proxy")
    try:
        if cp is None:
            cand = os.path.normpath(os.path.join(_HERE, "..", "..", "..", "scripts", "proxy"))
            if not os.path.isfile(os.path.join(cand, "cti_proxy.py")):
                return []
            if cand not in sys.path:
                sys.path.append(cand)
            import cti_proxy as cp  # noqa: PLC0415
        if not cp.is_enabled():
            return []
        return [p for p in cp.build_pool() if p]
    except Exception:  # noqa: BLE001 — no pool is a valid configuration
        return []


def _env_proxy():
    if "*" in [e.strip() for e in (os.environ.get("NO_PROXY") or os.environ.get("no_proxy")
                                    or "").split(",")]:
        return None
    return next((os.environ[v] for v in _PROXY_VARS if os.environ.get(v)), None)


def _exits():
    """Proxy exits a DoH query may use, in order; [] means no proxy is configured."""
    first = _explicit or _env_proxy()
    return [p for p in dict.fromkeys([first] + _pool()) if p]


def proxy_url():
    """The proxy DNS rides on, or None when no proxy is configured."""
    ex = _exits()
    return ex[0] if ex else None


def proxied() -> bool:
    return bool(_exits())


def _record(name, mode, tool=None):
    if wp_egress is not None:
        wp_egress.record(name, "dns", mode=mode, tool=tool)


def local_ok(name, tool=None) -> bool:
    """True when no proxy is configured: the caller resolves `name` its own way, as before (a
    'dns'/'direct' row goes into the case ledger). False under a proxy: use query()."""
    if proxied():
        return False
    _record(name, "direct", tool)
    return True


def ptr_name(ip) -> str:
    return ipaddress.ip_address(str(ip).strip()).reverse_pointer


def clear_cache() -> None:
    """Forget cached answers and the proxy pool (the analyst changed the proxy setup)."""
    global _POOL_CACHE
    with _cache_lock:
        _cache.clear()
        _POOL_CACHE = None


# ------------------------------------------------------------------ transport
class _SocksHTTPS(http.client.HTTPSConnection):
    """HTTPS over a SOCKS5 proxy; the proxy resolves the endpoint name (wp_exits)."""

    def __init__(self, host, port, socks, **kw):
        super().__init__(host, port, **kw)
        self._socks = socks

    def connect(self):
        import wp_exits  # noqa: PLC0415
        h, p, u, pw = self._socks
        raw = wp_exits.socks5_connect(h, p, self.host, self.port, self.timeout, u, pw)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class _SocksHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, socks, **kw):
        super().__init__(host, port, **kw)
        self._socks = socks

    def connect(self):
        import wp_exits  # noqa: PLC0415
        h, p, u, pw = self._socks
        self.sock = wp_exits.socks5_connect(h, p, self.host, self.port, self.timeout, u, pw)


def _connect(exit_url, ep):
    """A new connection to endpoint `ep` through `exit_url`; returns (conn, absolute_form)."""
    e = urlsplit(ep["url"])
    eh, tls = e.hostname, e.scheme == "https"
    ep_port = e.port or (443 if tls else 80)
    p = urlsplit(exit_url if "://" in exit_url else "http://" + exit_url)
    scheme = (p.scheme or "http").lower()
    ctx = ssl.create_default_context()
    if scheme.startswith("socks"):
        if os.environ.get("CTI_PROXY_SOCKS_ACTIVE") == "1":
            # cti_proxy's PySocks hook already routes every plain socket through the pool.
            cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
            kw = {"context": ctx} if tls else {}
            return cls(eh, ep_port, timeout=TIMEOUT, **kw), False
        if not scheme.startswith("socks5"):
            raise OSError(f"{scheme} exit cannot carry DoH")
        socks = (p.hostname, p.port or 1080, unquote(p.username) if p.username else None,
                 unquote(p.password) if p.password else None)
        if tls:
            return _SocksHTTPS(eh, ep_port, socks, timeout=TIMEOUT, context=ctx), False
        return _SocksHTTP(eh, ep_port, socks, timeout=TIMEOUT), False
    if scheme != "http":
        raise OSError(f"{scheme} proxy cannot carry DoH")
    auth = {}
    if p.username:
        tok = base64.b64encode(f"{unquote(p.username)}:{unquote(p.password or '')}".encode()).decode()
        auth = {"Proxy-Authorization": f"Basic {tok}"}
    if tls:
        conn = http.client.HTTPSConnection(p.hostname, p.port or 80, timeout=TIMEOUT, context=ctx)
        conn.set_tunnel(eh, ep_port, headers=auth or None)
        return conn, False
    conn = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=TIMEOUT)
    conn._cti_proxy_auth = auth
    return conn, True


def _doh(exit_url, ep, name, rrtype):
    """One DoH GET through one exit; returns the parsed JSON. Raises on any failure."""
    conns = getattr(_local, "conns", None)
    if conns is None:
        conns = _local.conns = {}
    key = (exit_url, ep["url"])
    q = urlencode({"name": name, "type": rrtype})
    e = urlsplit(ep["url"])
    path = (e.path or "/") + "?" + q
    for attempt in (0, 1):                   # a kept-alive connection the peer closed: reconnect once
        conn, absolute = conns.get(key) or (None, False)
        if conn is None:
            conn, absolute = _connect(exit_url, ep)
            conns[key] = (conn, absolute)
        headers = {"Accept": ep.get("accept") or "application/dns-json"}
        if DEFAULT_UA:
            headers["User-Agent"] = DEFAULT_UA
        target = path
        if absolute:                          # plain-http endpoint through an HTTP proxy
            target = f"{e.scheme}://{e.netloc}{path}"
            headers.update(getattr(conn, "_cti_proxy_auth", {}) or {})
            headers["Host"] = e.netloc
        try:
            conn.request("GET", target, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
        except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError,
                http.client.CannotSendRequest, http.client.ResponseNotReady):
            conns.pop(key, None)
            conn.close()
            if attempt:
                raise
            continue
        except Exception:
            conns.pop(key, None)
            conn.close()
            raise
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status}")
        return json.loads(body.decode("utf-8", "replace"))
    raise OSError("no response")


_TXT_CHUNK = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _value(rrtype, data):
    s = str(data or "").strip()
    if rrtype in ("NS", "CNAME", "PTR"):
        return s.rstrip(".").lower()
    if rrtype == "MX":
        parts = s.split()
        return f"{parts[0]} {parts[1].rstrip('.').lower()}" if len(parts) >= 2 else s.rstrip(".")
    if rrtype == "TXT":
        if s.startswith('"'):
            return "".join(c.replace('\\"', '"') for c in _TXT_CHUNK.findall(s))
        return s
    return s


def _parse(doc, rrtype) -> Answer:
    st = doc.get("Status")
    rcode = _RCODES.get(st, str(st) if st is not None else None)
    if st == 3:
        return Answer("nxdomain", [], "NXDOMAIN", None)
    if st != 0:
        return Answer("unknown", [], rcode, f"resolver answered {rcode}")
    want = _TYPES.get(rrtype)
    vals = []
    for a in doc.get("Answer") or []:
        if isinstance(a, dict) and a.get("type") == want:
            v = _value(rrtype, a.get("data"))
            if v and v not in vals:
                vals.append(v)
    return Answer("ok" if vals else "nodata", vals, "NOERROR", None)


def _mask(text) -> str:
    return re.sub(r"//[^/@\s]*@", "//", str(text))[:160]


def query(name, rrtype="A", timeout=None, tool=None) -> Answer:
    """Resolve `name` by DNS-over-HTTPS through the configured proxy. Never resolves locally,
    never raises; 'unknown' when no exit / endpoint answered or no proxy is configured."""
    rrtype = str(rrtype or "A").upper()
    name = str(name or "").strip().rstrip(".").lower()
    if not name or rrtype not in _TYPES:
        return Answer("unknown", [], None, "bad query")
    key = (name, rrtype)
    with _cache_lock:
        hit = _cache.get(key)
    if hit is not None:
        return hit
    exits = _exits()
    if not exits:
        return Answer("unknown", [], None, "no proxy configured for DNS-over-HTTPS")
    last = "no exit answered"
    with _inflight:
        for ex in exits:
            mode = wp_egress.proxy_mode(ex) if wp_egress is not None else "proxied"
            for ep in ENDPOINTS:
                try:
                    doc = _doh(ex, ep, name, rrtype)
                except Exception as e:  # noqa: BLE001 — try the next endpoint, then the next exit
                    last = _mask(f"{type(e).__name__}: {e}")
                    continue
                ans = _parse(doc, rrtype)
                _record(name, mode, tool)
                ep_host = urlsplit(ep["url"]).hostname
                if wp_egress is not None and (ex, ep_host) not in _noted:
                    _noted.add((ex, ep_host))
                    wp_egress.record(ep_host, "api", mode=mode, tool=tool)
                if ans.known and CACHE_MAX:
                    with _cache_lock:
                        if len(_cache) >= CACHE_MAX:
                            _cache.clear()
                        _cache[key] = ans
                if ans.known:
                    return ans
                last = ans.detail or last
                break                          # a SERVFAIL is the zone's answer; next exit
    return Answer("unknown", [], None, f"DoH through the proxy failed: {last}")


def query_many(names, rrtype="A", workers=None, tool=None) -> dict:
    """{name: Answer} for many names, `workers` threads (bounded by max_inflight on the wire)."""
    import concurrent.futures  # noqa: PLC0415
    names = list(dict.fromkeys(n for n in names if n))
    if not names:
        return {}
    w = max(1, min(int(workers or MAX_INFLIGHT), len(names)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=w, thread_name_prefix="doh") as ex:
        return dict(zip(names, ex.map(lambda n: query(n, rrtype, tool=tool), names)))


def _main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Resolve a name the way the collectors would.")
    ap.add_argument("name")
    ap.add_argument("type", nargs="?", default="A")
    a = ap.parse_args(argv)
    if not proxied():
        print("no proxy configured: collectors use the local resolver (dig / nslookup / socket)")
        return 0
    ans = query(a.name, a.type)
    print(json.dumps(ans._asdict(), indent=2))
    return 0 if ans.known else 1


if __name__ == "__main__":
    raise SystemExit(_main())
