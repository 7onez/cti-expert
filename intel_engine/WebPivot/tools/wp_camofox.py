#!/usr/bin/env python3
"""wp_camofox — the ONE browser engine: Camofox (github.com/redf0x1/camofox-browser).

Camofox is a local REST server wrapping Camoufox, a Firefox fork that spoofs its fingerprint in the
C++ engine instead of patching JavaScript. That is why it clears Cloudflare managed challenges a
headless Chromium does not. Every browser-driven step in the engine goes through this module:
post-JS DOM renders (`--render`), the Cloudflare escalation (`--solve-cf`), evidence screenshots,
renderer confirmation, the engagement flow and the walled-registry sessions (masothue,
OpenCorporates). No other module talks to a browser.

Contract:
  * `fetch_dom()` returns {final_url, html, title, cookies, renderer} or raises CamofoxError — the
    server unreachable, a proxy that cannot be expressed, a navigation error, a document shorter
    than `render.min_html_bytes`. A DOM that is still a Cloudflare interstitial after the
    challenge wait is returned as-is: the caller classifies it (wp_net.render_dom raises
    RenderChallenged).
  * `open_tab()` is a context manager yielding a `Tab` (goto / wait / content / evaluate / click /
    type / press / screenshot / cookies / network responses); the tab is closed on exit.
  * Egress: `proxy=None` means "the process's proxy env" (`resolve_proxy`). The proxy travels in
    the tab-creation request body, never on a command line. A scheme outside
    `proxy.supported_schemes` (SOCKS, or `https://` — the server would dial a TLS proxy in plain
    text with its credentials) raises before any request reaches the server, so an
    unsupported proxy never degrades to a direct egress. A server this module starts gets a
    whitelisted environment from the camofox CLI, without the HTTP(S)_PROXY variables, so the
    browser never picks a proxy up implicitly.
  * The engine's own User-Agent and fingerprint are Camoufox's. They are not overridden: a
    Firefox engine announcing an Android Chrome string is exactly the inconsistency anti-bot
    checks score.

Transport: the server is the analyst's own loopback service, not collection egress. Requests go
over http.client on a socket created BEFORE the CTI proxy layer's SOCKS hook, so a SOCKS pool never
carries loopback traffic.

Stdlib only; the server is an optional runtime dependency (`available()`).

CLI:
    python3 wp_camofox.py status [--json]
    python3 wp_camofox.py start
    python3 wp_camofox.py fetch <url> [--proxy URL] [--timeout S] [--json]
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import quote, unquote, urlencode, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wp_refs import load_ref, ref_path  # noqa: E402
try:
    import wp_netguard as _netguard  # noqa: E402 — refuses metadata targets, private landings
except Exception:  # noqa: BLE001
    _netguard = None
try:
    import wp_egress as _egress  # noqa: E402 — per-case egress ledger
except Exception:  # noqa: BLE001
    _egress = None

# The real socket class, captured at import: cti_proxy's SOCKS mode replaces socket.socket with
# PySocks' socksocket, which would carry even a loopback connection through the pool.
_REAL_SOCKET = getattr(sys.modules.get("socks"), "_orgsocket", None) or socket.socket

# Conservative minimum: loopback server, no proxy scheme trusted (a proxied render is refused,
# never downgraded or sent direct), short challenge wait.
_CAMOFOX_FALLBACK = {
    "package": {"name": "camofox-browser", "version": "2.5.0"},
    "server": {"url": "http://127.0.0.1:9377", "start_timeout_seconds": 120,
               "health_timeout_seconds": 3, "key_file": "~/.camofox/cti-expert.key"},
    "session": {"user_prefix": "cti-", "busy_retries": 3, "busy_wait_seconds": 5, "pool_failover_tries": 1},
    "render": {"min_html_bytes": 200, "eval_chunk_chars": 400000, "network_wait": True},
    "cloudflare": {"wait_seconds": 20, "escalation_wait_seconds": 45, "poll_seconds": 2},
    "proxy": {"supported_schemes": []},
    "interactive_mcp": {},
}
_REF = load_ref(ref_path(__file__, "camofox.json"), _CAMOFOX_FALLBACK)
PACKAGE = _REF["package"]
SERVER = _REF["server"]
SESSION = _REF["session"]
RENDER = _REF["render"]
CLOUDFLARE = _REF["cloudflare"]
SUPPORTED_PROXY_SCHEMES = frozenset(s.lower() for s in _REF["proxy"].get("supported_schemes") or [])
PINNED_VERSION = str(PACKAGE.get("version") or "")
INSTALL_HINT = (f"install it with `npm install -g {PACKAGE.get('name', 'camofox-browser')}@{PINNED_VERSION}` "
                "(scripts/install.sh does this), or point CAMOFOX_URL at a running server")

_PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")


class CamofoxError(RuntimeError):
    """The browser engine could not produce what was asked (no server, refused proxy, page error)."""


# ------------------------------------------------------------------ configuration

def _load_env() -> None:
    """Populate os.environ from the skill's .env files (CAMOFOX_URL / CAMOFOX_API_KEY live there)."""
    try:
        import wp_common  # noqa: F401 — loads every candidate .env, installs the egress proxy
    except Exception:  # noqa: BLE001
        pass


def base_url() -> str:
    _load_env()
    return (os.environ.get("CAMOFOX_URL") or SERVER.get("url") or "http://127.0.0.1:9377").rstrip("/")


def _is_loopback(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in ("localhost", "::1") or host.startswith("127.")


def _key_file() -> str:
    return os.path.expanduser(SERVER.get("key_file") or "~/.camofox/cti-expert.key")


def api_key() -> str | None:
    """CAMOFOX_API_KEY (env, then the skill .env), else the key of a server this module started."""
    _load_env()
    k = os.environ.get("CAMOFOX_API_KEY")
    if k:
        return k
    try:
        with open(_key_file(), encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _managed_key() -> str:
    """The key for a server this module starts: the existing one, else a new 0600 key file."""
    k = api_key()
    if k:
        return k
    path = _key_file()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    k = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(k + "\n")
    return k


def cli_bin() -> str | None:
    """The camofox CLI: $CAMOFOX_BIN, then PATH (npm's global bin)."""
    for c in (os.environ.get("CAMOFOX_BIN"), shutil.which("camofox")):
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


# ------------------------------------------------------------------ transport

class _Conn(http.client.HTTPConnection):
    def connect(self):
        err = None
        for af, st, proto, _, sa in socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM):
            s = _REAL_SOCKET(af, st, proto)
            try:
                s.settimeout(self.timeout)
                s.connect(sa)
                self.sock = s
                return
            except OSError as e:
                s.close()
                err = e
        raise err or OSError(f"cannot resolve {self.host}")


class _TLSConn(_Conn):
    default_port = 443

    def connect(self):
        super().connect()
        self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=self.host)


def _call(method: str, path: str, *, body: dict | None = None, query: dict | None = None,
          headers: dict | None = None, timeout: float = 60, raw: bool = False, url: str | None = None):
    """One request to the server -> parsed JSON (or bytes with raw=True). Raises CamofoxError on no
    answer or a non-2xx status (the server's own error message is kept)."""
    u = urlsplit(url or base_url())
    conn = (_TLSConn if u.scheme == "https" else _Conn)(u.hostname, u.port or (443 if u.scheme == "https" else 80),
                                                       timeout=timeout)
    full = (u.path.rstrip("/") + path) + (("?" + urlencode(query)) if query else "")
    hdrs = {"Accept": "application/json", **(headers or {})}
    k = None if "Authorization" in hdrs else api_key()
    if k:
        hdrs["Authorization"] = f"Bearer {k}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    try:
        conn.request(method, full, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        status, rh = resp.status, {k.lower(): v for k, v in resp.getheaders()}
    except (OSError, http.client.HTTPException) as e:
        raise CamofoxError(f"camofox server not reachable at {u.scheme}://{u.netloc} "
                           f"({type(e).__name__}: {e})") from None
    finally:
        conn.close()
    if status >= 400:
        try:
            msg = json.loads(payload.decode("utf-8", "replace")).get("error")
        except Exception:  # noqa: BLE001
            msg = None
        err = CamofoxError(f"camofox {method} {path.split('?')[0]}: HTTP {status}"
                           + (f" — {msg}" if msg else ""))
        err.status = status
        raise err
    if raw:
        return payload
    if "json" not in rh.get("content-type", "json"):
        return payload.decode("utf-8", "replace")
    try:
        return json.loads(payload.decode("utf-8", "replace") or "null")
    except ValueError:
        raise CamofoxError(f"camofox {method} {path}: response is not JSON") from None


# ------------------------------------------------------------------ server lifecycle

def health() -> dict | None:
    """The server's /health document, or None when nothing answers."""
    try:
        h = _call("GET", "/health", timeout=float(SERVER.get("health_timeout_seconds") or 3))
    except CamofoxError:
        return None
    return h if isinstance(h, dict) and h.get("ok") else None


def available() -> bool:
    """A server answers, or one can be started here (loopback URL + the camofox CLI installed)."""
    return health() is not None or (_is_loopback(base_url()) and cli_bin() is not None)


def missing_note(what: str = "a browser render") -> str:
    return f"Camofox is required for {what} — {INSTALL_HINT}"


def ensure_server() -> dict:
    """Return /health, starting a loopback server with the camofox CLI when none answers."""
    h = health()
    if h:
        return h
    url = base_url()
    if not _is_loopback(url):
        raise CamofoxError(f"camofox server not reachable at {url} (CAMOFOX_URL) — start it there")
    b = cli_bin()
    if not b:
        raise CamofoxError(missing_note())
    u = urlsplit(url)
    env = {k: v for k, v in os.environ.items()
           if k not in _PROXY_VARS and not k.startswith("PROXY_")}
    env.update(PORT=str(u.port or 9377), CAMOFOX_HOST="127.0.0.1",
               CAMOFOX_API_KEY=_managed_key(), CAMOFOX_NETWORK_BODY_CAPTURE="true")
    try:
        r = subprocess.run([b, "server", "start", "--background"], env=env, capture_output=True,
                           text=True, timeout=float(SERVER.get("start_timeout_seconds") or 120))
    except (OSError, subprocess.TimeoutExpired) as e:
        raise CamofoxError(f"camofox server start failed: {e}") from None
    deadline = time.time() + float(SERVER.get("start_timeout_seconds") or 120)
    while time.time() < deadline:
        h = health()
        if h:
            return h
        time.sleep(1)
    tail = ((r.stderr or "") + (r.stdout or "")).strip().splitlines()[-1:] or ["no output"]
    raise CamofoxError(f"camofox server did not come up at {url}: {tail[0][:200]}")


def version() -> str | None:
    h = health()
    return str(h.get("version")) if h and h.get("version") else None


def renderer_tag() -> str:
    """The `meta.renderer` stamp for artifacts this engine produced."""
    return f"camofox {version() or 'unknown'}"


# ------------------------------------------------------------------ egress

def resolve_proxy(proxy: str | None = None) -> str | None:
    """The egress proxy a browser step must use: the explicit one, else the process's proxy env —
    the same resolution the urllib path and cti_proxy.install() use (ALL_PROXY carries a SOCKS pool)."""
    def _env():
        return next((os.environ[v] for v in _PROXY_VARS if os.environ.get(v)), None)
    p = proxy or _env()
    if not p:
        _load_env()     # walks parents to locate and install cti_proxy
        p = _env()
    return p or None


def proxy_payload(proxy: str | None) -> dict | None:
    """Camofox's per-session proxy object for `proxy`, None for a direct session. Raises
    CamofoxError for a scheme Camofox cannot carry — never a silent direct egress."""
    if not proxy:
        return None
    u = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    scheme = (u.scheme or "http").lower()
    if scheme not in SUPPORTED_PROXY_SCHEMES:
        raise CamofoxError(f"proxy scheme '{scheme}' cannot be carried by a Camofox session "
                           f"(supported: {', '.join(sorted(SUPPORTED_PROXY_SCHEMES)) or 'none'}) — "
                           "refusing rather than risk a direct egress")
    if not u.hostname:
        raise CamofoxError("proxy URL has no host — refusing rather than risk a direct egress")
    out = {"host": u.hostname, "port": u.port or 80}
    if u.username:
        out["username"] = unquote(u.username)
        out["password"] = unquote(u.password or "")
    return out


# ------------------------------------------------------------------ tabs

def _wait_s(timeout) -> float:
    return max(30.0, float(timeout or 30))


class Tab:
    """One Camofox tab. Selectors are Playwright locators (CSS, `text=…`)."""

    def __init__(self, user_id: str, session_key: str, proxy: dict | None, capture: bool):
        self.user_id, self.session_key, self._proxy, self._capture = user_id, session_key, proxy, capture
        self.id = None
        self.network_key = None

    def _guard(self, url: str) -> None:
        """Refuse a metadata / link-local URL before the browser goes there (wp_netguard), and
        note the navigation in the case's egress ledger."""
        proxied = bool(self._proxy)
        if _netguard is not None:
            try:
                _netguard.check_hop(None, url, proxied)
            except _netguard.BlockedDestination as e:
                raise CamofoxError(f"render: {e}") from None
        if _egress is not None:
            _egress.record(url, "browser", mode=_egress.proxy_mode(
                f"http://{self._proxy['host']}:{self._proxy['port']}" if self._proxy else None))

    # -- lifecycle
    def open(self, url: str | None = None, timeout: float = 30) -> "Tab":
        body = {"userId": self.user_id, "sessionKey": self.session_key}
        if url:
            self._guard(url)
            body["url"] = url
        if self._proxy:
            body["proxy"] = self._proxy
        if self._capture:
            body["networkCapture"] = {"captureBodies": True}
        tries = int(SESSION.get("busy_retries") or 0)
        while True:
            try:
                r = _call("POST", "/tabs", body=body, timeout=_wait_s(timeout) + 60)
                break
            except CamofoxError as e:
                # 429/503: the per-user concurrency limit. A 500 from Browser.newPage: the engine
                # was still tearing down the previous tab's window — nothing was loaded, so a
                # repeat is safe. No other 500 is retried.
                busy = getattr(e, "status", None) in (429, 503) or (
                    getattr(e, "status", None) == 500 and "Browser.newPage" in str(e))
                if busy and tries > 0:
                    tries -= 1
                    time.sleep(float(SESSION.get("busy_wait_seconds") or 5))
                    continue
                if self._capture and getattr(e, "status", None) in (400, 403) and "networkCapture" in body:
                    body["networkCapture"] = {}     # body capture off on this server: metadata only
                    self._capture = False
                    continue
                if self._proxy and "public proxy ip" in str(e).lower():
                    # Camoufox derives locale/timezone from the exit IP and asks for it THROUGH the
                    # proxy first: no answer means the exit is dead. Worded so
                    # wp_net.proxy_side_failure rotates a hostile fetch to the next exit.
                    raise CamofoxError(f"render: unable to connect to proxy {self._proxy['host']}:"
                                       f"{self._proxy['port']} (no exit-IP answer through it)") from None
                raise
        self.id = r.get("tabId")
        self.network_key = r.get("networkKey")
        if not self.id:
            raise CamofoxError("camofox did not return a tab id")
        return self

    def close(self) -> None:
        if self.id:
            try:
                _call("DELETE", f"/tabs/{quote(self.id)}", body={"userId": self.user_id}, timeout=30)
            except CamofoxError:
                pass
            self.id = None

    # -- navigation
    def goto(self, url: str, timeout: float = 30) -> str:
        self._guard(url)
        r = _call("POST", f"/tabs/{quote(self.id)}/navigate", body={"userId": self.user_id, "url": url},
                  timeout=_wait_s(timeout) + 30)
        return r.get("url") or url

    def wait(self, timeout: float = 15, network: bool | None = None) -> bool:
        net = bool(RENDER.get("network_wait", True)) if network is None else network
        r = _call("POST", f"/tabs/{quote(self.id)}/wait",
                  body={"userId": self.user_id, "timeout": int(float(timeout) * 1000), "waitForNetwork": net},
                  timeout=float(timeout) + 60)
        return bool(r.get("ready"))

    # -- reading
    def evaluate(self, expression: str, timeout: float = 30):
        r = _call("POST", f"/tabs/{quote(self.id)}/evaluate",
                  body={"userId": self.user_id, "expression": expression, "timeout": int(float(timeout) * 1000)},
                  timeout=float(timeout) + 30)
        if r.get("truncated"):
            raise CamofoxError("camofox evaluate result exceeded the server's size cap")
        return r.get("result")

    @property
    def url(self) -> str:
        return self.evaluate("location.href") or ""

    def title(self) -> str:
        return self.evaluate("document.title") or ""

    def content(self) -> str:
        """The serialized post-JS document (doctype + outerHTML), read in slices under the server's
        1 MiB evaluate cap from ONE snapshot, so the slices cannot straddle a DOM mutation."""
        n = self.evaluate(
            "(()=>{const d=document.doctype;window.__cti_dom=(d?new XMLSerializer().serializeToString(d)+'\\n':'')"
            "+(document.documentElement?document.documentElement.outerHTML:'');return window.__cti_dom.length})()")
        step = int(RENDER.get("eval_chunk_chars") or 400000)
        parts = [self.evaluate(f"window.__cti_dom.substring({i},{i + step})") or ""
                 for i in range(0, int(n or 0), step)]
        self.evaluate("delete window.__cti_dom")
        return "".join(parts)

    def cookies(self) -> list:
        try:
            r = _call("GET", f"/tabs/{quote(self.id)}/cookies", query={"userId": self.user_id}, timeout=30)
        except CamofoxError:
            return []
        return r if isinstance(r, list) else []

    def screenshot(self, full_page: bool = True) -> bytes:
        data = _call("GET", f"/tabs/{quote(self.id)}/screenshot",
                     query={"userId": self.user_id, "fullPage": "true" if full_page else "false"},
                     timeout=120, raw=True)
        if data[:8] != b"\x89PNG\r\n\x1a\n":
            raise CamofoxError("camofox screenshot is not a PNG")
        return data

    def responses(self, url_filter=None, limit: int = 500, bodies: bool = True) -> list:
        """Captured network records [{method, status, url, mimeType, resourceType, body?}] since the
        tab opened (needs the tab opened with capture=True; bodies need a server with body capture
        on). `bodies=False` never reads a body. The server drops the query string from every URL."""
        if not self.network_key:
            return []
        hk = {"X-Camofox-Network-Key": self.network_key}
        out, after = [], 0
        while len(out) < limit:
            try:
                page = _call("GET", "/network/requests", query={"userId": self.user_id, "after": after, "limit": 50},
                             headers=hk, timeout=30)
            except CamofoxError:
                break
            items = (page or {}).get("requests") or []
            for it in items:
                u = it.get("url") or ""
                if url_filter and not url_filter(u, it):
                    continue
                rec = {"method": it.get("method"), "status": it.get("status"), "url": u,
                       "mimeType": it.get("mimeType"), "resourceType": it.get("resourceType")}
                if self._capture and bodies:
                    try:
                        d = _call("GET", f"/network/requests/{quote(str(it.get('id')))}",
                                  query={"userId": self.user_id, "includeBody": "true"}, headers=hk, timeout=30)
                        if isinstance(d, dict) and isinstance(d.get("body"), str):
                            rec["body"] = d["body"]
                    except CamofoxError:
                        pass
                out.append(rec)
            nxt = (page or {}).get("nextCursor")
            if not items or nxt in (None, after):
                break
            after = nxt
        return out

    # -- interaction
    def click(self, selector: str, timeout: float = 15) -> str:
        r = _call("POST", f"/tabs/{quote(self.id)}/click", body={"userId": self.user_id, "selector": selector},
                  timeout=float(timeout) + 30)
        return r.get("url") or ""

    def type(self, selector: str, text: str, timeout: float = 15) -> None:
        _call("POST", f"/tabs/{quote(self.id)}/type",
              body={"userId": self.user_id, "selector": selector, "text": text}, timeout=float(timeout) + 30)

    def press(self, key: str, timeout: float = 15) -> None:
        _call("POST", f"/tabs/{quote(self.id)}/press", body={"userId": self.user_id, "key": key},
              timeout=float(timeout) + 30)

    def import_cookies(self, cookies: list) -> None:
        _call("POST", f"/sessions/{quote(self.user_id)}/cookies",
              body={"cookies": cookies, "tabId": self.id}, timeout=30)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def session_key(purpose: str, proxy: dict | None) -> str:
    """One session identity per (purpose, egress): Camofox binds a sessionKey to one proxy."""
    digest = hashlib.sha256(json.dumps(proxy or {}, sort_keys=True).encode()).hexdigest()[:12]
    return f"{purpose}-{digest}"


def _pool_candidates(first: str | None) -> list:
    """Egress candidates for a session that took the PROCESS proxy: the exit this process started
    on, then the rest of the cti_proxy pool in rotation order — the failover the urllib path gets
    from cti_proxy's opener. Bounded by session.pool_failover_tries; never adds a direct entry."""
    if not first:
        return [None]
    try:
        import wp_net  # lazy: wp_net imports this module inside render_dom
        pool = wp_net.hostile_exits()
    except Exception:  # noqa: BLE001
        pool = []
    order = [first] + [p for p in pool if p != first]
    return order[:max(1, int(SESSION.get("pool_failover_tries") or 1))]


@contextlib.contextmanager
def open_tab(proxy: str | None = None, *, purpose: str = "render", url: str | None = None,
             timeout: float = 30, capture: bool = False, resolve: bool = True):
    """Start the server if needed, open one tab (optionally straight onto `url`) and close it on
    exit. `proxy=None` resolves the process proxy unless `resolve=False` (an explicit direct
    session, e.g. a source configured to launch direct). An explicit proxy is used as given; the
    process proxy fails over to the next pool exit when an exit is dead or cannot be carried."""
    cands = [proxy] if (proxy or not resolve) else _pool_candidates(resolve_proxy(None))
    ensure_server()
    user = f"{SESSION.get('user_prefix') or 'cti-'}{purpose}"
    tab, err = None, None
    for i, cand in enumerate(cands):
        last = i == len(cands) - 1
        try:
            pl = proxy_payload(cand)
            tab = Tab(user, session_key(purpose, pl), pl, capture).open(url, timeout=timeout)
            break
        except CamofoxError as e:
            err, tab = e, None
            dead = "unable to connect to proxy" in str(e) or "cannot be carried" in str(e)
            if last or not dead:
                raise
            print(f"[!] {e}; failing over to the next pool exit", file=sys.stderr)
    if tab is None:
        raise err or CamofoxError("no browser session opened")
    try:
        yield tab
    finally:
        tab.close()


def is_challenge(html: str) -> bool:
    """A rendered DOM that is a Cloudflare interstitial (body markers; a render has no status)."""
    import wp_net  # lazy: wp_net imports this module inside render_dom
    return bool(wp_net.detect_cloudflare_challenge(403, {}, html or ""))


def settle_challenge(tab: Tab, html: str, wait_seconds: float) -> str:
    """Re-read the DOM while Camoufox runs a Cloudflare challenge, until it clears or time is up."""
    deadline = time.time() + float(wait_seconds)
    poll = float(CLOUDFLARE.get("poll_seconds") or 2)
    while html and is_challenge(html) and time.time() < deadline:
        time.sleep(poll)
        try:
            tab.wait(timeout=10)
        except CamofoxError:
            pass
        html = tab.content()
    return html


def landing_refusal(tab: Tab, url: str, final: str):
    """Why the page a tab landed on must not come back as evidence, or None. The browser follows
    redirects itself; a public page that landed on a private address has already been loaded, but
    its content is not the target's."""
    return _netguard.refusal(url, final, bool(tab._proxy)) if _netguard is not None else None


def fetch_dom(url: str, timeout: int = 30, proxy: str | None = None, *, cf_challenge: bool = False,
              screenshot_path: str | None = None) -> dict:
    """Render `url` and return its post-JS DOM. `cf_challenge=True` is the --solve-cf retry: the
    longer challenge wait. `screenshot_path` saves a full-page PNG of the rendered page."""
    wait_s = CLOUDFLARE.get("escalation_wait_seconds" if cf_challenge else "wait_seconds") or 20
    with open_tab(proxy, purpose="render", url=url, timeout=timeout) as tab:
        try:
            tab.wait(timeout=min(float(timeout or 30), 30))
        except CamofoxError:
            pass
        html = settle_challenge(tab, tab.content(), wait_s)
        if len(html or "") < int(RENDER.get("min_html_bytes") or 200):
            raise CamofoxError(f"render: {len(html or '')} bytes")
        final = tab.url or url
        if _netguard is not None:
            why = landing_refusal(tab, url, final)
            if why:
                raise CamofoxError(f"render: {why} — the rendered page is not returned")
        if screenshot_path:
            try:
                os.makedirs(os.path.dirname(screenshot_path) or ".", exist_ok=True)
                with open(screenshot_path, "wb") as fh:
                    fh.write(tab.screenshot(full_page=True))
            except (OSError, CamofoxError) as e:
                print(f"[!] screenshot failed: {e}", file=sys.stderr)
        return {"final_url": final, "html": html, "title": tab.title(),
                "cookies": tab.cookies(), "renderer": renderer_tag()}


def eval_page(url: str, expression: str, *, timeout: int = 30, proxy: str | None = None,
              setup: str | None = None):
    """Evaluate one JS expression on the rendered page. `setup` runs first, once the page is ready
    (Camofox exposes no document-start hook, so instrumentation sees what happens from then on)."""
    with open_tab(proxy, purpose="render", url=url, timeout=timeout) as tab:
        try:
            tab.wait(timeout=min(float(timeout or 30), 30))
        except CamofoxError:
            pass
        settle_challenge(tab, tab.content(), CLOUDFLARE.get("wait_seconds") or 20)
        if setup:
            tab.evaluate(setup)
            time.sleep(1)
        return tab.evaluate(expression)


def status() -> dict:
    h = health()
    return {"url": base_url(), "running": bool(h), "version": (h or {}).get("version"),
            "pinned": PINNED_VERSION, "matches_pin": bool(h) and str((h or {}).get("version")) == PINNED_VERSION,
            "cli": cli_bin(), "startable": _is_loopback(base_url()) and cli_bin() is not None,
            "supported_proxy_schemes": sorted(SUPPORTED_PROXY_SCHEMES)}


def _cli(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Camofox browser engine (renders, screenshots, Cloudflare).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status")
    s.add_argument("--json", action="store_true")
    sub.add_parser("start")
    f = sub.add_parser("fetch")
    f.add_argument("url")
    f.add_argument("--proxy")
    f.add_argument("--timeout", type=int, default=30)
    f.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "status":
        st = status()
        if a.json:
            print(json.dumps(st, indent=1))
        else:
            state = f"running {st['version']}" if st["running"] else (
                "stopped (starts on demand)" if st["startable"] else "NOT AVAILABLE")
            print(f"camofox: {state} at {st['url']} (pinned {st['pinned']}"
                  f"{'' if st['matches_pin'] or not st['running'] else ' — MISMATCH'}); cli {st['cli'] or '-'}")
            print(f"supported proxy schemes: {', '.join(st['supported_proxy_schemes'])}")
        return 0 if st["running"] or st["startable"] else 3
    try:
        if a.cmd == "start":
            h = ensure_server()
            print(f"camofox {h.get('version')} running at {base_url()}")
            return 0
        d = fetch_dom(a.url, timeout=a.timeout, proxy=a.proxy)
    except CamofoxError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(d, indent=1) if a.json else d["html"])
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
