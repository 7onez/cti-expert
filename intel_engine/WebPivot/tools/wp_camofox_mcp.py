#!/usr/bin/env python3
"""wp_camofox_mcp — the OPTIONAL analyst MCP browser: upstream jo-inc/camofox-browser.

This is not the engine. Every engine browser step stays on wp_camofox.py (the redf0x1 fork,
per-session proxies, response capture). This module installs and runs the upstream server
(npm `@askjo/camofox-browser`) and its stdio MCP adapter (`mcp/server.mjs`, 12 tools:
create_tab / snapshot / click / type / navigate / screenshot / evaluate ...) for interactive
agent browsing. `intel.py mcp --camofox` registers `serve` as the `camofox-browser` MCP server.

Rails (camofox.json `interactive_mcp` documents each):
  * Isolation. Both packages ship a `camofox-browser` bin and pin different Camoufox builds in the
    same per-user cache, so the package lives under `prefix` (npm --prefix, never -g) and every
    process started here gets HOME/USERPROFILE, XDG_CACHE_HOME/LOCALAPPDATA and TMPDIR/TMP/TEMP
    inside `prefix`. The engine's browser binary, profiles and temp files are never touched.
  * Loopback + key. The server binds 127.0.0.1 and requires a generated access key (0600 file).
  * No telemetry. CAMOFOX_CRASH_REPORT_ENABLED=false; the crash relay URL and SENTRY_DSN are
    stripped from the server environment.
  * Egress. The server's proxy is server-wide (PROXY_* env), resolved from the process proxy env
    exactly as the engine resolves it (wp_camofox.resolve_proxy / proxy_payload): a proxy it
    cannot carry refuses the start, never runs direct. A changed proxy restarts the server.
  * Lifecycle. `serve` records its session; when the last session exits, a server this module
    started is stopped. A detached reaper started with the server stops it `idle_grace_seconds`
    after the last session died without cleanup (a SIGKILLed client). `stop` ends it by hand.
  * stdout. In `serve` stdout is the MCP channel: nothing but the adapter writes to it.

Stdlib only.

CLI:
    python3 wp_camofox_mcp.py install [--force]
    python3 wp_camofox_mcp.py status [--json]
    python3 wp_camofox_mcp.py start | stop
    python3 wp_camofox_mcp.py serve          # the MCP server command (stdio)
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wp_camofox  # noqa: E402
from wp_camofox import CamofoxError  # noqa: E402

CFG = wp_camofox._REF.get("interactive_mcp") or {}
PACKAGE = CFG.get("package") or {}
PKG_NAME = str(PACKAGE.get("name") or "")
PINNED_VERSION = str(PACKAGE.get("version") or "")
IS_WINDOWS = os.name == "nt"

# Server-environment keys that must never reach the upstream server: implicit proxies (the proxy is
# passed explicitly as PROXY_*), its telemetry destinations, and any Camofox setting meant for the
# engine's own server.
_STRIP_PREFIXES = ("PROXY_", "CAMOFOX_", "CAMOUFOX_")
_STRIP_KEYS = set(wp_camofox._PROXY_VARS) | {"SENTRY_DSN", "NODE_OPTIONS"}


# ------------------------------------------------------------------ paths and keys

def _configured() -> None:
    if not (PKG_NAME and PINNED_VERSION and CFG.get("prefix") and CFG.get("url")):
        raise CamofoxError("camofox.json has no usable `interactive_mcp` group (package, prefix, url) "
                           "— the MCP browser is not configured")
    if not wp_camofox._is_loopback(CFG["url"]):
        raise CamofoxError(f"interactive_mcp.url {CFG['url']} is not loopback — refusing")


def prefix() -> str:
    return os.path.expanduser(str(CFG.get("prefix") or "~/.camofox-jo"))


def _p(*parts: str) -> str:
    return os.path.join(prefix(), *parts)


def pkg_dir() -> str:
    return _p("pkg", "node_modules", *PKG_NAME.split("/"))


def url() -> str:
    return str(CFG.get("url") or "").rstrip("/")


def _port() -> int:
    from urllib.parse import urlsplit
    return urlsplit(url()).port or 9379


def _version_at(path: str) -> str | None:
    try:
        with open(os.path.join(path, "package.json"), encoding="utf-8") as fh:
            return str(json.load(fh).get("version") or "") or None
    except (OSError, ValueError):
        return None


def installed_version() -> str | None:
    return _version_at(pkg_dir())


def _pins_drift() -> list[str]:
    """Overridden transitive packages whose installed version is not the pin."""
    nm = _p("pkg", "node_modules")
    return [f"{n} {_version_at(os.path.join(nm, *n.split('/')))} != {v}"
            for n, v in (CFG.get("overrides") or {}).items()
            if _version_at(os.path.join(nm, *n.split("/"))) != v]


def access_key() -> str:
    """The server's access key: the existing 0600 file, else a new one."""
    path = os.path.expanduser(str(CFG.get("key_file") or _p("access.key")))
    try:
        with open(path, encoding="utf-8") as fh:
            k = fh.read().strip()
        if k:
            return k
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    k = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(k + "\n")
    return k


def _isolated_env(base: dict) -> dict:
    """`base` with home, cache and temp dirs moved inside the prefix: camoufox-js resolves its
    browser cache from the home dir, the upstream postinstall from XDG_CACHE_HOME / LOCALAPPDATA,
    and the server's orphan sweep from the temp dir."""
    home, tmp = _p("home"), _p("tmp")
    for d in (home, tmp):
        os.makedirs(d, exist_ok=True)
    env = dict(base)
    if IS_WINDOWS:
        local = os.path.join(home, "AppData", "Local")
        os.makedirs(local, exist_ok=True)
        env.update(USERPROFILE=home, LOCALAPPDATA=local, TMP=tmp, TEMP=tmp)
    else:
        env.update(HOME=home, XDG_CACHE_HOME=os.path.join(home, ".cache"), TMPDIR=tmp)
    return env


def _node() -> str:
    n = shutil.which("node")
    if not n:
        raise CamofoxError("node is not on PATH — the MCP browser needs Node.js >= 22")
    return n


# ------------------------------------------------------------------ install

def install(force: bool = False) -> str:
    """npm-install the pinned package under the prefix. Returns the installed version."""
    _configured()
    have = installed_version()
    if have == PINNED_VERSION and not _pins_drift() and not force:
        return have
    npm = shutil.which("npm")
    if not npm:
        raise CamofoxError("npm is not on PATH — the MCP browser needs Node.js >= 22")
    root = _p("pkg")
    os.makedirs(root, exist_ok=True)
    # npm >= 12 runs install scripts only for packages a project allows; older npm ignores the field.
    manifest = {"name": "cti-camofox-mcp", "private": True,
                "allowScripts": {n: True for n in CFG.get("allow_scripts") or []},
                "overrides": dict(CFG.get("overrides") or {})}
    with open(os.path.join(root, "package.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
    # The user's npm config and cache stay where they are; only the package's own HOME moves.
    real_home = os.path.expanduser("~")
    cache = subprocess.run([npm, "config", "get", "cache"], capture_output=True, text=True,
                           timeout=60).stdout.strip()
    env = _isolated_env({k: v for k, v in os.environ.items() if k not in ("npm_config_prefix",)})
    env["npm_config_userconfig"] = os.environ.get("npm_config_userconfig") or os.path.join(real_home, ".npmrc")
    if cache:
        env["npm_config_cache"] = cache
    cmd = [npm, "install", "--prefix", root, "--no-audit", "--no-fund", "--omit=dev",
           f"{PKG_NAME}@{PINNED_VERSION}"]
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True,
                           timeout=float(CFG.get("install_timeout_seconds") or 1800))
    except (OSError, subprocess.TimeoutExpired) as e:
        raise CamofoxError(f"npm install {PKG_NAME}@{PINNED_VERSION} failed: {e}") from None
    if r.returncode != 0:
        tail = ((r.stderr or "") + (r.stdout or "")).strip().splitlines()[-3:]
        raise CamofoxError(f"npm install {PKG_NAME}@{PINNED_VERSION} failed: {' | '.join(tail)[:400]}")
    now = installed_version()
    if now != PINNED_VERSION:
        raise CamofoxError(f"npm install finished but {pkg_dir()} reports version {now!r}")
    drift = _pins_drift()
    if drift:
        raise CamofoxError(f"npm install finished but the pinned dependencies drifted: {'; '.join(drift)}")
    return now


# ------------------------------------------------------------------ server lifecycle

def _state_path() -> str:
    return _p("server.json")


def _read_state() -> dict:
    try:
        with open(_state_path(), encoding="utf-8") as fh:
            st = json.load(fh)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(st: dict | None) -> None:
    if st is None:
        with contextlib.suppress(OSError):
            os.remove(_state_path())
        return
    tmp = _state_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(st, fh)
    os.replace(tmp, _state_path())


def health() -> dict | None:
    """/health of the upstream server, or None. /health needs no key; the engine's key is never sent."""
    try:
        h = wp_camofox._call("GET", "/health", url=url(), headers={"Authorization": f"Bearer {access_key()}"},
                             timeout=float(wp_camofox.SERVER.get("health_timeout_seconds") or 3))
    except CamofoxError:
        return None
    return h if isinstance(h, dict) and h.get("ok") else None


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if IS_WINDOWS:
        import ctypes
        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        h = k32.OpenProcess(0x1000, False, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        try:
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        if os.waitpid(pid, os.WNOHANG)[0] == pid:    # our own exited child: reap, not a zombie "alive"
            return False
    except ChildProcessError:
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _birth(pid: int) -> str | None:
    """A token for when process `pid` was created, or None when it cannot be read. pid + birth
    identifies one process; a recycled pid has a different birth."""
    if pid <= 0:
        return None
    if IS_WINDOWS:
        import ctypes
        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        h = k32.OpenProcess(0x1000, False, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return None
        created, exited, kern, user = (ctypes.c_ulonglong() for _ in range(4))
        try:
            ok = k32.GetProcessTimes(h, ctypes.byref(created), ctypes.byref(exited),
                                     ctypes.byref(kern), ctypes.byref(user))
            return f"win:{created.value}" if ok and created.value else None
        finally:
            k32.CloseHandle(h)
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as fh:
            fields = fh.read().rsplit(")", 1)[1].split()
        return f"proc:{fields[19]}"                    # field 22, starttime (fields here start at 3)
    except (OSError, IndexError):
        pass
    if os.path.isdir("/proc/self"):
        return None                                    # procfs present but this pid is gone
    try:                                               # macOS / BSD
        r = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True,
                           timeout=10, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = r.stdout.strip()
    return f"ps:{out}" if r.returncode == 0 and out else None


def _owned(st: dict) -> bool:
    """True only when the recorded server is provably this launcher's: the pid is alive, its birth
    matches the one recorded at start, and (where readable) its command line is this prefix's
    server.js. Anything unprovable — no birth recorded or readable — is NOT ours (fail closed)."""
    pid = int(st.get("pid") or 0)
    want = st.get("birth")
    if not want or not _pid_alive(pid) or _birth(pid) != want:
        return False
    cmdline = f"/proc/{pid}/cmdline"
    if os.path.exists(cmdline):
        try:
            with open(cmdline, "rb") as fh:
                return os.path.join(pkg_dir(), "server.js").encode() in fh.read()
        except OSError:
            return False
    return True


@contextlib.contextmanager
def _lock():
    """One start/stop at a time across concurrent MCP sessions."""
    os.makedirs(prefix(), exist_ok=True)
    fh = open(_p("lifecycle.lock"), "a+")
    try:
        if IS_WINDOWS:
            import msvcrt
            while True:
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    time.sleep(0.5)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX)
        yield
    finally:
        fh.close()


def _proxy_payload() -> dict | None:
    return wp_camofox.proxy_payload(wp_camofox.resolve_proxy(None))


def _digest(proxy: dict | None) -> str:
    blob = json.dumps({"proxy": proxy, "version": PINNED_VERSION, "port": _port()}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def _server_env(proxy: dict | None) -> dict:
    base = {k: v for k, v in os.environ.items()
            if k not in _STRIP_KEYS and not k.startswith(_STRIP_PREFIXES)}
    env = _isolated_env(base)
    key = access_key()
    env.update(CAMOFOX_PORT=str(_port()), CAMOFOX_BIND_HOST="127.0.0.1",
               CAMOFOX_ACCESS_KEY=key, CAMOFOX_API_KEY=key,
               CAMOFOX_CRASH_REPORT_ENABLED="false",
               BROWSER_IDLE_TIMEOUT_MS=str(int(CFG.get("browser_idle_timeout_ms") or 300000)))
    if proxy:
        env.update(PROXY_PROTOCOL="http", PROXY_HOST=proxy["host"], PROXY_PORT=str(proxy["port"]))
        if proxy.get("username"):
            env.update(PROXY_USERNAME=proxy["username"], PROXY_PASSWORD=proxy.get("password") or "")
    return env


def stop() -> bool:
    """Stop a server this module started. True when one was stopped."""
    with _lock():
        return _stop_locked()


def _stop_locked() -> bool:
    """Signal the recorded server only after proving it is ours (`_owned`), re-proven before every
    signal. Unprovable ownership leaves the process alone and drops the stale record."""
    st = _read_state()
    pid = int(st.get("pid") or 0)
    if not pid or not _owned(st):
        _write_state(None)
        return False
    if IS_WINDOWS:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=60)
    else:
        def _signal_group(sig) -> None:
            # start_new_session made the server its own group leader; a group led by anything else
            # is not ours to signal.
            with contextlib.suppress(ProcessLookupError, PermissionError):
                if _owned(st) and os.getpgid(pid) == pid:
                    os.killpg(pid, sig)
        _signal_group(signal.SIGTERM)
        deadline = time.time() + float(CFG.get("stop_timeout_seconds") or 50)
        while time.time() < deadline and _owned(st):
            time.sleep(0.5)
        _signal_group(signal.SIGKILL)
    _write_state(None)
    return True


def start() -> dict:
    """Return /health of a running server on the current proxy, starting (or restarting) it."""
    _configured()
    with _lock():
        return _start_locked()


def _start_locked() -> dict:
    if installed_version() != PINNED_VERSION or _pins_drift():
        raise CamofoxError(f"{PKG_NAME}@{PINNED_VERSION} is not installed under {prefix()} — run "
                           "`python3 intel_engine/WebPivot/tools/wp_camofox_mcp.py install`")
    proxy = _proxy_payload()          # raises for a proxy the server cannot carry: never direct
    want = _digest(proxy)
    st = _read_state()
    h = health()
    if h:
        if st.get("digest") == want and _owned(st):
            return h
        if not _owned(st):
            raise CamofoxError(f"{url()} is answered by a server this launcher did not start — its "
                               "proxy and telemetry settings are unknown; stop it or change interactive_mcp.url")
        _stop_locked()                # ours, but on another proxy/version: restart
    elif st:
        _stop_locked()
    os.makedirs(prefix(), exist_ok=True)
    log = open(_p("server.log"), "ab")
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": log, "stderr": subprocess.STDOUT,
                "cwd": pkg_dir(), "env": _server_env(proxy)}
    if IS_WINDOWS:
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | 0x00000008   # DETACHED_PROCESS
    else:
        kw["start_new_session"] = True
    try:
        proc = subprocess.Popen([_node(), os.path.join(pkg_dir(), "server.js")], **kw)
    except OSError as e:
        raise CamofoxError(f"MCP browser server start failed: {e}") from None
    finally:
        log.close()
    birth = _birth(proc.pid)
    if not birth:                     # ownership could never be proven later: do not leave it running
        proc.kill()
        proc.wait(timeout=30)
        raise CamofoxError("cannot read the server process's start time on this platform — refusing to "
                           "run a server this launcher could not later prove it owns")
    _write_state({"pid": proc.pid, "birth": birth, "digest": want, "version": PINNED_VERSION,
                  "started": int(time.time())})
    deadline = time.time() + float(CFG.get("start_timeout_seconds") or 90)
    while time.time() < deadline:
        h = health()
        if h:
            _spawn_reaper()
            return h
        if proc.poll() is not None:
            break
        time.sleep(1)
    _stop_locked()
    raise CamofoxError(f"MCP browser server did not come up at {url()} — see {_p('server.log')}")


# ------------------------------------------------------------------ MCP sessions


def _spawn_reaper() -> None:
    """A detached watcher that outlives every session: it stops the server once no MCP session has
    been alive for `idle_grace_seconds`, so a session killed without cleanup leaves nothing behind."""
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if IS_WINDOWS:
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | 0x00000008   # DETACHED_PROCESS
    else:
        kw["start_new_session"] = True
    subprocess.Popen([sys.executable, os.path.abspath(__file__), "reap"], **kw)


def reap() -> int:
    grace = float(CFG.get("idle_grace_seconds") or 120)
    first = _read_state()
    server = (int(first.get("pid") or 0), first.get("birth"))
    idle_since = None
    while True:
        time.sleep(min(15.0, grace))
        with _lock():
            st = _read_state()
            if (int(st.get("pid") or 0), st.get("birth")) != server or not _owned(st):
                return 0                  # stopped or replaced: a newer reaper owns the new server
            if _live_sessions():
                idle_since = None
                continue
            idle_since = idle_since or time.time()
            if time.time() - idle_since >= grace:
                _stop_locked()
                return 0


def _sessions_dir() -> str:
    d = _p("sessions")
    os.makedirs(d, exist_ok=True)
    return d


def _live_sessions() -> list[int]:
    """Session pids whose birth still matches the one written into their marker."""
    out = []
    for name in os.listdir(_sessions_dir()):
        path = os.path.join(_sessions_dir(), name)
        try:
            with open(path, encoding="utf-8") as fh:
                birth = fh.read().strip()
        except OSError:
            birth = ""
        if name.isdigit() and birth and _pid_alive(int(name)) and _birth(int(name)) == birth:
            out.append(int(name))
        else:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(_sessions_dir(), name))
    return out


def serve() -> int:
    """The MCP server command: start the server, then run the stdio adapter until the client
    closes it. stdout belongs to the adapter alone."""
    try:
        with contextlib.redirect_stdout(sys.stderr):
            start()
    except CamofoxError as e:
        print(f"camofox-browser MCP: {e}", file=sys.stderr)
        return 1
    marker = os.path.join(_sessions_dir(), str(os.getpid()))
    with open(marker, "w", encoding="utf-8") as fh:
        fh.write(_birth(os.getpid()) or "")
    key = access_key()
    env = {k: v for k, v in os.environ.items() if k not in _STRIP_KEYS and not k.startswith(_STRIP_PREFIXES)}
    env.update(CAMOFOX_BASE_URL=url(), CAMOFOX_PORT=str(_port()), CAMOFOX_ACCESS_KEY=key, CAMOFOX_API_KEY=key,
               CAMOFOX_COOKIES_DIR=os.path.join(_p("home"), ".camofox", "cookies"))
    child = subprocess.Popen([_node(), os.path.join(pkg_dir(), "mcp", "server.mjs")], env=env)

    def _forward(signum, _frame):
        with contextlib.suppress(OSError):
            child.terminate()
    for s in (signal.SIGTERM, signal.SIGINT) + ((signal.SIGHUP,) if hasattr(signal, "SIGHUP") else ()):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(s, _forward)
    try:
        rc = child.wait()
    finally:
        with contextlib.suppress(OSError):
            os.remove(marker)
        with _lock():
            if not _live_sessions():
                _stop_locked()
    return rc


# ------------------------------------------------------------------ status / CLI

def status() -> dict:
    h = health()
    st = _read_state()
    return {"url": url(), "package": f"{PKG_NAME}@{PINNED_VERSION}", "prefix": prefix(),
            "installed": installed_version(), "running": bool(h),
            "owned": bool(st) and _owned(st),
            "sessions": len(_live_sessions()) if os.path.isdir(prefix()) else 0,
            "telemetry": "off", "mcp_server_name": CFG.get("mcp_server_name") or "camofox-browser"}


def _cli(argv=None) -> int:
    ap = argparse.ArgumentParser(description="jo-inc camofox-browser as an interactive MCP browser "
                                             "(not the engine — see wp_camofox.py).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--force", action="store_true")
    s = sub.add_parser("status")
    s.add_argument("--json", action="store_true")
    sub.add_parser("start")
    sub.add_parser("stop")
    sub.add_parser("serve")
    sub.add_parser("reap", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        return serve()
    if a.cmd == "reap":
        return reap()
    try:
        if a.cmd == "install":
            print(f"{PKG_NAME} {install(force=a.force)} installed under {prefix()}")
            return 0
        if a.cmd == "start":
            start()
            print(f"{PKG_NAME} {PINNED_VERSION} running at {url()} (telemetry off; stops "
                  f"{int(CFG.get('idle_grace_seconds') or 120)} s after the last MCP session ends)")
            return 0
        if a.cmd == "stop":
            print("stopped" if stop() else "no server started by this launcher is running")
            return 0
    except CamofoxError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    st = status()
    if a.json:
        print(json.dumps(st, indent=1))
    else:
        print(f"{st['package']}: installed {st['installed'] or 'NO'} under {st['prefix']}; "
              f"{'running' if st['running'] else 'stopped'} at {st['url']}"
              f"{' (ours)' if st['owned'] else ''}; {st['sessions']} MCP session(s); telemetry off")
    return 0 if st["installed"] == PINNED_VERSION else 3


if __name__ == "__main__":
    raise SystemExit(_cli())
