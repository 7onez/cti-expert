#!/usr/bin/env python3
"""autoupdate.py — keep cti-expert and everything it needs up to date, automatically.

Every entry point calls `check()` when it starts: the Claude Code SessionStart hook
(hooks/sessionguard.py), the Tier-2 dispatcher (scripts/backend/intel.py — the path Codex, omp
and every other agent take) and the MCP server. A check is cheap (one small state file). When
the last completed run is older than `schedule.interval_hours` (scripts/references/
autoupdate.json) — or `retry_hours` after a run that failed — it starts ONE background run and
returns at once; the caller is never blocked.

A run first brings the skill's own code to the newest version of its main branch (update_skill),
when the skill is a Git copy: that is what get.sh, get.ps1 and a manual clone make. A file the user
edited is never overwritten, and a version that does not start is taken back. Claude Code updates a
plugin install itself.

It then re-executes the platform installer (scripts/install.sh, scripts/install.ps1 on Windows),
which is idempotent and upgrades in place: runtimes (uv, the Python venv, Node LTS, Go), Python
requirements, uv/pipx tools, npm CLIs (Camofox at its pinned version), Go tools and release
binaries. It passes the opt-in groups this machine already uses (--go / --telegram / --ghunt /
--camofox-mcp, detected from what is installed), so an update never removes one. When the new code
changed the commands, scripts/register.sh adds them again. Then the readiness smoke
(scripts/smoke-test.sh, where present) proves the skill still works. The outcome — installer
failures, smoke failures, the log path — is recorded for the next session to report.
An installer started by hand (get.sh, get.ps1, install.sh) records itself with `record`, so it counts
as the latest update and no entry point repeats it right away.

Safety: one run at a time (an exclusive lock file; a dead owner's lock is reclaimed); the run's
wall clock is capped at `max_run_hours` whether or not a step prints anything, and a step that
overruns is stopped together with every process it started before the lock is released; low CPU/IO
priority; stdin closed, so a privilege prompt fails instead of hanging; output to a log under
<data root>/MEMORY/autoupdate/ (newest `logs.keep` kept). Opt out with CTI_AUTOUPDATE=0 in the
environment or the skill .env. Stdlib only; never raises out of check().

CLI:
    python3 scripts/autoupdate.py status [--json]   # last run, next due, failures
    python3 scripts/autoupdate.py now               # run in the foreground (ignores the schedule)
    python3 scripts/autoupdate.py check             # what an entry point does
    python3 scripts/autoupdate.py record [FAILURE ...]   # what the installer calls when it ends
    python3 scripts/autoupdate.py verify            # does this copy of the skill start?
"""
from __future__ import annotations

import argparse
import datetime as _dt
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from cti_refs import load_ref  # noqa: E402

_FALLBACK = {
    "schedule": {"enabled": True, "interval_hours": 24, "retry_hours": 6, "max_run_hours": 3,
                 "start_delay_seconds": 30},
    "skill": {"remote": "origin", "branch": "main",
              "register_when": ["commands", "scripts/register.sh", "scripts/register_agents.py"]},
    "opt_in_markers": {"go": [], "telegram": [], "ghunt": [], "camofox-mcp": []},
    "logs": {"keep": 5, "failure_lines": 8},
}
_REF = load_ref("autoupdate.json", _FALLBACK)
SCHEDULE, SOURCE, MARKERS, LOGS = _REF["schedule"], _REF["skill"], _REF["opt_in_markers"], _REF["logs"]
MEMORY = os.path.join(SKILL, "intel_engine", "MEMORY")      # linked to the data root when plugin-installed
STATE = os.path.join(MEMORY, "autoupdate.json")
LOCK = os.path.join(MEMORY, "autoupdate.lock")
LOG_DIR = os.path.join(MEMORY, "autoupdate")
VENV_PY = os.path.expanduser(os.path.join("~", ".claude", "skills", ".venv",
                                          "Scripts" if os.name == "nt" else "bin",
                                          "python.exe" if os.name == "nt" else "python3"))
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_LOCK_GRACE_S = 1800      # Windows / pid-less lock: stale only this long after max_run_hours


def _now() -> float:
    return time.time()


def _iso(ts) -> str:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else "never"


def _env_flag() -> str:
    v = os.environ.get("CTI_AUTOUPDATE")
    if v is None:
        try:
            sys.path.insert(0, os.path.join(HERE, "proxy"))
            import cti_proxy  # .env reader shared by the skill (never clobbers the environment)
            v = cti_proxy.read_env_file(os.path.join(SKILL, ".env")).get("CTI_AUTOUPDATE")
        except Exception:  # noqa: BLE001
            v = None
    return (v or "").strip().lower()


def enabled() -> bool:
    return bool(SCHEDULE.get("enabled", True)) and _env_flag() not in ("0", "false", "no", "off")


def read_state() -> dict:
    try:
        with open(STATE, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(d: dict) -> None:
    os.makedirs(MEMORY, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2)
    os.replace(tmp, STATE)


# ------------------------------------------------------------------------------- lock
def _lock_holder():
    """The live lock's {pid, started} or None (absent or abandoned)."""
    try:
        with open(LOCK, encoding="utf-8") as fh:
            info = json.load(fh)
    except (OSError, ValueError):
        info = {}
    if not os.path.exists(LOCK):
        return None
    started = float(info.get("started") or os.path.getmtime(LOCK))
    pid = int(info.get("pid") or 0)
    if pid and os.name != "nt":
        # POSIX: the owner's liveness decides. A live run is never treated as stale — it enforces
        # max_run_hours on itself and kills its own process tree before releasing the lock.
        try:
            os.kill(pid, 0)
            return info
        except ProcessLookupError:
            return None
        except OSError:
            return info              # exists, owned by another user
    # No liveness probe (Windows, or a lock without a pid): abandoned only well after a run's own
    # deadline would have stopped it.
    if _now() - started > float(SCHEDULE.get("max_run_hours") or 3) * 3600 + _LOCK_GRACE_S:
        return None
    return info


def _acquire() -> bool:
    os.makedirs(MEMORY, exist_ok=True)
    if os.path.exists(LOCK) and _lock_holder() is None:
        try:
            os.remove(LOCK)                       # abandoned by a killed run
        except OSError:
            return False
    try:
        fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"pid": os.getpid(), "started": _now()}, fh)
    return True


def _release() -> None:
    try:
        os.remove(LOCK)
    except OSError:
        pass


# ------------------------------------------------------------------------------- schedule
def due(state: dict | None = None) -> bool:
    st = read_state() if state is None else state
    last = st.get("finished")
    if not last:
        return True
    hours = SCHEDULE.get("retry_hours") if st.get("ok") is False else SCHEDULE.get("interval_hours")
    return _now() - float(last) >= float(hours or 0) * 3600


def check(reason: str = "check") -> dict:
    """Start a background run when one is due; never blocks, never raises. Returns the summary."""
    try:
        if not enabled():
            return {**summary(), "action": "disabled"}
        if not due() or _lock_holder() is not None:
            return {**summary(), "action": "none"}
        kw = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
              "cwd": SKILL, "close_fds": True}
        if os.name == "nt":
            kw["creationflags"] = 0x00000008 | 0x00000200   # DETACHED_PROCESS | NEW_PROCESS_GROUP
        else:
            kw["start_new_session"] = True
        subprocess.Popen([sys.executable, os.path.abspath(__file__), "run", "--reason", reason], **kw)
        return {**summary(), "action": "started"}
    except Exception as e:  # noqa: BLE001 — an entry point must never fail on this
        return {"action": "error", "error": f"{type(e).__name__}: {e}"}


# ------------------------------------------------------------------------------- the skill's own code
def _git(*args, timeout: float = 60) -> tuple:
    """(succeeded, output) of one git command in the skill folder. It never asks for a password."""
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    env.update(GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never", SSH_ASKPASS_REQUIRE="never")
    try:
        p = subprocess.run(["git", "-C", SKILL, *args], env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return False, ""
    return p.returncode == 0, p.stdout.strip()


def update_skill(rejected: str | None = None) -> dict:
    """Bring a Git copy of the skill to the newest version of its main branch, with the same steps as
    get.sh and get.ps1: `reset --keep` and `merge --ff-only` both stop when a file the user edited
    would have to change. A version that does not start is taken back; `rejected` names the one an
    earlier run took back, so it is not tried again. Returns {"status", "commit", …}:
      updated | current | edited | rejected | unreachable | other-branch | unmanaged (not a Git copy)"""
    branch = SOURCE["branch"]
    ref = f"refs/remotes/{SOURCE['remote']}/{branch}"
    inside, prefix = _git("rev-parse", "--show-prefix")
    if not inside or prefix:                     # a plugin, a plain copy, or a folder in someone's dotfiles
        return {"status": "unmanaged"}
    head = _git("rev-parse", "HEAD")[1]
    if _git("symbolic-ref", "-q", "--short", "HEAD")[1] != branch:
        return {"status": "other-branch", "commit": head}
    known = _git("rev-parse", "-q", "--verify", ref)[1]
    if not _git("fetch", "--quiet", SOURCE["remote"], f"+refs/heads/{branch}:{ref}", timeout=600)[0]:
        return {"status": "unreachable", "commit": head}
    newest = _git("rev-parse", ref)[1]
    if newest == head:
        return {"status": "current", "commit": head}
    if newest == rejected:
        return {"status": "rejected", "commit": head, "rejected": newest}
    own_commits = not (known and _git("merge-base", "--is-ancestor", head, known)[0])
    if not _git(*(("merge", "--ff-only") if own_commits else ("reset", "--keep")), "--quiet", ref)[0]:
        return {"status": "edited", "commit": head}
    if _git("rev-parse", "HEAD")[1] == head:     # the user's own commits, on top of the newest version
        return {"status": "current", "commit": head}
    if not _starts():
        _git("reset", "--quiet", "--keep", head)
        return {"status": "rejected", "commit": head, "rejected": newest}
    return {"status": "updated", "commit": newest, "from": head}


def _starts() -> bool:
    """Ask the version now on disk to check itself. Exit code 2 means it has no `verify`: Python did
    not find the file, or argparse does not know the command. That is another design, not a fault."""
    py = VENV_PY if os.path.isfile(VENV_PY) else sys.executable
    try:
        return subprocess.run([py, os.path.join(HERE, "autoupdate.py"), "verify"], cwd=SKILL,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=300,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).returncode in (0, 2)
    except (OSError, subprocess.SubprocessError):
        return False


def verify() -> int:
    """0 when this copy starts: every Python file of the skill compiles and the backend answers.
    Only tracked files count, since a case folder may hold any code. Needs no Python package."""
    if sys.version_info < (3, 10):
        return 0                                 # older than the skill supports; the installer fixes that
    broken = []
    for name in _git("ls-files", "-z", "--", "*.py")[1].split("\0"):
        path = os.path.join(SKILL, name)
        if name and os.path.isfile(path):
            try:
                with open(path, "rb") as fh:
                    compile(fh.read(), path, "exec", dont_inherit=True)
            except (SyntaxError, ValueError) as e:
                broken.append(f"{name}: {e}")
    backend = subprocess.run([sys.executable, os.path.join(HERE, "backend", "backend.py"), "status"],
                             cwd=SKILL, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    if backend.returncode != 0:
        broken.append("backend: " + (backend.stderr or backend.stdout).strip()[-300:])
    print("\n".join(broken) or "ok")
    return 1 if broken else 0


def register_command() -> list:
    """The command that adds /cti to every agent, or [] when this copy was never registered."""
    if not os.path.isfile(os.path.join(SKILL, ".mcp.json")):
        return []
    bash = shutil.which("bash")
    if os.name == "nt":                          # `bash` on PATH is WSL; Git Bash is found from Git itself
        root = re.sub(r"/(mingw64|mingw32|ucrt64|clangarm64)/libexec/git-core/?$", "",
                      _git("--exec-path")[1].replace("\\", "/"))
        bash = os.path.join(root, "bin", "bash.exe")
    return [bash, os.path.join(HERE, "register.sh").replace("\\", "/")] if bash and os.path.isfile(bash) else []


# ------------------------------------------------------------------------------- the run
def opt_in_groups() -> list:
    """The installer's opt-in groups this machine already uses."""
    groups = []
    gobin = [os.path.expanduser(os.path.join("~", "go", "bin"))]
    if shutil.which("go"):
        try:
            gp = subprocess.run(["go", "env", "GOBIN", "GOPATH"], capture_output=True, text=True, timeout=20)
            lines = [x.strip() for x in gp.stdout.splitlines()]
            gobin += [lines[0]] if lines and lines[0] else []
            gobin += [os.path.join(p, "bin") for p in (lines[1].split(os.pathsep) if len(lines) > 1 else []) if p]
        except Exception:  # noqa: BLE001
            pass
    exe = ".exe" if os.name == "nt" else ""
    if any(shutil.which(b) or any(os.path.isfile(os.path.join(d, b + exe)) for d in gobin)
           for b in MARKERS.get("go") or []):
        groups.append("go")
    mods = MARKERS.get("telegram") or []
    if mods and os.path.isfile(VENV_PY):
        probe = "import importlib.util,sys; sys.exit(0 if any(importlib.util.find_spec(m) for m in sys.argv[1:]) else 1)"
        try:
            if subprocess.run([VENV_PY, "-c", probe, *mods], capture_output=True, timeout=60).returncode == 0:
                groups.append("telegram")
        except Exception:  # noqa: BLE001
            pass
    if any(shutil.which(c) for c in MARKERS.get("ghunt") or []):
        groups.append("ghunt")
    if _camofox_mcp_installed():
        groups.append("camofox-mcp")
    return groups


def _camofox_mcp_installed() -> bool:
    """The optional jo-inc MCP browser is installed under `interactive_mcp.prefix` (camofox.json)."""
    ref = os.path.join(SKILL, "intel_engine", "WebPivot", "references", "camofox.json")
    try:
        with open(ref, encoding="utf-8") as fh:
            cfg = (json.load(fh) or {}).get("interactive_mcp") or {}
        prefix = os.path.expanduser(str(cfg.get("prefix") or "~/.camofox-jo"))
        name = str((cfg.get("package") or {}).get("name") or "@askjo/camofox-browser")
    except (OSError, ValueError):
        prefix, name = os.path.expanduser("~/.camofox-jo"), "@askjo/camofox-browser"
    return os.path.isfile(os.path.join(prefix, "pkg", "node_modules", *name.split("/"), "package.json"))


def installer_command(groups: list) -> list:
    if os.name == "nt":
        ps = shutil.which("pwsh") or shutil.which("powershell") or "powershell"
        flags = {"go": "-Go", "telegram": "-Telegram", "ghunt": "-GHunt", "camofox-mcp": "-CamofoxMcp"}
        return [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                os.path.join(HERE, "install.ps1"), *[flags[g] for g in groups]]
    cmd = ["bash", os.path.join(HERE, "install.sh"), *[f"--{g}" for g in groups]]
    if shutil.which("ionice"):
        cmd = ["ionice", "-c3", *cmd]
    if shutil.which("nice"):
        cmd = ["nice", "-n", "10", *cmd]
    return cmd


def _failures(text: str, cap: int) -> list:
    """Installer ✘ lines and smoke FAIL lines, colour codes stripped."""
    out = []
    for line in _ANSI.sub("", text).splitlines():
        s = line.strip()
        if s.startswith(("✘", "FAIL ")) or s.startswith("FAIL\t"):
            out.append(s[:240])
    return out[:cap]


def _kill_tree(p) -> None:
    """Stop `p` AND everything it started (an installer forks npm, go, pip, curl …): the whole
    process group on POSIX, the process tree on Windows. A survivor would keep mutating the
    environment after the lock is released."""
    if p.poll() is not None and os.name == "nt":
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True, timeout=60)
        else:
            import signal
            try:
                os.killpg(p.pid, signal.SIGTERM)
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            os.killpg(p.pid, signal.SIGKILL)          # stragglers that ignored SIGTERM
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        pass


def _tee(cmd, env, fh, echo, deadline: float) -> int:
    """Run `cmd` in its own process group with its output in the log (and on the terminal when
    `echo`). The deadline is enforced by the clock, not by output: a silent or hung child is
    stopped — with every process it started — when time is up. Returns the exit code, or 124
    when it had to be stopped."""
    import threading
    kw = ({"creationflags": 0x00000200} if os.name == "nt"        # CREATE_NEW_PROCESS_GROUP
          else {"start_new_session": True})
    p = subprocess.Popen(cmd, cwd=SKILL, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", **kw)

    def pump():
        for line in p.stdout:
            fh.write(line)
            if echo:
                sys.stdout.write(line)

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    try:
        rc = p.wait(timeout=max(0.0, deadline - _now()))
    except subprocess.TimeoutExpired:
        _kill_tree(p)
        rc = 124
    if rc != 124 and os.name != "nt":
        _kill_tree(p)                 # a background grandchild the step left behind
    reader.join(timeout=30)
    if rc == 124:
        fh.write("\n[auto-update] stopped: max_run_hours exceeded — the step and every process it "
                 "started were terminated\n")
    fh.flush()
    return rc


def run(reason: str = "manual", foreground: bool = False) -> dict:
    """One full update. Holds the lock for its whole duration; records the outcome."""
    if not _acquire():
        return {"skipped": "another update is running", **summary()}
    started = _now()
    os.makedirs(LOG_DIR, exist_ok=True)
    log = os.path.join(LOG_DIR, _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".log")
    st = read_state()
    st.update({"started": started, "running": True, "reason": reason, "log": log})
    _write_state(st)
    env = {**os.environ, "CTI_AUTOUPDATE": "0"}      # a child entry point never starts a nested run
    try:
        if not foreground:
            time.sleep(float(SCHEDULE.get("start_delay_seconds") or 0))   # the caller is still loading its files
        skill = update_skill((st.get("skill") or {}).get("rejected"))
        st["skill"] = skill
        groups = opt_in_groups()
        steps = [("installer", installer_command(groups))]
        if skill["status"] == "updated" and not _git("diff", "--quiet", skill["from"], skill["commit"],
                                                     "--", *SOURCE["register_when"])[0]:
            steps += [("register", c) for c in [register_command()] if c]
        smoke = os.path.join(HERE, "smoke-test.sh")
        if os.path.isfile(smoke) and shutil.which("bash"):
            steps.append(("smoke", ["bash", smoke]))
        results = {}
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"cti-expert auto-update {_iso(started)} reason={reason} groups={groups}\n")
            fh.write(f"skill: {json.dumps(skill)}\n")
            deadline = started + float(SCHEDULE.get("max_run_hours") or 3) * 3600   # whole run
            for name, cmd in steps:
                fh.write(f"\n===== {name}: {' '.join(cmd)}\n")
                fh.flush()
                # Git Bash may see another HOME than Windows programs do; elsewhere this is HOME already.
                step_env = {**env, "HOME": os.path.expanduser("~")} if name == "register" else env
                results[name] = _tee(cmd, step_env, fh, foreground, deadline)
                if results[name] == 124:
                    break
        text = open(log, encoding="utf-8", errors="replace").read()
        m = re.search(r"Failed:\s*(\d+)", _ANSI.sub("", text))
        installer_failed = int(m.group(1)) if m else (0 if results.get("installer") == 0 else None)
        smoke_rc = results.get("smoke")
        failures = _failures(text, int(LOGS.get("failure_lines") or 8))
        if results.get("register") not in (None, 0):
            failures.insert(0, "the /cti commands were not updated in every agent (run scripts/register.sh)")
        if skill["status"] == "rejected":
            failures.insert(0, f"the newest cti-expert ({skill['rejected'][:7]}) does not start, so the "
                               f"previous version ({skill['commit'][:7]}) was kept")
        ok = (results.get("installer") == 0 and installer_failed == 0 and smoke_rc in (None, 0)
              and results.get("register") in (None, 0) and skill["status"] != "rejected")
        st.update({"running": False, "finished": _now(), "ok": ok, "groups": groups,
                   "installer_exit": results.get("installer"), "installer_failed": installer_failed,
                   "smoke_exit": smoke_rc, "failures": failures})
    except Exception as e:  # noqa: BLE001 — record, never leave the state 'running'
        st.update({"running": False, "finished": _now(), "ok": False,
                   "failures": [f"auto-update aborted: {type(e).__name__}: {e}"]})
    finally:
        _write_state(st)
        _release()
        for old in sorted(glob.glob(os.path.join(LOG_DIR, "*.log")))[:-int(LOGS.get("keep") or 5)]:
            try:
                os.remove(old)
            except OSError:
                pass
    return summary()


def record(failures: list) -> None:
    """Note an installer run that finished outside run(). A run in progress records itself."""
    if _lock_holder() is not None:
        return
    lines = [" ".join(f.split())[:240] for f in failures]
    _write_state({**read_state(), "running": False, "finished": _now(), "ok": not lines,
                  "reason": "installer", "log": None, "skill": None, "groups": opt_in_groups(),
                  "installer_exit": 0, "installer_failed": len(lines), "smoke_exit": None,
                  "failures": lines[:int(LOGS.get("failure_lines") or 8)]})


# ------------------------------------------------------------------------------- report
_SKILL_NOTES = {
    "updated": "cti-expert itself was updated; an agent opened before that must be restarted to load it. ",
    "edited": "cti-expert itself was not updated: its folder has changes of your own. ",
    "other-branch": "cti-expert itself was not updated: its folder is on another Git branch. ",
    "unreachable": "cti-expert itself was not updated: its Git server could not be reached. ",
}


def summary() -> dict:
    st = read_state()
    running = _lock_holder() is not None
    interval = SCHEDULE.get("retry_hours") if st.get("ok") is False else SCHEDULE.get("interval_hours")
    nxt = (float(st["finished"]) + float(interval or 0) * 3600) if st.get("finished") else None
    return {"enabled": enabled(), "running": running, "last_finished": _iso(st.get("finished")),
            "ok": st.get("ok"), "groups": st.get("groups"), "installer_failed": st.get("installer_failed"),
            "smoke_exit": st.get("smoke_exit"), "skill": st.get("skill"), "failures": st.get("failures") or [],
            "log": st.get("log"), "next_due": _iso(nxt) if nxt else "now"}


def notice(s: dict | None = None) -> str:
    """One line for a session: what the last update did and what is broken, if anything."""
    s = summary() if s is None else s
    if not s.get("enabled"):
        return "cti-expert auto-update: disabled (CTI_AUTOUPDATE=0)."
    head = "cti-expert auto-update: "
    if s.get("action") == "started" or s.get("running"):
        head += "an update is running in the background now"
        head += f" (previous: {s['last_finished']}, {'ok' if s.get('ok') else 'FAILED' if s.get('ok') is False else 'n/a'}). "
    elif s.get("last_finished") == "never":
        head += "no run yet. "
    else:
        head += f"last run {s['last_finished']} {'ok' if s.get('ok') else 'with FAILURES'}; next {s['next_due']}. "
        head += _SKILL_NOTES.get((s.get("skill") or {}).get("status"), "")
    if s.get("ok") is False and s.get("failures"):
        head += "Broken after the last update: " + "; ".join(s["failures"])
        head += f" (log: {s['log']}). " if s.get("log") else ". "
    return head.strip()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="cti-expert automatic updates")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status")
    s.add_argument("--json", action="store_true")
    sub.add_parser("check")
    sub.add_parser("now")
    sub.add_parser("verify")
    r = sub.add_parser("run")
    r.add_argument("--reason", default="manual")
    sub.add_parser("record").add_argument("failures", nargs="*")
    a = ap.parse_args(argv)
    if a.cmd == "status":
        s = summary()
        print(json.dumps(s, indent=2) if a.json else notice(s))
        return 0
    if a.cmd == "check":
        print(notice(check("cli")))
        return 0
    if a.cmd == "verify":
        return verify()
    if a.cmd == "record":
        record(a.failures)
        return 0
    res = run(a.reason if a.cmd == "run" else "manual", foreground=a.cmd == "now")
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
