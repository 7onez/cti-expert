#!/usr/bin/env python3
"""
data_home.py — keep analyst state out of a versioned plugin folder.

THE PROBLEM
-----------
A clone keeps its cases, knowledge base, MEMORY and key file in place: `git pull` never touches
them. A Claude Code marketplace install is different. Each plugin version is unpacked into its
own folder under ~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/, an update installs
the next version beside it, and Claude Code cleans the old folder up. Every store the engine
writes (`intel_engine/cases`, `intel_engine/knowledge`, …) is built from a module's own location
in some 150 places, so in a plugin install all of it lives in the folder an update discards.

THE FIX
-------
ONE data root, and every store path the code already uses resolves into it: `ensure()` moves each
store listed in tools/kb/references/data_home.json into the data root and leaves a link at the
old path. No caller changes how it builds a path.

Data root, first hit wins:
  1. $CTI_DATA_HOME
  2. ~/.config/cti-expert (data_home.json plugin_default) when the skill runs from a plugin cache
  3. the skill root itself, so a clone keeps its data in place and nothing is linked or moved

A git checkout is never relinked, even with $CTI_DATA_HOME set: replacing intel_engine/knowledge
with a link would show its tracked files as deleted and put a link into `git status`. ensure()
reports that and leaves the clone as it is.

MIGRATION — NOTHING IS DELETED
------------------------------
The first ensure() in a plugin folder MOVES the stores of that folder and of every sibling plugin
version into the data root. A path already present in the data root is never overwritten: the
incoming copy goes to <data root>/_migration-conflicts/<source>/<path>. The only file ever
removed is a byte-identical duplicate.

WHO CALLS IT
------------
hooks/sessionguard.py (SessionStart), harness/mcp_server.py (server start) and
scripts/backend/intel.py (CLI dispatcher). It is idempotent, and a fully linked folder returns
without taking the lock. `python3 intel_engine/tools/data_home.py [--json]` runs it by hand.

Stdlib only. Never raises out of ensure(): every failure is a line in the report's `errors`.
"""
from __future__ import annotations

import contextlib
import filecmp
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_ROOT = os.path.dirname(os.path.dirname(HERE))          # tools -> intel_engine -> skill root
KB_TOOLS = os.path.join(HERE, "kb")


def load_module(path: str, name: str):
    """Import a module from its file without touching sys.path. The callers (the MCP server, the
    CLI dispatcher, a hook) each have a module of the same name as one here (`intel`, `audit`…),
    so putting this directory on sys.path would shadow theirs."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


try:
    load_ref = load_module(os.path.join(KB_TOOLS, "kb_refs.py"), "cti_data_home_refs").load_ref
except Exception:  # noqa: BLE001 — degrade loudly, never block
    def load_ref(path, fallback):
        print("[data_home] WARNING: kb_refs unavailable; data_home.json not read — running on "
              "the minimal embedded fallback.", file=sys.stderr)
        return dict(fallback)

# The fallback is every store whose loss cannot be recovered — never a smaller set, because a
# store missing here stays inside the plugin folder and is lost on the next update.
_FALLBACK = {
    "dirs": ["intel_engine/cases", "intel_engine/knowledge", "intel_engine/MEMORY"],
    "files": [".env"],
    "plugin_default": {"path": "~/.config/cti-expert"},
}
_REF = load_ref(os.path.join(KB_TOOLS, "references", "data_home.json"), _FALLBACK)
STORE_DIRS = list(_REF.get("dirs") or _FALLBACK["dirs"])
STORE_FILES = list(_REF.get("files") or _FALLBACK["files"])
PLUGIN_DEFAULT = ((_REF.get("plugin_default") or {}).get("path")
                  or _FALLBACK["plugin_default"]["path"])

CONFLICTS_DIR = "_migration-conflicts"
_LOCK_NAME = ".data-home.lock"
_LOCK_STALE_S = 60.0
_LOCK_WAIT_S = 15.0


def _same(a: str, b: str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _is_link(path: str) -> bool:
    """A symlink, or a Windows directory junction (the no-privilege fallback)."""
    isjunction = getattr(os.path, "isjunction", None)
    return os.path.islink(path) or bool(isjunction and isjunction(path))


def is_git_checkout(root: str = SKILL_ROOT) -> bool:
    return os.path.exists(os.path.join(root, ".git"))


def _in_plugin_cache(root: str) -> bool:
    parts = os.path.normcase(os.path.realpath(root)).split(os.sep)
    return any(parts[i] == "plugins" and parts[i + 1] == "cache" for i in range(len(parts) - 1))


def is_plugin_install(root: str = SKILL_ROOT) -> bool:
    """True when Claude Code runs the skill as a plugin: from its plugin cache (a per-version
    folder), or from any other copy it loads that way, such as one in ~/.claude/skills/."""
    env_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    return _in_plugin_cache(root) or bool(
        env_root and _same(env_root, root) and not is_git_checkout(root))


def _requested_home(root: str) -> str:
    env = (os.environ.get("CTI_DATA_HOME") or "").strip()
    if env:
        return os.path.abspath(os.path.expanduser(env))
    if is_plugin_install(root):
        return os.path.abspath(os.path.expanduser(PLUGIN_DEFAULT))
    return root


def data_home(root: str = SKILL_ROOT) -> str:
    """The data root in effect: where the stores actually live for this skill folder."""
    if is_git_checkout(root):
        return root
    return _requested_home(root)


def store_paths(root: str = SKILL_ROOT) -> list[str]:
    """The skill-root paths of every store (links once ensure() has run in a plugin folder)."""
    return [os.path.join(root, rel) for rel in STORE_DIRS + STORE_FILES]


def in_store(path: str, root: str = SKILL_ROOT) -> bool:
    """True if `path` is, or lies under, one of the state stores — followed through any link."""
    real = os.path.normcase(os.path.realpath(path))
    for rel in STORE_DIRS:
        base = os.path.normcase(os.path.realpath(os.path.join(root, rel)))
        if real == base or real.startswith(base + os.sep):
            return True
    return any(real == os.path.normcase(os.path.realpath(os.path.join(root, rel)))
               for rel in STORE_FILES)


def _sibling_versions(root: str) -> list[str]:
    """Other version folders of the same plugin (…/cache/<marketplace>/<plugin>/<version>).

    Only the plugin cache is laid out that way. Next to a copy in ~/.claude/skills/ sit other
    skills, and their keys and reports are not ours to move."""
    if not _in_plugin_cache(root):
        return []
    parent = os.path.dirname(os.path.realpath(root))
    try:
        names = sorted(os.listdir(parent))
    except OSError:
        return []
    out = []
    for name in names:
        p = os.path.join(parent, name)
        if os.path.isdir(p) and not _same(p, root) and os.path.isfile(os.path.join(p, "SKILL.md")):
            out.append(p)
    return out


def _fully_linked(root: str, home: str) -> bool:
    for rel in STORE_DIRS + STORE_FILES:
        link, target = os.path.join(root, rel), os.path.join(home, rel)
        if rel in STORE_FILES and not os.path.lexists(link) and not os.path.lexists(target):
            continue                                 # an optional file nobody has written yet
        if not (_is_link(link) and _same(link, target)):
            return False
    return True


@contextlib.contextmanager
def _lock(home: str):
    """Cross-process mutex: the SessionStart hook and the MCP server start at the same moment."""
    path = os.path.join(home, _LOCK_NAME)
    deadline = time.monotonic() + _LOCK_WAIT_S
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(path) > _LOCK_STALE_S:
                    os.remove(path)
                    continue
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise TimeoutError(f"{path} held for over {_LOCK_WAIT_S:.0f}s")
            time.sleep(0.1)
    try:
        yield
    finally:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.remove(path)


def _merge(src: str, dst: str, conflict: str, rep: dict) -> None:
    """Move `src` to `dst`; merge directories; never overwrite — clashes go to `conflict`."""
    if not os.path.lexists(dst):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(src, dst)
        rep["migrated"].append(src)
        return
    if os.path.isdir(src) and not _is_link(src) and os.path.isdir(dst):
        for name in sorted(os.listdir(src)):
            _merge(os.path.join(src, name), os.path.join(dst, name),
                   os.path.join(conflict, name), rep)
        with contextlib.suppress(OSError):
            os.rmdir(src)
        return
    if (os.path.isfile(src) and os.path.isfile(dst)
            and filecmp.cmp(src, dst, shallow=False)):
        os.remove(src)                               # byte-identical duplicate — the one deletion
        return
    if os.path.lexists(conflict):
        conflict = f"{conflict}.{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    os.makedirs(os.path.dirname(conflict), exist_ok=True)
    shutil.move(src, conflict)
    rep["conflicts"].append(conflict)


def _make_link(target: str, link: str, is_dir: bool) -> None:
    try:
        os.symlink(target, link, target_is_directory=is_dir)
        return
    except OSError:
        if os.name != "nt":
            raise
    # Windows without the symlink privilege: a junction for a directory, a hard link for a file.
    if is_dir:
        subprocess.run(["cmd", "/c", "mklink", "/J", link, target],
                       check=True, capture_output=True)
    else:
        os.link(target, link)


def _place(rel: str, is_dir: bool, root: str, home: str, sources: list[str], rep: dict) -> None:
    target, link = os.path.join(home, rel), os.path.join(root, rel)
    for src_root in sources:
        src = os.path.join(src_root, rel)
        if not os.path.lexists(src) or _is_link(src):
            continue
        label = "current" if src_root == root else os.path.basename(src_root.rstrip(os.sep))
        _merge(src, target, os.path.join(home, CONFLICTS_DIR, label, rel), rep)

    if _is_link(link):
        if _same(link, target):
            return
        os.unlink(link) if os.path.islink(link) else os.rmdir(link)   # re-point a moved data root
    if os.path.lexists(link):
        rep["errors"].append(f"{link}: still present after migration, not linked")
        return
    if is_dir:
        os.makedirs(target, exist_ok=True)
    elif not os.path.exists(target):
        if os.name == "nt":
            return                    # a hard link needs its target; linked once the file exists
        os.makedirs(os.path.dirname(target), exist_ok=True)
    os.makedirs(os.path.dirname(link), exist_ok=True)
    _make_link(target, link, is_dir)
    rep["linked"].append(rel)


def ensure(root: str = SKILL_ROOT) -> dict:
    """Make every store of `root` live in the data root. Idempotent; never raises."""
    rep = {"root": root, "home": root, "mode": "in-place",
           "linked": [], "migrated": [], "conflicts": [], "errors": []}
    try:
        requested = _requested_home(root)
        if is_git_checkout(root):
            rep["mode"] = "git-checkout"
            if not _same(requested, root):
                rep["errors"].append(
                    f"CTI_DATA_HOME={requested} ignored: {root} is a git checkout, which keeps "
                    "its stores in place (relinking would show tracked knowledge files as deleted)")
            return rep
        rep["home"] = requested
        if _same(requested, root):
            return rep
        rep["mode"] = "linked"
        os.makedirs(requested, exist_ok=True)
        if _fully_linked(root, requested) and not _sibling_versions(root):
            return rep
        with _lock(requested):
            sources = [root] + _sibling_versions(root)
            for rel in STORE_DIRS:
                _place(rel, True, root, requested, sources, rep)
            for rel in STORE_FILES:
                _place(rel, False, root, requested, sources, rep)
    except Exception as e:  # noqa: BLE001 — a caller at session start must never crash on this
        rep["errors"].append(f"{type(e).__name__}: {e}")
    return rep


def summary(rep: dict) -> str:
    """One line for a hook or log — empty when nothing happened worth telling the analyst."""
    bits = []
    if rep["migrated"]:
        bits.append(f"moved {len(rep['migrated'])} store(s) into {rep['home']}")
    if rep["conflicts"]:
        bits.append(f"{len(rep['conflicts'])} clashing path(s) kept under "
                    f"{os.path.join(rep['home'], CONFLICTS_DIR)}")
    if rep["errors"]:
        bits.append("problems: " + "; ".join(rep["errors"]))
    return ("cti-expert data root: " + ", ".join(bits) + ".") if bits else ""


def main(argv: list[str]) -> int:
    rep = ensure()
    if "--json" in argv:
        print(json.dumps(rep, indent=2))
    else:
        print(f"data root: {rep['home']}  (mode: {rep['mode']})")
        line = summary(rep)
        if line:
            print(line)
    return 1 if rep["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
