#!/usr/bin/env bash
# CTI Expert — all-in-one tool installer
# Usage: bash scripts/install.sh [--headless] [--go] [--telegram] [--ghunt] [--all] [--keep-venv] [--help]
#   --headless  Auto-install the Chromium stack: Scrapling headless, agent-browser, and
#               Playwright + Chromium (~200MB) for evidence screenshots, engage and the
#               Cloudflare-escalation render, plus CloakBrowser. DOM renders use Moli,
#               installed by default.
#   --go        Install Go-based tools (installs the latest stable Go from go.dev when
#               `go` is missing or older than 1.21; newer module go-lines are fetched
#               by GOTOOLCHAIN=auto)
#   --telegram  Install the Telegram stack into the skill venv (telethon, opentele2,
#               qrcode[pil], python-socks[asyncio]) — research account only
#   --ghunt     Install GHunt as an isolated CLI (uv tool / pipx)
#   --keep-venv Never rebuild an existing skill venv that is below Python 3.12 (same as
#               CTI_KEEP_VENV=1); the install continues on it with a warning
#   --help      Show this help and exit without installing
#
# Opt-outs (env): NO_CLOAKBROWSER=1 NO_TELEGRAM=1 NO_GHUNT=1 NO_PLAYWRIGHT=1 NO_MOLI=1
#                 CTI_KEEP_VENV=1
#
# Shared venv: ~/.claude/skills/.venv is shared with other skills. When it is below Python
# 3.12 the installer builds a replacement BESIDE it on a uv-managed CPython, carries every
# non-CTI package over, verifies it, and only then swaps the two directories by rename; the
# old venv is kept as ~/.claude/skills/.venv.py<old>-<UTC>.bak (restore command printed). Any
# failure before the swap leaves the old venv untouched and in use.
#
# Runtimes it manages: Node.js (latest LTS from nodejs.org, SHASUMS256-verified, into
# /usr/local as root or ~/.local otherwise) when `node` is missing or below the floor the
# Node consumers declare; Go (latest stable from go.dev, sha256-verified) for --go. A
# Node/Go found elsewhere that already meets the floor is left alone; a copy in the managed
# prefix is upgraded in place on re-run.
#
# Package engine: uv-first (Astral's uv handles the venv, `uv pip`, and `uv tool`);
# bootstraps uv automatically, and falls back to python3 -m venv + pip/pipx when uv
# cannot be installed *or* when a PATH wrapper intercepts `uv pip`. Every tool is
# probed for the subcommand it is actually asked to run, never just `command -v`.
# Supported platforms: Linux (apt · dnf/yum · pacman · zypper · apk), macOS (brew), WSL; Windows via install.ps1 (winget).

set -euo pipefail

SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ── Platform detection ────────────────────────────────────────
RAW_OS="$(uname -s)"
case "$RAW_OS" in
  Linux)             OS="linux" ;;
  Darwin)            OS="macos" ;;
  MINGW*|MSYS*|CYGWIN*) OS="windows" ;;
  *)                 OS="unknown" ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="arm64" ;;
esac

# ── Venv paths differ on Windows ─────────────────────────────
VENV_DIR="$HOME/.claude/skills/.venv"
if [[ "$OS" == "windows" ]]; then
  VENV_BIN="$VENV_DIR/Scripts"
else
  VENV_BIN="$VENV_DIR/bin"
fi
VENV_PIP="$VENV_BIN/pip"
VENV_PYTHON="$VENV_BIN/python3"
[[ "$OS" == "windows" && ! -f "$VENV_PYTHON" ]] && VENV_PYTHON="$VENV_BIN/python"

OPT_HEADLESS=false
OPT_GO=false
OPT_TELEGRAM=false
OPT_GHUNT=false
OPT_ALL=false
OPT_KEEP_VENV=false
for arg in "$@"; do
  case $arg in
    --headless) OPT_HEADLESS=true ;;
    --go)       OPT_GO=true ;;
    --telegram) OPT_TELEGRAM=true ;;
    --ghunt)    OPT_GHUNT=true ;;
    --all)      OPT_HEADLESS=true; OPT_GO=true; OPT_TELEGRAM=true; OPT_GHUNT=true; OPT_ALL=true ;;
    --keep-venv) OPT_KEEP_VENV=true ;;
    -h|--help)  awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "${BASH_SOURCE[0]}"; exit 0 ;;
  esac
done

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
BOLD='\033[1m'

INSTALLED=0; SKIPPED=0; FAILED=0

log_ok()   { echo -e "  ${GREEN}✔${NC} $1"; INSTALLED=$((INSTALLED+1)); }
log_skip() { echo -e "  ${YELLOW}–${NC} $1 (no update applied)"; SKIPPED=$((SKIPPED+1)); }
log_fail() { echo -e "  ${RED}✘${NC} $1 — $2"; FAILED=$((FAILED+1)); }
section()  { echo -e "\n${BOLD}${CYAN}▶ $1${NC}"; }

has()    { command -v "$1" &>/dev/null; }
has_py() { "$VENV_PYTHON" -c "import $1" &>/dev/null 2>&1; }

# Every capability probe below is time-capped. A wrapper script that shadows a
# real tool on PATH can hang indefinitely — two wrappers that each re-scan PATH
# for "the real binary" while skipping only their own directory will exec each
# other forever — and an installer must never inherit that hang.
if has timeout; then
  probe() { timeout 20 "$@"; }
else
  probe() { "$@"; }
fi

# ── Real-binary resolution ────────────────────────────────────
# `command -v` only proves *a* file with that name is on PATH. It does not prove
# the file performs the work: PATH commonly fronts wrapper scripts that reject
# the exact subcommands this installer needs (Claude Code's modern-python plugin
# shims `uv`, `python3`, `pip3` and `pipx` this way, refusing `uv pip` and
# `python3 -m` outright). So probe every PATH candidate and keep the first that
# actually works, falling back to the next when one refuses.

# Echo the first PATH candidate for command $1 that satisfies check function $2.
resolve_bin() {
  local name="$1" check="$2" cand
  while IFS= read -r cand; do
    [[ -x "$cand" ]] || continue
    if "$check" "$cand"; then printf '%s\n' "$cand"; return 0; fi
  done < <(type -aP "$name" 2>/dev/null)
  return 1
}

_check_uv()     { probe "$1" --version 2>/dev/null | grep -q '^uv '; }
_check_uv_pip() { _check_uv "$1" && probe "$1" pip list --help &>/dev/null; }
_check_python() { probe "$1" -c 'pass' &>/dev/null; }
_check_pip()    { probe "$1" --version &>/dev/null; }
_check_pipx()   { probe "$1" --version &>/dev/null; }

# Re-run after any bootstrap step that may have installed one of these.
detect_bins() {
  UV_BIN="$(resolve_bin uv _check_uv || true)"
  UV_PIP_BIN="$(resolve_bin uv _check_uv_pip || true)"  # empty when `uv pip` is intercepted
  [[ -n "$UV_PIP_BIN" ]] && UV_BIN="$UV_PIP_BIN"        # prefer a fully working uv
  PY3_BIN="$(resolve_bin python3 _check_python || true)"
  PIP3_BIN="$(resolve_bin pip3 _check_pip || true)"
  PIPX_BIN="$(resolve_bin pipx _check_pipx || true)"
  return 0
}
UV_BIN=""; UV_PIP_BIN=""; PY3_BIN=""; PIP3_BIN=""; PIPX_BIN=""
detect_bins

# Root/sudo handling — VPSes & containers frequently run as root with no `sudo`
# binary installed, so never hard-assume `sudo` exists. Package installs must never stop
# at a debconf prompt (tzdata, pulled in by texlive/libreoffice, asks for a zone and hangs a
# non-interactive run), so DEBIAN_FRONTEND rides along — through `env`, because sudo's
# env_reset would drop an exported value. It only affects Debian-family tools.
export DEBIAN_FRONTEND="${DEBIAN_FRONTEND:-noninteractive}"
if [[ "$(id -u 2>/dev/null)" == "0" ]]; then
  SUDO=""
elif has sudo; then
  SUDO="sudo env DEBIAN_FRONTEND=$DEBIAN_FRONTEND"
else
  SUDO=""   # non-root without sudo: system-package installs may fail, but uv/pip --user still work
fi

# A uv-created venv ships no pip, so the pip fallback has to bootstrap one.
ensure_venv_pip() {
  "$VENV_PYTHON" -m pip --version &>/dev/null && return 0
  "$VENV_PYTHON" -m ensurepip --upgrade &>/dev/null 2>&1 || true
  "$VENV_PYTHON" -m pip --version &>/dev/null
}

# Install Python packages into the skill venv. uv-first (targeted with
# `--python` so it installs into the venv rather than a uv project), then the
# venv's own pip — reached both when uv is absent and when `uv pip` is refused
# or fails on a given package.
vpip() {
  if [[ -n "$UV_PIP_BIN" ]] && "$UV_PIP_BIN" pip install --python "$VENV_PYTHON" "$@"; then
    return 0
  fi
  ensure_venv_pip && "$VENV_PYTHON" -m pip install "$@"
}

# Bootstrap uv itself — the one dependency the uv-first path needs.
uv_pip_note() {
  [[ -n "$UV_BIN" && -z "$UV_PIP_BIN" ]] || return 0
  echo -e "  ${YELLOW}!${NC} \`uv pip\` is intercepted by a PATH wrapper ($UV_BIN) — using the venv's pip for package installs"
}

# On a fresh Linux box (esp. minimal VPS/containers) install the prerequisites every later
# step needs — fetchers, TLS roots, git, archive tools and the Python the venv fallback uses —
# before anything else, and refresh the package index once (a fresh image ships none, so
# every later install would fail). python3-pip matters because the pip fallback is what runs
# whenever uv is unusable. Runs whether or not uv is already present.
ensure_prereqs() {
  [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]] || return 0
  pkg_update &>/dev/null 2>&1 || true
  case "$(pkg_mgr)" in
    apt)            pkg_install_raw curl ca-certificates git tar gzip xz-utils unzip python3 python3-venv python3-pip &>/dev/null 2>&1 || true ;;
    dnf|yum|zypper) pkg_install_raw curl ca-certificates git tar gzip xz unzip python3 python3-pip &>/dev/null 2>&1 || true ;;
    pacman)         pkg_install_raw curl ca-certificates git tar gzip xz unzip python python-pip &>/dev/null 2>&1 || true ;;
    apk)            pkg_install_raw curl ca-certificates git tar gzip xz unzip python3 py3-pip py3-virtualenv &>/dev/null 2>&1 || true ;;
  esac
  detect_bins
}

ensure_uv() {
  if [[ -n "$UV_BIN" ]]; then
    log_ok "uv $(probe "$UV_BIN" --version 2>/dev/null | awk '{print $2}') (present)"
    uv_pip_note
    return 0
  fi
  if [[ "$OS" == "macos" ]] && has brew; then brew install uv &>/dev/null 2>&1 || true; fi
  detect_bins
  if [[ -z "$UV_BIN" ]] && has curl; then
    curl -LsSf https://astral.sh/uv/install.sh | sh &>/dev/null 2>&1 || true
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
    detect_bins
  fi
  if [[ -z "$UV_BIN" ]] && has wget; then
    wget -qO- https://astral.sh/uv/install.sh | sh &>/dev/null 2>&1 || true
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
    detect_bins
  fi
  if [[ -z "$UV_BIN" && -n "$PIP3_BIN" ]]; then
    "$PIP3_BIN" install --user uv &>/dev/null 2>&1 || true
    export PATH="$HOME/.local/bin:$PATH"
    detect_bins
  fi
  if [[ -n "$UV_BIN" ]]; then
    log_ok "uv $(probe "$UV_BIN" --version 2>/dev/null | awk '{print $2}') installed"
    uv_pip_note
  else
    log_skip "uv (could not install — using pip/venv fallback; see https://astral.sh/uv)"
  fi
}

# Global npm install of the LATEST release of $1. npm 11.x/12.x carry an install-script
# allowlist (`allow-scripts`) and npm 12 blocks every install script not on it. $2 names
# exactly the packages whose script the tool needs (comma-separated) — never an allow-all.
# Older npm has no such setting and runs scripts anyway, so the flag is only passed where
# this npm knows it (an unknown flag would just be a warning, but say what we mean).
npm_global() {
  local spec="$1" allow="${2:-}" args=(install -g)
  if [[ -n "$allow" ]] && npm config ls -l 2>/dev/null | grep -q '^allow-scripts '; then
    args+=("--allow-scripts=$allow")
  fi
  npm "${args[@]}" "$spec"
}

# Interactive browser collector (vercel-labs/agent-browser) — primary browser tool.
# Its postinstall links the per-platform native binary (an optional dependency) over the JS
# launcher, so it is the one script allowed; the launcher would link on first run otherwise.
ensure_agent_browser() {
  local was=""
  has agent-browser && was="$(version_of "$(probe agent-browser --version 2>&1 | head -1 || true)")"
  if has npm && { [[ -z "$was" ]] || npm ls -g --depth=0 agent-browser &>/dev/null; }; then
    if npm_global agent-browser@latest agent-browser &>/dev/null 2>&1 && hash -r && has agent-browser; then
      local now; now="$(version_of "$(probe agent-browser --version 2>&1 | head -1 || true)")"
      if [[ -n "$was" && "$was" != "$now" ]]; then log_ok "agent-browser $was -> $now (npm)"; else log_ok "agent-browser ${now:-} (npm, latest)"; fi
    else
      log_fail "agent-browser" "npm install -g agent-browser@latest failed"
    fi
  elif [[ -n "$was" ]]; then
    if [[ "$OS" == "macos" ]] && has brew && brew list agent-browser &>/dev/null; then
      brew upgrade agent-browser &>/dev/null 2>&1 || true; log_ok "agent-browser (brew)"
    else
      log_skip "agent-browser $was (present; not npm-managed)"
    fi
  elif [[ "$OS" == "macos" ]] && has brew; then
    brew install agent-browser &>/dev/null 2>&1 && log_ok "agent-browser (brew)" || log_fail "agent-browser" "brew install agent-browser failed"
  elif has cargo; then
    cargo install agent-browser &>/dev/null 2>&1 && log_ok "agent-browser (cargo)" || log_fail "agent-browser" "cargo install agent-browser failed"
  else
    log_skip "agent-browser (needs npm, brew, or cargo — see techniques/agent-browser.md)"
  fi
  if has agent-browser; then
    # --with-deps also installs Chrome's shared libraries a server image lacks; it runs the
    # package manager as root or through sudo, so only ask for it when that cannot prompt.
    local ab_args=(install)
    if [[ "$OS" == "linux" ]] && { [[ -z "$SUDO" && "$(id -u)" == "0" ]] || { [[ -n "$SUDO" ]] && sudo -n true 2>/dev/null; }; }; then
      ab_args+=(--with-deps)
    fi
    agent-browser "${ab_args[@]}" &>/dev/null 2>&1 && log_ok "agent-browser Chrome runtime" || log_skip "agent-browser Chrome (run: agent-browser install --with-deps)"
  fi
}

# ── Linux/macOS package-manager dispatch ──────────────────────
# Detect the manager and map an apt package name to its equivalent on that manager
# for the handful that disagree. This is what makes the installer NOT apt-only:
# apt · dnf/yum · pacman · zypper · apk on Linux, brew on macOS.
pkg_mgr() {
  local m=none
  if [[ "$OS" == "linux" ]]; then
    if   has apt-get; then m=apt
    elif has dnf;     then m=dnf
    elif has yum;     then m=yum
    elif has pacman;  then m=pacman
    elif has zypper;  then m=zypper
    elif has apk;     then m=apk
    fi
  elif [[ "$OS" == "macos" ]]; then
    has brew && m=brew
  fi
  echo "$m"
}

pkg_update() {
  case "$(pkg_mgr)" in
    apt)    $SUDO apt-get update -y ;;
    dnf)    $SUDO dnf -y makecache ;;
    yum)    $SUDO yum -y makecache ;;
    pacman) : ;;                       # never 'pacman -Sy' alone — partial-upgrade hazard (Arch wiki); pkg_install_raw uses -S --needed
    zypper) $SUDO zypper --non-interactive refresh ;;
    apk)    $SUDO apk update ;;
    *)      return 0 ;;
  esac
}

# Install one or more packages with the active manager (names already resolved).
pkg_install_raw() {
  case "$(pkg_mgr)" in
    apt)    $SUDO apt-get install -y "$@" ;;
    dnf)    $SUDO dnf install -y "$@" ;;
    yum)    $SUDO yum install -y "$@" ;;
    pacman) $SUDO pacman -S --needed --noconfirm "$@" ;;
    zypper) $SUDO zypper --non-interactive install "$@" ;;
    apk)    $SUDO apk add "$@" ;;
    brew)   brew install "$@" ;;
    *)      return 1 ;;
  esac
}

# Map an apt package name to the equivalent on the active manager (default: unchanged).
pkg_name() {
  local apt="$1" mgr; mgr="$(pkg_mgr)"
  case "$mgr" in apt|brew|none) echo "$apt"; return ;; esac
  case "$apt:$mgr" in
    dnsutils:dnf|dnsutils:yum|dnsutils:zypper) echo bind-utils ;;
    dnsutils:pacman)                           echo bind ;;
    dnsutils:apk)                              echo bind-tools ;;
    libimage-exiftool-perl:dnf|libimage-exiftool-perl:yum) echo perl-Image-ExifTool ;;
    libimage-exiftool-perl:pacman)             echo perl-image-exiftool ;;
    libimage-exiftool-perl:zypper|libimage-exiftool-perl:apk) echo exiftool ;;
    poppler-utils:pacman)                      echo poppler ;;
    poppler-utils:zypper)                      echo poppler-tools ;;
    libcairo2:dnf|libcairo2:yum|libcairo2:pacman|libcairo2:apk) echo cairo ;;
    librsvg2-bin:dnf|librsvg2-bin:yum)         echo librsvg2-tools ;;
    librsvg2-bin:pacman)                       echo librsvg ;;
    librsvg2-bin:zypper|librsvg2-bin:apk)      echo rsvg-convert ;;
    imagemagick:dnf|imagemagick:yum|imagemagick:zypper) echo ImageMagick ;;
    tesseract-ocr:dnf|tesseract-ocr:yum|tesseract-ocr:pacman|tesseract-ocr:apk) echo tesseract ;;
    *)                                         echo "$apt" ;;
  esac
}

apt_install() {
  # $1 apt package · $2 command to probe (default $1) · $3 brew formula (default $1).
  # Named `apt_install` for call-site stability, but dispatches to any supported manager.
  local pkg="$1" cmd="${2:-$1}" brew_pkg="${3:-$1}" mgr name
  mgr="$(pkg_mgr)"
  if [[ "$mgr" == "none" ]]; then
    if has "$cmd"; then
      log_skip "$pkg (present; no supported package manager to upgrade it)"
    else
      log_fail "$pkg" "no supported package manager (apt/dnf/pacman/zypper/apk/brew) — install '$pkg' by hand"
    fi
    return
  fi
  if [[ "$mgr" == "brew" ]]; then name="$brew_pkg"; else name="$(pkg_name "$pkg")"; fi
  if has "$cmd"; then
    if [[ "$mgr" == "apt" ]]; then
      $SUDO apt-get install --only-upgrade -y "$name" &>/dev/null 2>&1 && log_ok "$name updated" || log_skip "$name"
    elif [[ "$mgr" == "brew" ]]; then
      brew upgrade "$name" &>/dev/null 2>&1 && log_ok "$name updated" || log_skip "$name"
    else
      log_skip "$name (present)"
    fi
    return
  fi
  if pkg_install_raw "$name" &>/dev/null 2>&1; then
    log_ok "$name"
  else
    log_fail "$name" "install '$name' with your package manager ($mgr)"
  fi
}

pip_install() {
  local pkg="$1" import_name="${2:-}"
  local check_name="${import_name:-${pkg//-/_}}"
  check_name="${check_name%%\[*}"
  local already=false
  has_py "$check_name" && already=true

  if vpip --quiet --upgrade "$pkg" 2>/dev/null; then
    if [[ "$already" == true ]]; then
      log_ok "$pkg updated"
    else
      log_ok "$pkg"
    fi
  else
    log_fail "$pkg" "install (uv pip / pip) failed"
  fi
}

# Clone $2 into $1, or bring an existing checkout to the remote's current HEAD. fetch + hard
# reset (not `pull`): these are disposable vendor checkouts, and a pull refuses on any local
# edit or rewritten upstream history and then silently leaves the tool stale forever. A moved
# upstream (renamed or transferred repo) is followed by repointing origin.
git_sync() {
  local dir="$1" repo="$2"
  if [[ -d "$dir/.git" ]]; then
    [[ "$(git -C "$dir" remote get-url origin 2>/dev/null)" == "$repo" ]] || git -C "$dir" remote set-url origin "$repo"
    git -C "$dir" fetch --quiet --depth 1 origin HEAD && git -C "$dir" reset --quiet --hard FETCH_HEAD
  else
    rm -rf "$dir"; mkdir -p "$(dirname "$dir")"
    git clone --quiet --depth 1 "$repo" "$dir"
  fi
}

# Vendor checkouts live in the skill's own (gitignored) vendor/ — wherever the skill is.
VENDOR_DIR="$SKILL_DIR/vendor"

blackbird_install() {
  local already=false
  # Upstream moved from p1ngul1n0/blackbird; GitHub redirects the old URL, but follow it.
  local blackbird_repo="https://github.com/antoniaci/blackbird.git"
  local blackbird_dir="$VENDOR_DIR/blackbird"
  local relaxed=""
  has_py "blackbird" && already=true
  if git_sync "$blackbird_dir" "$blackbird_repo" 2>/dev/null && [[ -f "$blackbird_dir/requirements.txt" ]]; then
    # requirements.txt pins every package exactly (==). Installed as-is into the SHARED skill
    # venv those pins downgrade what the harness and report layers need (requests, urllib3,
    # rich, pillow …), and the pinned aiohttp/pillow have no CPython 3.14 wheels. Install the
    # pins as floors from a temp copy — the checkout stays pristine, so the next sync is clean.
    relaxed="$(mktemp)"
    sed -E 's/^([A-Za-z0-9_.-]+(\[[^]]*\])?)==/\1>=/' "$blackbird_dir/requirements.txt" > "$relaxed"
  fi
  if [[ -n "$relaxed" ]] && { { [[ -n "$UV_PIP_BIN" ]] && "$UV_PIP_BIN" pip install --python "$VENV_PYTHON" --quiet --upgrade -r "$relaxed"; } || { ensure_venv_pip && "$VENV_PYTHON" -m pip install --quiet --upgrade --prefer-binary -r "$relaxed"; }; } 2>/dev/null; then
    SITE_PKG="$("$VENV_PYTHON" -c "import site; print(site.getsitepackages()[0])" 2>/dev/null)"
    if [[ -n "$SITE_PKG" ]]; then
      echo "$blackbird_dir" > "$SITE_PKG/blackbird.pth"
      if [[ "$already" == true ]]; then
        log_ok "blackbird updated from source"
      else
        log_ok "blackbird (source checkout)"
      fi
    else
      log_fail "blackbird" "could not resolve venv site-packages"
    fi
  else
    log_fail "blackbird" "clone/update or pip install -r requirements.txt failed"
  fi
  [[ -n "$relaxed" ]] && rm -f "$relaxed"
  return 0
}

agentflow_install() {
  local already=false
  has_py "agentflow" && already=true
  if vpip --quiet --upgrade --no-deps agentflow 2>/dev/null; then
    if [[ "$already" == true ]]; then
      log_ok "agentflow updated"
    else
      log_ok "agentflow"
    fi
  else
    log_fail "agentflow" "install (uv pip / pip) --no-deps agentflow failed"
  fi
}

# Install an isolated CLI tool onto PATH. uv-first (`uv tool`, the pipx replacement);
# fall back to pipx. $1 may be a PyPI name or any spec uv/pipx accepts (e.g. a
# `git+https://…` URL), so $4 supplies a readable name for the log line.
pipx_install() {
  local tool="$1" cmd="${2:-$1}" pre_pkg="${3:-}" label="${4:-$1}"
  local already=false
  has "$cmd" && already=true
  if [[ -n "$pre_pkg" ]] && [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]]; then
    pkg_install_raw "$(pkg_name "$pre_pkg")" &>/dev/null 2>&1 || true
  fi
  if [[ -n "$UV_BIN" ]]; then
    if [[ "$already" == true ]] && "$UV_BIN" tool upgrade "$tool" &>/dev/null 2>&1; then
      log_ok "$label updated (uv tool)"; return
    elif "$UV_BIN" tool install --force "$tool" &>/dev/null 2>&1; then   # --force overwrites a stale shim from a prior pip/pipx install
      [[ "$already" == true ]] && log_ok "$label updated (uv tool)" || log_ok "$label (uv tool)"
      return
    fi
    # uv tool failed (e.g. package exposes no CLI entry point) — fall through to pipx
  fi
  if [[ -n "$PIPX_BIN" ]]; then
    if [[ "$already" == true ]]; then
      if "$PIPX_BIN" upgrade "$tool" &>/dev/null 2>&1; then
        log_ok "$label updated"
      else
        log_skip "$label ($cmd)"
      fi
    elif "$PIPX_BIN" install "$tool" &>/dev/null 2>&1; then
      log_ok "$label"
    else
      log_fail "$label" "pipx install $tool failed"
    fi
  else
    log_fail "$label" "no uv or pipx — install uv (https://astral.sh/uv) or run: pip3 install pipx"
  fi
}

go_install() {
  local tool="$1" cmd="$2" mod="$3"
  local already=false
  has "$cmd" && already=true
  # GOTOOLCHAIN=auto overrides a distro go.env that pins `local` (Debian/Ubuntu/Fedora do), so a
  # module whose go line is newer than the installed go builds with the toolchain it names.
  if GOTOOLCHAIN=auto go install "$mod" &>/dev/null 2>&1; then
    if [[ "$already" == true ]]; then
      log_ok "$tool updated"
    else
      log_ok "$tool"
    fi
  else
    log_fail "$tool" "go install $mod failed"
  fi
}

# First dotted version number in a tool's version output ("trufflehog 3.96.0"
# -> 3.96.0), or a release tag ("v3.96.0" -> 3.96.0). Must never return non-zero:
# a no-match grep inside `v=$(version_of ...)` is a failing simple command, which
# under `set -e` takes down the whole installer.
version_of() { grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' <<<"${1:-}" | head -1 || true; }

# An older copy of the same tool earlier on PATH silently wins over the one just
# installed, so the upgrade has no visible effect. Say so rather than reporting a
# success the shell will not honour.
gh_binary_shadow_warn() {
  local cmd="$1" install_dir="$2" ver_args="${3:---version}" active shadow_ver
  active="$(command -v "$cmd" 2>/dev/null || true)"
  [[ -n "$active" && "$active" != "$install_dir/$cmd" ]] || return 0
  shadow_ver="$(version_of "$(probe "$active" $ver_args 2>&1 | head -1 || true)")"
  echo -e "  ${YELLOW}!${NC} PATH resolves $cmd to $active${shadow_ver:+ ($shadow_ver)} — shadows $install_dir/$cmd"
}

# sha256 of a file, hex.
sha256_of() {
  if has sha256sum; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# Fetch $1 to file $2 over HTTPS (curl, else wget). Fails on any HTTP error.
fetch_to() {
  if has curl; then curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1"
  elif has wget; then wget -q -O "$2" "$1"
  else return 1; fi
}

# The latest-release JSON of GitHub repo $1 on stdout. gh is tried first but is often present
# and unauthenticated (it was just installed), so the anonymous REST API is the fallback.
gh_release_json() {
  local api="repos/$1/releases/latest"
  if has gh && gh api "$api" 2>/dev/null; then return 0; fi
  if has curl; then curl -fsSL "https://api.github.com/$api"
  elif has wget; then wget -qO- "https://api.github.com/$api"
  else return 1; fi
}

# Download pre-built binary from GitHub releases, upgrading in place when the
# release is newer than what is installed. Every archive is checked against the sha256 the
# release publishes — the asset's own `digest` field (GitHub computes it on upload), else
# the release's checksums file — and is NOT installed when neither exists or it mismatches.
gh_binary_install() {
  local tool="$1" cmd="$2" repo="$3" asset_pattern="$4" install_dir="${5:-/usr/local/bin}" ver_args="${6:---version}"
  local already=false
  has "$cmd" && already=true

  local tmp; tmp=$(mktemp -d)
  if ! gh_release_json "$repo" > "$tmp/release.json" 2>/dev/null; then
    log_fail "$tool" "could not query the latest $repo release (GitHub API)"
    rm -rf "$tmp"; return
  fi
  # tag \t asset name \t url \t sha256 from digest ("" if none) \t checksums-file url ("" if none)
  local meta tag name url digest sums_url
  meta="$("$VENV_PYTHON" - "$tmp/release.json" "$asset_pattern" <<'PY' 2>/dev/null || true
import json, re, sys
r = json.load(open(sys.argv[1]))
assets = r.get("assets") or []
a = next((x for x in assets if re.search(sys.argv[2], x["name"])), None)
if a is None:
    sys.exit(0)
d = a.get("digest") or ""
d = d.split(":", 1)[1] if d.startswith("sha256:") else ""
c = next((x["browser_download_url"] for x in assets
          if re.search(r"(?i)(checksums?|sha256sums?)[^/]*\.txt$", x["name"])), "")
# \x1f, not a tab: tab is IFS whitespace to `read`, so an empty field (no digest) would collapse
# and shift the checksums URL into the digest slot.
print(r.get("tag_name", ""), a["name"], a["browser_download_url"], d, c, sep="\x1f")
PY
)"
  IFS=$'\x1f' read -r tag name url digest sums_url <<< "$meta"
  if [[ -z "$url" ]]; then
    log_fail "$tool" "no matching release asset (pattern: $asset_pattern)"
    rm -rf "$tmp"; return
  fi

  # Compare installed vs latest before downloading tens of MB. Skipping purely because
  # the command exists pins the box to whatever stale copy happens to be on PATH.
  local cur_ver="" latest_ver
  latest_ver="$(version_of "$tag")"
  if [[ "$already" == true ]]; then
    # $ver_args is intentionally unquoted — tools differ ("--version" vs "version").
    cur_ver="$(version_of "$(probe "$cmd" $ver_args 2>&1 | head -1 || true)")"
    if [[ -n "$cur_ver" && -n "$latest_ver" && "$cur_ver" == "$latest_ver" ]]; then
      log_ok "$tool $cur_ver (latest)"
      gh_binary_shadow_warn "$cmd" "$install_dir" "$ver_args"
      rm -rf "$tmp"; return
    fi
  fi

  if [[ -z "$digest" && -n "$sums_url" ]] && fetch_to "$sums_url" "$tmp/sums.txt"; then
    digest="$(awk -v f="$name" '$2 == f || $2 == "*" f {print tolower($1); exit}' "$tmp/sums.txt")"
  fi
  if [[ -z "$digest" ]]; then
    log_fail "$tool" "$repo $tag publishes no sha256 for $name — NOT installed"
    rm -rf "$tmp"; return
  fi
  if ! fetch_to "$url" "$tmp/$name"; then
    log_fail "$tool" "download failed ($url)"
    rm -rf "$tmp"; return
  fi
  local got; got="$(sha256_of "$tmp/$name")"
  if [[ "$got" != "$digest" ]]; then
    log_fail "$tool" "sha256 mismatch for $name (got $got, published $digest) — NOT installed"
    rm -rf "$tmp"; return
  fi
  mkdir -p "$tmp/x"
  if { [[ "$name" == *.zip ]] && unzip -q "$tmp/$name" -d "$tmp/x"; } || tar -xzf "$tmp/$name" -C "$tmp/x" 2>/dev/null; then
    local bin; bin=$(find "$tmp/x" -name "$cmd" -type f | head -1)
    if [[ -n "$bin" ]]; then
      chmod +x "$bin" 2>/dev/null || true
      mkdir -p "$install_dir" "$HOME/.local/bin" 2>/dev/null || true
      $SUDO mv "$bin" "$install_dir/$cmd" 2>/dev/null || mv "$bin" "$HOME/.local/bin/$cmd" 2>/dev/null
      hash -r
      if [[ "$already" == true && -n "$cur_ver" ]]; then
        log_ok "$tool ${cur_ver} -> ${latest_ver:-latest} (sha256 verified)"
      else
        log_ok "$tool ${latest_ver:-} (sha256 verified)"
      fi
      gh_binary_shadow_warn "$cmd" "$install_dir" "$ver_args"
    else
      log_fail "$tool" "binary '$cmd' not found in archive"
    fi
  else
    log_fail "$tool" "could not extract $name"
  fi
  rm -rf "$tmp"
}

# a >= b for dotted versions (sort -V; GNU coreutils and BSD sort both have it).
ver_ge() { [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$2" ]]; }

# Persist "$1 on PATH" for future login and interactive shells (one marked line per file;
# re-runs never duplicate it). This run's PATH is updated by the caller.
persist_path() {
  local dir="$1" rc line
  line="export PATH=\"$dir:\$PATH\"  # added by cti-expert install.sh"
  for rc in "$HOME/.profile" "$HOME/.bashrc" "$HOME/.zshrc"; do
    [[ -f "$rc" || "$rc" == "$HOME/.profile" ]] || continue
    grep -qF "$line" "$rc" 2>/dev/null || printf '\n%s\n' "$line" >> "$rc"
  done
}

# ── Node.js ───────────────────────────────────────────────────
# The floor is set by the strictest Node consumer: rea-agents 7.0.0 (the optional REA layer,
# intel_engine/BinaryPivot/references/rea.json) declares engines
# "^22.23.4 || ^24.22.1 || >=26.12.1"; agent-browser needs >=22, Pele >=20, Archify >=18.
# One entry per accepted major line; the last entry also admits every later major.
NODE_FLOORS=(22.23.4 24.22.1 26.12.1)
NODE_FLOOR_LAST="${NODE_FLOORS[${#NODE_FLOORS[@]}-1]}"
node_meets_floor() {
  local v="$1" maj="${1%%.*}" f last="$NODE_FLOOR_LAST"
  ver_ge "$v" "$last" && return 0
  for f in "${NODE_FLOORS[@]}"; do
    [[ "${f%%.*}" == "$maj" ]] && ver_ge "$v" "$f" && return 0
  done
  return 1
}
# Managed prefix: the nodejs.org layout (bin/ lib/node_modules/ include/ share/) unpacked
# straight into it, so `npm -g` installs land in $NODE_PREFIX/bin — already on PATH
# (/usr/local/bin for root; ~/.local/bin is put on PATH by the uv step above).
if [[ "$(id -u 2>/dev/null)" == "0" ]]; then NODE_PREFIX="/usr/local"; else NODE_PREFIX="$HOME/.local"; fi

# Install the latest Node LTS from nodejs.org into $NODE_PREFIX, verified against the
# release's SHASUMS256.txt. $1 = the version already in the prefix (no download when it is
# the latest). Echoes the latest version. Fails (non-zero) on musl, an unsupported arch, or
# any download / checksum problem — the caller then falls back.
node_install_official() {
  local have="${1:-}" os arch ver name tmp want got
  case "$OS" in linux) os=linux ;; macos) os=darwin ;; *) return 1 ;; esac
  case "$ARCH" in x86_64) arch=x64 ;; arm64) arch=arm64 ;; *) return 1 ;; esac
  # nodejs.org publishes glibc builds only (musl lives on unofficial-builds).
  [[ "$os" == linux ]] && ldd --version 2>&1 | grep -qi musl && return 1
  tmp="$(mktemp -d)"
  fetch_to "https://nodejs.org/dist/index.json" "$tmp/index.json" || { rm -rf "$tmp"; return 1; }
  ver="$("$VENV_PYTHON" -c 'import json,sys; print(next(r["version"] for r in json.load(open(sys.argv[1])) if r.get("lts")))' "$tmp/index.json" 2>/dev/null || true)"
  [[ -n "$ver" ]] || { rm -rf "$tmp"; return 1; }
  [[ "${ver#v}" == "$have" ]] && { rm -rf "$tmp"; echo "$have"; return 0; }
  name="node-$ver-$os-$arch.tar.gz"
  if fetch_to "https://nodejs.org/dist/$ver/SHASUMS256.txt" "$tmp/SHASUMS256.txt" \
     && want="$(awk -v f="$name" '$2 == f {print $1; exit}' "$tmp/SHASUMS256.txt")" && [[ -n "$want" ]] \
     && fetch_to "https://nodejs.org/dist/$ver/$name" "$tmp/$name" \
     && got="$(sha256_of "$tmp/$name")" && [[ "$got" == "$want" ]] \
     && tar -xzf "$tmp/$name" -C "$tmp"; then
    # Drop the previous bundled npm/corepack first so no stale file of theirs survives the
    # upgrade; globally installed packages beside them are kept. No sudo: the prefix is
    # /usr/local only when running as root, otherwise the user's own ~/.local.
    mkdir -p "$NODE_PREFIX/lib/node_modules" "$NODE_PREFIX/bin"
    rm -rf "$NODE_PREFIX/lib/node_modules/npm" "$NODE_PREFIX/lib/node_modules/corepack" "$NODE_PREFIX/include/node"
    if cp -RP "$tmp/node-$ver-$os-$arch/bin" "$tmp/node-$ver-$os-$arch/include" \
         "$tmp/node-$ver-$os-$arch/lib" "$tmp/node-$ver-$os-$arch/share" "$NODE_PREFIX/"; then
      rm -rf "$tmp"; echo "${ver#v}"; return 0
    fi
  fi
  rm -rf "$tmp"; return 1
}

ensure_node() {
  local active have="" latest
  active="$(command -v node 2>/dev/null || true)"
  [[ -n "$active" ]] && have="$(probe node --version 2>/dev/null | sed 's/^v//' || true)"
  local managed=false
  [[ "$active" == "$NODE_PREFIX/bin/node" ]] && managed=true
  if [[ -n "$have" && "$managed" == false ]] && node_meets_floor "$have"; then
    log_ok "node v$have (present at $active; meets the floor ${NODE_FLOORS[*]})"
    return
  fi
  # Missing, below the floor, or our own managed copy (kept at the latest LTS on re-run).
  local in_prefix=""; [[ "$managed" == true ]] && in_prefix="$have"
  if latest="$(node_install_official "$in_prefix")"; then
    hash -r
    if [[ "$have" == "$latest" ]]; then log_ok "node v$latest (latest LTS, $NODE_PREFIX)"
    elif [[ -n "$have" ]]; then log_ok "node v$have -> v$latest (latest LTS from nodejs.org, SHASUMS256 verified)"
    else log_ok "node v$latest (latest LTS from nodejs.org → $NODE_PREFIX, SHASUMS256 verified)"; fi
    case ":$PATH:" in *":$NODE_PREFIX/bin:"*) ;; *) export PATH="$NODE_PREFIX/bin:$PATH" ;; esac
    if [[ "$(command -v node)" != "$NODE_PREFIX/bin/node" ]]; then
      echo -e "  ${YELLOW}!${NC} PATH resolves node to $(command -v node) — put $NODE_PREFIX/bin first"
    fi
    return
  fi
  # Fallback: the distro / Homebrew package (may be older than the floor — say so).
  if [[ -z "$have" ]]; then
    if [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]]; then
      pkg_install_raw nodejs npm &>/dev/null 2>&1 || true
    elif [[ "$OS" == "macos" ]] && has brew; then
      brew install node &>/dev/null 2>&1 || true
    fi
    hash -r
    have="$(probe node --version 2>/dev/null | sed 's/^v//' || true)"
  fi
  if [[ -z "$have" ]]; then
    log_fail "node" "nodejs.org download and the package manager both failed — install Node v$NODE_FLOOR_LAST+ by hand"
  elif node_meets_floor "$have"; then
    log_ok "node v$have (package manager)"
  else
    log_fail "node" "v$have is below the floor (${NODE_FLOORS[*]}) and the nodejs.org LTS could not be installed — agent-browser/REA need a newer Node"
  fi
}

# ── Go ────────────────────────────────────────────────────────
# 1.21 is the oldest go that honours GOTOOLCHAIN=auto; from there each module's own go line
# (httpx 1.27.4, amass 1.27.3, subfinder 1.26.10 …) pulls the matching toolchain itself.
GO_FLOOR=1.21
if [[ "$(id -u 2>/dev/null)" == "0" ]]; then GO_ROOT="/usr/local/go"; GO_LINK_DIR="/usr/local/bin"
else GO_ROOT="$HOME/.local/go"; GO_LINK_DIR="$HOME/.local/bin"; fi

# Install the latest stable Go from go.dev into $GO_ROOT (sha256 from go.dev/dl/?mode=json),
# linking go/gofmt into $GO_LINK_DIR. $1 = the version already there (no download when it
# is the latest). Echoes the latest version (e.g. 1.27.4).
go_install_official() {
  local have="${1:-}" os arch tmp meta file sha ver got
  case "$OS" in linux) os=linux ;; macos) os=darwin ;; *) return 1 ;; esac
  case "$ARCH" in x86_64) arch=amd64 ;; arm64) arch=arm64 ;; *) return 1 ;; esac
  tmp="$(mktemp -d)"
  fetch_to "https://go.dev/dl/?mode=json" "$tmp/dl.json" || { rm -rf "$tmp"; return 1; }
  meta="$("$VENV_PYTHON" - "$tmp/dl.json" "$os" "$arch" <<'PY' 2>/dev/null || true
import json, sys
rel = next(r for r in json.load(open(sys.argv[1])) if r.get("stable"))
f = next(f for f in rel["files"] if f["os"] == sys.argv[2] and f["arch"] == sys.argv[3] and f["kind"] == "archive")
print(f["filename"], f["sha256"], rel["version"].removeprefix("go"), sep="\t")
PY
)"
  IFS=$'\t' read -r file sha ver <<< "$meta"
  [[ -n "$file" && -n "$sha" ]] || { rm -rf "$tmp"; return 1; }
  [[ "$ver" == "$have" ]] && { rm -rf "$tmp"; echo "$have"; return 0; }
  if fetch_to "https://go.dev/dl/$file" "$tmp/$file" && got="$(sha256_of "$tmp/$file")" && [[ "$got" == "$sha" ]] \
     && tar -xzf "$tmp/$file" -C "$tmp"; then
    rm -rf "$GO_ROOT" && mkdir -p "$(dirname "$GO_ROOT")" "$GO_LINK_DIR" \
      && mv "$tmp/go" "$GO_ROOT" \
      && ln -sf "$GO_ROOT/bin/go" "$GO_LINK_DIR/go" && ln -sf "$GO_ROOT/bin/gofmt" "$GO_LINK_DIR/gofmt" \
      && { rm -rf "$tmp"; echo "$ver"; return 0; }
  fi
  rm -rf "$tmp"; return 1
}

# Make `go` usable: keep a found go >= $GO_FLOOR, install the latest stable when missing or
# older, and keep the managed copy at the latest stable on re-run. Returns non-zero when
# no usable go is left.
ensure_go() {
  local have="" active latest
  active="$(command -v go 2>/dev/null || true)"
  # GOTOOLCHAIN=local: report the installed toolchain, not one a go.mod in $PWD switches to.
  [[ -n "$active" ]] && have="$(version_of "$(probe env GOTOOLCHAIN=local go version 2>/dev/null || true)")"
  local managed=false
  [[ -n "$active" && "$(readlink -f "$active" 2>/dev/null || echo "$active")" == "$GO_ROOT/bin/go" ]] && managed=true
  if [[ -n "$have" && "$managed" == false ]] && ver_ge "$have" "$GO_FLOOR"; then
    log_ok "go $have (present at $active; GOTOOLCHAIN=auto fetches newer toolchains a module asks for)"
    return 0
  fi
  local in_root=""; [[ "$managed" == true ]] && in_root="$have"
  if latest="$(go_install_official "$in_root")"; then
    hash -r
    case ":$PATH:" in *":$GO_LINK_DIR:"*) ;; *) export PATH="$GO_LINK_DIR:$PATH" ;; esac
    if [[ "$have" == "$latest" ]]; then log_ok "go $latest (latest stable, $GO_ROOT)"
    elif [[ -n "$have" ]]; then log_ok "go $have -> $latest (go.dev, sha256 verified)"
    else log_ok "go $latest (go.dev → $GO_ROOT, sha256 verified)"; fi
    return 0
  fi
  if [[ -n "$have" ]] && ver_ge "$have" "$GO_FLOOR"; then
    log_skip "go $have (go.dev download failed — keeping the installed copy)"
    return 0
  fi
  log_fail "Go" "could not install Go from go.dev (go ${have:-missing}; need $GO_FLOOR+ — https://go.dev/dl/)"
  return 1
}

# ── Header ───────────────────────────────────────────────────
echo -e "${BOLD}CTI Expert — Tool Installer${NC}"
echo "Platform:  $OS/$ARCH"
echo "Skill:     $SKILL_DIR"
echo "Venv:      $HOME/.claude/skills/.venv"
echo "Installer: uv-first (pip/pipx/venv fallback)"
[[ "$OPT_HEADLESS" == true ]] && echo "Mode:     +headless"
[[ "$OPT_GO" == true ]]       && echo "Mode:     +go"
[[ "$OPT_TELEGRAM" == true ]] && echo "Mode:     +telegram"
[[ "$OPT_GHUNT" == true ]]    && echo "Mode:     +ghunt"
[[ "$OPT_ALL" == true ]]      && echo "Mode:     +all (headless + go + telegram + ghunt)"

# ── Prerequisites + uv bootstrap ─────────────────────────────
section "uv (Astral package manager)"
ensure_prereqs
ensure_uv
# uv installs CLI tools (maigret) into ~/.local/bin, and we drop the `asn` script there
# too. Put it on PATH for this run and persist it (uv's own shell hook) for new shells.
UV_TOOL_BIN="$HOME/.local/bin"
mkdir -p "$UV_TOOL_BIN"
[[ ":$PATH:" != *":$UV_TOOL_BIN:"* ]] && export PATH="$UV_TOOL_BIN:$PATH"
if [[ -n "$UV_BIN" ]] && "$UV_BIN" tool update-shell &>/dev/null 2>&1; then
  log_ok "~/.local/bin on PATH (uv tool update-shell — open a new shell)"
else
  persist_path "$UV_TOOL_BIN"
fi

# ── Venv check / create ─────────────────────────────────────
# Python floor for the skill venv: the current numpy (2.5) and networkx (3.7) need CPython 3.12+
# (matplotlib 3.11 needs 3.11+); on an older interpreter the resolver silently settles on old
# releases. A system Python at or above the floor is used as-is; below it, uv supplies a managed
# CPython, newest first (3.14 is the version the skill is tested on).
PY_FLOOR=3.12
PY_MANAGED_PREFS=(3.14 3.13 3.12)
py_ver() { "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true; }
# Echo the first preferred CPython version uv can install (a no-op when already installed).
uv_managed_python() {
  local v
  for v in "${PY_MANAGED_PREFS[@]}"; do
    if "$UV_BIN" python install "$v" &>/dev/null 2>&1; then echo "$v"; return 0; fi
  done
  return 1
}

# Baseline CTI packages are reinstalled below; optional packages must be carried
# because a core-only run would not reinstall them.
cti_venv_names() {
  { sed -E 's/[[:space:]]*#.*$//; s/^[[:space:]]+//' "$SKILL_DIR/scripts/requirements.txt" "$SKILL_DIR/requirements.txt" 2>/dev/null \
      | grep -E '^[A-Za-z0-9]' | sed -E 's/[^A-Za-z0-9._-].*$//'
    printf '%s\n' cairosvg diagrams cloudscraper oletools agentflow msftrecon
  } | paste -sd, -
}

# Plan the carry-over from the OLD venv: reads its freeze output ($1) and, with the old
# interpreter's own importlib.metadata, maps editable / URL installs to distribution names
# (direct_url.json). Writes TSV rows to stdout:
#   carry <name>   <requirement line>   — pinned names become bare names (re-resolved for the
#                                          new Python); VCS / URL / existing local paths verbatim
#   skip  <name>   <reason>              — editable or local-path installs whose path is gone
#   pth   <file>   <path>                — loose .pth path hooks no distribution owns
venv_carry_plan() {
  "$VENV_PYTHON" - "$1" "$(cti_venv_names)" <<'PY'
import json, os, re, sys, sysconfig
from importlib import metadata
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

def norm(n):
    return re.sub(r"[-_.]+", "-", n).lower()

exclude = {norm(x) for x in sys.argv[2].split(",") if x}
site = Path(sysconfig.get_paths()["purelib"])
url_name, owned = {}, set()
rows = []
# Legacy pip editables have .egg-link files, not direct_url.json. A link whose
# source is gone is invisible to freeze, but still needs to be reported.
for link in sorted(site.glob("*.egg-link")):
    lines = link.read_text(encoding="utf-8", errors="replace").splitlines()
    if lines and lines[0]:
        path = (site / lines[0]).resolve()
        url_name[path.as_uri()] = link.stem
        if not path.is_dir():
            rows.append(("skip", link.stem, f"editable source no longer exists: {path}"))
for d in metadata.distributions():
    name = d.metadata["Name"]
    if not name:
        continue
    try:
        du = json.loads(d.read_text("direct_url.json") or "{}")
    except (OSError, ValueError):
        du = {}
    if isinstance(du, dict) and du.get("url"):
        url_name[du["url"].rstrip("/")] = name
    owned.update(os.path.realpath(f.locate()) for f in d.files or () if f.suffix == ".pth")

VCS = ("git+", "hg+", "svn+", "bzr+")
def local_path(target):
    if target.startswith("file:"):
        url = urlparse(target)
        return url2pathname(("//" + url.netloc if url.netloc not in ("", "localhost") else "") + url.path)
    if "://" in target or target.startswith(VCS):
        return None
    return target

for raw in open(sys.argv[1], encoding="utf-8-sig", errors="replace"):
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith(("-e ", "--editable ")):
        target = line.split(None, 1)[1].strip()
        p = local_path(target)
        key = Path(p).resolve().as_uri() if p else target
        egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", target)
        name = url_name.get(key.rstrip("/")) or (egg.group(1) if egg else "-")
        if p is not None and not os.path.isdir(p):
            rows.append(("skip", name, f"editable source no longer exists: {p}"))
        elif name != "-":
            rows.append(("carry", name, line))
        else:
            rows.append(("skip", "editable distribution", "could not determine its package name"))
        continue
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*@\s*(\S+)", line)
    if m:
        name, p = m.group(1), local_path(m.group(3))
        if p is not None and not os.path.exists(p):
            rows.append(("skip", name, "installed from %s, which no longer exists" % p))
        else:
            rows.append(("carry", name, line))
        continue
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===|==|~=|>=|<=|!=|<|>)", line)
    if m:
        if norm(m.group(1)) not in exclude:
            rows.append(("carry", m.group(1), m.group(1) + (m.group(2) or "")))
        continue
    rows.append(("skip", "requirement", "unrecognised freeze entry; see the backup's freeze output"))

for fp in sorted(site.glob("*.pth")):
    if os.path.realpath(fp) in owned or fp.name == "easy-install.pth":
        continue
    body = [line.strip() for line in fp.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]
    if body and all(not line.startswith(("import ", "import\t")) and os.path.isabs(line) and os.path.isdir(line)
                    for line in body):
        rows.append(("pth", fp.name, str(fp)))
for r in rows:
    print("\t".join(r))
PY
}

# Prefer uv's inventory. A wrapped or older uv can fail on freeze while pip is available.
venv_inventory() {
  "$UV_PIP_BIN" pip freeze --python "$VENV_PYTHON" >"$1" ||
    "$VENV_PYTHON" -m pip freeze --all >"$1"
}

# Upgrade the SHARED venv (below $PY_FLOOR) without ever deleting it: build a replacement
# beside it on a uv-managed CPython, carry every non-CTI package over, verify, then swap the
# two directories by rename. Any failure before the swap removes only the replacement.
venv_upgrade() {
  local old_ver="$1" stamp new new_py spec work fail="" n=0
  local -a carried=() not_carried=() skipped=()
  if [[ -z "$UV_PIP_BIN" ]] || ! "$UV_BIN" venv --help 2>/dev/null | grep -- '--relocatable' >/dev/null; then
    log_fail "venv upgrade" "a working uv with 'uv pip' and 'uv venv --relocatable' is required; kept Python $old_ver"
    return 1
  fi
  stamp="$(date -u +%Y%m%dT%H%M%SZ)-$$"
  new="$VENV_DIR.new-$stamp"
  if ! mkdir "$new"; then
    log_fail "venv upgrade" "could not create replacement directory; kept Python $old_ver"
    return 1
  fi
  work="$(mktemp -d)" || { rmdir "$new"; log_fail "venv upgrade" "could not create a temporary work directory"; return 1; }
  if ! spec="$(uv_managed_python)"; then
    fail="uv could not install a managed CPython (${PY_MANAGED_PREFS[*]})"
  elif ! "$UV_BIN" venv --relocatable --managed-python --python "$spec" "$new" >"$work/log" 2>&1; then
    fail="uv venv --python $spec failed: $(tail -1 "$work/log")"
  elif ! venv_inventory "$work/freeze" 2>"$work/log"; then
    fail="could not list the old venv's packages (uv pip freeze / pip freeze)"
  elif ! venv_carry_plan "$work/freeze" >"$work/plan" 2>"$work/log"; then
    fail="could not plan the carry-over: $(tail -1 "$work/log")"
  fi
  new_py="$new/${VENV_BIN##*/}/${VENV_PYTHON##*/}"
  if [[ -z "$fail" ]]; then
    local kind name rest
    : >"$work/carry.txt"
    while IFS=$'\t' read -r kind name rest; do
      case "$kind" in
        carry) printf '%s\n' "$rest" >>"$work/carry.txt"; n=$((n+1)) ;;
        skip)  skipped+=("$name ($rest)") ;;
      esac
    done <"$work/plan"
    # Bulk first; when the set does not resolve together, one by one, collecting what fails.
    if [[ "$n" -gt 0 ]] && ! "$UV_PIP_BIN" pip install --python "$new_py" --quiet -r "$work/carry.txt" >"$work/log" 2>&1; then
      while IFS=$'\t' read -r kind name rest; do
        [[ "$kind" == carry ]] || continue
        printf '%s\n' "$rest" >"$work/one.txt"
        if "$UV_PIP_BIN" pip install --python "$new_py" --quiet -r "$work/one.txt" &>/dev/null; then
          carried+=("$name")
        else
          not_carried+=("$name")
        fi
      done <"$work/plan"
    else
      while IFS=$'\t' read -r kind name rest; do
        [[ "$kind" == carry ]] && carried+=("$name")
      done <"$work/plan"
    fi
    # Loose .pth path hooks (another skill's checkout on sys.path) come along as files.
    local new_site; new_site="$("$new_py" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])' 2>/dev/null || true)"
    if [[ -n "$new_site" ]]; then
      while IFS=$'\t' read -r kind name rest; do
        if [[ "$kind" == pth && ! -e "$new_site/$name" ]] && ! cp "$rest" "$new_site/$name"; then
          fail="could not carry over the $name path hook"
          break
        fi
      done <"$work/plan"
    fi
    local new_ver; new_ver="$(py_ver "$new_py")"
    if [[ -z "$new_ver" ]] || ! ver_ge "$new_ver" "$PY_FLOOR"; then
      fail="the new venv's python does not run at $PY_FLOOR+ (${new_ver:-not runnable})"
    elif [[ "${#carried[@]}" -gt 0 ]] && ! "$new_py" - "${carried[@]}" >"$work/log" 2>&1 <<'PY'
import sys
from importlib import metadata
missing = []
for n in sys.argv[1:]:
    try:
        metadata.distribution(n)
    except metadata.PackageNotFoundError:
        missing.append(n)
print(" ".join(missing))
sys.exit(1 if missing else 0)
PY
    then
      fail="carried-over packages missing from the new venv: $(tail -1 "$work/log")"
    fi
  fi
  local bak="$VENV_DIR.py$old_ver-$stamp.bak"
  if [[ -z "$fail" ]]; then
    if [[ -e "$bak" ]] || ! mv "$VENV_DIR" "$bak"; then
      fail="could not move $VENV_DIR aside"
    elif ! mv "$new" "$VENV_DIR"; then
      if mv "$bak" "$VENV_DIR"; then
        fail="could not move the new venv into place (old venv restored)"
      else
        log_fail "venv upgrade" "could not finish or roll back the rename; your original venv is preserved at $bak"
        rm -rf "$new" "$work"
        exit 1
      fi
    fi
  fi
  if [[ -n "$fail" ]]; then
    rm -rf "$new" "$work"
    log_fail "venv upgrade" "$fail — kept $VENV_DIR (Python $old_ver) untouched"
    return 1
  fi
  rm -rf "$work"
  log_ok "venv upgraded: Python $old_ver -> $(py_ver "$VENV_PYTHON") (uv-managed), ${#carried[@]} non-CTI package(s) carried over"
  echo "    previous venv kept: $bak"
  printf '    restore it with:    mv %q %q && mv %q %q\n' "$VENV_DIR" "$VENV_DIR.replaced-$stamp" "$bak" "$VENV_DIR"
  [[ "${#not_carried[@]}" -gt 0 ]] && echo -e "  ${YELLOW}!${NC} not carried over (no install for Python $(py_ver "$VENV_PYTHON")): ${not_carried[*]}"
  [[ "${#skipped[@]}" -gt 0 ]] && echo -e "  ${YELLOW}!${NC} not carried over: ${skipped[*]}"
  return 0
}

section "Python environment"
if [[ -f "$VENV_PYTHON" ]]; then
  _venv_ver="$(py_ver "$VENV_PYTHON")"
  if [[ -n "$_venv_ver" ]] && ! ver_ge "$_venv_ver" "$PY_FLOOR"; then
    if [[ "$OPT_KEEP_VENV" == true || "${CTI_KEEP_VENV:-}" == "1" ]]; then
      echo -e "  ${YELLOW}!${NC} keeping the existing venv at Python $_venv_ver (--keep-venv / CTI_KEEP_VENV=1) — no upgrade"
    elif [[ -n "$UV_BIN" ]]; then
      venv_upgrade "$_venv_ver" || true
    fi
  fi
fi
if [[ ! -f "$VENV_PYTHON" ]]; then
  _sys_ver=""; [[ -n "$PY3_BIN" ]] && _sys_ver="$(py_ver "$PY3_BIN")"
  _py_spec=""
  if [[ -n "$UV_BIN" ]]; then
    if [[ -n "$_sys_ver" ]] && ver_ge "$_sys_ver" "$PY_FLOOR"; then _py_spec="$PY3_BIN"
    else _py_spec="$(uv_managed_python || true)"; fi
  fi
  if [[ -n "$UV_BIN" ]] && "$UV_BIN" venv ${_py_spec:+--python "$_py_spec"} "$VENV_DIR" &>/dev/null 2>&1; then
    log_ok "created venv via uv: $VENV_DIR${_py_spec:+ (python $_py_spec)}"
  elif [[ -n "$PY3_BIN" ]] && "$PY3_BIN" -m venv "$VENV_DIR" &>/dev/null 2>&1; then
    log_ok "created venv: $VENV_DIR"
  elif [[ -z "$UV_BIN" && -z "$PY3_BIN" ]]; then
    echo -e "  ${RED}✘${NC} No working uv or python3 available to create a venv at $VENV_DIR"
    echo "  Install uv (https://astral.sh/uv) or Python 3, then re-run."
    exit 1
  else
    log_fail "venv" "uv venv and python3 -m venv both failed"
  fi
fi
if [[ ! -f "$VENV_PYTHON" ]]; then
  echo -e "  ${RED}✘${NC} Venv python missing at $VENV_PYTHON after creation attempt"; exit 1
fi
echo -e "  ${GREEN}✔${NC} $("$VENV_PYTHON" --version 2>&1)"
_venv_ver="$(py_ver "$VENV_PYTHON")"
if [[ -n "$_venv_ver" ]] && ! ver_ge "$_venv_ver" "$PY_FLOOR"; then
  echo -e "  ${YELLOW}!${NC} venv Python $_venv_ver remains below $PY_FLOOR — numpy/networkx/matplotlib resolve to older releases"
fi
if [[ -n "$UV_PIP_BIN" ]]; then
  log_ok "uv manages package installs (pip bootstrap not needed)"
elif ensure_venv_pip && "$VENV_PYTHON" -m pip install --quiet --upgrade pip 2>/dev/null; then
  log_ok "pip upgraded (venv pip is the install path — uv pip unavailable)"
else
  log_fail "pip upgrade" "no usable uv pip, and venv pip could not be bootstrapped/upgraded"
fi

# ── System tools ─────────────────────────────────────────────
section "System tools"
apt_install whois whois
apt_install dnsutils dig bind                          # brew: dig ships in the `bind` formula
apt_install jq jq
apt_install libimage-exiftool-perl exiftool exiftool   # brew formula is `exiftool`
apt_install poppler-utils pdfinfo poppler              # brew formula is `poppler`
apt_install qpdf qpdf
if [[ "$OS" != "windows" ]]; then apt_install mat2 mat2; else log_skip "mat2 (requires GLib — Linux/macOS only)"; fi
apt_install pandoc pandoc
# The report renderer reads markdown with pandoc's `mark` extension (pandoc 3.0+). Ubuntu 22.04
# ships 2.9, which refuses it, so a distro pandoc below 3.0 is fronted by the upstream release
# (sha256-verified) in /usr/local/bin (root) or ~/.local/bin; a copy put there is kept at the
# latest release on re-run. macOS (brew) and Windows (winget) already ship current pandoc.
PANDOC_FLOOR=3.0
if [[ "$OS" == "linux" ]]; then
  _pd_have="$(version_of "$(probe pandoc --version 2>/dev/null | head -1 || true)")"
  if [[ "$(id -u)" == "0" ]]; then _pd_dir="/usr/local/bin"; else _pd_dir="$HOME/.local/bin"; fi
  if [[ -z "$_pd_have" ]] || ! ver_ge "$_pd_have" "$PANDOC_FLOOR" || [[ "$(command -v pandoc)" == "$_pd_dir/pandoc" ]]; then
    _pd_arch="amd64"; [[ "$ARCH" == "arm64" ]] && _pd_arch="arm64"
    gh_binary_install "pandoc (upstream release)" pandoc "jgm/pandoc" "linux-${_pd_arch}\\.tar\\.gz$" "$_pd_dir"
  fi
fi
apt_install graphviz dot            # IntelGraph link graphs need the `dot` binary
# PlantUML renders the workflow .puml sources -> SVG/PNG (assets/workflow-*.svg). The apt
# `plantuml` package pulls a headless JRE + graphviz; brew's `plantuml` formula pulls openjdk.
# Installed unconditionally (like pandoc/graphviz above); best-effort — a miss only means the
# committed workflow diagram assets can't be regenerated locally, never a broken deliverable.
apt_install plantuml plantuml plantuml
# LibreOffice (soffice) renders the DOCX-style report PDF (generate-cti-docx-hybrid.py --pdf).
# apt ships `libreoffice-writer`; on macOS it is a Homebrew cask (not a formula), so branch.
if [[ "$OS" == "macos" ]]; then
  if has brew; then brew install --cask libreoffice &>/dev/null 2>&1 && log_ok "libreoffice (brew cask)" || log_skip "libreoffice (brew install --cask libreoffice)"; fi
elif [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]]; then
  if has soffice; then
    if [[ "$(pkg_mgr)" == apt ]] && $SUDO apt-get install --only-upgrade -y --no-install-recommends libreoffice-writer &>/dev/null 2>&1; then
      log_ok "libreoffice-writer updated"
    else
      log_skip "libreoffice-writer (present)"
    fi
  else
    case "$(pkg_mgr)" in
      apt)     $SUDO apt-get install -y --no-install-recommends libreoffice-writer &>/dev/null 2>&1 ;;
      dnf|yum) pkg_install_raw libreoffice-writer &>/dev/null 2>&1 ;;
      zypper)  pkg_install_raw libreoffice-writer &>/dev/null 2>&1 ;;
      pacman)  pkg_install_raw libreoffice-still &>/dev/null 2>&1 || pkg_install_raw libreoffice-fresh &>/dev/null 2>&1 ;;
      apk)     pkg_install_raw libreoffice &>/dev/null 2>&1 ;;
    esac
    has soffice && log_ok "libreoffice-writer" || log_fail "libreoffice-writer" "install a LibreOffice Writer package with $(pkg_mgr)"
  fi
else
  has soffice && log_skip "libreoffice (present)" || log_fail "libreoffice" "install libreoffice-writer via your package manager (dnf/pacman/zypper)"
fi
# cairo runtime + DejaVu fonts let cairosvg rasterize the Diagram Design editorial
# SVGs into the DOCX report with consistent text (graphviz `dot` above also renders
# the Diagram AI Generator cloud figure).
apt_install libcairo2 libcairo2 cairo
if [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]]; then
  case "$(pkg_mgr)" in apt) _dj=fonts-dejavu-core ;; dnf|yum) _dj=dejavu-sans-fonts ;; pacman) _dj=ttf-dejavu ;; zypper) _dj=dejavu-fonts ;; apk) _dj=font-dejavu ;; *) _dj="" ;; esac
  { [[ -n "$_dj" ]] && pkg_install_raw "$_dj" &>/dev/null 2>&1 && log_ok "dejavu fonts (editorial raster text)"; } || log_skip "dejavu fonts"
fi
# rsvg-convert (librsvg, Pango text) rasterises the IntelGraph Mermaid figures. Unlike cairosvg it
# falls back per glyph, so the type icons in node labels (🌐 💬 📧) render from the DejaVu
# fonts above instead of being dropped.
apt_install librsvg2-bin rsvg-convert librsvg
# ── Media / vision toolchain ──────────────────────────────────
# ffmpeg + imagemagick preprocess A/V and image evidence; Node/npx runs the multix
# vision CLI (npx @mrgoonie/multix) and agent-browser. See techniques/media-vision-analysis.md.
apt_install ffmpeg ffmpeg
apt_install imagemagick convert            # `convert` on IM6, `magick` on IM7; package is imagemagick
apt_install tesseract-ocr tesseract tesseract   # keyless OCR fallback — apt pkg `tesseract-ocr`, brew formula `tesseract`
# OCR language packs — cti-expert is VN-first + heavy CN recon; bare tesseract is eng-only.
if [[ "$OS" == "linux" ]]; then
  case "$(pkg_mgr)" in
    apt)     $SUDO apt-get install -y tesseract-ocr-vie tesseract-ocr-chi-sim &>/dev/null 2>&1 && log_ok "tesseract langs: vie + chi_sim" || log_skip "tesseract langs" ;;
    dnf|yum) pkg_install_raw tesseract-langpack-vie tesseract-langpack-chi_sim &>/dev/null 2>&1 && log_ok "tesseract langs: vie + chi_sim" || log_skip "tesseract langs" ;;
    pacman)  pkg_install_raw tesseract-data-vie tesseract-data-chi_sim &>/dev/null 2>&1 && log_ok "tesseract langs: vie + chi_sim" || log_skip "tesseract langs" ;;
    *)       log_skip "tesseract langs (install vie + chi_sim traineddata via your package manager)" ;;
  esac
elif [[ "$OS" == "macos" ]] && has brew; then
  brew install tesseract-lang &>/dev/null 2>&1 && log_ok "tesseract-lang (all languages)" || log_skip "tesseract-lang"
fi
ensure_node
# rmbg-cli — optional AI background removal (needs npm). No install script is allowed: its
# blocked ones are onnxruntime-node's (fetches the optional CUDA provider only — the CPU
# runtime ships in the package) and sharp's (a no-op check when its prebuilt @img package is
# present), and both load without them.
if has npm && { ! has rmbg || npm ls -g --depth=0 rmbg-cli &>/dev/null; }; then
  _had_rmbg=false; has rmbg && _had_rmbg=true
  if npm_global rmbg-cli@latest "" &>/dev/null 2>&1 && hash -r && has rmbg; then
    [[ "$_had_rmbg" == true ]] && log_ok "rmbg-cli updated (npm)" || log_ok "rmbg-cli (npm)"
  else
    log_skip "rmbg-cli (optional; npm install -g rmbg-cli failed)"
  fi
elif has rmbg; then
  log_skip "rmbg-cli (present; not npm-managed)"
else
  log_skip "rmbg-cli (needs npm; optional)"
fi
# Local Whisper — keyless offline A/V transcription fallback (no GEMINI_API_KEY). Optional: pulls CTranslate2 + a model on first run.
if has whisper-ctranslate2; then
  if [[ -n "$UV_BIN" ]] && "$UV_BIN" tool upgrade whisper-ctranslate2 &>/dev/null 2>&1; then
    log_ok "whisper-ctranslate2 updated (uv tool)"
  elif [[ -n "$PIPX_BIN" ]] && "$PIPX_BIN" upgrade whisper-ctranslate2 &>/dev/null 2>&1; then
    log_ok "whisper-ctranslate2 updated (pipx)"
  else
    log_skip "whisper-ctranslate2 (present)"
  fi
elif [[ -n "$UV_BIN" ]] && "$UV_BIN" tool install whisper-ctranslate2 &>/dev/null 2>&1; then
  log_ok "whisper-ctranslate2 (local transcription fallback)"
elif [[ -n "$PIPX_BIN" ]] && "$PIPX_BIN" install whisper-ctranslate2 &>/dev/null 2>&1; then
  log_ok "whisper-ctranslate2 (local transcription fallback)"
else
  log_skip "whisper-ctranslate2 (optional local transcription fallback; install with: uv tool install whisper-ctranslate2)"
fi
# gh is NOT in Debian/Ubuntu default repos, so `apt install gh` fails there. Use the GitHub
# release binary on Linux (cross-distro), brew on macOS. Powers /github-osint's `gh api` recon.
# A gh this installer put in ~/.local/bin is kept at the latest release; one from elsewhere
# (the cli.github.com apt repo, a distro package) belongs to that package manager.
if [[ "$OS" == "linux" ]] && { ! has gh || [[ "$(command -v gh)" == "$HOME/.local/bin/gh" ]]; }; then
  GH_ARCH="amd64"; [[ "$ARCH" == "arm64" ]] && GH_ARCH="arm64"
  gh_binary_install "GitHub CLI" gh "cli/cli" "linux_${GH_ARCH}\\.tar\\.gz$" "$HOME/.local/bin"
elif has gh && [[ "$OS" != "macos" ]]; then
  log_skip "gh (present at $(command -v gh))"
else
  apt_install gh gh                                 # macOS -> brew install/upgrade gh
fi
# zbar shared lib for pyzbar QR decoding (/webpivot --decode-qr)
if [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]]; then
  case "$(pkg_mgr)" in apt|zypper) _zb=libzbar0 ;; *) _zb=zbar ;; esac
  pkg_install_raw "$_zb" &>/dev/null 2>&1 && log_ok "$_zb (QR decode)" || log_skip "zbar"
elif [[ "$OS" == "macos" ]] && has brew; then
  brew install zbar &>/dev/null 2>&1 && log_ok "zbar (QR decode)" || log_skip "zbar"
fi
# libcairo2-dev needed by maigret on Linux
if [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]]; then
  case "$(pkg_mgr)" in apt) _cd=libcairo2-dev ;; dnf|yum|zypper) _cd=cairo-devel ;; pacman) _cd=cairo ;; apk) _cd=cairo-dev ;; *) _cd="" ;; esac
  { [[ -n "$_cd" ]] && pkg_install_raw "$_cd" &>/dev/null 2>&1 && log_ok "$_cd (maigret dep)"; } || true
fi

# ── Report PDF engine: xelatex + fonts (ALWAYS) ───────────────
# IntelReport's PDF render (`intel.py report … --pdf` → render_report.py) shells out to
# pandoc + xelatex with the Noto family (VN-first + CN recon). This is a hard requirement for
# the PDF deliverable, so it installs UNCONDITIONALLY (not gated on --all). The DOCX/HTML
# reports do not need it, but a user asking for a PDF must never hit a missing-engine wall.
# texlive is large (hundreds of MB); that is the deliberate cost of shipping a working PDF path.
section "Report PDF engine (xelatex + Noto fonts)"
if [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]]; then
  case "$(pkg_mgr)" in
    apt)
      $SUDO apt-get install -y fontconfig &>/dev/null 2>&1 && log_ok "fontconfig (fc-list — VN font detection)" || log_fail "fontconfig" "sudo apt install fontconfig"
      if $SUDO apt-get install -y texlive-xetex texlive-latex-recommended texlive-fonts-recommended fonts-noto-core lmodern &>/dev/null 2>&1; then
        log_ok "texlive-xetex + Noto (PDF report engine)"
      else
        log_fail "texlive-xetex" "sudo apt install texlive-xetex texlive-latex-recommended texlive-fonts-recommended fonts-noto-core lmodern"
      fi
      $SUDO apt-get install -y fonts-noto-cjk &>/dev/null 2>&1 && log_ok "fonts-noto-cjk (CN report glyphs)" || log_skip "fonts-noto-cjk (optional; CN glyphs in PDF)"
      ;;
    dnf|yum)
      pkg_install_raw fontconfig &>/dev/null 2>&1 && log_ok "fontconfig (fc-list)" || log_skip "fontconfig"
      if pkg_install_raw texlive-xetex texlive-collection-fontsrecommended texlive-lm google-noto-sans-fonts google-noto-serif-fonts &>/dev/null 2>&1; then
        log_ok "texlive-xetex + Noto (PDF report engine)"
      else
        log_fail "texlive-xetex" "install texlive-xetex + Noto fonts with $(pkg_mgr)"
      fi
      pkg_install_raw google-noto-sans-cjk-fonts &>/dev/null 2>&1 && log_ok "noto-cjk (CN report glyphs)" || log_skip "noto-cjk (optional)"
      ;;
    pacman)
      pkg_install_raw fontconfig &>/dev/null 2>&1 && log_ok "fontconfig (fc-list)" || log_skip "fontconfig"
      if pkg_install_raw texlive-xetex texlive-fontsrecommended noto-fonts &>/dev/null 2>&1; then
        log_ok "texlive-xetex + Noto (PDF report engine)"
      else
        log_fail "texlive-xetex" "install texlive-xetex + noto-fonts with pacman"
      fi
      pkg_install_raw noto-fonts-cjk &>/dev/null 2>&1 && log_ok "noto-cjk (CN report glyphs)" || log_skip "noto-cjk (optional)"
      ;;
    zypper)
      pkg_install_raw fontconfig &>/dev/null 2>&1 && log_ok "fontconfig (fc-list)" || log_skip "fontconfig"
      if pkg_install_raw texlive-xetex noto-sans-fonts noto-serif-fonts &>/dev/null 2>&1; then
        log_ok "texlive-xetex + Noto (PDF report engine)"
      else
        log_fail "texlive-xetex" "install texlive-xetex + Noto fonts with zypper"
      fi
      ;;
    apk)
      pkg_install_raw fontconfig font-noto &>/dev/null 2>&1 && log_ok "fontconfig + noto (apk)" || log_skip "fontconfig/noto"
      log_fail "texlive-xetex" "Alpine: install a TeX Live xetex package for PDF reports"
      ;;
  esac
  fc-cache -f &>/dev/null 2>&1 || true   # register newly-installed fonts so fc-list sees them this run
elif [[ "$OS" == "macos" ]] && has brew; then
  if has xelatex; then
    log_skip "mactex/xelatex (present)"
  elif brew install --cask mactex-no-gui &>/dev/null 2>&1; then
    log_ok "mactex-no-gui (xelatex PDF engine)"
  else
    log_fail "mactex" "brew install --cask mactex-no-gui"
  fi
  # fontconfig gives macOS an `fc-list` (not present by default) so render_report can detect the
  # Noto/Georgia/Times VN family; without it the render silently falls back to Latin Modern (tofu).
  brew install fontconfig &>/dev/null 2>&1 && log_ok "fontconfig (fc-list — VN font detection)" || log_skip "fontconfig (brew install fontconfig)"
  brew install --cask font-noto-sans font-noto-serif font-noto-sans-cjk &>/dev/null 2>&1 && log_ok "Noto fonts (brew casks)" || log_skip "Noto font casks (optional)"
  fc-cache -f &>/dev/null 2>&1 || true
elif [[ "$OS" == "windows" ]]; then
  log_skip "xelatex (Windows: install.ps1 handles MiKTeX + Noto)"
else
  if has xelatex; then log_ok "xelatex (present)"; else log_fail "xelatex" "install TeX Live (texlive-xetex) + Noto fonts with your package manager"; fi
fi

# ── Python: core skill deps ───────────────────────────────────
section "Python: core skill requirements"
REQ="$SKILL_DIR/scripts/requirements.txt"
if [[ -f "$REQ" ]]; then
  if vpip --quiet --upgrade -r "$REQ" 2>/dev/null; then
    log_ok "requirements.txt (python-docx, matplotlib, networkx, numpy, whoisdomain, scrapling)"
  else
    log_fail "requirements.txt" "install (uv pip / pip) -r failed"
  fi
else
  log_fail "requirements.txt" "not found at $REQ"
fi

# ── Python: deep-layer pipeline deps (always) ─────────────────
# The root requirements.txt carries the harness (claude-agent-sdk, pydantic, rich) and the
# IntelGraph renderers (matplotlib, graphviz) plus light collector extras (openpyxl, pyzbar,
# pillow). These are pure-Python and small, so they install unconditionally — previously they
# lived only in the root manifest a user had to `uv pip install -r requirements.txt` by hand,
# leaving /harness, the typed MCP server, and IntelGraph's `dot` path silently unavailable.
section "Python: deep-layer pipeline (harness + IntelGraph)"
DEEP_REQ="$SKILL_DIR/requirements.txt"
if [[ -f "$DEEP_REQ" ]]; then
  if vpip --quiet --upgrade -r "$DEEP_REQ" 2>/dev/null; then
    log_ok "requirements.txt [deep layer] (claude-agent-sdk, pydantic, rich, graphviz, openpyxl, pyzbar, pillow)"
  else
    log_fail "requirements.txt [deep layer]" "install (uv pip / pip) -r failed"
  fi
else
  log_skip "requirements.txt [deep layer] (not found at $DEEP_REQ)"
fi

# ── Python: report diagram figures ────────────────────────────
# cairosvg rasterizes the Diagram Design editorial SVGs into the DOCX report.
# diagrams (+ the graphviz `dot` binary installed above) renders the Diagram AI
# Generator cloud figure. Installing diagrams into the venv lets it render in-process;
# without it the report falls back to an on-demand `uv run --with diagrams` subprocess.
section "Python: report diagram figures (cairosvg + diagrams)"
pip_install cairosvg cairosvg
pip_install diagrams diagrams

# ── Python: OSINT tools ───────────────────────────────────────
section "Python: OSINT tools"
# CLI-only tools go in via `uv tool`, not into the shared venv: the venv's bin/ is
# never added to PATH, so a venv-installed console script is invisible to the shell
# and to every `command -v` check the skill makes. Isolated envs also keep their
# dependency pins from colliding with each other inside the CTI venv.
pipx_install maigret maigret libcairo2-dev   # needs cairo; isolated env
pipx_install sherlock-project sherlock
blackbird_install                         # PyPI build needs setuptools/pkg_resources in the CTI venv
pipx_install holehe holehe
pipx_install h8mail h8mail
# theHarvester is NOT usable from PyPI: the only release there is an abandoned
# 0.0.1 placeholder that ships no theHarvester module and no CLI, and squats the
# top-level names `discovery` and `lib` in whatever environment it lands in.
# Upstream ships 4.x from git only.
pipx_install "git+https://github.com/laramies/theHarvester.git" theHarvester "" theHarvester
pipx_install waymore waymore
pip_install  cloudscraper cloudscraper   # library, imported not executed — belongs in the venv
pip_install  oletools oletools           # OLE/Office authorship + macro (olevba) — document metadata pivot
pipx_install xeuledoc xeuledoc
agentflow_install                       # no-deps avoids urllib3 conflict with msftrecon

# msftrecon — not on PyPI, install via git
MSFTRECON_ALREADY=false
"$VENV_PYTHON" -c "import msftrecon" &>/dev/null 2>&1 && MSFTRECON_ALREADY=true
if { { [[ -n "$UV_PIP_BIN" ]] && "$UV_PIP_BIN" pip install --python "$VENV_PYTHON" --quiet --reinstall "git+https://github.com/Arcanum-Sec/msftrecon.git"; } || { ensure_venv_pip && "$VENV_PYTHON" -m pip install --quiet --upgrade --force-reinstall "git+https://github.com/Arcanum-Sec/msftrecon.git"; }; } 2>/dev/null; then
  if [[ "$MSFTRECON_ALREADY" == true ]]; then
    log_ok "msftrecon updated"
  else
    log_ok "msftrecon (M365/Azure tenant recon)"
  fi
else
  log_fail "msftrecon" "install from git (uv pip / pip) failed"
fi

# agentflow 0.0.2 and msftrecon 0.1.0 require incompatible urllib3 ranges.
# Keep msftrecon's modern urllib3 dependency and let AgentFlow fall back to sequential enrichment if needed.
if "$VENV_PYTHON" -c "import agentflow, msftrecon" &>/dev/null 2>&1; then
  echo -e "  ${YELLOW}!${NC} agentflow and msftrecon have incompatible urllib3 requirements; keeping msftrecon-compatible urllib3 and using sequential enrichment fallback if AgentFlow fails"
  SKIPPED=$((SKIPPED+1))
fi

# sharetrace — not on PyPI, no setup.py; clone + install deps + register via .pth
SHARETRACE_REPO="https://github.com/7onez/sharetrace.git"
SHARETRACE_DIR="$VENDOR_DIR/sharetrace"
SHARETRACE_ALREADY=false
"$VENV_PYTHON" -c "import sharetrace" &>/dev/null 2>&1 && SHARETRACE_ALREADY=true

if git_sync "$SHARETRACE_DIR" "$SHARETRACE_REPO" 2>/dev/null && [[ -d "$SHARETRACE_DIR/sharetrace" ]] \
   && vpip --quiet --upgrade -r "$SHARETRACE_DIR/requirements.txt" 2>/dev/null; then
  SITE_PKG="$("$VENV_PYTHON" -c "import site; print(site.getsitepackages()[0])" 2>/dev/null)"
  if [[ -n "$SITE_PKG" ]]; then
    echo "$SHARETRACE_DIR" > "$SITE_PKG/sharetrace.pth"
    if [[ "$SHARETRACE_ALREADY" == true ]]; then
      log_ok "sharetrace updated"
    else
      log_ok "sharetrace (share link identity extraction, 11 platforms)"
    fi
  else
    log_fail "sharetrace" "could not resolve venv site-packages"
  fi
else
  log_fail "sharetrace" "clone/update or pip install -r requirements.txt failed"
fi

# ── Python: Scrapling headless (optional) ─────────────────────
section "Python: Scrapling headless browser"
SCRAPLING_HEADLESS_ALREADY=false
"$VENV_PYTHON" -c "from scrapling.fetchers import StealthyFetcher" &>/dev/null 2>&1 && SCRAPLING_HEADLESS_ALREADY=true
if [[ "$OPT_HEADLESS" == true ]]; then
  echo "  Installing/updating Scrapling[fetchers] + Chromium (~200MB)..."
  SCRAPLING_CLI="$VENV_BIN/scrapling"
  [[ "$OS" == "windows" ]] && SCRAPLING_CLI="$VENV_BIN/scrapling.exe"
  if vpip --quiet --upgrade "scrapling[fetchers]" 2>/dev/null &&      { [[ -x "$SCRAPLING_CLI" ]] && "$SCRAPLING_CLI" install &>/dev/null || scrapling install &>/dev/null; }; then
    if [[ "$SCRAPLING_HEADLESS_ALREADY" == true ]]; then
      log_ok "Scrapling headless updated"
    else
      log_ok "Scrapling headless (StealthyFetcher + DynamicFetcher)"
    fi
  else
    log_fail "Scrapling headless" "install failed — check network/disk"
  fi
else
  echo -e "  ${YELLOW}–${NC} Scrapling headless not requested (add --headless, downloads ~200MB)"
fi

# ── agent-browser (interactive browser collector) ─────────────
section "agent-browser (interactive browser, vercel-labs)"
if [[ "$OPT_HEADLESS" == true ]]; then
  ensure_agent_browser
else
  echo -e "  ${YELLOW}–${NC} agent-browser not requested (add --headless; installs CLI + Chrome)"
fi

# ── Moli (DOM render — default) ───────────────────────────────
# Post-JS DOM render (/webpivot --render, --render-extract, render_confirm) runs on Moli, a
# single ~40MB binary at a fraction of Chromium's memory. The pinned release + per-platform
# sha256 live in intel_engine/WebPivot/references/moli.json (RULE 3); the archive is verified
# before install and never piped to a shell. Best-effort: a miss degrades DOM renders to
# Chromium (if --headless) or to the raw-fetch/archive path. NO_MOLI=1 opts out.
section "Moli (DOM render)"
MOLI_REF="$SKILL_DIR/intel_engine/WebPivot/references/moli.json"
MOLI_OS=""; case "$OS" in linux) MOLI_OS="linux" ;; macos) MOLI_OS="darwin" ;; windows) MOLI_OS="windows" ;; esac
MOLI_ARCH="$ARCH"; [[ "$MOLI_ARCH" == "arm64" ]] && MOLI_ARCH="aarch64"
if [[ "$OS" == "windows" ]]; then
  MOLI_DIR="${LOCALAPPDATA:-$HOME/AppData/Local}/Moli/bin"; MOLI_EXE="moli.exe"
else
  MOLI_DIR="$HOME/.local/bin"; MOLI_EXE="moli"
fi
if [[ "${NO_MOLI:-}" == "1" ]]; then
  echo -e "  ${YELLOW}–${NC} Moli skipped (NO_MOLI=1)"
elif [[ -z "$MOLI_OS" || ! -f "$MOLI_REF" ]]; then
  log_skip "moli (unsupported platform $RAW_OS/$ARCH or missing $MOLI_REF)"
else
  # version \t base_url \t asset \t sha256 for this platform (empty asset = no build published)
  MOLI_PIN="$("$VENV_PYTHON" -c 'import json,sys;d=json.load(open(sys.argv[1]));r=d["release"];a=d["assets"]["entries"].get(sys.argv[2]) or {};print(r["version"],r["base_url"],a.get("name",""),a.get("sha256",""),sep="\t")' "$MOLI_REF" "$MOLI_OS-$MOLI_ARCH" 2>/dev/null || true)"
  IFS=$'\t' read -r MOLI_VER MOLI_BASE MOLI_ASSET MOLI_SHA <<< "$MOLI_PIN"
  MOLI_HAVE="$("$MOLI_DIR/$MOLI_EXE" --version 2>/dev/null | awk '{print $2}' || true)"
  if [[ -z "$MOLI_ASSET" || -z "$MOLI_SHA" ]]; then
    log_skip "moli (no pinned build for $MOLI_OS-$MOLI_ARCH in moli.json)"
  elif [[ "$MOLI_HAVE" == "$MOLI_VER" ]]; then
    log_ok "moli $MOLI_VER (already installed at $MOLI_DIR/$MOLI_EXE)"
  else
    # The published Linux build needs GLIBC 2.35 (Ubuntu 22.04 / Debian 12). Older hosts get a
    # loader error, not a useful install — say so and leave DOM renders on Chromium / raw fetch.
    if [[ "$OS" == "linux" ]] && has ldd; then
      MOLI_GLIBC="$(ldd --version 2>&1 | awk 'NR==1 {print $NF}')"
      if ! "$VENV_PYTHON" -c 'import sys; a=tuple(int(x) for x in sys.argv[1].split(".")[:2]); raise SystemExit(0 if a >= (2, 35) else 1)' "$MOLI_GLIBC" 2>/dev/null; then
        log_skip "moli (this host's glibc ${MOLI_GLIBC:-unknown} is older than 2.35; the pinned binary will not start)"
        MOLI_ASSET=""
      fi
    fi
    # The Linux build links fontconfig/freetype/libpng/brotli (text shaping), which a minimal
    # server image lacks; fontconfig's package pulls the rest. Best-effort, like install-deps.
    if [[ -n "$MOLI_ASSET" && "$OS" == "linux" ]]; then
      if has apt-get; then $SUDO apt-get install -y libfontconfig1 libfreetype6 libstdc++6 &>/dev/null 2>&1 || true
      elif has dnf; then $SUDO dnf install -y fontconfig freetype libstdc++ &>/dev/null 2>&1 || true
      elif has pacman; then $SUDO pacman -S --noconfirm --needed fontconfig freetype2 &>/dev/null 2>&1 || true; fi
    fi
    if [[ -z "$MOLI_ASSET" ]]; then
      :
    else
    MOLI_TMP="$(mktemp -d)"
    if curl --proto '=https' --tlsv1.2 -fsSL -o "$MOLI_TMP/$MOLI_ASSET" "$MOLI_BASE/$MOLI_ASSET"; then
      if has sha256sum; then MOLI_GOT="$(sha256sum "$MOLI_TMP/$MOLI_ASSET" | awk '{print $1}')"
      else MOLI_GOT="$(shasum -a 256 "$MOLI_TMP/$MOLI_ASSET" | awk '{print $1}')"; fi
      if [[ "$MOLI_GOT" != "$MOLI_SHA" ]]; then
        log_fail "moli" "sha256 mismatch for $MOLI_ASSET (got $MOLI_GOT) — NOT installed"
      elif { [[ "$MOLI_ASSET" == *.zip ]] && unzip -q "$MOLI_TMP/$MOLI_ASSET" -d "$MOLI_TMP"; } \
           || tar -xzf "$MOLI_TMP/$MOLI_ASSET" -C "$MOLI_TMP"; then
        MOLI_SRC="$(find "$MOLI_TMP" -type f -name "$MOLI_EXE" | head -1 || true)"
        mkdir -p "$MOLI_DIR"
        if [[ -n "$MOLI_SRC" ]] && cp "$MOLI_SRC" "$MOLI_DIR/$MOLI_EXE" && chmod 755 "$MOLI_DIR/$MOLI_EXE" \
           && "$MOLI_DIR/$MOLI_EXE" --version &>/dev/null; then
          log_ok "moli $MOLI_VER → $MOLI_DIR/$MOLI_EXE (sha256 verified)"
          case ":$PATH:" in *":$MOLI_DIR:"*) ;; *) echo -e "  ${YELLOW}!${NC} $MOLI_DIR is not on PATH — the engine still finds it there (or set MOLI_BIN)" ;; esac
        else
          log_fail "moli" "extracted archive has no runnable $MOLI_EXE"
        fi
      else
        log_fail "moli" "could not extract $MOLI_ASSET"
      fi
    else
      log_skip "moli (download deferred — network; DOM renders fall back to Chromium/raw fetch)"
    fi
    rm -rf "$MOLI_TMP"
  fi
fi
fi

# ── Playwright + Chromium (screenshots / engage / CF escalation — --headless) ──
# Evidence screenshots, Engage's synthetic-persona automation and the Cloudflare-escalation
# render need real Chromium pixels/behaviour, so they stay on Playwright — opt-in with the rest
# of the Chromium stack (--headless). Without it those paths skip with an explicit note.
section "Playwright + Chromium (screenshots / engage / CF escalation)"
if [[ "$OPT_HEADLESS" != true ]]; then
  echo -e "  ${YELLOW}–${NC} Playwright not requested (add --headless; installs playwright + Chromium ~120MB)"
elif [[ "${NO_PLAYWRIGHT:-}" == "1" ]]; then
  echo -e "  ${YELLOW}–${NC} Playwright skipped (NO_PLAYWRIGHT=1)"
elif vpip --quiet --upgrade playwright 2>/dev/null; then
  PW_CLI="$VENV_BIN/playwright"; [[ "$OS" == "windows" ]] && PW_CLI="$VENV_BIN/playwright.exe"
  [[ "$OS" == "linux" ]] && { { [[ -x "$PW_CLI" ]] && $SUDO "$PW_CLI" install-deps chromium; } || $SUDO "$VENV_PYTHON" -m playwright install-deps chromium; } &>/dev/null 2>&1 || true
  if { [[ -x "$PW_CLI" ]] && "$PW_CLI" install chromium &>/dev/null; } || "$VENV_PYTHON" -m playwright install chromium &>/dev/null; then
    log_ok "playwright + chromium"
  else
    log_skip "playwright (package in; Chromium download deferred — finish: $VENV_PYTHON -m playwright install chromium)"
  fi
else
  log_skip "playwright (pip install deferred; screenshots/engage skip with a note without it)"
fi

# ── CloakBrowser (optional; vn_corp --solve-cf search-box step for Cloudflare-walled masothue) ──
# Opt-in with the rest of the browser stack (--headless / --all), never baseline. The licence is
# NOT handled here: run `cloakbrowser login` once (key cached in ~/.cloakbrowser), or put
# CLOAKBROWSER_LICENSE_KEY in the gitignored .env. Without it vn_corp notes it and falls through.
if [[ "$OPT_HEADLESS" == true && "${NO_CLOAKBROWSER:-}" != "1" ]]; then
  vpip --quiet --upgrade cloakbrowser 2>/dev/null && log_ok "cloakbrowser (then: cloakbrowser login)" \
    || log_skip "cloakbrowser (optional; pip install failed — vn_corp falls back to FlareSolverr/render)"
fi

# ── Telegram stack (optional; `intel.py telegram` research collector) ──
# Opt-in with --telegram / --all, never baseline. Installs into the skill venv. The session is
# NOT created here: the analyst runs the QR login interactively in their own terminal.
section "Telegram stack (telethon + opentele2)"
if [[ "$OPT_TELEGRAM" != true ]]; then
  echo -e "  ${YELLOW}–${NC} Telegram stack not requested (add --telegram or --all)"
elif [[ "${NO_TELEGRAM:-}" == "1" ]]; then
  echo -e "  ${YELLOW}–${NC} Telegram stack skipped (NO_TELEGRAM=1)"
elif vpip --quiet --upgrade telethon opentele2 'qrcode[pil]' 'python-socks[asyncio]' 2>/dev/null; then
  log_ok "telethon + opentele2 + qrcode[pil] + python-socks[asyncio]"
  echo "    Next steps:"
  echo "      - Use a DEDICATED research Telegram account only — never a personal one."
  echo "      - In your own terminal: python3 scripts/backend/intel.py telegram login --qr --profile desktop"
  echo "      - TELEGRAM_API_ID / TELEGRAM_API_HASH are optional with opentele2 (desktop profile)."
  echo "      - Note: client-impersonating logins are against Telegram's API terms; the account may be banned."
else
  log_skip "Telegram stack (optional; pip install telethon opentele2 qrcode[pil] python-socks[asyncio] failed)"
fi

# ── GHunt (optional; Google account OSINT CLI) ──
# Opt-in with --ghunt / --all, never baseline. Isolated CLI (uv tool, pipx fallback) so its
# pinned deps never touch the skill venv. A miss is a skip, never fatal.
section "GHunt (Google account OSINT)"
if [[ "$OPT_GHUNT" != true ]]; then
  echo -e "  ${YELLOW}–${NC} GHunt not requested (add --ghunt or --all)"
elif [[ "${NO_GHUNT:-}" == "1" ]]; then
  echo -e "  ${YELLOW}–${NC} GHunt skipped (NO_GHUNT=1)"
else
  GHUNT_OK=false
  # ghunt 2.3.4 caps pillow below 11, which has no wheels past CPython 3.13 — and uv may
  # already hold a newer managed CPython (theHarvester needs >= 3.14), so bound the interpreter.
  if [[ -n "$UV_BIN" ]] && "$UV_BIN" tool install --force --python '>=3.10,<3.14' ghunt &>/dev/null 2>&1; then
    GHUNT_OK=true; log_ok "ghunt (uv tool)"
  elif [[ -n "$PIPX_BIN" ]] && "$PIPX_BIN" install --force ghunt &>/dev/null 2>&1; then
    GHUNT_OK=true; log_ok "ghunt (pipx)"
  else
    log_skip "ghunt (optional; install with: uv tool install ghunt  or  pipx install ghunt)"
  fi
  [[ "$GHUNT_OK" == true ]] && echo "    Next step: ghunt login   (with a dedicated research Google account)"
fi

# ── Go tools (optional) ────────────────────────────────────────
section "Go tools"
if [[ "$OPT_GO" == true ]]; then
  if ensure_go; then
    # Where `go install` drops binaries (GOBIN, else the first GOPATH entry's bin). It is not
    # on a fresh shell's PATH, so put it there for this run and persist it.
    GO_BIN_DIR="$(go env GOBIN 2>/dev/null || true)"
    [[ -z "$GO_BIN_DIR" ]] && GO_BIN_DIR="$(go env GOPATH 2>/dev/null | cut -d: -f1)/bin"
    [[ "$GO_BIN_DIR" == "/bin" ]] && GO_BIN_DIR="$HOME/go/bin"
    mkdir -p "$GO_BIN_DIR"
    case ":$PATH:" in *":$GO_BIN_DIR:"*) ;; *) export PATH="$PATH:$GO_BIN_DIR" ;; esac
    persist_path "$GO_BIN_DIR"

    # PhoneInfoga: go module path broken — use pre-built binary instead
    local_os="Linux"; [[ "$OS" == "macos" ]] && local_os="Darwin"; [[ "$OS" == "windows" ]] && local_os="Windows"
    gh_binary_install "PhoneInfoga" "phoneinfoga" \
      "sundowndev/phoneinfoga" \
      "${local_os}_${ARCH}\\.tar\\.gz$" \
      "$GO_BIN_DIR" "version"

    # TruffleHog: `go install` refuses this module ("go.mod contains replace
    # directives"), so take the release binary. Its assets use lowercase GOOS and
    # GOARCH (trufflehog_<ver>_linux_amd64.tar.gz), unlike PhoneInfoga's above.
    go_os="linux"; [[ "$OS" == "macos" ]] && go_os="darwin"; [[ "$OS" == "windows" ]] && go_os="windows"
    go_arch="amd64"; [[ "$ARCH" == "arm64" ]] && go_arch="arm64"
    gh_binary_install "TruffleHog" "trufflehog" \
      "trufflesecurity/trufflehog" \
      "_${go_os}_${go_arch}\\.tar\\.gz$" \
      "$GO_BIN_DIR" "--version"

    go_install "Subfinder"  subfinder  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    # Amass v5 moved the module to /v5 and the CLI to cmd/amass (the old v4/...@master path
    # no longer resolves to a release).
    go_install "Amass"      amass      "github.com/owasp-amass/amass/v5/cmd/amass@latest"
    go_install "GAU"        gau        "github.com/lc/gau/v2/cmd/gau@latest"
    # The repo now lives at github.com/gitleaks/gitleaks, but its go.mod still declares
    # github.com/zricethezav/gitleaks/v8 — `go install` must use the declared module path.
    go_install "Gitleaks"   gitleaks   "github.com/zricethezav/gitleaks/v8@latest"
    go_install "httpx"      httpx      "github.com/projectdiscovery/httpx/cmd/httpx@latest"
  fi
else
  echo -e "  ${YELLOW}–${NC} Skipped (add --go to install Go tools; installs Go itself when missing)"
fi

# ── Report diagram engine: Pele ──────────────────────────────
# IntelGraph renders every Mermaid figure with Pele: one ~700 KB module run by the Node.js
# installed above, no browser. The pinned npm tarball named in intel_engine/IntelGraph/references/
# pele.json is sha512-verified before extraction into IntelGraph/vendor/pele/. PNG/PDF come from
# rsvg-convert (installed above), so this is installed UNCONDITIONALLY.
section "Report diagram engine (Pele)"
if "$VENV_PYTHON" "$SKILL_DIR/intel_engine/IntelGraph/scripts/pele_fetch.py" &>/dev/null; then
  if has node || has bun; then
    log_ok "pele (Mermaid → SVG, no browser)"
  else
    log_skip "pele fetched, but it needs Node.js 20+ or Bun to run"
  fi
else
  log_fail "pele" "pele_fetch.py failed (network?) — render_mermaid.py retries on first use"
fi

# ── ASN lookup tool (nitefood/asn) ────────────────────────────
# asn is a self-contained bash script; install its runtime deps (whois/dig/jq are
# already installed above) then drop the script into ~/.local/bin. Linux/macOS/WSL.
section "ASN lookup tool (nitefood/asn)"
ASN_RAW="https://raw.githubusercontent.com/nitefood/asn/master/asn"
ASN_DIR="$VENDOR_DIR/asn"
ASN_BIN="$HOME/.local/bin"
if [[ "$OS" == "linux" ]] && [[ "$(pkg_mgr)" != none ]]; then
  if [[ "$(pkg_mgr)" == apt ]]; then
    # mtr-tiny/bind9-dnsutils on newer Debian; mtr/dnsutils on older — try both, tolerate misses
    $SUDO apt-get install -y curl whois jq mtr-tiny aha ipcalc grepcidr nmap bind9-dnsutils &>/dev/null 2>&1 \
      || $SUDO apt-get install -y curl whois jq mtr aha ipcalc grepcidr nmap dnsutils &>/dev/null 2>&1 || true
  else
    pkg_install_raw curl whois jq mtr nmap "$(pkg_name dnsutils)" &>/dev/null 2>&1 || true
  fi
elif [[ "$OS" == "macos" ]] && has brew; then
  brew install curl whois jq mtr aha ipcalc grepcidr nmap &>/dev/null 2>&1 || true
fi
if has curl || has wget; then
  mkdir -p "$ASN_DIR" "$ASN_BIN"
  if { has curl && curl -fsSL "$ASN_RAW" -o "$ASN_DIR/asn"; } || { has wget && wget -qO "$ASN_DIR/asn" "$ASN_RAW"; }; then
    chmod +x "$ASN_DIR/asn"
    ln -sf "$ASN_DIR/asn" "$ASN_BIN/asn" 2>/dev/null || cp -f "$ASN_DIR/asn" "$ASN_BIN/asn"
    log_ok "asn (nitefood/asn -> $ASN_BIN/asn)"
  else
    log_fail "asn" "download failed from $ASN_RAW"
  fi
else
  log_fail "asn" "need curl or wget to download the asn script"
fi

# ── Summary ───────────────────────────────────────────────────
echo ""
echo -e "${BOLD}─────────────────────────────────────────${NC}"
echo -e "${GREEN}✔ Installed: $INSTALLED${NC}  ${YELLOW}– Skipped: $SKIPPED${NC}  ${RED}✘ Failed: $FAILED${NC}"
[[ $FAILED -gt 0 ]] && echo -e "${RED}Some tools failed. Check errors above.${NC}"
echo ""
