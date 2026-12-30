#!/usr/bin/env bash
# CTI Expert — install or update everything with one command (macOS, Linux, WSL).
#
#   curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
#
# With options (passed to scripts/install.sh: --go --telegram --ghunt --camofox-mcp --all):
#
#   curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash -s -- --all
#
# It downloads the skill to ~/.claude/skills/cti-expert, runs scripts/install.sh (tools and Python
# packages) and scripts/register.sh (the /cti commands, in every coding agent on this computer).
# It then updates itself once a day; run it again to update right away. Your cases, notes and API
# keys are never touched. Windows: get.ps1.
#
# Everything is inside main(), so a download that stops half-way runs nothing.
set -euo pipefail

main() {
  local repo="https://github.com/7onez/cti-expert.git" branch="main"
  local dest="$HOME/.claude/skills/cti-expert" venv="$HOME/.claude/skills/.venv"
  local need_gb=12 arg

  for arg in "$@"; do
    case "$arg" in
      --go|--telegram|--ghunt|--camofox-mcp|--all|--keep-venv) ;;
      -h|--help)
        echo "Usage: curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash -s -- [options]"
        echo "  --go            also install the Go tools (subfinder, amass, gau, gitleaks, httpx)"
        echo "  --telegram      also install the Telegram tools (research account only)"
        echo "  --ghunt         also install GHunt (Google accounts)"
        echo "  --camofox-mcp   also install the interactive browser server"
        echo "  --all           all of the above"
        return 0 ;;
      *) die "Unknown option: $arg (try --help)" ;;
    esac
  done

  local os; os="$(uname -s)"
  case "$os" in MINGW*|MSYS*|CYGWIN*)
    die "On Windows, open PowerShell and run: irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex" ;;
  esac

  say "CTI Expert"
  if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ]; then
    die "Run this without sudo. It asks for your password itself when a tool needs it."
  fi

  # ── Questions first, so the long part runs on its own ──
  if [ ! -d "$venv" ]; then
    local free_gb; free_gb="$(df -Pk "$HOME" | awk 'NR==2 {print int($4/1048576)}')"
    if [ "${free_gb:-0}" -lt "$need_gb" ]; then
      ask "CTI Expert can use up to $need_gb GB and this disk has $free_gb GB free. Continue anyway?" n \
        || die "Stopped. Free some disk space, then run the same command again."
    fi
  fi
  local want_claude=0 want_brew=0
  if ! has_agent; then
    ask "Claude Code is not installed yet. Install it too?" y && want_claude=1
  fi
  if [ "$os" = Darwin ] && ! find_brew; then
    if ask "Homebrew is needed to install the tools. Install it too?" y; then
      want_brew=1
    else
      die "Install Homebrew from https://brew.sh, then run the same command again."
    fi
  fi
  keep_sudo

  # ── What the installer itself needs ──
  if [ "$want_brew" = 1 ]; then
    step "Installing Homebrew"
    NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)" </dev/null \
      || die "Homebrew did not install. Install it from https://brew.sh, then run the same command again."
    find_brew || die "Homebrew is installed but was not found. Open a new terminal and run the same command again."
  fi
  if ! git --version >/dev/null 2>&1; then
    step "Installing Git"
    install_git || die "Install Git, then run the same command again."
  fi
  if [ "$want_claude" = 1 ]; then
    step "Installing Claude Code"
    curl -fsSL https://claude.ai/install.sh | bash \
      || warn "Claude Code did not install. See https://code.claude.com/docs/en/setup"
    PATH="$HOME/.local/bin:$PATH"; export PATH
  fi

  # ── The skill ──
  if is_checkout "$dest"; then
    step "Updating CTI Expert"
    update "$dest" "$branch"
  elif [ -e "$dest" ] || [ -L "$dest" ]; then
    die "$dest already exists but was not installed with Git, so it cannot be updated.
  Rename that folder, then run the same command again. Your cases are in its intel_engine/cases folder."
  else
    step "Downloading CTI Expert"
    mkdir -p "$(dirname "$dest")"
    git clone --quiet --depth 1 --branch "$branch" "$repo" "$dest" \
      || die "The download failed. Check your internet connection and run the same command again."
  fi

  step "Installing the tools (about 15 minutes the first time)"
  bash "$dest/scripts/install.sh" "$@" </dev/null \
    || die "The tools did not finish installing. Run the same command again to continue."

  step "Adding the /cti commands"
  bash "$dest/scripts/register.sh" </dev/null \
    || die "The commands were not added. Fix the lines marked x above, then run the same command again."

  echo
  if has_agent; then
    say "Done. Restart your coding agent, then type: /cti example.com"
  else
    say "Done. Install Claude Code from https://code.claude.com/docs/en/setup, then type: /cti example.com"
  fi
  echo "It updates itself once a day. To update right away, run the same command again."
}

if [ -t 1 ]; then B=$'\033[1m'; C=$'\033[36m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'; else B=; C=; Y=; R=; N=; fi
say()  { printf '%s%s%s\n' "$B" "$*" "$N"; }
step() { printf '\n%s==>%s %s%s%s\n' "$C" "$N" "$B" "$*" "$N"; }
warn() { printf '%s!%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '\n%sx%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

# A yes/no question. The script itself arrives on standard input, so the answer is read from the
# terminal. Without a terminal (a script, a container) nothing is asked and the answer is no.
ask() {
  local answer hint="[y/N]"
  [ "$2" = y ] && hint="[Y/n]"
  { : </dev/tty; } 2>/dev/null || return 1
  printf '%s %s ' "$1" "$hint" >/dev/tty
  IFS= read -r answer </dev/tty || return 1
  case "${answer:-$2}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

has_agent() {
  local c
  for c in claude codex gemini qwen opencode cursor cursor-agent copilot droid windsurf omp pi; do
    command -v "$c" >/dev/null 2>&1 && return 0
  done
  for c in "$HOME/.local/bin/claude" "$HOME/.claude.json" /Applications/{Claude,Codex,Cursor,Windsurf}.app; do
    [ -e "$c" ] && return 0
  done
  return 1
}

# Put Homebrew on PATH when it is installed but this shell does not know it yet.
find_brew() {
  command -v brew >/dev/null 2>&1 && return 0
  local b
  for b in /opt/homebrew/bin/brew /usr/local/bin/brew; do
    if [ -x "$b" ]; then eval "$("$b" shellenv)"; return 0; fi
  done
  return 1
}

# Ask for the password once, then keep the permission alive while the installer runs.
keep_sudo() {
  [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && { : </dev/tty; } 2>/dev/null || return 0
  if ! sudo -n true 2>/dev/null; then
    echo "Some tools need administrator rights. Your computer asks for your password once."
    sudo -v || { warn "Without the password, some system tools will be missing."; return 0; }
  fi
  local parent=$$
  ( while kill -0 "$parent" 2>/dev/null; do sudo -n true 2>/dev/null || exit 0; sleep 50; done ) >/dev/null 2>&1 &
}

install_git() {
  local s=""
  if [ "$(id -u)" != 0 ]; then command -v sudo >/dev/null 2>&1 && s="sudo" || return 1; fi
  if   command -v brew    >/dev/null 2>&1; then brew install git
  elif command -v apt-get >/dev/null 2>&1; then
    $s apt-get update -qq || true
    $s env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq git ca-certificates   # waits when another installation is running
  elif command -v dnf     >/dev/null 2>&1; then $s dnf install -y -q git
  elif command -v yum     >/dev/null 2>&1; then $s yum install -y -q git
  elif command -v pacman  >/dev/null 2>&1; then $s pacman -Sy --needed --noconfirm git
  elif command -v zypper  >/dev/null 2>&1; then $s zypper --non-interactive install git
  elif command -v apk     >/dev/null 2>&1; then $s apk add git
  else return 1; fi >/dev/null
}

# A Git copy of its own, and not merely a folder inside someone's dotfiles repository.
is_checkout() {
  [ "$(git -C "$1" rev-parse --is-inside-work-tree 2>/dev/null)" = true ] \
    && [ -z "$(git -C "$1" rev-parse --show-prefix 2>/dev/null)" ]
}

# Bring an existing copy to the newest version without ever overwriting the user's own edits:
# `reset --keep` and `merge --ff-only` both stop when an edited file would have to change.
update() {
  local dir="$1" branch="$2" before
  before="$(git -C "$dir" rev-parse -q --verify "refs/remotes/origin/$branch" || true)"
  if ! git -C "$dir" fetch --quiet origin "+refs/heads/$branch:refs/remotes/origin/$branch"; then
    warn "Could not reach GitHub. Continuing with the version you have."
    return 0
  fi
  if [ -n "$before" ] && [ "$(git -C "$dir" symbolic-ref -q --short HEAD || true)" = "$branch" ] \
     && git -C "$dir" merge-base --is-ancestor HEAD "$before"; then
    git -C "$dir" reset --quiet --keep "origin/$branch" 2>/dev/null && return 0   # no commits of their own
  else
    git -C "$dir" merge --quiet --ff-only "origin/$branch" >/dev/null 2>&1 && return 0
  fi
  warn "$dir has changes of your own, so it was not updated. Continuing with the version you have."
}

main "$@"
