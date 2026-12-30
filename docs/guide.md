# CTI Expert guide

**English** | [Tiếng Việt](guide.vi.md) | [中文](guide.zh-CN.md)

The complete reference: installation on every platform, all commands, techniques, report formats, and what the plugin runs and contacts. For a short introduction, start with the [README](../README.md).

## Contents

- [What is CTI Expert?](#what-is-cti-expert)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Best Practices](#best-practices)
- [Features](#features)
- [AEAD Case Lifecycle](#aead-case-lifecycle)
- [Command Reference](#command-reference)
- [Skill Tiers](#skill-tiers)
- [Technique Catalog](#technique-catalog)
- [Report Formats](#report-formats)
- [Architecture](#architecture)
- [Professional Workflows](#professional-workflows)
- [Plugin disclosure — what it runs, sends and fetches](#plugin-disclosure--what-it-runs-sends-and-fetches)
- [Ethics & Responsible Use](#ethics--responsible-use)
- [Contributing](#contributing)

## What is CTI Expert?

A **Claude Code skill** that transforms Claude into a trained cyber threat intelligence and open-source intelligence analyst. It runs structured intelligence collection using **120+ commands** across **60 techniques** — no API keys required for core functionality. To take full advantage, add your own **free *or* paid** API keys to the skill's `.env` — each is **auto-detected** and unlocks higher-tier access (e.g., Wigle, VirusTotal, URLScan.io, Shodan, Censys, SecurityTrails, WhoisXML).

> [!TIP]
> **Keyless by default, more powerful with your keys.** Every core technique runs with zero API keys. Add any free or paid keys to `.env` (or run `/apikeys set <service> <KEY>`) and the skill auto-detects them, unlocking higher-tier pivots: reverse favicon→host, passive DNS, certificate search, sibling-domain discovery. A missing or bad key never breaks a run — it just degrades to a note. Setup guide: [handbook/api-keys.md](../handbook/api-keys.md).

> [!TIP]
> **One skill, two layers.** cti-expert is the *broad collector* — the wide net (`/sweep`, `/webpivot`, `/subdomain`, `/username`, `/email-deep`…). Built into the repo is a *deep pipeline* (`intel_engine/`) that turns raw collection into a real case: a persistent knowledge base, versioned cases, cross-case correlation, and calibrated assessment. The flow reads like a sentence — **collect broadly → "seen this operator before?" → cluster → filter false positives → assess.** No external setup: the backend resolves to `SELF`, and **as of v2.9 the bundled installer (`scripts/install.{sh,ps1}`) provisions the deep layer automatically** (or by hand: `uv venv && uv pip install -r requirements.txt`). Architecture: [connectors/intel-backend.md](../connectors/intel-backend.md).

<table>
<tr>
<td width="50%">

**Core Capability**

Multi-vector reconnaissance on any target type — person, domain, organization, username, email, IP, WiFi — with automated finding validation, exposure scoring, and structured intelligence delivery.

</td>
<td width="50%">

**AEAD Workflow**

**A**cquire raw data &rarr; **E**nrich with pivot expansion &rarr; **A**ssess findings &rarr; **D**eliver structured reports — the base bundle (Markdown + JSON + CSV + IOC bundle) always saves, then you pick a presentation report: PDF, DOCX, HTML, or all.

</td>
</tr>
</table>

## Installation

### One command (recommended)

macOS, Linux and WSL:

```bash
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex
```

The installer works in this order:

1. It checks the free disk space, then asks before it installs Claude Code or, on a Mac, Homebrew. It adds Git if it is missing.
2. It downloads CTI Expert to `~/.claude/skills/cti-expert` (on Windows, `%USERPROFILE%\.claude\skills\cti-expert`).
3. It installs the tools and Python packages with `scripts/install.sh` or `scripts\install.ps1`. On macOS and Linux your computer may ask for your password once.
4. It runs `scripts/register.sh`, which adds the `/cti` commands to Claude Code and to every other coding agent it finds.

Restart your coding agent, then type `/cti example.com`.

- **Update:** CTI Expert updates itself once a day in the background. To update right away, run the same command again. Your cases, notes and API keys stay as they are. If an update would change a file you edited yourself, your copy is left as it is.
- **Add the optional tools** (see [Installer Options](#installer-options)):

  ```bash
  curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash -s -- --all
  ```

  ```powershell
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1))) -All
  ```
- **Windows with WSL:** inside WSL the first command only serves coding agents that run in WSL. For Claude Code on Windows itself, use PowerShell.
- **Read it before you run it:** [`get.sh`](../get.sh) and [`get.ps1`](../get.ps1).

The rest of this chapter covers the plugin, installing by hand, the options and other coding agents.

### Option A &mdash; Install as a Claude Code plugin

The repository is its own plugin marketplace (`.claude-plugin/marketplace.json`):

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
# inside a session: /plugin marketplace add 7onez/cti-expert, then /plugin install cti-expert@7onez
```

This installs the skill, the nine `/cti*` commands, the safety hooks and the `intel` MCP server in one unit. Claude Code updates the plugin itself once you turn that on: type `/plugin`, open **Marketplaces**, select `7onez` and turn on auto-update. To update right away, run `claude plugin update cti-expert@7onez`. The engine's Python dependencies are not part of the plugin, so run `bash scripts/install.sh` once from a clone (Option B below). It builds `~/.claude/skills/.venv`, which the plugin's MCP server uses. See [Plugin disclosure](#plugin-disclosure--what-it-runs-sends-and-fetches) for everything the plugin runs and contacts.

**Your data survives plugin updates.** Claude Code installs each plugin version into its own folder under `~/.claude/plugins/cache/` and cleans up the old one after an update. CTI Expert therefore keeps its state in a separate data root, `~/.config/cti-expert/`, and leaves links at the usual paths inside the plugin folder:
- cases: `intel_engine/cases/`
- the knowledge base: `intel_engine/knowledge/`
- memory and the usage ledger: `intel_engine/MEMORY/`
- the response cache: `intel_engine/cache/`
- `osint-reports/`
- API keys: `.env`, including keys written by `/apikeys set`
- the proxy pool: `scripts/proxy/proxies.json`

The session-start hook, the MCP server and the CLI dispatcher set this up on first use. They also move in any state an older plugin version left in its own folder:
- Nothing is overwritten. If the same path already exists in the data root, the incoming copy is kept under `~/.config/cti-expert/_migration-conflicts/<version>/`.
- To put the data root somewhere else, export `CTI_DATA_HOME=/path` before you start `claude`. A value in `.env` is not read, because `.env` itself lives in the data root.
- `python3 intel_engine/tools/data_home.py` shows the data root in use.
- `claude plugin uninstall` leaves the data root in place.

A clone (made by the one command, or by hand in Option B) is never relinked: its stores stay in the checkout and `git pull` leaves them alone.

### Option B &mdash; Install by hand, step by step

### Why Claude Code CLI?

The entire CTI Expert workflow is optimized for Claude Code CLI. The CLI gives you:
- **Persistent sessions** — investigations survive terminal restarts via `/workspace save`
- **Full tool access** — file writes, Python scripts, DOCX generation, all run natively
- **Skill invocation** — type `/cti-expert` directly in the terminal, no browser required
- **Background agents** — parallel enrichment via AgentFlow works best with the CLI

#### 🖥️ Where to run it — the CLI is best for this skill

> [!IMPORTANT]
> CTI Expert is **execution-heavy**: it runs `uv`/Python, installs OSINT tools, writes `.md`/`.json`/`.csv`/`.html`/`.docx`/`.pdf` reports + IOC bundles, reaches many external sites, and saves case workspaces. What matters is a **real local shell + persistent files + open network** — a **CLI or local desktop agent** gives you that; an ephemeral **cloud sandbox does not**. This applies equally to **Claude** and **Codex**.

| Environment | Running cases | Why |
|---|---|---|
| **Claude Code CLI** · **Codex CLI** | ✅ **Best** | Real shell, persistence, background tasks, open network — what the skill is built for |
| **Claude Code Desktop** · **Codex IDE extension** | ✅ Great | Same local execution; nicest for **reading** rendered reports, charts & diagrams |
| **claude.ai/code (web)** · **Codex cloud / ChatGPT web** | ⚠️ Limited | Reasoning & query generation work, but files don't persist to your disk and outbound network is often restricted |

> [!TIP]
> **Run investigations in a CLI** (Claude Code or Codex); open the generated `.docx`/report in a Desktop/IDE window if you prefer reading there. Use web/cloud surfaces only for analyst-reasoning, not execution-heavy recon.

### Step 1 &mdash; Install Claude Code CLI

```bash
curl -fsSL https://claude.ai/install.sh | bash    # macOS, Linux, WSL
```

```powershell
irm https://claude.ai/install.ps1 | iex           # Windows PowerShell
```

> Full docs: [code.claude.com/docs/en/setup](https://code.claude.com/docs/en/setup)

### Step 2 &mdash; Clone + All-in-One Installer

The installer handles everything: Python dependencies, system tools (`whois`, `dig`, `asn`, `jq`, `exiftool`), OSINT tools (`maigret`, `sherlock`, `holehe`, `h8mail`, and more), the Camofox browser engine, and optional Go tools. It is **powered by [uv](https://docs.astral.sh/uv/)** (Astral's ultra-fast Rust package manager) — the script bootstraps uv, then uses `uv venv` / `uv pip` / `uv tool` for all Python installs, falling back to `pip`/`pipx`/`venv` only if uv can't be installed. Use `install.ps1` on Windows (PowerShell) or `install.sh` on macOS/Linux/Git Bash/WSL.

<table>
<tr>
<th>Platform</th>
<th>Command</th>
</tr>
<tr>
<td><b>Linux / macOS</b></td>
<td>

```bash
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh
```

</td>
</tr>
<tr>
<td><b>Windows (Git Bash or WSL)</b></td>
<td>

```bash
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh
```

</td>
</tr>
<tr>
<td><b>Windows (PowerShell — native)</b></td>
<td>

```powershell
git clone https://github.com/7onez/cti-expert.git "$env:USERPROFILE\.claude\skills\cti-expert"
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\cti-expert\scripts\install.ps1"
```

</td>
</tr>
</table>

> **Windows users:** `install.ps1` is a **full native installer** (winget system tools + Python venv + OSINT tools + Camofox) — no Git Bash or WSL required. It accepts the same `-Go`, `-Telegram`, `-GHunt`, and `-All` flags (e.g. `install.ps1 -All`). Git Bash / WSL users can run `install.sh` instead. The DOCX generator self-heals UTF-8 output and auto-locates pandoc, so reports build on Windows with no extra environment setup. The skill itself detects the OS at runtime and installs any missing tool with the right manager (`winget` / `brew` / `apt`) — see `scripts/platform-setup.md`.

### Installer Options

**macOS / Linux / Git Bash / WSL:**

```bash
bash scripts/install.sh               # Core: Python deps + system tools + OSINT tools + Camofox browser
bash scripts/install.sh --go          # + Go tools (subfinder, amass, gau, gitleaks, httpx)
bash scripts/install.sh --telegram    # + Telegram stack (telethon, opentele2) — research account only
bash scripts/install.sh --ghunt       # + GHunt CLI (uv tool / pipx)
bash scripts/install.sh --all         # + Everything above
```

**Windows (PowerShell):**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1              # Core (incl. Camofox browser)
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Go          # + Go tools
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Telegram    # + Telegram stack
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -GHunt       # + GHunt CLI
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -All         # + Everything above
```

| Flag | What it installs | Size |
|------|-----------------|------|
| *(none)* | Python packages, whois, dig, asn, jq, exiftool, maigret, sherlock, holehe, h8mail, theHarvester, waymore, xeuledoc, agentflow, Camofox browser (npm `camofox-browser` + the Camoufox engine it downloads; opt out `NO_CAMOFOX=1`) | up to 12 GB on a new machine, 2.5 GB of it for the browser |
| `--go` | subfinder, amass, gau, gitleaks, httpx, trufflehog, phoneinfoga | +150 MB |
| `--telegram` | telethon, opentele2, qrcode[pil], python-socks[asyncio] into the venv (then, in your terminal with a dedicated research account: `python3 scripts/backend/intel.py telegram login --qr --profile desktop`; TELEGRAM_API_ID/HASH optional with opentele2; against Telegram's API terms) | +10 MB |
| `--ghunt` | GHunt as an isolated CLI (then `ghunt login` with a research Google account) | +30 MB |
| `--all` | Everything (opt out per component: `NO_CAMOFOX=1`, `NO_TELEGRAM=1`, `NO_GHUNT=1`) | the sizes above together |

> **Routine updates run automatically.** After the first install, once a day (6 h after a failed run) the session start, the dispatcher or the MCP server starts an update in the background. It downloads the newest CTI Expert, unless that would change a file you edited yourself, and goes back to the previous version if the new one does not start. It then re-runs the installer with the groups this machine already uses, and the smoke test when `scripts/smoke-test.sh` and Bash are present. An agent that is already open loads the new version after a restart. A failed or skipped run is reported at the next session start; run the installer by hand to fix what it names. `python3 scripts/autoupdate.py status` shows the last and next run, `python3 scripts/autoupdate.py now` runs one in the foreground, and `CTI_AUTOUPDATE=0` turns it off.

### Step 3 &mdash; Register the commands with Claude Code and every other agent

`install.sh` installs the OSINT *tools*. This one-time step wires the **skill, the 9 `/cti*` slash commands, and the MCP tools** into Claude Code so they work from a cold prompt in any project — it symlinks `commands/*.md` into `~/.claude/commands/` and writes the per-machine `.mcp.json`. It then registers `/cti` with every other coding agent it detects on the machine (see [Use in other agents](#use-in-other-agents-codex--chatgpt--cursor--gemini--omp--pi-)). It's idempotent, so it's safe to re-run after a `git pull`.

```bash
# Register the skill + 9 commands + write the per-machine .mcp.json + other detected agents
bash ~/.claude/skills/cti-expert/scripts/register.sh

# Recommended: install the built-in deep-pipeline (intel_engine) deps once
cd ~/.claude/skills/cti-expert && uv venv && uv pip install -r requirements.txt
```

> **Windows (native PowerShell):** run `register.sh` from **Git Bash** — its `~` is `%USERPROFILE%`, where Windows-native Claude Code, Codex, Cursor, Gemini … read their config. **Not WSL:** inside WSL `~` is the Linux home, so a WSL run registers only agents that themselves run inside WSL. Git Bash's `ln -s` silently copies by default, so `register.sh` asks for real Windows symlinks (they need **Developer Mode** or an admin shell) and, when Windows refuses, writes pointer stubs instead — either way the commands follow `git pull`; enable Developer Mode and re-run to upgrade stubs to links. Stubs and the other agents need Python 3.10+ — the repo `.venv`, the shared one the installer builds (`~/.claude/skills/.venv`), `python3`, `python` or the `py` launcher, tried in that order; if none runs, `register.sh` prints **Registration INCOMPLETE** and exits 1 instead of claiming success. The other-agent step alone also runs natively with `py scripts\register_agents.py`. Then, on every platform, **restart each agent** so the skill and commands load at startup.

> **Uninstall:** `bash scripts/register.sh --uninstall` removes the Claude Code links that point into this clone and every stub `register_agents.py` wrote. A same-named command or skill you wrote yourself is never touched — on install or on uninstall.

<details>
<summary><b>Alternative — install as a Claude Code plugin (skill + commands + MCP + safety hooks in one unit)</b></summary>

`register.sh` wires the skill, the commands and the MCP server, but it cannot install **hooks** — and two of cti-expert's safety properties are enforced there:

| Hook | What it does |
|---|---|
| `hooks/leakguard.py` | **PreToolUse** on `Write`/`Edit` — scans the pending payload with `scripts/leakcheck.sh` and **denies** a write that would put case data into a *tracked* file. The git pre-commit hook only fires at commit time and `git commit --no-verify` skips it; this fires at write time, where that flag does not exist. Writes into the git-ignored case stores, and writes outside a cti-expert checkout, are untouched. |
| `hooks/actionguard.py` | **PreToolUse** on the outbound actions — `engage_account`, `harvest_authenticated`, `anyrun_submit`, any `--submit` — returns **ask** with a risk briefing. The tools already refuse without confirmation, but that code is *vendored*; this gate lives in cti-expert's own tree, so a bad engine sync cannot delete it. Detection (`detect_login`, `url_paths`, `passive_ssl`) and ordinary collection are **not** gated. |
| `hooks/sessionguard.py` | **SessionStart** — reports the resolved backend tier, and warns when the engine's `@tool` count has changed since the last session. Claude Code caches an MCP server's tool list at *connect* time, so a stale registration silently drives an old surface with no error. |

```bash
# from a local clone
claude
/plugin marketplace add ~/.claude/skills/cti-expert
/plugin install cti-expert
```

Then restart Claude Code. Verify with `/hooks` (three entries) and `/mcp` (the `intel` server).

Everything is behaviour-preserving: both `PreToolUse` hooks **fail open** on an internal error, so a hook bug can never brick your repo — `scripts/audit.sh` and the git pre-commit hook remain the backstop.

</details>

### Verify Installation

```bash
claude              # open Claude Code CLI, then type:
/cti-status         # health check — backend tier, MCP tools, API-credit balances
/cti example.com    # …or just start investigating
```

> `/cti-status` confirms the backend, MCP tools, and API-credit balances in one shot. If the `/cti*` commands aren't recognized, re-run **Step 3** (`register.sh`) and restart the agent; `python3 scripts/register_agents.py --list` shows which agents were detected and where each command lives. In Codex the command is `$cti`. You can also type `/cti-expert` (Claude Code) to load the skill directly, then describe your goal in plain English.

### Use in other agents (Codex · ChatGPT · Cursor · Gemini · omp · pi …)

CTI Expert is portable: the analyst logic is plain Markdown and the scripts are OS-detecting Python/shell, so it runs in any [`AGENTS.md`](../AGENTS.md)-aware coding agent, not just Claude Code. [`scripts/register_agents.py`](../scripts/register_agents.py) (run by `register.sh`) registers `/cti` with every agent it detects:

| Agent | Registered as | Invoke |
|---|---|---|
| oh-my-pi (omp) | `~/.omp/agent/commands/cti*.md` | `/cti example.com` |
| pi | `~/.pi/agent/prompts/cti*.md` | `/cti example.com` |
| OpenCode | `~/.config/opencode/commands/cti*.md` | `/cti example.com` |
| Gemini CLI | `~/.gemini/commands/cti*.toml` | `/cti example.com` |
| Qwen Code | `~/.qwen/commands/cti*.md` | `/cti example.com` |
| Factory droid | `~/.factory/commands/cti*.md` | `/cti example.com` |
| Windsurf | `~/.codeium/windsurf/global_workflows/cti*.md` | `/cti example.com` |
| Cursor · GitHub Copilot CLI | agent skill `~/.agents/skills/cti/` | `/cti example.com` |
| OpenAI Codex (CLI / IDE) | the same agent skill | `$cti example.com` — Codex removed custom prompts in 0.117 and invokes skills with `$`, never `/` |
| ChatGPT desktop app | the same agent skill | `@cti example.com` |

```bash
python3 scripts/register_agents.py --list            # which agents are detected, and where each stub goes
python3 scripts/register_agents.py --host all        # register for every agent, installed or not
python3 scripts/register_agents.py --host gemini,pi  # just these
python3 scripts/register_agents.py --uninstall       # remove every stub this script wrote
```

- Command-file agents get all 9 commands; the shared-skill agents get `/cti` (its single entry point). Each stub is a short pointer to this clone's `commands/<cmd>.md` and `SKILL.md` by absolute path, so a `git pull` updates every agent at once — re-run only after moving the clone or adding a command. A same-named file you wrote yourself is never overwritten or removed.
- **[`AGENTS.md`](../AGENTS.md)** is the cross-agent runtime contract (OS detection, uv, paths). Codex auto-concatenates it from the repo root; you can also reference it from `~/.codex/AGENTS.md`.
- **MCP tools** for Codex and omp: `python3 scripts/backend/intel.py mcp --host codex|omp|all --write`. Without them every command still runs through the CLI dispatcher (Tier 2).
- **Plain ChatGPT on the web (no code execution):** there is no slash-command registry; the reasoning, query generation, and report drafting all work (load `SKILL.md`/`AGENTS.md` as instructions or Custom-GPT knowledge); only local steps (DOCX build, CLI tool runs) need a code-capable harness.

> Paths are resolved relative to the skill directory (the folder containing `SKILL.md`), so nothing assumes the Claude-specific `~/.claude/skills/` location.

### Alternative &mdash; Claude Code Desktop (macOS / Windows)

> Download: [claude.ai/download](https://claude.ai/download) &mdash; available for **macOS** and **Windows**

1. **Install Claude Code Desktop** &mdash; Download from [claude.ai/download](https://claude.ai/download) and install the app
2. **Open a terminal** &mdash; On macOS press **Cmd + Space** and type `Terminal`. On Windows open the **Start** menu and type `PowerShell`
3. **Run the installer** &mdash; Paste the [one command](#one-command-recommended) for your system and wait about 15 minutes
4. **Restart Claude Code Desktop** &mdash; Close and reopen the app
5. **Verify** &mdash; Type `/cti-status` in the chat to confirm the skill and commands loaded (or `/cti-expert` to load the skill directly)

<details>
<summary><b>System Requirements</b></summary>
| Requirement | Version | Purpose |
|-------------|---------|---------|
| [Claude Code CLI](https://docs.anthropic.com/en/docs/claude-code/overview) | Latest | **Recommended** terminal runtime |
| [Claude Code Desktop](https://claude.ai/download) | Latest | GUI runtime (macOS/Windows) |
| Node.js | ^22.23.4, ^24.22.1 or 26.12.1+ | Claude Code CLI (22+), REA 7.2.0, Camofox (22+), Pele, Archify — the installer adds the latest LTS from nodejs.org (checksum-verified) when missing or older |
| [uv](https://docs.astral.sh/uv/) | Latest | **Recommended** — bootstrapped by the installer; manages Python, venv, packages & CLI tools |
| Python | 3.12+ for the skill venv | Latest numpy / networkx need 3.12+; the installer has uv provide CPython 3.14 when the system Python is older (e.g. Ubuntu 22.04's 3.10). An existing older venv is never deleted: a replacement is built and verified beside it, packages other skills installed are carried over, the original is kept as a timestamped backup with a printed restore command (`--keep-venv` / `CTI_KEEP_VENV=1` opts out). The stdlib engine layers still run on 3.10+ |
| Go | 1.21+ (only with `--go` / `--all`) | Installed from go.dev (checksum-verified) when missing; `GOTOOLCHAIN=auto` fetches the newer toolchains the tools ask for |
| pandoc | 3.0+ | PDF/DOCX reports; the upstream release is installed when the distro's is older (Ubuntu 22.04 ships 2.9) |
| pip packages | See `requirements.txt` | Charts, diagrams, styling |
| git | Any | Downloads and updates CTI Expert; the one-command installer adds it when it is missing |

</details>

## Quick Start

> [!TIP]
> **New here, or on a fresh VPS?** The steps below take you from an empty box to a finished case. Installing takes about 15 minutes. No API keys needed for core.

```bash
# 1 — install everything (macOS, Linux, WSL), then RESTART your coding agent
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
#     (Windows PowerShell: irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex)
# 2 — investigate anything (keyless, runs to closure). In Codex the command is $cti.
/cti example.com
# 3 — optional: unlock reverse pivots + image vision
/apikeys set shodan <KEY>     # host / favicon reverse
/apikeys set gemini <KEY>     # image OCR, sign/landmark read, A-V transcription
```

Windows, `--all`, and other-agent variants (Codex · ChatGPT · Cursor · Gemini · omp · pi …): see [Installation](#installation).

### How commands work — read this first

There is **one command to remember: `/cti <target>`.** It looks at what you gave it — a domain, IP, email, username, phone, wallet, hash, or APK — and runs the right chain automatically. That's usually all you need.

Under it sit **9 registered commands** that Claude Code and every command-file agent `register.sh` wired (omp · pi · OpenCode · Gemini CLI · Qwen Code · Factory droid · Windsurf) recognize from a cold prompt in any project, with no need to load the skill first. Cursor, Copilot CLI, Codex (`$cti`) and the ChatGPT desktop app (`@cti`) get the entry point `/cti` itself:

| Command | What it does |
|---------|--------------|
| **`/cti <target>`** | **Entry point** — routes by target type and runs the whole chain |
| `/cti-recall <seed>` | *"Have I seen this before?"* — check against every prior case. **Run this first.** |
| `/cti-case <ID> <seeds>` | Full deterministic pipeline: collect → ingest → cluster → assess |
| `/cti-pivot <url\|ip>` | Collect pivot artifacts from one target |
| `/cti-cluster <domain>` | Expand & correlate an existing case |
| `/cti-check <indicator>` | False-positive control — real operator link, or shared noise? |
| `/cti-report <ID>` | Render the relationship graph + a polished PDF/DOCX |
| `/cti-status` | Health check — backend, MCP tools, API-credit balances |
| `/cti-proxy [op]` | Egress proxy / rotation pool for **all** outbound calls |

Every *other* command on this page (`/case`, `/webpivot`, `/report`, `/sweep`…) is a **convention command**: shorthand that works once the skill is loaded — via `/cti`, or by typing `/cti-expert` to open the skill directly. At a cold prompt, reach for a registered command above, or just describe your goal in plain English — it works identically.

### First 60 seconds — turn on full power

Before your first real case, run these once in Claude Code so you're not silently running keyless or degraded:

```bash
/cti-expert      # load the skill first — the four below are convention commands
/onboard         # interactive first-run guide
/capabilities    # which evidence classes are unavailable now + the free path that substitutes; flags a stale/missing REA with the npm + REA_BIN fix
/backend         # confirm Tier-1 typed MCP (117 tools) is live, not Tier-3 stateless
/apikeys status  # keyless works; add free/paid keys to unlock reverse pivots
```

### 1 &mdash; Investigate anything

```bash
/cti example.com          # domain  → full pipeline
/cti user@domain.com      # email   → breach + infrastructure + cross-platform
/cti @username            # handle  → 3000+ platform enumeration, then pivot
/cti 185.1.1.1            # IP      → ASN, co-tenancy, open ports, passive DNS
/cti ./trader.apk         # file    → static IOCs, clustered with the web infra
```

> `/cti` picks the right techniques for the target, then expands the pivot graph **to closure — no approval prompts.** Add `--deep` for parallel sub-agent fan-out, `--quick` for a single pass, or `--passive` for hostile targets (no live contact). Default output: the base bundle (Markdown + JSON + CSV + IOC bundle) plus your chosen presentation report (PDF, DOCX, HTML, or all).

### 2 &mdash; Run a case end-to-end

```bash
/cti-recall example.com               # always first — have we seen this seed before?
/cti-case CASE-0001 example.com       # full pipeline on one or more seeds
/cti-cluster CASE-0001                # expand: peers, shared indicators, TLS overlap
/cti-report CASE-0001                 # deliver: relationship graph + house report (PDF/DOCX)
```

### 3 &mdash; Guided Flows

> The commands below are **convention commands** — type them once the skill is loaded.

```bash
/flow person           # Person investigation workflow
/flow domain           # Domain reconnaissance workflow
/flow image            # Image verification workflow
```

### 4 &mdash; Targeted Reconnaissance

```bash
/sweep @username                    # Multi-vector recon on handle
/query example.com                  # 12-15 advanced search queries
/username johndoe                   # Platform enumeration (3000+)
/email-deep user@domain.com         # Deep email investigation
/subdomain example.com              # Certificate transparency + brute-force
/github-osint github.com/org/repo   # GitHub profiles, repos, code, commits, forks
/filmot subtitles '"@handle"'       # YouTube videos whose subtitles say it (keyed)
/threat-check 185.1.1.1             # IP/domain/URL threat intelligence (+ Spamhaus blocklists when keyed)
/scam-check suspicious-site.xyz     # Phishing/scam domain check
/breach-deep user@domain.com        # Multi-source breach lookup
```

### 5 &mdash; Analysis & Assessment

```bash
/exposure domain.com                # Composite risk score (0-100)
/threat-model                       # Build threat model from findings
/validate                           # Verify all findings
/coverage                           # Check investigation completeness
```

### 6 &mdash; Reporting

```bash
/report                             # Technical INTSUM report
/report brief                       # Executive summary
/brief                              # Plain-language summary
/workspace save                     # Save case workspace state (resume later)
```

### 7 &mdash; Full pipeline & full harness (deepest mode)

`/cti` is the everyday entry. For a **persisted, versioned case** that runs to convergence and correlates across every prior case, use the deep layer. Run `/backend` first — it reports the tier (Tier-1 typed MCP `intel-harness` = 117 tools → Tier-2 CLI → Tier-3 stateless); the bundled installer already provisions it (`SELF`, in-repo, no external setup).

> **`/case` already persists a versioned case — with NO extra egress on the persist step.** When `/backend` is live (Tier 1/2), a `/case` run **reuses the pivots it just collected** (it does **not** re-fetch): it writes them under `$SKILL_DIR/intel_engine/cases/<CASE-ID>/raw/` and runs the deterministic pipeline in reuse mode — `intel.py pipeline open <CASE-ID> <seeds> --no-collect` — which skips the live fetch and runs the whole chain (ingest → recall → risk → clusters → `case_graph.json` → ICD-203 `assessment.md`) over that raw. The complete versioned case lands at `$SKILL_DIR/intel_engine/cases/<CASE-ID>/` (**not your CWD**) and is correlated across every prior case. **If the case has not converged** (`intel.py convergence <ID>` reports status ≠ `converged`, or `/frontier` still lists open leads) **and** posture is active, `/case` then **auto-escalates to the `/harness` deepening loop** — keyless-first (it uses the CLI's own model), egress **hard-gated** on hostile infra (the harness `audit.py` denies outbound collection on `hostile=True`), `--no-harness` opts out. Plain `/pipeline open` (without `--no-collect`) and `/cti-case` still **collect** — they re-fetch every seed directly — so run those by hand only for a **fresh** case with no prior collection, after setting the egress posture (`/scope`, `/cti-proxy`, or `--passive` for hostile infra). Tier 3 / no host seeds → `/case` skips the handoff silently.

```bash
/cti-expert                           # load the skill first (the commands below are convention commands)
/backend                              # confirm the deep layer is live (Tier-1 = 117 MCP tools)

# A — full DETERMINISTIC pipeline (no LLM key, reproducible, persisted to cases/<ID>/)
printf "example.com\nsibling.com\n" > seeds.txt
/pipeline open CASE-0001 seeds.txt    # collect → ingest → recall → risk → cluster → ICD-203 assessment
                                      #   + MO-neighbour origin pivot · measured entitlement · IntelX auto-fire
                                      #   --free-only: no metered credits · --whois-history purchase: registrant eras
/clusters CASE-0001                   # judge by same-operator cluster, with KB-wide prevalence
/frontier CASE-0001                   # unresolved gaps: free next seeds + deferred metered leads

# B — full HARNESS (agent-driven; also auto-escalates inside /case when a case has not converged)
/harness open CASE-0001 example.com sibling.com
/harness continue CASE-0001 --depth 4 # Collect→Correlate→Assess, cross-case, until the frontier empties
/harness status CASE-0001             # status needs no key
/loop CASE-0001                       # or: collect↔assess repeatedly until it converges

/cti-report CASE-0001                 # deliver: relationship graph + house report (editorial PDF/DOCX from the case dir)
```

> **Pipeline vs harness:** `/pipeline` is the deterministic bread-and-butter chain — no LLM key, byte-reproducible. `/harness` is the **agent-driven** whole-case orchestration that reasons across cases to convergence (the deepest mode), and **auto-escalates inside `/case`** when the deterministic pipeline hasn't converged and posture is active (`--no-harness` opts out). **Keyless-first:** run interactively in Claude Code it uses the CLI's own model on your subscription (no separate LLM key); `HARNESS_BACKEND=local` (Ollama/vLLM/LM Studio, keyless) or an API key are needed only for unattended SDK `continue`. Both persist under `cases/<ID>/`; the registered cold-prompt alias `/cti-case <ID> <seeds>` runs the deterministic pipeline.

## Best Practices

Habits that keep investigations fast, cheap, and correct — most are enforced by the skill itself,
but knowing them helps.

**Running a case**
- **Start with `/cti <target>`.** It's the single entry point and routes by target type
  (domain, IP, email, username, phone, wallet, hash, APK). Don't hand-run collectors.
- **Recall before you collect.** `/cti-recall <seed>` (or Step 0 of `/cti`) is the cheapest call in
  the toolkit — it tells you if a seed is already attributed, saving credits and avoiding
  contradicting a prior assessment.
- **`--passive` for anything hostile.** The egress gate refuses a direct fetch of hostile
  infrastructure; passive mode works from Wayback/urlscan captures, so your IP never touches it.
- **Screen indicators before clustering.** `/cti-check <indicator>` (false-positive control) —
  a false merge names an innocent party; a false split loses the case.
- **`--deep` earns its cost at 3+ live seeds** (parallel sub-agent fan-out); a single seed runs
  inline.
- **`/cti-status` when something behaves oddly** — backend tier, MCP tools, and API balances in one
  shot.

**Cost & keys**
- **Two separate ledgers:** model reasoning (`/cost`) vs third-party API credits (`api_usage`) —
  never the same number.
- **Keyless by default; `/apikeys` upgrades.** Keys enrich pivots (Shodan/Censys/FOFA/…) but
  nothing requires them.

**If you're developing the skill**
- `bash scripts/install-hooks.sh` once per clone — wires the leak check as a pre-commit hook.
- `bash scripts/audit.sh` before pushing — the drift/leak/test gate (also runs in CI on every PR).
- A classification change ships **with** its test (RULE 5).

## Features

<table>
<tr>
<td width="33%" valign="top">

### Identity & People

- Person lookup — 50+ data points
- Phone — carrier, reputation, associations
- Email — accounts, breaches, infrastructure
- Username — 3000+ platform enumeration
- GitHub developer footprint — profiles, orgs, repos, commits, forks
- YouTube subtitle, title & channel-history search (Filmot)
- Social post search on nine platforms, free sources first
- Discord accounts, invites and servers, breach exposure of an ID (`/discord`)
- Backends a page calls while it loads (`/api-map`)
- Identity claim ladder L1 string &rarr; L4 named identity; handle rarity caps username pivots

</td>
<td width="33%" valign="top">

### Domain & Infrastructure

- Subdomain enumeration via CT logs
- CMS, CDN, analytics fingerprinting
- DNS forensics & WHOIS deep/reverse
- Traffic analysis & audience demographics
- ICP filing &rarr; PRC entity + sibling-domain pivot
- IBAN/bank-account validation & attribution
- Passive edge/VPN appliance scan &rarr; KEV matches + patch lag
- Spamhaus blocklists via HTTPS — listed now on ZEN, AUTHBL, DBL, ZRD
- Supplier map from SPF/MX/NS/TXT/CNAME/cert evidence

</td>
<td width="33%" valign="top">

### Analysis & Verification

- Face search (FaceCheck.id) & reverse image (TinEye)
- Image forensics (FotoForensics, Forensically)
- AI photo geolocation (picarta.ai, GeoSpy)
- Document/email metadata forensics
- Google Docs identity extraction
- 100+ paste sites & breach DBs
- Likelihood-banded judgments, 5W1H coverage, ACH
- Organisation risk by domain (ten analyst-rated domains)
- Chain of custody — sealed captures, custody log, fixity checks
- Research-grounded procedures & evaluation hygiene
- Actor Threat Score & Severity Tier Matrix (P1–P4)
- Emerging-threat response workflow
- Operator tempo (lead-only) & 67 linked hunt queries
- REA 7.2.0 — complete results from REA (`--detail complete`), nothing left in REA's cache
- Yamato hunt handoff — 389 ATT&CK techniques &rarr; Hayabusa/Suzaku rules + Senrigan hunts (link-only)

</td>
</tr>
<tr>
<td width="33%" valign="top">

### WiFi, Geo & Transport

- SSID/BSSID lookup via Wigle.net
- W3W, Plus Codes, MGRS, Street View
- Aircraft tracking (ADS-B Exchange, Flightradar24)
- Vessel tracking (Marine Traffic, VesselFinder)
- Vehicle VIN lookup & plate recognition

</td>
<td width="33%" valign="top">

### Security Auditing

- Cloud audit (AWS/GCP/Azure)
- OWASP Top 10 source code review
- CVE & supply chain vulnerability checks
- LLM/agent/MCP prompt injection audit
- Windows logging baseline — audit setting & log size per telemetry need

</td>
<td width="33%" valign="top">

### Reporting & Export

- INTSUM, executive brief, plain-language
- DOCX with charts, diagrams, timelines
- Save/load case workspaces
- Legal, journalist, HR, threat analyst formats
- Reversible PII redaction for external sharing
- Relationship card maps — person, threat landscape, suppliers
- Key findings, partner exposure, threat events, "checked — nothing found"
- STIX 2.1-conformant IOC bundle, TLP 2.0 markings
- Actor threat-profile report — attribution with likelihood, confidence, dissent
- "Windows audit setting" printed per actor-profile telemetry priority

</td>
</tr>
</table>

## AEAD Case Lifecycle

Every investigation follows four automated phases:

```
                         ╭──────────────────────────────────────╮
                         │         AEAD CASE LIFECYCLE          │
                         ╰──────────────────────────────────────╯

   ┌─── ACQUIRE ────────────────────────────────────────────────────────┐
   │  Collect raw data via /sweep, /query, /username, /phone, etc.     │
   │  Database search, enumeration, collection gap logging             │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── ENRICH ─────────────────────────────────────────────────────────┐
   │  Expand leads via /branch, /crossref, /link-subjects, /signatures │
   │  Shared identifier detection, relationship mapping                │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── ASSESS ─────────────────────────────────────────────────────────┐
   │  Score & verify via /exposure, /threat-model, /validate, /coverage│
   │  Risk scoring, completeness check, evidence chains                │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── DELIVER ────────────────────────────────────────────────────────┐
   │  Package output via /report, /brief, /render, /workspace save     │
   │  Auto-saves .md, .html, .json, .csv + IOC set                     │
   └────────────────────────────────────────────────────────────────────┘
```

> Run `/progress` at any point to see current phase and pending tasks.

### Workflow diagrams

**End-to-end tool &amp; skill flow** — one `/cti` call runs recall, intake, an optional Quarry reuse, collection, the cross-type enrich loop (paid pivots auto-approved by default; `--review` for per-round approval), assessment and delivery across both layers: 9 registered commands and 60 techniques in Layer 1, and 117 harness `@tool`s over the vendored `intel_engine` (claude, codex, omp or any OpenAI-compatible backend):

<div align="center">
<img src="../assets/workflow-skills.svg" alt="cti-expert end-to-end tool and skill flow — sequence diagram across both layers" width="900">
</div>

**Full `/cti` · `/case` pipeline (AEAD)** — a recursive Acquire → Enrich → Assess → Deliver loop: every collector records a per-layer outcome (a failed layer is re-runnable, never "empty"), free pivots with 25 hits or fewer run on their own, metered or oversized pivots go through `proposal.json` — auto-approved in the default AUTO mode, waiting for approval under `--review` — and only owner-linked results become new seeds:

<div align="center">
<img src="../assets/workflow-case.svg" alt="cti-expert /case pipeline (AEAD)" width="820">
</div>

**`/webpivot` + correlation + premium API-key flow** — a keyless baseline always runs, plus the free-keyed ChongLuaDao, Validin and Webamon; metered engines join only when their key is set and `--free-only` / `no_spend` is off; usage thresholds warn but never block, so a vendor's HTTP 402/429 is the only limit:

<div align="center">
<img src="../assets/workflow-apikeys.svg" alt="cti-expert /webpivot + correlation + API-key workflow" width="820">
</div>

<sub>Sources: <a href="../workflow-skills.puml"><code>workflow-skills.puml</code></a> · <a href="../workflow-case.puml"><code>workflow-case.puml</code></a> · <a href="../workflow-apikeys.puml"><code>workflow-apikeys.puml</code></a> — rendered with <a href="https://plantuml.com">PlantUML</a> to <b>SVG</b> in <a href="../assets/"><code>assets/</code></a> (vector, so it stays sharp at any zoom and needs no Git-LFS). Re-render after editing a source:</sub>

```bash
plantuml -tsvg -o assets workflow-case.puml workflow-apikeys.puml workflow-skills.puml
# add -tpng if you need raster copies for slides
```

<sub>See also the <a href="../handbook/api-keys.md">API-keys &amp; webpivot guide</a>.</sub>

## Command Reference

> The tables below are **convention commands** — the full technique vocabulary, available once the skill is loaded (via `/cti` or `/cti-expert`). The 9 registered entry commands (`/cti`, `/cti-recall`, `/cti-case`…) are in [Quick Start](#quick-start) above. For the authoritative reference, see **[SKILL.md](../SKILL.md)**.

<details>
<summary><b>Acquire</b> — Data collection commands</summary>
| Command | Purpose |
|---------|---------|
| `/case [target]` | Full pipeline — every applicable technique (**alias of `/cti`**; prefer `/cti`) |
| `/sweep [target]` | Multi-vector recon (person/domain/org/username/email/IP) |
| `/query [subject]` | 12-15 advanced search operator queries |
| `/username [handle]` | 3000+ platform enumeration |
| `/phone [number]` | Carrier lookup, reputation, associations |
| `/email-deep [email]` | Accounts, breaches, infrastructure |
| `/subdomain [domain]` | CT logs + passive enumeration |
| `/github-osint [target]` | GitHub user/org/repo profiles, code, commits, forks |
| `/filmot [mode] [query]` | Filmot — YouTube subtitles/auto-captions, titles (unlisted included), channel lookup and rename history (needs key; mentions only, never attribution) |
| `/social-search [text]` | Public social posts that carry a handle, wallet, domain or phone; free sources first, paid ones only when needed (mentions only, never attribution) |
| `/discord [id\|invite\|name\|text]` | Discord account, invite or server; free sources first, CordCat and DisDog with a key (leads only, never attribution) |
| `/api-map [url]` | Backend servers and paths a page calls while it loads (one page load, nothing clicked or replayed) |
| `/cld [target]` ⭐ | ChongLuaDao first-party premium — URL/AI/IoC/breach/CVE verdicts; client talks only to CLD, CLD fetches server-side (needs key) |
| `/threat-check [target]` | IP/domain/URL/hash threat intelligence — keyless feeds, Spamhaus blocklists (ZEN/AUTHBL/DBL/ZRD) when keyed, Spamhaus Intelligence API as the fallback |
| `/free-feeds [target]` | Local OpenPhish (off by default, `CTI_OPENPHISH_OPT_IN=1`) and Feodo Tracker feeds only — no other reputation sources |
| `/breach-deep [email]` | Multi-source breach lookup |
| `/breach-names [email]` | Breach names and dates from XposedOrNot, no key (sends the address to a third party, so only when you ask) |
| `/tor-history [ip]` | Was this IP a Tor relay on a date (yes / no / unknown) |
| `/traffic [domain]` | Popularity rank from Tranco, plus the NetAPI Top 1M with `--netapi` |

</details>

<details>
<summary><b>Enrich</b> — Lateral expansion commands</summary>
| Command | Purpose |
|---------|---------|
| `/branch [data]` | Lateral expansion (email&rarr;username, username&rarr;email, etc.) |
| `/crossref` | Shared identifier detection across subjects |
| `/link-subjects [A] [B]` | Define connection between subjects |
| `/show-connections` | Display logged connections |
| `/graph` | Full ASCII subject relationship map |

</details>

<details>
<summary><b>Assess</b> — Scoring & verification commands</summary>
| Command | Purpose |
|---------|---------|
| `/exposure [target]` | Composite risk score (0-100) |
| `/threat-model` | Build threat model from findings |
| `/validate` | Verify finding evidence chains |
| `/coverage` | Check investigation completeness |
| `/c2pa [file]` | Read an image's or video's Content Credentials locally (absent proves nothing) |
| `/egress-report [case]` | What a case exposed of you: proxied or direct, DNS, hosts, and a grade |
| `/opsec` | OPSEC checklist for the current case |

</details>

<details>
<summary><b>Deliver</b> — Report generation commands</summary>
| Command | Purpose |
|---------|---------|
| `/report` | Technical INTSUM report |
| `/report brief` | Executive summary |
| `/brief` | Plain-language summary |
| `/workspace save` | Persist case workspace state (resume later) |

</details>

<details>
<summary><b>Web-Infra Pivoting & Correlation</b> — infrastructure & same-operator analysis</summary>
| Command | Purpose |
|---------|---------|
| `/webpivot [url]` | Extract favicon/tracker/wallet/SaaS-operator artifacts &rarr; ranked pivot queries (Shodan/FOFA/urlscan). Flags: `--rank`, `--cert`, `--graph`, `--history`, `--whois` |
| `/rank-relations` | Score + rank same-operator relations across pages (weighted signals, noise-filtered, clustered) |
| `/cert-pivot [domain]` | Find other hosts serving the same TLS cert + SAN siblings (keyless; Shodan/Censys with keys) |
| `/pivot-suggest` | Rank "what to pivot next" from findings (leet/variant/temporal/domain clusters, **CJK pinyin + Traditional + company-stem**) |
| `/crypto-balance [addr]` | On-chain balance + lifetime flow for a wallet, valued at spot |
| `/iban [value]` | Validate + decompose a bank account (mod-97, BBAN split, bank code, mule signals) |
| `/email-hygiene [email]` | Grade an email domain 0-100 + A-F (disposable/MX/free/role) |
| `/sensitive-paths [list]` | Classify a Wayback/URL list for exposed paths (.git/.env/backups/configs) |
| `/appliance-scan [domain\|ip]` | Passive edge/VPN appliance fingerprint &rarr; CISA KEV matches + patch lag after a verified advisory; the target is never contacted. **CRITICAL** only on an analyst-confirmed version, otherwise TENTATIVE |
| `/suppliers <CASE> --subject <apex>` | The subject's supplier map from stored raws (TXT tokens, SPF, MX, NS, CNAME chains, cert issuer, document metadata) &rarr; `cases/<id>/suppliers.json`; a relationship of the subject, never an operator link |

</details>

<details>
<summary><b>China / Sinophone Recon</b> — ICP filings, PRC registries, CN indexes</summary>
| Command | Purpose |
|---------|---------|
| `/icp [domain\|serial]` | ICP filing &rarr; registered PRC entity + licence no.; reverse the **licence serial** to sibling domains under one filing |
| `/cn-corp [name\|USCC]` | GSXT &rarr; TianYanCha/QCC/Aiqicha &rarr; 信用中国 chain: officers, shareholders, subsidiaries, UBO, revoked-status flags |
| `/dork-sweep [t] --baidu` | Baidu tier — tiers 1&ndash;4 (Google/Bing/DDG) index almost no CN-hosted content |
| `/pivot-suggest --cjk` | Pinyin, Simplified&harr;Traditional and company-name-stem variants |

Registries needing mainland egress (TianYanCha/QCC/Aiqicha) are logged as **collection gaps**, never blockers.

</details>

<details>
<summary><b>Reporting Hygiene</b></summary>
| Command | Purpose |
|---------|---------|
| `/redact [file]` | Shareable report variant — stable `[EMAIL_1]` placeholders + reversible JSON map (`.md`/`.json`/`.csv`). Opt-in; the base data bundle stays unredacted |
| `/hash-id [hash]` | Identify a hash's algorithm before lookup — file hash vs credential material |

</details>

<details>
<summary><b>Deep Pipeline &amp; Knowledge Base</b> — built-in (vendored <code>intel_engine</code>)</summary>
Built into the skill under `intel_engine/` (`intel_engine/harness/`, `tools/`, `knowledge/`, `cases/`). `/backend` resolves to SELF — no setup. Install the deep-layer deps once: `uv venv && uv pip install -r requirements.txt`. See [connectors/intel-backend.md](../connectors/intel-backend.md).

| Command | Purpose |
|---------|---------|
| `/backend` | Detect the backend and report the tier — Tier 1 (typed MCP) → Tier 2 (CLI) → Tier 3 (stateless). `/backend check` shows the full resolution trail |
| `/kb [query]` | Query the shared knowledge base — stats, entity/cluster/shared-indicator lookup, confirmed-operator ledger |
| `/recall [seed]` | *"Have I seen this before?"* — check a seed against every prior case before collecting |
| `/risk [case]` | Score a case's hosts for NRD / bulletproof-hosting / money-trail red flags |
| `/reverse-whois [email\|name]` | Reverse-WHOIS a registrant → high-value pivots only (privacy/bulk filtered) |
| `/cert-overlap [d1 d2 …]` | KB-aware TLS/SAN same-operator verdict across domains |
| `/reference [check\|add\|list]` | False-positive control ledger — BENIGN vs SIGNAL fingerprints |
| `/harness [open\|continue\|status]` | Agent-driven whole-case orchestration — persistent, versioned, cross-case to convergence; **auto-escalates inside `/case`** (keyless-first) |
| `/graph --render` | IntelGraph publication-quality case-graph render → PNG/SVG |
| `/report pdf` | IntelReport pandoc render of an assessment → polished PDF/DOCX |
| `/binary [file\|url]` | Static IOC extraction from a scam APK/exe (signing cert, package, C2 hosts, wallets) → clusters with web infra |

All backend commands dispatch through `scripts/backend/intel.py` at Tier 2 (or the typed MCP tool at Tier 1); absent → they degrade to a note.

</details>

## Skill Tiers

Output density and automation adapt to your proficiency. **Switch tiers any time — the output changes immediately:** `/novice` enters Novice, `/novice off` gives you Specialist, and Practitioner is the default in between.

<table>
<tr>
<th width="33%">Novice</th>
<th width="33%">Practitioner</th>
<th width="33%">Specialist</th>
</tr>
<tr>
<td valign="top">

Low-jargon mode, step-by-step guidance, pre-built templates for due diligence, background checks, security reviews.

**Switch:** `/novice`

**Try:** `/flow person`, `/flow domain`, `/template list`

</td>
<td valign="top">

Advanced search operators, manual pivot expansion, custom threat modeling, guided flows with explanation.

**Switch:** default — no command

**Try:** `/query [target]`, `/branch [data]`, `/crossref`, `/threat-model`

</td>
<td valign="top">

Raw technique access, custom evidence weighting, CONTESTED finding resolution, direct database queries.

**Switch:** `/novice off`

**Try:** `/username [handle]`, `/email-deep [email]`, `/secrets [target]`, `/threat-check [target]`

</td>
</tr>
</table>

## Technique Catalog

<details>
<summary><b>60 techniques</b> — click to expand full catalog</summary>
| Technique | Coverage | API Key Required? |
|-----------|----------|-------------------|
| `fx-metadata-parsing.md` | EXIF, email headers, document forensics | No |
| `fx-image-verification.md` | Image authenticity, provenance, reverse search | No |
| `media-vision-analysis.md` | Content of image / document / audio-video evidence — OCR, logos, landmarks, faces, transcripts → new seeds | Optional (vision + transcription need a Gemini key via `multix`) |
| `fx-breach-discovery.md` | Breach database + paste site enumeration | Optional (HIBP bulk, DeHashed paid) |
| `fx-http-fingerprint.md` | HTTP signature analysis, server fingerprinting | No |
| `fx-leak-monitoring.md` | Leak and breach monitoring automation | Mixed (IntelligenceX/Shodan paid) |
| `fx-dns-cert-history.md` | Historical DNS + SSL/TLS certificate timeline | No |
| `fx-document-forensics.md` | PDF/Office authorship, creation chain, hidden content | No |
| `fx-network-mapping.md` | Network topology, entity graph construction | No |
| `username-osint.md` | 3000+ platform enumeration | No |
| `phone-osint.md` | Carrier lookup, VoIP, FreeCNAM, WhoCalld | No |
| `email-osint.md` | Deep email investigation, breach history | No |
| `people-records-global.md` | Public civil, court, electoral and corporate records by region to corroborate one identity claim; registry craft (file-number dating, refused registers, negative checks); Vietnam judgments, ID structure, tax register | Mostly no (some registers need a free account or charge per record) |
| `threat-intel.md` | GreyNoise, AbuseIPDB, OTX, VirusTotal, CIRCL CVE, NVD | Optional (VT/URLScan free keys) |
| `web-traffic-analysis.md` | SimilarWeb, Semrush estimation | No |
| `domain-advanced.md` | CT logs, Amass, Subfinder, passive enum | No |
| `social-media-platforms.md` | Twitter/X, Discord, Strava, BlueSky, ShareTrace, Reddit, Instagram, TikTok, Telegram | Partial (CordCat, DisDog need keys) |
| `image-forensics-and-face-search.md` | FaceCheck.id, TinEye, FotoForensics, Forensically, picarta.ai, GeoSpy, Pic2Map | No |
| `blockchain-investigation.md` | Blockchair, Etherscan, WalletExplorer, OXT.me, Chainabuse, Breadcrumbs | Optional (Etherscan API for bulk) |
| `drainer-investigation.md` | Wallet-drainer pages — Web3 page surface → suspected drainer pattern → kit-rung leads, never an operator name | No |
| `fiat-payment-osint.md` | IBAN mod-97 + BBAN decomposition, BIC, VietQR/NAPAS BIN, card BIN, account-reuse pivot | No |
| `china-recon.md` | ICP filings, GSXT/信用中国/TianYanCha/QCC/Aiqicha, USCC, Quake/ZoomEye/FOFA, Baidu dorking, CJK variants | Partial (CN indexes need free keys; aggregators need CN egress) |
| `transport-tracking.md` | ADS-B Exchange, Flightradar24, Marine Traffic, VesselFinder, VIN decode | No |
| `darknet-investigation.md` | Ahmia.fi, onionsearch, DarknetLive, ransomwatch | No |
| `advanced-geolocation-techniques.md` | W3W, Plus Codes, MGRS, Overpass Turbo | No |
| `wifi-ssid-osint.md` | Wigle.net SSID/BSSID geolocation | Free account (Wigle API) |
| `web-dns-forensics.md` | Zone transfers, GitHub, Telegram, WHOIS | Optional (WHOIS API) |
| `scam-check.md` | Phishing/scam domain verification | No |
| `ioc-export.md` | IOC export (STIX 2.1, flat list) | No |
| `cloud-audit.md` | AWS/GCP/Azure IAM, network, compute audit | No |
| `dependency-audit.md` | CVE, supply chain, CI/CD security | No |
| `disk-forensics.md` | Sleuth Kit, file carving, artifact recovery | No |
| `incident-triage.md` | NIST 800-61, containment, IOC extraction | No |
| `owasp-audit.md` | OWASP Top 10 source code review | No |
| `prompt-injection-audit.md` | LLM/agent/MCP security assessment | No |
| `fx-visitor-intelligence.md` | Visitor stats, tech stack, geo analysis | No |
| `fx-social-topology.md` | Social graph construction and analysis | No |
| `fx-geolocation.md` | GPS, W3W, Plus Codes, MGRS, Street View | No |
| `secret-scanning.md` | Credential/secret detection in code | Optional (GitHub token for GitDorker) |
| `github-osint.md` | GitHub profile, org, repo, code, commit, fork, and collaboration recon | Optional (GitHub token for higher API limits) |
| `fx-email-header-analysis.md` | Email header analysis, SPF/DKIM | No |
| `fx-edge-appliance-recon.md` | Edge/VPN appliance fingerprint → CISA KEV/CVE catalog + port-risk matrix + passive patch-lag inference (scan-index uptime → "no reboot since", announced build → lag after a verified advisory) | No (Shodan/Censys optional) |
| `fx-saas-identity-recon.md` | SaaS tenancy (DNS-TXT) + IdP fingerprint + API/GraphQL/spec discovery | No |
| `fx-supplier-exposure.md` | Supplier map from collected DNS/mail/cert/document evidence (`wp_suppliers.py` → `cases/<id>/suppliers.json`) + per-supplier third-party risk: public breaches, KEVs in supplier products, stealer infections among supplier staff. A supplier is a relationship of the subject, never an operator link | No |
| `web-pivot.md` | Web-infra pivoting — favicon mmh3, tracker/wallet/SaaS-operator artifacts → ranked pivots | Optional (premium keys upgrade tiers) |
| `whois-universal.md` | Universal multi-TLD WHOIS cascade — gTLD/ccTLD (.vn/.th/.sg/.kr), reverse & historical | Optional (Whoxy/WhoisXML for reverse/history) |
| `web-collection.md` | Adaptive web collection — static fetch → Camofox render → Cloudflare escalation | No |
| `camofox-browser.md` | Interactive browser collection — Camofox CLI, accessibility-tree snapshots, screenshot evidence | No |
| `agentflow-enrichment.md` | Parallel DAG enrichment orchestration for 3+ subjects | No |
| `microsoft-tenant-recon.md` | M365/Azure tenant recon — tenant ID, federation, MDI, SharePoint | No |
| `stealer-log-analysis.md` | Infostealer-log triage — family ID, victim-vs-operator profiling, cross-log correlation, IOC | No |
| `fx-dork-sweep.md` | Zero-auth dork sweep — Telegram ecosystem, doc-hosts, filetype families | No |
| `fx-document-leak-hunt.md` | 18-platform document-leak hunt with severity classification | No |
| `phishing-domain-survival.md` | Registration/DNS strategy → maliciously-registered vs compromised + survival outlook (eCrime 2026 "Built to Last?") | No |
| `clickfix-clipboard-hijack.md` | ClickFix / PasteJacking clipboard-hijack detection + `-enc` decode → C2 IOCs (eCrime 2026 "PasteJacked") | No |
| `visibility-aware-html.md` | Hidden credential forms / off-origin links / off-screen brand text (eCrime 2026 "Visibility-Aware HTML Analysis") | No |
| `apk-permission-scope.md` | APK permission-scope risk scoring — on-device-fraud permission combos, capability≠guilt (eCrime 2026 "The 'Allow' Reflex") | No |
| `kit-template-attribution.md` | Phishing kit/template structural fingerprint + similarity; commodity-template match graded as noise (eCrime 2026 tree-structured attribution) | No |
| `renderer-confirmation.md` | Renderer-level confirmation of ClickFix + visibility (runtime clipboard / computed-hidden → reconcile); renderer optional (eCrime 2026 PasteJacked + Visibility-Aware HTML) | No |
| `phishtrace-dynamic-features.md` | Runtime-trace phishing characterization → verdict + exfil IOCs; thin trace on a flagged page = cloaked (eCrime 2026 "PhishTrace") | No |

</details>

## Report Formats

You never have to ask for output. Every `/report`, `/brief`, and `/case` writes the full set automatically — one interactive web page to explore the case, plus machine-readable files for tooling and evidence. Need to share a report outside your team? Add `--redact` and PII is swapped for stable placeholders (and can be reversed later).

<table>
<tr>
<td width="50%" valign="top">

### 🌐 Interactive HTML report — *the one you'll actually read*

A single self-contained file — no internet, no server, opens in any browser.

- **Overview** — the summary, the case's connections, its events over time, and its findings by severity and confidence
- **Network graph** — drag, zoom, point at an entity to light up its links, click it for the details
- **Topology & timeline** — a map of the infrastructure and every dated event
- **Indicators** — every IOC, contact, handle, and wallet, ready to copy
- **Navigation** — search, dark and light theme, print to PDF

</td>
<td width="50%" valign="top">

### 📄 Markdown · JSON · CSV · IOC bundle — *for tooling & evidence*

The same case, in formats other tools can read.

- **Markdown** — the written report: INTSUM, executive brief, plain-language, or legal
- **JSON** — structured case data to feed pipelines and other tools
- **CSV** — findings and indicators, ready for a spreadsheet or SIEM
- **IOC bundle** — STIX 2.1, flat list, CSV, and JSONL of every selector
- **Word (.docx) / PDF** — pick at the prompt (choice **a**/**b**/**d**) or `/report legal`; cover page, table of contents, charts

</td>
</tr>
</table>

**Every report variant is one command** — the base data bundle (`.md` · `.json` · `.csv` · IOC bundle: `.stix.json`/`.txt`/`.csv`/`.jsonl`) saves automatically on every `/report`, `/brief`, and `/case`, then you're asked which presentation report to render: **(a) PDF · (b) DOCX · (c) HTML · (d) all**; when HTML is among them, one more confirmation shows what the Archify **Blueprint** would embed (`cti_archify.py --plan`) and lets you pick Auto / force / off before the file is written (`--yolo`/guided-auto skip both prompts and default to HTML with Blueprint in Auto). The variants below pick a specific format or audience:

| Command | Format | Best for |
|---------|--------|----------|
| `/report html` · choice **c**/**d** | Interactive HTML *(primary human-facing deliverable)* | Everyone — analysts to execs |
| `/report` | Technical INTSUM (Markdown) | Analysts, security teams |
| `/report brief` | Executive brief | Decision-makers, management |
| `/brief` | Plain-language summary | Non-technical stakeholders |
| `/report legal` | Legal evidence format *(defaults to all: PDF + DOCX + HTML)* | Attorneys, compliance teams |
| `/report journalist` | Source-citation-heavy | Reporters, media |
| `/report json` · `/report csv` | JSON · CSV export | Pipelines, spreadsheets, SIEM |
| `/report ioc` | IOC / selector bundle (STIX 2.1 · flat · CSV) | SIEM / TIP ingest, threat-intel sharing |
| `/report docx` · `/report pdf` · choice **a**/**b**/**d** | Word / PDF document *(charts, cover, TOC)* | Formal sharing |
| `/cti-report <ID>` | **House report** — editorial PDF/DOCX composed from the case dir *(charts, landing-page captures, dossiers, Appendices A–E)* | Polished, publication-grade case deliverable |

<sub>Generated by <code>scripts/build_report_data.py</code> (report JSON) · <code>scripts/generate-cti-html.py</code> (HTML) · <code>scripts/generate-cti-iocs.py</code> (IOCs) · <code>scripts/generate-cti-docx-hybrid.py</code> (dashboard DOCX) · <code>intel_engine/tools/house_report.py</code> + <code>intel_engine/IntelReport</code> (house PDF/DOCX)</sub>

## Architecture

<details>
<summary><b>Project structure</b> — click to expand</summary>
cti-expert is **one skill, two layers** — a broad *collector* plus a vendored, self-contained *deep pipeline*. `STRUCTURE.md` is the authoritative map.

```
cti-expert/
├── SKILL.md                    The single skill entrypoint — commands & tradecraft
├── README.md                   This file  ·  README.vi.md · README.zh-CN.md
├── STRUCTURE.md                Authoritative layout + anti-drift rules
├── AGENTS.md                   Cross-agent runtime contract (every AGENTS.md-aware coding agent)
├── CLAUDE.md                   Contributor rules (loads only when building the repo)
│
├── commands/                   9 registered slash commands — work from a cold prompt
│   ├── cti.md                  /cti — the entry point, routes by target type
│   ├── cti-recall.md · cti-case.md · cti-pivot.md · cti-cluster.md
│   └── cti-check.md · cti-report.md · cti-status.md · cti-proxy.md
│
│  ── LAYER 1 · Broad collector — cti-expert's own tools ──────────────
├── scripts/                    Collectors, backend dispatcher, report generators
│   ├── backend/                backend.py (tier resolver) · intel.py (T2 CLI dispatch)
│   ├── webpivot/               pivot_extract · cert_pivot · wayback_* · rank_relations …
│   ├── osint/                  18 keyless-first CLIs behind the SKILL.md commands — hash_id · vuln_check · username_enum · phone_osint · github_osint · reputation_check · cn_recon · kb_crossref · case_drift …
│   ├── build_report_data.py    Case dir → REPORT.json (deterministic report bridge)
│   ├── generate-cti-html.py    Interactive, offline, self-contained HTML report
│   ├── generate-cti-iocs.py    IOC / selector export (STIX 2.1 · flat · CSV · JSONL)
│   ├── generate-cti-docx-hybrid.py   Dashboard DOCX/PDF (charts, diagrams, cover page)
│   ├── iban_analyze.py · redact.py · stealer_log_parse.py · pivot_orchestrator.py
│   ├── register.sh · register_agents.py   /cti for Claude Code · every other coding agent
│   ├── install.sh · install.ps1      All-in-one cross-platform installer
│   ├── autoupdate.py           Background update of the skill and its tools when due (daily; CTI_AUTOUPDATE=0 off)
│   └── audit.sh · leakcheck.sh · install-hooks.sh   Drift · leak · pre-commit gates
│
├── techniques/                 60 collection techniques (the OSINT tradecraft)
├── handbook/                   Pivot artifacts, API keys, operator queries, analytic standards
├── engine/                     Case data-model design docs (schema, findings, pivot logic)
├── analysis/ · validation/     Pattern & exposure engines · QA + coverage matrices
├── experience/                 UX — skill tiers, guided flows, case templates
├── workflows/ · guides/        Professional use-case guides · worked walkthroughs
├── connectors/                 intel-backend · Maltego · Notion · Obsidian export
│
│  ── LAYER 2 · Deep pipeline — vendored, self-contained ──────────────
└── intel_engine/               Collect → Correlate → Assess pipeline + knowledge base
    ├── harness/                Pipeline brain — orchestrator.py · mcp_server.py · tools.py (117 @tool)
    ├── tools/                  intel.py (deterministic pipeline) · house_report*.py · case_state · kb/ (KB + correlation)
    ├── WebPivot/               Canonical collector — pivot_extract · wp_* vendor clients · enrich_live
    ├── IntelGraph/             Publication-quality case-graph rendering (PNG/SVG)
    ├── IntelReport/            Pandoc render of the composed house report → PDF/DOCX
    ├── IntelAnalysis/          Correlation, attribution, confidence calibration
    ├── IntelShare/             MISP export · stage · publish (two separate decisions)
    ├── Engage/                 Login detection · synthetic persona · gated members-area harvest
    ├── BinaryPivot/            Static IOC extraction from a scam APK / exe · ANY.RUN lookup + gated submit
    └── knowledge/ · cases/     Local runtime data — gitignored, never committed
```

</details>

## Professional Workflows

| Workflow | Audience | File |
|----------|----------|------|
| **Journalist Source Verification** | Reporters, fact-checkers | `workflows/wf-journalist.md` |
| **HR Screening** | HR professionals, recruiters | `workflows/wf-hr-screening.md` |
| **Cyber Threat Intelligence** | Security analysts, IR teams | `workflows/wf-threat-analyst.md` |
| **Emerging-Threat Response** | CTI analysts answering a CVE, advisory, campaign or actor trigger | `workflows/wf-emerging-threat.md` |
| **Private Investigator** | Licensed PIs, legal teams | `workflows/wf-private-investigator.md` |

> Activate with `/flow [type]` for interactive guided prompts.

## Plugin disclosure — what it runs, sends and fetches

Installing CTI Expert as a plugin (or cloning it) gives Claude Code the following. Nothing here runs until you invoke a command, start a session, or approve a tool call — except the automatic update, which a session start, a command or the MCP server starts in the background once a day (see below; `CTI_AUTOUPDATE=0` turns it off).

**Local processes it starts**

- **Hooks** (`hooks/hooks.json`, all `python3`):
  - `leakguard.py` — before `Write` / `Edit` / `NotebookEdit`, blocks a write that would put case data (operator e-mails, case domains, case IDs) into a tracked file.
  - `actionguard.py` — before `Bash` and MCP tool calls, asks for confirmation on outbound actions (sandbox detonation, account creation, MISP publishing).
  - `sessionguard.py` — at session start, reports which backend tier is available, whether the MCP tool count changed, and the result of the last automatic update, and starts an update when one is due. It writes `intel_engine/MEMORY/hook_state.json`.
- **MCP server** `intel` — `intel_engine/harness/mcp-server`, a bash shim that runs `mcp_server.py` (stdio JSON-RPC) under the skill venv. It only runs locally.
- **Scripts** under `scripts/` and `intel_engine/` that the skill tells Claude to run (collection, knowledge base, report rendering). `scripts/install.sh` installs Python packages with uv and pip, the Camofox browser from npm, and can add optional binaries (pandoc, Graphviz, Node.js). It runs when you run it, and through the automatic update.
- **Automatic update** — `scripts/autoupdate.py`, checked by the SessionStart hook, the `scripts/backend/intel.py` dispatcher and the MCP server. When due (24 h after the last good run, 6 h after a failed one) it brings a Git copy of CTI Expert to the newest version of its `main` branch, re-runs the installer with the opt-in groups this machine already uses, runs `scripts/register.sh` when the commands changed, then `scripts/smoke-test.sh` when that script and Bash are present, in the background at low priority, capped at 3 hours. It never overwrites a file you edited, and it takes back a version that does not start. A plugin's own code is updated by Claude Code instead. Logs in `intel_engine/MEMORY/autoupdate/`, state in `intel_engine/MEMORY/autoupdate.json`; `CTI_AUTOUPDATE=0` turns it off.

**Network destinations — only for a target you give it**

- **The target itself** — the pages, DNS records and TLS certificates of the domain, URL or IP under investigation. A hostile target is fetched only passively or through your configured proxy.
- **Keyless public sources** — certificate transparency (crt.sh), RDAP/WHOIS (the ChongLuaDao WHOIS endpoint for `.vn`), the Internet Archive Wayback Machine, passive DNS (CIRCL, HackerTarget), AlienVault OTX, urlscan.io search, CIRCL cve-search and NVD, Shodan InternetDB, GLEIF, Tranco, ScanMalware page-source search (`CTI_SCANMALWARE=0` turns it off), the PullPush Reddit archive (`CTI_PULLPUSH=0` turns it off), abuse.ch Feodo Tracker, Tor Metrics (ExoneraTor, Onionoo), PGP keyservers, public blockchain explorers, public container registries, and the search engines queried by `search_pivot`. With a proxy configured, DNS lookups go through it to Google and Cloudflare DNS-over-HTTPS. Asked only when you say so: XposedOrNot (`/breach-names`), the NetAPI Top 1M (`/traffic --netapi`) and OpenPhish (`CTI_OPENPHISH_OPT_IN=1`).
- **Keyed vendors — only when you add their key to `.env`**. Each receives only the selector you are pivoting on. [`scripts/apikeys/registry.json`](../scripts/apikeys/registry.json) maps keys to what they unlock. They include ANY.RUN, Censys, Cert Spotter, ChongLuaDao, UK Companies House, DNSlytics, Filmot, FOFA, GrayHatWarfare, Hudson Rock, Hunter.how, Intelligence X, IPinfo, Monid (which passes the search on to the vendor behind each endpoint), Netlas, OpenCorporates, OSINT Industries, CIRCL Passive DNS, PublicWWW, Quake, Quarry, SecurityTrails, SerpApi, Shodan, SocialListeningAPI, Spamhaus (blocklists via HTTPS and the Intelligence API), Telegram (your own research account), THINKPOL, urlscan.io, Validin, VirusTotal, AbuseIPDB, Webamon, WhoisXML, WiGLE and ZoomEye. `--free-only` (or `no_spend` in a case scope) turns off every metered call.
- **Update sources — only through the installer** (yours or the automatic update): this repository on GitHub, PyPI, npm, nodejs.org, go.dev and the Go module proxy, and GitHub releases; each downloaded archive is checked against its upstream checksum.
- **Gated outbound actions** — detonating a sample in ANY.RUN or Webamon, creating an account on a target (`engage_account`, which may use a public temporary-mail or SMS service), and pushing or publishing to MISP. Each tool refuses without explicit confirmation, and `actionguard.py` asks again.

**What it never does**: no telemetry and no analytics, and nothing is sent to the author. API keys are read from your environment or the gitignored `.env` and go only to the vendor they belong to. Case data stays on disk: in a clone under `intel_engine/cases/`, `intel_engine/knowledge/` and `intel_engine/MEMORY/`, all gitignored; in a plugin install under the data root `~/.config/cti-expert/` (or `$CTI_DATA_HOME`), linked from those paths.

> [!IMPORTANT]
> **ANY.RUN lookups are read-only; case binary submissions are automatic when keyed.** `/cti` downloads APK/installer links to `cases/<case>/bin/`, runs static analysis and, when `ANYRUN_API_KEY` is set in a spending run, submits each complete file. **In the default automatic mode the task is public: anyone can see the file, and it cannot be recalled.** With `--review` it goes through the private-by-default sandbox client. `--free-only`, case `no_spend`, default `loop` (unless `--full`) and hostile/no-direct-contact posture block submission; plan checks and privacy read-back still apply. Under `--review`, a public-only account is refused unless `ANYRUN_ALLOW_PUBLIC=1`. Direct `anyrun_submit` remains ask-first and requires `HARNESS_ALLOW_SUBMIT=1`. See [`SKILL.md`](../SKILL.md).

## Ethics & Responsible Use

> **This skill is for lawful research and professional security investigation only.**

<table>
<tr>
<th>Permitted</th>
<th>Prohibited</th>
</tr>
<tr>
<td valign="top">

- Journalist fact-checking & source verification
- HR background screening (with consent)
- Corporate security research & threat intelligence
- Authorized penetration testing & security audits
- Legal/compliance investigation
- Personal reputation monitoring (self-search)

</td>
<td valign="top">

- Doxxing, harassment, or stalking
- Unauthorized surveillance
- Social engineering or fraud
- Privacy violations
- Criminal activity

</td>
</tr>
</table>

**You are responsible for all use of this skill.** Comply with local laws, regulations, and platform terms of service. Always respect privacy and consent boundaries.

## Contributing

We welcome research contributions, new techniques, and workflow improvements.

<details>
<summary><b>Contribution guidelines</b></summary>
**Adding techniques:**
1. Create `techniques/fx-[name].md` with method description, free tool lists, limitations

**Workflow improvements:**
1. Document in `workflows/` with success criteria

**Pull request process:**
1. Fork and create feature branch: `git checkout -b feature/technique-name`
2. Document changes in SKILL.md and README.md
3. Test on at least 3 real-world targets
4. Submit PR with description

**Bug reports:** File issues with command output, environment, and target type.

</details>
