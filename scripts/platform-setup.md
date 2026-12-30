# Platform Setup & Auto-Install Reference

Single source of truth for running CTI Expert across **Windows, macOS, and Linux**.
The skill consults this file whenever it needs to check for, install, or run a
tool. The goal: zero-friction investigation on any OS — never stall on a missing
dependency, never run a Linux-only command on Windows.

> **Install or update in one command.** `get.sh` (macOS, Linux, WSL) and `get.ps1` (Windows PowerShell)
> download or update the skill, run the tool installer, then register `/cti`:
> `curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash` or
> `irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex`.

> **uv-first.** [Astral's **uv**](https://docs.astral.sh/uv/) is the preferred toolchain
> for everything Python here — it replaces `pip`, `pipx`, `venv`, and `pyenv` with one
> fast, cross-platform binary, manages its own Python (so Windows' Microsoft Store stub
> is irrelevant), and runs scripts with on-the-fly deps. Because uv behaves identically
> on every OS, it **collapses the per-OS split for Python tools**. The per-OS `pip`/`pipx`/
> `venv` commands below remain documented as the fallback when uv cannot be installed.

> **Cross-agent.** This applies in Claude Code (Desktop & CLI) and in OpenAI Codex / other
> `AGENTS.md`-aware agents alike (see [`../AGENTS.md`](../AGENTS.md)). **`$SKILL_DIR`** = the
> directory containing `SKILL.md` — Claude Code: `~/.claude/skills/cti-expert`; Codex/clone:
> the repo you're working in. Resolve it by locating `SKILL.md`; don't hard-assume `~/.claude`.
> Registering the `/cti` commands is OS-neutral Python: `python3 scripts/register_agents.py`
> (`py` on Windows) wires omp, pi, OpenCode, Gemini CLI, Qwen Code, Factory droid, Windsurf and
> the shared `~/.agents/skills/cti` skill (Codex `$cti`, Cursor / Copilot CLI `/cti`); only the
> Claude Code symlinks in `register.sh` need a bash on Windows — use **Git Bash**, whose `~` is
> `%USERPROFILE%`. Run it in **WSL** only for agents that themselves run inside WSL: there `~` is
> the Linux home, so Windows-native agents never see what it registers. Git Bash's `ln -s` copies
> by default; `register.sh` sets `MSYS=winsymlinks:nativestrict` (real links need Developer Mode
> or admin) and falls back to marked pointer stubs (`register_agents.py --host claude`) if refused.
> Python is resolved as the repo `.venv`, the shared `~/.claude/skills/.venv`, `python3`, `python`, then
> `py -3`, each probed for 3.10+ (the Store `python3` stub fails the probe); if stubs or the other
> agents cannot be written, `register.sh` ends with "Registration INCOMPLETE" and exit 1.

---

## 1. Step 0 — Detect the platform (do this once per session)

Before running ANY CLI tool or script, determine the OS and cache the answer for
the rest of the session.

| Signal | Windows | macOS | Linux |
|--------|---------|-------|-------|
| PowerShell `$PSVersionTable.Platform` / `$IsWindows` | `Win32NT` / `$true` | `Unix` / `$false` | `Unix` / `$false` |
| Bash `uname -s` | `MINGW*`, `MSYS*`, `CYGWIN*` (Git Bash) | `Darwin` | `Linux` |
| Python `sys.platform` | `win32` | `darwin` | `linux` |
| Python `os.name` | `nt` | `posix` | `posix` |

**In Claude Code**, the environment block already reports the platform (e.g.
`Platform: win32`). Trust it. If absent, run one probe:

```powershell
# PowerShell (Windows-native)
if ($IsWindows -or $env:OS -eq 'Windows_NT') { 'windows' } elseif ($IsMacOS) { 'macos' } else { 'linux' }
```
```bash
# Bash (macOS / Linux / Git Bash / WSL)
case "$(uname -s)" in Darwin) echo macos;; Linux) echo linux;; MINGW*|MSYS*|CYGWIN*) echo windows;; esac
```

---

## 2. Shell & Python conventions per OS

| Concern | Windows | macOS / Linux |
|---------|---------|---------------|
| Preferred shell tool | **PowerShell** | **Bash** |
| Bash availability | Git Bash / WSL only (not guaranteed) | native |
| **Python runner (preferred)** | **`uv run`** / `uv pip` / `uv tool` | **`uv run`** / `uv pip` / `uv tool` |
| Python launcher (no-uv fallback) | **`py`** (the Python launcher) | **`python3`** |
| `python3`/`python` on PATH | often a **Microsoft Store stub** that prints "Python was not found" — do **not** rely on it (uv avoids this entirely) | real interpreter |
| pip invocation (fallback) | `py -m pip` | `python3 -m pip` |
| "command exists?" check | `Get-Command <tool> -ErrorAction SilentlyContinue` or `where.exe <tool>` | `command -v <tool>` |
| Path separator | `\` (but forward `/` works in most tools) | `/` |
| PATH delimiter | `;` | `:` |

### uv bootstrap (do this once, before other Python work)

uv is the one dependency the preferred path needs. Check `uv --version`; if absent, install:

| OS | Install uv |
|----|-----------|
| **Windows** | `winget install --id astral-sh.uv` — or `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 \| iex"` |
| **macOS** | `brew install uv` — or `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| **Linux** | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| **Any OS w/ pip** | `python -m pip install uv` |

The official installer drops `uv` in `~/.local/bin` (`%USERPROFILE%\.local\bin` on Windows) — add it to PATH if `uv` isn't found right after install.

### Python interpreter / runner selection

With uv (preferred), you usually don't pick an interpreter at all:
- **Run a script:** `uv run script.py ARGS` (deps from PEP 723 inline metadata, on the fly).
- **Install a CLI tool:** `uv tool install <pkg>`.
- **Install a library into the skill venv:** `uv venv ~/.claude/skills/.venv` (once) then
  `uv pip install --python <venv-python> <pkg>`. Note a uv-created venv has **no pip** — always target it via `uv pip --python`, not `<venv>/python -m pip`.

**No-uv fallback — the `$PY` convention.** Resolve one interpreter and reuse it:

1. **Prefer the skill venv** at `~/.claude/skills/.venv` (Windows `…\Scripts\python.exe`, Unix `…/bin/python3`).
2. **Else the system interpreter:** `py` (Windows) / `python3` (Unix).

```powershell
# PowerShell
$PY = if (Test-Path "$env:USERPROFILE\.claude\skills\.venv\Scripts\python.exe") {
        "$env:USERPROFILE\.claude\skills\.venv\Scripts\python.exe"
      } else { "py" }
```
```bash
# Bash
PY="$HOME/.claude/skills/.venv/bin/python3"; [ -x "$PY" ] || PY="python3"
```

---

## 3. System package manager per OS

| OS | Primary | Fallbacks | Privilege |
|----|---------|-----------|-----------|
| **Windows** | `winget` | `choco`, `scoop` | per-user (no admin for most); winget may prompt UAC |
| **macOS** | `brew` | MacPorts | no sudo (Homebrew is per-user) |
| **Linux** | `apt-get` | `dnf`, `pacman`, `zypper` | `sudo` (prepend `sudo` if not root) |

**Windows note:** if `winget` is absent (older Windows, no App Installer), try
`choco install` / `scoop install`, else point the user to the bundled
`scripts/install.ps1`.

---

## 4. Fastest path — run the bundled installer once

For a fresh machine, bulk-install everything with the OS-native installer rather
than tool-by-tool:

| OS | One-shot command |
|----|------------------|
| **Windows (PowerShell)** | `powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\cti-expert\scripts\install.ps1"` |
| **macOS / Linux / Git Bash / WSL** | `bash ~/.claude/skills/cti-expert/scripts/install.sh` |

Flags (both installers): `-Go`/`--go` (Go tools),
`-Telegram`/`--telegram` (telethon, opentele2, qrcode[pil], python-socks[asyncio] into the skill
venv; next step, run by the analyst in a terminal with a dedicated research account:
`python3 scripts/backend/intel.py telegram login --qr --profile desktop` — TELEGRAM_API_ID/HASH
optional with opentele2; this client login is against Telegram's API terms), `-GHunt`/`--ghunt`
(GHunt as an isolated CLI via `uv tool`, pipx fallback; next step `ghunt login` with a research
Google account), `-All`/`--all` (all three). None of the optional components install by default;
opt out under `--all` with `NO_TELEGRAM=1`, `NO_GHUNT=1`. `--help`/`-Help` prints the flags and
exits.

Every browser path — DOM renders (`--render`, `--render-extract`, `render_confirm.py`), evidence
screenshots, the Cloudflare escalation (`--solve-cf`, with FlareSolverr as its fallback), engage
and the walled registries (masothue, OpenCorporates) — runs on **Camofox**
([redf0x1/camofox-browser](https://github.com/redf0x1/camofox-browser)): a local REST server
wrapping Camoufox, a Firefox fork with engine-level fingerprint spoofing. Both installers add it
by default: they read `package.name` + `package.version` from
`intel_engine/WebPivot/references/camofox.json` and run
`npm install -g --allow-scripts=camofox-browser camofox-browser@<version>` (its install script
downloads the engine; an npm that rejects the flag installs the package and then runs
`npm run browser:install` in it), skipping the step when `camofox --version` already equals the
pin. `NO_CAMOFOX=1` opts out. The engine starts a loopback server (`http://127.0.0.1:9377`) on
demand with a generated API key kept in `~/.camofox/cti-expert.key`; `CAMOFOX_URL` points it at
another server instead (one that is not loopback must already be running), `CAMOFOX_API_KEY` is
the key of a server you run yourself, and `CAMOFOX_BIN` overrides the `camofox` CLI path. The
same CLI is the analyst's interactive browser (`camofox open <url>`, `snapshot`, `click e5`,
`screenshot --output f.png`) — see `techniques/camofox-browser.md`.

Both installers **bootstrap uv first**, create the skill venv with `uv venv`, install
libraries with `uv pip`, and install CLI tools with `uv tool` — falling back to
`python -m venv` + `pip`/`pipx` only if uv cannot be installed.

**Runtimes the installers manage (re-runs upgrade them in place):**

- **Python 3.12+ for the venv.** The current numpy (2.5) and networkx (3.7) need CPython 3.12
  (matplotlib 3.11 needs 3.11); on an older interpreter the resolver silently settles on old
  releases. A system Python ≥ 3.12 is used as-is for a new venv; below that (Ubuntu 22.04 ships
  3.10) uv installs a managed CPython — 3.14 first, the version the skill is tested on.
  An **existing** venv below 3.12 is upgraded without ever being deleted, because
  `~/.claude/skills/.venv` is shared with other skills:
  1. a replacement is built beside it, `~/.claude/skills/.venv.new-<UTC>` (`uv venv --relocatable`
     on the managed CPython);
  2. every package the old venv has that is not CTI's own is carried over — read with
     `uv pip freeze` (pip freeze fallback), installed by **name** so each resolves to a build for
     the new Python; VCS / URL / local-path requirements are kept as written, standalone `.pth`
     files that point only to existing absolute paths are copied, and editable or local installs
     whose path no longer exists are reported, not carried. Bulk first, then one by one, listing
     whatever cannot be installed;
  3. the replacement must run at ≥ 3.12 and hold every carried package; only then are the two
     directories swapped by rename, and the old one stays as `~/.claude/skills/.venv.py<old>-<UTC>.bak`
     — the installer prints the command that moves it back (its scripts still point at the
     original path, so the move fully restores it);
  4. if the replacement cannot be built or verified, only the `.new-…` directory is removed.
     The install continues on the original venv with a below-3.12 warning (counted as one ✘).

  `--keep-venv` / `CTI_KEEP_VENV=1` (`-KeepVenv` in PowerShell) skips the upgrade. Without a uv
  that supports relocatable venvs, the installer keeps the old Python and warns.
- **Node.js** at or above `^22.23.4 || ^24.22.1 || >=26.12.1` (REA 7.2.0's engines range; Camofox
  needs ≥ 22, Pele ≥ 20, Archify ≥ 18). A Node that meets it is left alone; otherwise the latest
  LTS is downloaded from nodejs.org, verified against its `SHASUMS256.txt`, and unpacked into
  `/usr/local` (root) or `~/.local` (Windows: winget `OpenJS.NodeJS.LTS`, else the verified zip
  in `%LOCALAPPDATA%\Programs\cti-expert-node`). The distro package (Node 18/20 on Ubuntu 24.04 /
  Debian 13) is only the fallback.
- **Go** (with `--go`): kept when ≥ 1.21, otherwise the latest stable from `go.dev/dl/?mode=json`,
  sha256-verified, into `/usr/local/go` (root) or `~/.local/go` (Windows: winget `GoLang.Go`, else
  the verified zip). Module installs run with `GOTOOLCHAIN=auto`, so a newer go line in a tool's
  go.mod pulls the toolchain it names. `$(go env GOPATH)/bin` is added to PATH.
- **GitHub release binaries** (gh, PhoneInfoga, TruffleHog) are verified against the sha256 the
  release publishes (the asset digest, else its checksums file) and refused when none exists.

After the bulk install, use the just-in-time table below for any single tool that
turns out to be missing mid-investigation.

### Automatic updates

You do not have to re-run the installer by hand. `scripts/autoupdate.py` is checked by every
entry point — the Claude Code SessionStart hook, the `scripts/backend/intel.py` dispatcher (the
path Codex, omp and other agents take) and the MCP server. When the last run is older than
`schedule.interval_hours` (24 by default, in `scripts/references/autoupdate.json`), or
`retry_hours` (6) after a run that left something broken, it starts ONE background run and the
caller carries on:

1. brings the skill itself to the newest version of its `main` branch when it is a Git copy (the
   one-line installer and a manual clone both are). A file the user edited is never overwritten,
   and a version that does not start (`autoupdate.py verify`) is taken back. Claude Code updates a
   plugin install itself, once auto-update is on for the `7onez` marketplace;
2. re-runs this installer (`install.sh`, or `install.ps1` on Windows) with the opt-in groups the
   machine already has (`--go` / `--telegram` / `--ghunt` / `--camofox-mcp`, detected from what is installed), so
   runtimes, Python requirements, uv/pipx/npm CLIs (Camofox at its pin), Go tools and release
   binaries are brought up to date;
3. runs `scripts/register.sh` when the new version changed the commands;
4. runs `scripts/smoke-test.sh` (where present) to prove the skill still works.

An install you start yourself counts as the last run, so nothing repeats it in the background.

Runs are exclusive (a lock, abandoned after `max_run_hours`), low-priority, never prompt (a
privilege prompt fails instead of hanging) and log to `<data root>/MEMORY/autoupdate/`. The next
session start states the outcome and quotes every installer `✘` / smoke `FAIL` line with the log
path. `python3 scripts/autoupdate.py status` shows the last run and when the next is due; `now`
runs one in the foreground. Opt out with `CTI_AUTOUPDATE=0` (environment or the skill `.env`).

---

## 5. Per-tool install matrix (just-in-time)

**Protocol for each tool:** check → if missing, install with the row for the
detected OS → verify → tag the finding `[auto-installed]` → continue. On failure,
fall to the next tool in the cascade; never block the investigation.

### Python OSINT tools (uv — identical on every OS)

**Preferred:** CLIs → `uv tool install <pkg>`; libraries → `uv pip install --python <venv> <pkg>`.
**No-uv fallback:** `<$PY> -m pip install --upgrade <pkg>` for libs (`<$PY>` = `py` on Windows, `python3` on Unix, or the venv python); `pipx install <pkg>` for CLIs.

The **Kind** column says which uv command to use: `CLI` → `uv tool`, `lib` → `uv pip`.

| Tool | Kind | Import / check | Package | Notes |
|------|------|----------------|---------|-------|
| Maigret | CLI | `maigret` | `maigret` | `uv tool install maigret`; needs Cairo on Linux (`libcairo2-dev`) |
| Sherlock | CLI | `sherlock` | `sherlock-project` | `uv tool install sherlock-project` |
| Holehe | CLI | `holehe` | `holehe` | |
| h8mail | CLI | `h8mail` | `h8mail` | |
| theHarvester | CLI | `theHarvester` | `theHarvester` | |
| TruffleHog | CLI | `trufflehog` | `trufflehog` | Go binary also available |
| Waymore | CLI | `waymore` | `waymore` | |
| Xeuledoc | CLI | `xeuledoc` | `xeuledoc` | |
| cloudscraper | lib | `cloudscraper` | `cloudscraper` | `uv pip install` into the venv |
| oletools | lib | `oletools` | `oletools` | document macro analysis |
| whoisdomain | lib | `whoisdomain` | `whoisdomain` | universal WHOIS lib |
| AgentFlow | lib | `agentflow` | `agentflow` (`--no-deps`) | `uv pip install --no-deps`; avoids urllib3 clash with msftrecon |
| MSFTRecon | CLI/lib | `msftrecon` | `uv pip install "git+https://github.com/Arcanum-Sec/msftrecon.git"` | install from git |
| Blackbird | lib | `blackbird` | clone `github.com/antoniaci/blackbird` (moved from `p1ngul1n0/blackbird`) + `uv pip install -r` its requirements with the `==` pins turned into `>=` floors | no PyPI package; exact pins would downgrade the shared venv and lack CPython 3.14 wheels |
| ShareTrace | lib | `sharetrace` | clone `github.com/7onez/sharetrace` + `uv pip install -r requirements.txt` | no PyPI package |

### System tools (OS package manager)

| Tool | Check | Windows (`winget`) | macOS (`brew`) | Linux (`apt`) |
|------|-------|--------------------|----------------|----------------|
| git | `git` | `winget install Git.Git` | `brew install git` | `sudo apt install -y git` |
| GitHub CLI | `gh` | `winget install GitHub.cli` | `brew install gh` | not in Debian/Ubuntu default repos — installer: the `cli/cli` release tarball (sha256-verified) into `~/.local/bin` |
| jq | `jq` | `winget install jqlang.jq` | `brew install jq` | `sudo apt install -y jq` |
| exiftool | `exiftool` | `winget install OliverBetz.ExifTool` | `brew install exiftool` | `sudo apt install -y libimage-exiftool-perl` |
| pandoc | `pandoc` | `winget install JohnMacFarlane.Pandoc` | `brew install pandoc` | `sudo apt install -y pandoc` |
| LibreOffice (soffice) | `soffice` | `winget install TheDocumentFoundation.LibreOffice` | `brew install --cask libreoffice` | `sudo apt install -y --no-install-recommends libreoffice-writer` |
| PlantUML (workflow diagram regen) | `plantuml` | no winget package → `choco install plantuml` / `scoop install plantuml`, else JRE (`winget install EclipseAdoptium.Temurin.17.JRE`) + `plantuml.jar` shim on PATH | `brew install plantuml` | `sudo apt install -y plantuml` |
| poppler (pdfinfo) | `pdfinfo` | `winget install oschwartz10612.Poppler` | `brew install poppler` | `sudo apt install -y poppler-utils` |
| qpdf | `qpdf` | `winget install QPDF.QPDF` | `brew install qpdf` | `sudo apt install -y qpdf` |
| whois | `whois` | `winget install Microsoft.Sysinternals.Whois` (or use `whoisdomain` lib) | preinstalled / `brew install whois` | `sudo apt install -y whois` |
| dig | `dig` | `winget install ISC.Bind` | preinstalled | `sudo apt install -y dnsutils` |

> **whois, dig, and asn are now auto-installed** by the bundled installers (`install.ps1` / `install.sh`) — no longer manual steps.
| mat2 | `mat2` | **not supported** → use `exiftool -all= -overwrite_original <file>` | `brew install mat2` | `sudo apt install -y mat2` |
| Go (1.21+; module go lines up to 1.27 are fetched by `GOTOOLCHAIN=auto`) | `go` | `winget install GoLang.Go` (else the go.dev zip) | `brew install go` | installer: latest stable from `go.dev/dl/?mode=json`, sha256-verified, into `/usr/local/go` (root) or `~/.local/go` |
| Camofox (browser engine; pin in `intel_engine/WebPivot/references/camofox.json`) | `camofox` | `npm i -g --allow-scripts=camofox-browser camofox-browser@<pin>` | `npm i -g --allow-scripts=camofox-browser camofox-browser@<pin>` | `npm i -g --allow-scripts=camofox-browser camofox-browser@<pin>` |
| ffmpeg | `ffmpeg` | `winget install Gyan.FFmpeg` | `brew install ffmpeg` | `sudo apt install -y ffmpeg` |
| imagemagick | `convert` (`magick` on v7) | `winget install ImageMagick.ImageMagick` | `brew install imagemagick` | `sudo apt install -y imagemagick` |
| Node.js (floor `^22.23.4 \|\| ^24.22.1 \|\| >=26.12.1`, set by REA 7.2.0) | `node` | `winget install OpenJS.NodeJS.LTS` (else the nodejs.org zip, SHASUMS256-verified) | `brew install node` | installer: latest LTS from nodejs.org (SHASUMS256-verified) into `/usr/local` (root) or `~/.local`; distro `nodejs` is too old on Ubuntu 24.04 / Debian 13 |
| rmbg-cli (optional) | `rmbg` | `npm i -g rmbg-cli@latest` | `npm i -g rmbg-cli@latest` | `npm i -g rmbg-cli@latest` (no install scripts needed) |
| tesseract + OCR langs (fallback) | `tesseract` | `winget install UB-Mannheim.TesseractOCR` (bundles langs) | `brew install tesseract tesseract-lang` | `sudo apt install -y tesseract-ocr tesseract-ocr-vie tesseract-ocr-chi-sim` |
| Whisper local ASR (optional) | `whisper-ctranslate2` | `uv tool install whisper-ctranslate2` | `uv tool install whisper-ctranslate2` | `uv tool install whisper-ctranslate2` |

> **npm install scripts.** npm 12 blocks every package install script that is not on its `allow-scripts` list (npm 11.x knows the setting but still runs them). The installers pass `--allow-scripts=` for exactly the package that needs it — `camofox-browser`, whose install script downloads and validates the Camoufox engine — and only when the local npm knows the flag; nothing else is allowed. rmbg-cli works without its dependencies' scripts (onnxruntime-node's fetches only the optional CUDA provider; sharp's is a check). REA (`npm install --global rea-agents@7.2.0`) also works without them: the script npm blocks is frida's, used only for dynamic instrumentation, which the skill never runs.

> **LibreOffice (soffice)** renders the **DOCX-style report PDF** — `generate-cti-docx-hybrid.py … --pdf` builds the DOCX (cover/TOC/charts injected post-pandoc via python-docx) then converts it with soffice, so the PDF matches the DOCX exactly. It is **not** an HTML-to-PDF print. The generator's `ensure_soffice()` auto-installs it on demand (apt uses `--no-install-recommends` → Writer + core only, ~10x smaller than the full suite); the bundled installers provision it too.

> **PlantUML** regenerates the workflow diagram sources (`assets/workflow-*.svg` from `workflow-*.puml`) and needs Java + Graphviz. The bundled installers provision it **unconditionally, best-effort**: apt/brew `plantuml` pull a headless JRE + graphviz; **winget has no PlantUML package**, so on Windows it uses choco/scoop when present, otherwise installs a Temurin JRE (`EclipseAdoptium.Temurin.17.JRE`) and writes a `plantuml.cmd` shim that runs `plantuml.jar` via the resolved `java.exe` (absolute path). A miss only blocks local diagram regeneration — never a report deliverable.

> **Vision / A-V analysis** uses the standalone [`multix`](https://github.com/mrgoonie/multix-cli) CLI via `npx @mrgoonie/multix@latest` (no global install) plus `ffmpeg`/`imagemagick` for keyframe/audio/image preprocessing. Needs **Node.js** (the installers provide the latest LTS); `GEMINI_API_KEY` (`/apikeys set gemini <KEY>`) is **optional** — see the keyless fallback below. See `techniques/media-vision-analysis.md`. The bundled installers provision ffmpeg, imagemagick, Node, and tesseract.

> **ImageMagick version split:** Debian/Ubuntu `apt install imagemagick` yields **IM6** (`convert`/`mogrify`, no `magick` binary); brew/winget yield **IM7** (`magick`). Resolve at call time — `IM="$(command -v magick || command -v convert)"` — and invoke `"$IM"`.

> **No Gemini key? Keyless fallback.** OCR + sign/landmark/logo/scene read fall back to the host agent's own vision (Claude Code / Codex read the image directly) plus `tesseract` for dense OCR; A/V transcription falls back to local **Whisper** (`whisper-ctranslate2`, offline) after `ffmpeg` audio extraction. A `GEMINI_API_KEY` only upgrades quality/scene-reading. See `techniques/media-vision-analysis.md`.

### Go tools (need Go 1.21+; then identical on all OSes)

`go install <module>` works the same everywhere — only the resulting `$GOPATH/bin`
location differs (`%USERPROFILE%\go\bin` vs `$HOME/go/bin`); the installers put it on PATH.
Run it with `GOTOOLCHAIN=auto` (a distro `go.env` often pins `local`): httpx's go.mod asks
for go 1.27.4, amass 1.27.3, subfinder 1.26.10, and the go command fetches that toolchain.

| Tool | Check | Module |
|------|-------|--------|
| Subfinder | `subfinder` | `github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| Amass | `amass` | `github.com/owasp-amass/amass/v5/cmd/amass@latest` |
| GAU | `gau` | `github.com/lc/gau/v2/cmd/gau@latest` |
| Gitleaks | `gitleaks` | `github.com/zricethezav/gitleaks/v8@latest` (repo moved to `gitleaks/gitleaks`; go.mod keeps this path) |
| httpx | `httpx` | `github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| PhoneInfoga | `phoneinfoga` | go module broken — fetch the GitHub **release binary** for the OS/arch (`Windows_`, `Darwin_`, `Linux_` + `x86_64`/`arm64`) |

### ASN / network intelligence

| Platform | `asn` command | How it's installed | Capabilities |
|----------|---------------|--------------------|--------------|
| Linux / macOS / WSL | nitefood/asn | `install.sh` downloads it to `~/.local/bin` + deps (whois, dig, mtr, aha, jq, ipcalc, grepcidr, nmap) | full: BGP graph, whois, traceroute, RPKI, port scan |
| Windows (native) | `scripts/asn.ps1` | `install.ps1` writes an `asn.cmd` wrapper into `~\.local\bin` (on PATH) | keyless IP/ASN/domain lookups via ipwho.is + RDAP |

**Why the split:** nitefood/asn is a 4,800-line bash script driving Unix `whois` (`whois -h <server>`); it hangs under Git Bash because Windows `whois` (Sysinternals) is incompatible, and it needs no API key. On Windows use the native `asn` command (`asn 8.8.8.8`, `asn AS15169`, `asn example.com`); for full BGP/traceroute features run `install.sh` inside WSL.

---

## 6. Known platform gotchas

### uv (all platforms)
- **A `uv venv` has no `pip`.** Install into it with `uv pip install --python <venv-python> …`,
  never `<venv>/python -m pip`. (`ensure_deps()` in the generators and `vpip`/`Invoke-VenvPip`
  in the installers already do this.)
- **uv-managed Python:** `uv run` / `uv tool` fetch and use their own Python, so they work
  even when no usable system Python is on PATH — this is why uv sidesteps the Windows stub.
- **First `uv run` downloads deps** for the ephemeral env (a few seconds); subsequent runs
  reuse uv's cache and are instant.
- **PATH after install:** the official installer puts `uv` in `~/.local/bin`
  (`%USERPROFILE%\.local\bin`); add it to PATH if `uv` isn't found immediately.

### Windows
- **Microsoft Store Python stub:** in the Bash tool, `python3`/`python` may resolve
  to a stub that prints *"Python was not found"*. Prefer **uv** (brings its own Python);
  otherwise use the **`py` launcher** via PowerShell, or the venv python directly.
- **DOCX generation** (`generate-cti-docx-hybrid.py`) now **self-heals**: it forces
  UTF-8 output (so the `→` char doesn't crash cp1252) and locates pandoc under
  `%LOCALAPPDATA%\Pandoc` even when it isn't on PATH. No manual `PYTHONUTF8` or
  PATH prelude is required anymore. If you ever bypass the script, the legacy
  one-liner still works:
  `$env:PATH="$env:LOCALAPPDATA\Pandoc;$env:PATH"; $env:PYTHONUTF8="1"; py <script> REPORT.md REPORT.json REPORT.docx`
- **mat2** depends on GLib and is not available on Windows → fall back to
  `exiftool -all= -overwrite_original <file>` for metadata stripping.
- **winget UAC:** some packages prompt for elevation. If a winget install is
  declined/blocked, note the gap and continue with the next tool in the cascade.
- **PATH refresh:** a freshly winget-installed tool may not be on the current
  shell's PATH until the shell is reopened. Probe common install dirs or restart
  the shell before declaring the install failed.

### macOS
- **Homebrew** is the assumed manager; if `brew` is missing, point the user to
  https://brew.sh. No `sudo` needed for brew.
- Apple Silicon vs Intel: brew lives at `/opt/homebrew/bin` (ARM) vs
  `/usr/local/bin` (Intel) — both are probed by the scripts.

### Linux
- Most installs need **`sudo`**; prepend it when not running as root.
- Maigret needs `libcairo2-dev`; install it before/with maigret.
- `--break-system-packages` is required for pip on Debian/Ubuntu PEP-668 managed
  environments (the generators retry with it automatically).

---

## 7. Behavior rules (all platforms)

- **uv first for anything Python** — `uv tool` for CLIs, `uv pip` for libraries, `uv run`
  for scripts. It behaves identically on every OS; reach for it before per-OS pip/pipx.
  Fall back to `<$PY> -m pip` / `pipx` only when uv cannot be installed.
- **Detect first, install silently, then proceed** — tool installation is a normal
  part of the workflow, not a blocker.
- **Pick the system-binary install command by detected OS** — never run `apt` on Windows
  or `winget` on Linux.
- **Go tools require Go** — if `go` is absent, note the gap and fall back to the
  next tool in the cascade (or a HTTP/API equivalent).
- **Fall back, never block** — if an install fails, log a collection gap and move to
  the next tool. Tag findings with the collection method, adding `[auto-installed]`
  when a tool was installed on demand.

---

## 8. The skill's install procedure (step by step)

Moved verbatim from `SKILL.md` "Tool Auto-Install Policy", which keeps the policy sentence and
the behaviour rules. Read this section before the first install of a session.

### Step 0 — Detect the platform (once per session)

Determine the OS before running anything, and cache it for the rest of the session. In Claude Code the environment block already reports it (e.g. `Platform: win32` → Windows). Otherwise probe: PowerShell `$IsWindows`/`$IsMacOS`, or Bash `uname -s` (`Darwin`=macOS, `Linux`=Linux, `MINGW*`/`MSYS*`/`CYGWIN*`=Windows/Git Bash). Then fix these conventions:

| | Windows | macOS / Linux |
|--|---------|---------------|
| **Shell** | PowerShell | Bash |
| **Python runner** (`$PY`) | **`uv run`** (preferred) · else venv `…\.venv\Scripts\python.exe` · else **`py`** | **`uv run`** (preferred) · else venv `…/.venv/bin/python3` · else **`python3`** |
| **"exists?" check** | `Get-Command <tool> -ErrorAction SilentlyContinue` (or `where.exe <tool>`) | `command -v <tool>` |
| **System pkg manager** | `winget` (→ `choco`/`scoop`) | `brew` (macOS) · `sudo apt`/`dnf`/`pacman` (Linux) |

> On Windows, `python3`/`python` in the Bash tool is often a non-functional Microsoft Store stub. Prefer **uv** (it brings its own Python and sidesteps the stub); otherwise use `py` via PowerShell.

### Step 0.5 — Ensure uv (the primary Python toolchain)

**[uv](https://docs.astral.sh/uv/) is the preferred way to install and run everything Python in this skill.** It is a single fast, cross-platform tool that replaces `pip`, `pipx`, `venv`, and `pyenv`, manages its own Python (so the Windows Store-stub problem disappears), and resolves script dependencies on the fly. Using uv also **collapses the per-OS split for Python tools** — the same command works on Windows, macOS, and Linux.

- **Check:** `uv --version`
- **Install if missing:**
  - Windows: `winget install --id astral-sh.uv` — or `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`
  - macOS / Linux: `curl -LsSf https://astral.sh/uv/install.sh | sh` — or `brew install uv`
  - Any OS that already has pip: `python -m pip install uv`

If uv genuinely cannot be installed, fall back to the per-OS `pip`/`pipx`/`venv` path — nothing here hard-requires uv.

### Auto-Install Protocol

1. **Check:** OS-correct existence test from the table above (or `<$PY> -c "import <module>"` for Python modules)
2. **Install:** If missing, run the OS-correct install command (see dispatch below / `platform-setup.md`)
3. **Verify:** Confirm the tool resolves before proceeding — re-check; on Windows a fresh install may need a new shell or a probe of its install dir
4. **Log:** Note `[auto-installed]` in the finding's collection method tag
5. **Continue:** Proceed with the investigation — never block on tool availability

### Install Dispatch by Category

**Python tools — uv, identical on every OS** (the big win: no per-OS split). CLIs use `uv tool`; libraries go into the skill venv via `uv pip`. No-uv fallback in the last column.

| Python tool(s) | Install (any OS, uv) | No-uv fallback |
|----------------|----------------------|----------------|
| CLIs — maigret, sherlock-project, holehe, h8mail, waymore, xeuledoc | `uv tool install <pkg>` | `pipx install <pkg>` |
| Libraries — cloudscraper, oletools, whoisdomain | `uv pip install --python <venv> <pkg>` | `<$PY> -m pip install <pkg>` |
| AgentFlow | `uv pip install --python <venv> --no-deps agentflow` | `<$PY> -m pip install --no-deps agentflow` |
| Git-only — theHarvester, msftrecon, blackbird, sharetrace | `uv tool install "git+https://…/theHarvester.git"` · `uv pip install "git+https://…/msftrecon.git"` · clone + `uv pip install -r requirements.txt` | `pipx install "git+https://…"` · clone + `<$PY> -m pip install -r requirements.txt` |
| **Run a generator script** | `uv run <script.py> ARGS` (deps auto via inline metadata) | `<$PY> <script.py> ARGS` |

`<$PY>` = `py` (Windows) / `python3` (macOS/Linux), or the venv python. On PEP-668 Linux add `--break-system-packages` to the pip fallback.

**System binaries — OS package manager** (uv does not manage these):

| Tool(s) | Windows | macOS | Linux |
|---------|---------|-------|-------|
| git, gh, jq, exiftool, pandoc, poppler/pdfinfo, qpdf, whois | `winget install <Id>` | `brew install <pkg>` | `sudo apt install -y <pkg>` |
| Go toolchain (1.21+) | `winget install GoLang.Go` | `brew install go` | latest stable from go.dev (what `install.sh --go` does) |
| mat2 (metadata strip) | n/a → `exiftool -all= -overwrite_original <file>` | `brew install mat2` | `sudo apt install -y mat2` |
| **Camofox** (browser engine) | `npm i -g --allow-scripts=camofox-browser camofox-browser@<pin>` | `npm i -g --allow-scripts=camofox-browser camofox-browser@<pin>` | `npm i -g --allow-scripts=camofox-browser camofox-browser@<pin>` |
| **ffmpeg, imagemagick (`magick`), rmbg-cli** — A/V + image evidence preprocessing (keyframes, audio extract, resize, bg-removal) | `winget install Gyan.FFmpeg ImageMagick.ImageMagick` + `npm i -g rmbg-cli@latest` | `brew install ffmpeg imagemagick` + `npm i -g rmbg-cli@latest` | `sudo apt install -y ffmpeg imagemagick` + `npm i -g rmbg-cli@latest` |

**Go tools** (after Go 1.21+ is present — identical on all OSes): `GOTOOLCHAIN=auto go install <module>` for subfinder, amass, gau, gitleaks, httpx. PhoneInfoga and TruffleHog → GitHub release binary per OS/arch, verified against the release's published sha256 (`go install` rejects TruffleHog's module for its `replace` directives; the PyPI `trufflehog` is the abandoned v2 Python tool and does not accept v3 syntax). **ASN** → Git Bash/WSL `bash <(curl -sL …/nitefood/asn/master/asn)` on Windows, native bash on macOS/Linux, or RDAP/ipwho.is HTTP fallback.

**Vision / A-V analysis — `multix` CLI (standalone, `npx`, OS-identical):** no install step — run via `npx --yes --prefer-online --package=@mrgoonie/multix@latest -- multix ...`. Needs **Node.js** (the installers provide the latest LTS; by hand: `winget install OpenJS.NodeJS.LTS` / `brew install node` / the nodejs.org LTS tarball — the distro `nodejs` package is too old on Ubuntu 24.04 and Debian 13) and `GEMINI_API_KEY` (read from env or the skill's own `$SKILL_DIR/.env`; env-var override applies, same as every other key). Pre-warm the npm cache with `... multix --version` before network-restricted runs. Missing key/Node → log a collection gap and fall back to `exiftool` metadata.

The exact winget IDs, brew formulae, apt packages, uv commands, import names, and Go module paths for **every** tool are tabulated in [`scripts/platform-setup.md`](platform-setup.md) §5. To provision a fresh machine in one shot, run the bundled installer for the detected OS:

- **Windows:** `powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\cti-expert\scripts\install.ps1"`
- **macOS / Linux / Git Bash / WSL:** `bash ~/.claude/skills/cti-expert/scripts/install.sh`

(both accept `--go`/`-Go`, `--telegram`/`-Telegram`, `--ghunt`/`-GHunt`, `--camofox-mcp`/`-CamofoxMcp`, `--all`/`-All`; Camofox installs by default, `NO_CAMOFOX=1` opts out)

