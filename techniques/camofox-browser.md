# Camofox — Interactive Browser Collection & Evidence Capture

[`redf0x1/camofox-browser`](https://github.com/redf0x1/camofox-browser) (MIT) is a local REST
server wrapping [Camoufox](https://github.com/daijro/camoufox), a Firefox fork that spoofs its
fingerprint inside the C++ engine rather than through JavaScript patches, which is why it clears
Cloudflare managed challenges that stock automation browsers fail. It is the skill's **one browser
engine**: the analyst's interactive collector (the `camofox` CLI) and every browser-driven step
of the engine — `--render` DOM renders, the `--solve-cf` escalation, evidence screenshots,
renderer confirmation, the engagement flow and the masothue / OpenCorporates sessions — all go
through the same server (`intel_engine/WebPivot/tools/wp_camofox.py` on the Python side).

- **No API key, no account.** The server listens on loopback (`http://127.0.0.1:9377`) and the
  engine starts it on demand.
- **One persistent Firefox profile per user id** (cookies, storage, the Cloudflare clearance
  cookie survive between runs). The engine uses `cti-<purpose>` ids (`cti-render`,
  `cti-screenshot`, `cti-engage`, `cti-vncorp`, `cti-opencorporates`); pick your own `--user` for
  manual work so it never shares a profile with an automated collector.

> **OPSEC:** this opens target sites in a real browser. For scam/malware/darknet targets run it
> on a clean VPS/sandbox and route it through a proxy (section 5).

---

## 1. Install

The installers add it **by default** — `npm install -g --allow-scripts=camofox-browser
camofox-browser@<pin>`, the version pinned in
[`intel_engine/WebPivot/references/camofox.json`](../intel_engine/WebPivot/references/camofox.json)
(`package` group, currently **2.5.0**). The package's install script downloads and validates the
Camoufox engine, so it must be allowed to run. Opt out with `NO_CAMOFOX=1`. Without it, every
browser step skips with an explicit note naming the install command — it never pretends a page was
rendered.

| Variable | Meaning |
|----------|---------|
| `CAMOFOX_URL` | Server to use (default `http://127.0.0.1:9377`). A loopback URL is auto-started; any other URL must already be running. |
| `CAMOFOX_API_KEY` | Only for a server you run yourself with a key. A server the engine starts gets a generated key kept in `~/.camofox/cti-expert.key` (0600, outside the repo). |
| `CAMOFOX_BIN` | Path override for the `camofox` CLI. |
| `NO_CAMOFOX=1` | Installer opt-out. |

```bash
camofox --version                 # CLI version
camofox server start --background # start the loopback server yourself (exits after 30 idle minutes)
camofox server status
camofox health                    # server, browser and vault health
python3 intel_engine/WebPivot/tools/wp_camofox.py status   # what the engine sees
```

A server the engine started requires its bearer key. For CLI work against it, load the key into
the shell without printing it: `export CAMOFOX_API_KEY="$(cat ~/.camofox/cti-expert.key)"`.

---

## 2. Command reference

`camofox --help` and `camofox <command> --help` are the version-matched reference — prefer them
over any copy here.

### Core workflow: open → snapshot → act → capture
```bash
export CAMOFOX_CLI_USER=analyst                      # every command below uses the "analyst" profile
camofox open https://example.com                     # new tab
camofox snapshot                                     # accessibility tree with eN element refs
camofox get-text                                     # page text (--selector CSS to narrow)
camofox get-links                                    # every link on the page
camofox click e12                                    # act on a ref (or a CSS selector)
camofox type e5 "query text"                         # type into a field
camofox fill '[e3]="user" [e4]="pass"'               # fill several fields at once
camofox press Enter
camofox wait networkidle                             # or a selector, or navigation
camofox screenshot --full-page --output evidence.png # visual evidence
camofox eval "document.title"                        # JS in page context
camofox close
```
Snapshot first to get `eN` refs, then click/type by ref. Commands act on the profile's active tab
(pass a tab id to target another, or `--user <id>` per command instead of `CAMOFOX_CLI_USER`). Add
`--format json` before the command for machine-readable output. `camofox cookie export --path f.json`
/ `cookie import <file>` move a session's cookies;
`camofox search "<query>" --engine bing` runs a search macro in the open tab.

Hash every screenshot you keep (`sha256sum evidence.png`) and record the capture time — the
engine's own captures do this for you (`capture_screenshot`, `capture_evidence`).

---

## 3. What it can and cannot do

- **Fingerprint:** Camoufox's own Firefox fingerprint and User-Agent are kept on purpose. There
  is no User-Agent override — a Firefox engine announcing a Chrome string is exactly the
  inconsistency anti-bot checks score. Evidence manifests record `"browser": "camofox"` with the
  server version.
- **Cloudflare:** a managed challenge is cleared by running it; the engine re-reads an
  interstitial for up to `cloudflare.wait_seconds` (a plain render) or
  `escalation_wait_seconds` (`--solve-cf`) from `camofox.json`. A DOM still challenged after
  that is reported as the challenge, never as the page; `--solve-cf` then falls back to
  FlareSolverr when one is configured.
- **TLS errors:** there is no ignore-certificate option. A certificate error is a navigation
  error — record it, never claim a capture.
- **No document-start hook:** injected JavaScript runs once the page is ready, so
  instrumentation (e.g. render_confirm's clipboard hook) only sees what happens after readiness.
- **Network:** response bodies are captured only on tabs opened for capture (≤16 KiB each,
  ≤64 KiB per tab), with URLs stripped of their query strings.

---

## 4. Where it's used

| Command / technique | How Camofox helps |
|---------------------|-------------------|
| `/case`, `/sweep` | Open + screenshot target sites; interactive recon; evidence for the report |
| `/webpivot --render`, `--solve-cf`, `--screenshot` | The engine's post-JS DOM, Cloudflare escalation and hashed screenshots |
| `/scam-check` | Render a suspicious site, screenshot it, read content/redirects without trusting static HTML |
| `/visitors`, `/traffic`, `/techstack` | Read JS-heavy / login-walled analytics dashboards (SimilarWeb, etc.) |
| `social-media-platforms` | View profiles/posts that require JS or scroll; capture screenshots |
| `image-forensics-and-face-search` | Drive reverse-image / face-search upload flows (TinEye, FaceCheck, FotoForensics) and read results |
| `/gdoc`, `/sharelink` | Open share links, follow redirects, screenshot the landing/identity surface |
| `/stealer-log` follow-up | **Open the extracted admin/panel endpoints** (`admin.`, `kef.`, `ador.`…) to screenshot and confirm live actor infrastructure |
| `/report` | Embed captured screenshots as evidence exhibits |

Tag findings collected this way with `[browser]` (per the collection-method tags).

---

## 5. Proxies

A proxy is set per session (`camofox open <url> --proxy-host H --proxy-port P
[--proxy-username U --proxy-password P]`; the engine passes the process proxy in the
tab-creation request body, never on a command line). Camofox dials it as a plain **HTTP proxy**
(CONNECT for https origins), so only plain `http://` proxy URLs work. An `https://` (TLS-to-proxy)
URL and a **SOCKS proxy are refused** for every browser step — Camofox would dial the first in
plain text with its credentials — the step fails with a note rather than going out direct. The
server the engine starts never inherits `HTTP(S)_PROXY` from the environment, so the browser only
uses the proxy it is explicitly given.

---

## 6. REST API

The CLI is a thin client over the server's REST API (`POST /tabs`, `/tabs/:id/navigate`,
`/tabs/:id/wait`, `/tabs/:id/click`, `/tabs/:id/type`, `GET /tabs/:id/cookies`,
`POST /sessions/:userId/cookies`, …; bearer `CAMOFOX_API_KEY` when the server has one). Python
code in this repo never calls it directly — it goes through `wp_camofox` (`fetch_dom`,
`eval_page`, `open_tab`).

---

## 7. Optional MCP browser: upstream jo-inc/camofox-browser

[`jo-inc/camofox-browser`](https://github.com/jo-inc/camofox-browser) (MIT) is the upstream
project the engine's fork came from. Its stdio MCP adapter gives an agent 12 browser tools
(`camofox_create_tab`, `camofox_snapshot` with `eN` refs, `camofox_click`, `camofox_type`,
`camofox_navigate` with search macros, `camofox_screenshot`, `camofox_evaluate`,
`camofox_import_cookies`, …). The skill runs it as a **separate, opt-in** MCP server for
interactive browsing. It is **not** the engine: renders, screenshots, `--solve-cf` and engage
stay on the fork above. Upstream has no per-session proxy and no response capture, which the
engine relies on.

```bash
bash scripts/install.sh --camofox-mcp            # or: python3 intel_engine/WebPivot/tools/wp_camofox_mcp.py install
python3 scripts/backend/intel.py mcp --camofox --host all --write   # registers `camofox-browser` beside `intel`
python3 intel_engine/WebPivot/tools/wp_camofox_mcp.py status        # installed / running / sessions
python3 intel_engine/WebPivot/tools/wp_camofox_mcp.py stop          # stop the server by hand
```

The pin lives in `camofox.json` → `interactive_mcp`. `wp_camofox_mcp.py` enforces the following:

- **Isolated install.** The package goes into `~/.camofox-jo` (npm `--prefix`, never `-g`). The
  two packages share a `camofox-browser` bin name, so a global install would collide. Every process
  the launcher starts has its home, cache and temp directories inside that prefix, so upstream's
  older Camoufox build, profiles and temp sweep never touch the engine's.
- **Loopback and key.** The server listens only on `127.0.0.1:9379` and requires a generated
  access key, stored in `~/.camofox-jo/access.key` with mode 0600.
- **No telemetry.** Upstream reports crashes to a third-party relay by default. The launcher sets
  `CAMOFOX_CRASH_REPORT_ENABLED=false` and strips any `SENTRY_DSN`.
- **Egress.** One proxy applies to the whole server. The launcher takes it from the process proxy
  environment, resolved the same way the engine resolves its proxy. It accepts the same plain
  `http://` proxies and refuses SOCKS or `https://` at start, so the server never falls back to a
  direct connection. If the proxy changes, the next session restarts the server.
- **Lifecycle.** Each MCP session starts the server if it is not running. When the last session
  exits, the server stops. If a client is killed before it can clean up, a watcher started with
  the server stops it 2 minutes after the last session is gone. The browser itself closes after
  5 idle minutes. Before it sends any signal, the launcher checks that the recorded process is the
  server it started: the pid must match, the process start time must match the one recorded at
  launch, and on Linux the command line must be this install's `server.js`. If any of these checks
  fails, or ownership can't be proven at all, it leaves the process running, so a reused pid is
  never killed.
- **Version pins.** A registry install does not read the upstream release's lockfile. The
  launcher therefore carries the release's own `playwright-core` pin (`interactive_mcp.overrides`).
  A newer Playwright speaks a protocol that the bundled Camoufox build rejects, and then every tab
  fails.
