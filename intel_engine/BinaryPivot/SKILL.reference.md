---
name: BinaryPivot
description: Static IOC extraction from binaries pulled off fraud/scam sites — the file half of a scam funnel (sideloaded Android APK, desktop "trading terminal" .exe/.dmg/.msi, bundled .jar/.zip). Hashes the artifact and pulls the operator-clustering identifiers that survive re-skinning: APK signing-cert SHA-256, package name + permissions, embedded backend/C2 hosts, Firebase/appspot tenant, S3 buckets, crypto wallets, Telegram/WhatsApp handles. Emits WebPivot-shaped JSON so the SAME KB/case graph clusters the app with the web infrastructure. USE WHEN analyze APK/binary/exe/installer, scam app, trading app, extract IOCs from file, malware IOCs, signing certificate, package name, APK backend, C2 endpoint, firebase project, mobile app analysis, what does this app connect to, pivot from a downloaded file, app download funnel, ANY.RUN, anyrun, TI Lookup, sandbox report, has this hash been detonated, what did the sample contact, sandbox-observed C2, threat intelligence lookup for a hash, packed sample real endpoints.
---

> **OPSEC — this skill is portable/shared. Never write case data into it.** No real operator
> names, emails, domains, IPs, wallets, tracking IDs, hashes, or case IDs in this file, its
> workflows, tool code, or test fixtures. Investigation data lives only in the git-ignored
> `cases/` / `knowledge/` / `MEMORY/`. In examples use placeholders (`example.com`,
> `G-XXXXXXXXXX`, `CASE-0001`). See the repo-root `CLAUDE.md` for the full rule.

---

# BinaryPivot Skill

The sibling of **WebPivot**. WebPivot pivots on the *website*; BinaryPivot pivots on the *file the
website serves* — the sideloaded APK or desktop "terminal" that scam trading/investment funnels
push. It performs **static** extraction only (no detonation): download (or open a local file),
hash it, and pull the identifiers that cluster an operator's whole app portfolio even after they
re-skin the front end.

## 🎯 The GOAL — the same one as WebPivot: unmask the OPERATOR

**The objective is the human behind the estate, not an IOC list.** The file is worth analysing
because a *front end is rewritten in an afternoon while a build pipeline is not*: the app carries
identity the website already rotated away from. Hunt these first, and treat everything else as
estate-expansion:

- **the signing certificate** — CN/O/OU/L and the cert SHA-256: a keystore the operator generated
  once, kept, and re-signs every build with. The single best cross-app operator key here.
- **build-machine leftovers** — debug/developer paths, account names, project names, internal
  hostnames, `BuildConfig`/env constants baked in at compile time.
- **tenant accounts nobody else can mint** — Firebase/appspot project, S3 bucket, push/analytics
  and crash-reporting project ids, chat-SaaS tenant.
- **contact + money rails** — Telegram/WhatsApp handles, support numbers, wallet addresses.
- **the backend** — embedded API/C2 hosts: the constant the rotating fronts all point at, and the
  bridge back into `WebPivot` (feed it straight into `pivot_extract`).

A finished analysis says **who** (or names the identity gap and the pivot that closes it), not just
what the app connects to. Same rails as everywhere else: a shared packer, framework, library or
threat-family label is **same-kit**, never same-operator; a signing cert from a public/default
keystore identifies nobody.

> ⚠️ **Authorization + safety first.** Only pull artifacts from infrastructure you are authorized
> to investigate, from **non-attributable egress** (research VPS/VPN). `analyze_artifact.py` never
> executes the sample — it is static analysis, and nothing in the collector path detonates anything.
> For dynamic detonation use an isolated sandbox (MobSF, Triage, ANY.RUN), never your workstation —
> and treat **sending a sample or URL to a third-party sandbox as an OPSEC decision the analyst
> makes explicitly**, every time. See *ANY.RUN — the sandbox layer, and the confirmation gate*.

## The tool — `tools/analyze_artifact.py`

**Zero required dependencies** (Python 3 stdlib). Optional accelerators used only if present:
`requests` (nicer download), `keytool` (APK signing cert — best pivot), `openssl` (cert fallback),
`file`/`strings`.

```bash
WP=~/.claude/skills/WebPivot ; BP=~/.claude/skills/BinaryPivot ; CASE=cases/<case>

# Pull an APK straight off the scam CDN and get ranked leads
python3 "$BP/tools/analyze_artifact.py" https://cdn.evil.example/app.apk --leads

# Analyze a local file, save the artifact + write case JSON (feeds the KB / graph)
python3 "$BP/tools/analyze_artifact.py" ./TradingPro.apk \
    --keep "$CASE/bin" -o "$CASE/raw/tradingpro.apk.json" --case <case>

# A desktop installer (Windows/macOS)
python3 "$BP/tools/analyze_artifact.py" https://cdn.evil.example/Setup.exe --leads
```

Flags: `--leads` (human-readable ranked pivots), `-o FILE` (full result JSON), `--pretty`
(pretty JSON to stdout), `--keep DIR` (save the downloaded file), `--case NAME` (stamped in meta),
`--anyrun` (TI Lookup, metered), `--no-rea` (skip the REA deep-static layer, which runs by default — see below).

## What it extracts

| Artifact | Why it's a pivot |
|---|---|
| **file sha256 / md5 / sha1** | VirusTotal / MalwareBazaar / Triage — prior sightings + sibling samples |
| **APK signing-cert SHA-256** | **strongest same-operator link** — clusters every app signed by one developer key; survives package/icon changes |
| **package name + version + permissions** | Koodous / APKPure listings; sensitive perms (SMS/CONTACTS/ACCESSIBILITY) flag the app's real intent |
| **embedded backend / C2 hosts + IP:port** | the app's real API — often *not* the download host; feed straight back into WebPivot |
| **Firebase project / appspot / storage bucket / API key** (google-services.json) | the operator's own Google Cloud tenant; RTDB may be world-readable (leaked leads/PII) |
| **S3 buckets, crypto wallets, Telegram/WhatsApp handles** | payout + recruitment infra reused across the portfolio |
| **embedded 2nd-stage payloads** (bundled dex/apk/dll/exe) | dropper behavior — a strong malicious tell |
| **PE compile timestamp / machine** (desktop installers) | build-time + arch fingerprint |
| **packer / protector / obfuscation** (entropy + section/member signatures) | *why* a sample's string sweep is thin — the real IOCs are encrypted inside; routes it to a dynamic sandbox. A **named** protector (UPX, VMProtect, Qihoo Jiagu, Tencent Legu, Ijiami…) is a **weak, kit-level** same-builder hint (`app_protector`) |

Supported containers: **APK/AAB** (manifest via a bundled pure-Python binary-XML parser, signing
cert via `keytool`/`openssl`), **JAR/ZIP**, **PE** (.exe/.dll), **Mach-O**, **ELF**, and a generic
`strings`-based sweep for anything else.

## How it clusters with the web case (the whole point)

The result is **WebPivot-shaped JSON** (`meta.host` + `artifacts.trackers{label:[values]}` +
`pivots[]`), persisted as `cases/<id>/bin/analysis/<sha256>.json` and ingested by
`tools/kb/ingest_webpivot.py` (`_ingest_binary`; `binary_auto.ingest` / `kb_ingest` run it):

```bash
# from the engine root — the binary branch of the WebPivot ingester
python3 tools/kb/ingest_webpivot.py --kb knowledge "$CASE"/bin/analysis/*.json
python3 tools/kb/query.py --kb knowledge --shared --min 2
```

The labels in `artifacts.trackers` carry different weight:

| Label | KB write | Why |
|---|---|---|
| `apk_signing_cert`, `apk_package`, `firebase_project`, wallets | **edge** on the sample (and on its download domain when that domain is a collected, self-hosted seed) | the developer key / tenant is chosen by whoever built the app — an APK and a web domain sharing one land in the **same cluster** |
| `app_backend_host`, `app_c2_endpoint` | **fact only** (`kb/references/rungs.json → binary_fact_only_trackers`) | a host recovered from strings or decompiled code can be a shared backend, a SaaS/BaaS API, a kit default or string-sweep rubbish — two unrelated apps calling one third-party host must not cluster |

An embedded backend host surfaces in the case frontier as a **`related_lead`** (source
`binary_backend_host`), never a seed on its own: it joins the estate only when an independent
owner-link source (CT SAN, registrant reverse, co-host…) reaches the same apex. One under an apex
the case already holds is listed in **`binary_host_leads`** and is NOT queued as a subdomain, so
nothing named inside a sample is ever fetched automatically. Set `meta.host` to
the **download host** (default when you pass a URL) so the artifact anchors onto the site that
served it; a managed storage/CDN download host never receives the sample's edges.

## REA — the deep-static layer, on by default (`tools/bp_rea.py`)

The ASCII sweep above cannot read three structures that matter in scam apps: **.NET user strings**
(`ldstr` literals are UTF-16), **which Dart packages a Flutter build compiled** (the app's own
project name) and **where in an Electron bundle a literal lives**. [REA](https://github.com/morluto/rea)
(npm `rea-agents`) parses them without running the sample; every analysis calls it and folds the
result in.

```bash
npm install --global rea-agents@7.0.0          # by hand, pinned — the skill never installs/updates it
export REA_BIN="$(npm prefix -g)/bin/rea"      # when `rea` is not on PATH (nvm installs)
python3 "$BP/tools/analyze_artifact.py" ./Terminal.exe --keep "$CASE/bin" --leads   # REA included
python3 "$BP/tools/analyze_artifact.py" ./Terminal.exe --no-rea --leads              # without it
python3 "$BP/tools/bp_rea.py" ./app.asar --kind asar           # the layer alone, JSON out
```

**Default everywhere.** The automatic case pipeline (`binary_auto`), `/cti <binary>` (a local file
or a URL ending in a `binary_indicators.json → binary_extensions` extension — analysed by
`binary_auto.analyze_target`, then the run continues on the sample's sha256), the CLI and the MCP
`analyze_artifact` tool all run REA; `--no-rea` / `rea=false` opts out. The analyzer subprocess
runs under the shared `CTI_CALL_TIMEOUT` ceiling so a long REA parse does not kill the base
analysis. REA resolves from `REA_BIN` (env, then `.env`) and falls back to `rea` on PATH; it is
run with its own bin dir first on PATH, so the Node it was installed with (REA 7.0.0 needs
`^22.23.4 || ^24.22.1 || >=26.12.1`) executes it even
when the system `node` is older. npm's install scripts may stay blocked: they only serve frida
(dynamic instrumentation, never run here); every static command works without them. A missing or
non-executable `REA_BIN` (for example after replacing an nvm Node install) falls back to PATH; the
result records the selected `binary`, `binary_source` and any `binary_notes`. Only when neither is
executable does a run record `not_installed`.

**Complete Evidence, nothing parked.** From REA 7.0.0 a command with a `--detail` selector answers
with a *summary and no `normalized_result`* once the full record passes REA's 32 KiB agent budget
(a Go binary with string literals, even a one-file `.asar`, does), and parks the full record in
REA's cache. So the managed, Go and JavaScript steps pass `--detail complete`, `rea.json →
global_args` adds `--no-retain` (REA ≥ 7.0.0) so no sample evidence is copied into
`~/.cache/rea/evidence`, and a reply without `normalized_result` is an **error** run, never an
empty success.

**Older REA stays useful.** Each command step's `min_version` in `rea.json` gates its extra `args`,
not the command itself; `global_args` groups are gated the same way (`global_args_skipped`).
`--include-string-literals` needs REA 6.9.0: on 6.8.0 it is dropped, while Go module inspection
still runs. On 6.9.0 `--no-retain` is dropped (its `--detail` default is already complete). The
run's `args_skipped` records the omitted args and reason. An `Unknown flag` answer triggers exactly
one retry without extra args, also recorded there.

**Auto-pivot: collected, never clustered.** After a case ingest, `binary_auto.register_rea_nodes`
hands each sample's `artifacts.binary.rea.nodes` to the cross-type loop's node registry
(`case_state.add_nodes`, route `binary.rea`): hosts from real `http(s)://` URL literals (`domain`),
C2 IPs, wallets, Telegram handles and e-mails (`references/rea.json → pivot_nodes`). Their rung
class `binary.rea` is **kit** (`rungs.json`), so `propose()` offers each domain as a free collect
and the other types on their routes, and `case_state.tier_hosts` keeps every host reached only
this way **out of the same-operator partition** — collected, rendered as kit, never attributed.
Metered routes on these nodes still go through the proposal approval gate. Not registered: bare
dotted tokens (.NET/JS identifiers), Firebase/S3/API-key/onion values, build identities, and any
host under an apex the case already collected (it stays a frontier `binary_host_lead`, so an
estate host is never re-tiered as kit). The deterministic `intel.py loop` does not use the node
registry; there these hosts remain frontier `related_leads`.

| File kind | REA commands (`references/rea.json → commands`) | What lands in the result |
|---|---|---|
| `apk` | `identify-flutter-build`, then `inspect-dart-aot` if Flutter | `rea_flutter_libapp` (libapp.so sha256), `rea_dart_package` (first-party `package:` names minus `dart_package_noise`), Dart snapshot hash in `detail` |
| `pe` | `inspect-managed-members --detail complete`, `inspect-go-binary --include-string-literals --detail complete` | .NET `ldstr` literals → IOC sweep, cited `ldstr <token>`; `rea_managed_mvid`; Go module and Go string literals as for `elf` |
| `elf`, `macho` | `inspect-go-binary --include-string-literals --detail complete` | `rea_go_module`, Go version and `vcs.*` build settings in `detail`; inferred Go string literals (static `(ptr, len)` headers, REA ≥ 6.9.0, capped at 2000) → IOC sweep, cited `go string @<file offset>`. A literal containing a dot is swept only with a scheme, `@`, `host/path` or `ip:port` — Go runtime names (`reflect.Value.Elem`) are not hosts; bare hosts stay with the base sweep |
| `asar` (by file name) | `analyze-javascript-application --artifact-format asar --detail complete` | string literals → IOC sweep, cited `<module>:<line>` |

Rails:

- **Static only.** `bp_rea._STATIC_CEILING` is the full set of REA commands that can ever run — none
  launches the sample, attaches to it or fetches anything. `rea.json` selects from it; a command
  outside it is refused. `_ALLOWED_ARGS`, beside it, also refuses any unlisted extra flag or value:
  only `--include-string-literals`, `--artifact-format asar`, `--detail complete` and `--no-retain`
  are permitted. REA's runtime capture, browser, ADB, Frida and debugger commands are never
  reachable from here.
- **Leads, not links — for every REA indicator.** REA indicators are never merged into the base
  sweep's `iocs`, whose wallet / Firebase / S3 / messenger labels are KB edges. Each kind reaches
  `artifacts.trackers` only through `references/rea.json → ioc_labels`: hosts → `app_backend_host`,
  `ip:port` → `app_c2_endpoint`, wallets → `rea_{btc,eth,tron}_wallet`, Firebase → `rea_firebase_host`,
  S3 → `rea_s3_bucket`, plus `rea_google_api_key` / `rea_telegram` / `rea_whatsapp` / `rea_email` /
  `rea_onion`. Every target label — and the `rea_*` build identities (Go module, libapp.so, MVID,
  Dart package) — is in `tools/kb/references/rungs.json → binary_fact_only_trackers`, and
  `tests/test_references.py` fails if one is not, so a shared SDK wallet or kit Firebase config can
  never cluster two apps. An unmapped kind stays a cited lead in `artifacts.binary.rea` only. REA
  indicators also never become `pivots[]`; read them from the REA section of `--leads`. Auto-pivot
  (above) collects some of them as kit nodes — collecting is not attributing.
- **Cited.** Every REA evidence id is in `artifacts.binary.rea.runs[]`; each indicator found in a
  literal carries its source location in `citations[]`; with `--keep DIR` the raw REA evidence JSON
  is saved under `DIR/rea/<sha256>.<command>.json`.
- **Degrades loudly.** Without REA the block is `status: not_installed` with a COLLECTION
  LIMITATION sentence — absent .NET strings / Dart packages are then a fact about the run, not the
  sample. A version other than `install.pinned_version` still runs and says so (`version_note`).
  A target REA cannot read is `not_applicable`, except REA 7.0.0's `failure_kind` `malformed` /
  `truncated` (the right file type, broken bytes — worth a look): that run is an `error` whose
  reason starts with the kind.

## ANY.RUN — the sandbox layer, and the confirmation gate on submitting

Everything above is **static**: it reads the file. ANY.RUN runs it. The API is, in practice, a
**submission API** — send a file or URL, get an interactive detonation with the network log, dropped
files and a verdict. **Threat Intelligence Lookup** (searching *other people's* detonations without
running your own) is a **separate, comparatively limited product**: its own licence, a small
allowance, and **not included with a plain sandbox subscription** — so `keycheck --probe` first (the
plain license check false-greens a sandbox key), and treat a 403 there as *"not entitled"*, never as *"nothing known"*.

```bash
BP=~/.claude/skills/BinaryPivot
python3 "$BP/tools/bp_anyrun.py" query file:sha256 <sha256>     # OFFLINE: build the query, no key
python3 "$BP/tools/bp_anyrun.py" keycheck --probe               # entitled to TI Lookup? (free unless entitled)
python3 "$BP/tools/bp_anyrun.py" lookup --sha256 <sha256>       # TI Lookup (separate licence)
python3 "$BP/tools/bp_anyrun.py" history                        # YOUR OWN past tasks (sandbox key)
python3 "$BP/tools/bp_anyrun.py" report <task-uuid> [--iocs]    # one task's report / IOCs
python3 "$BP/tools/analyze_artifact.py" <target> --anyrun       # lookups inside an analysis
```

### Sandbox submission: automatic for keyed case runs, ask-first for direct calls

```bash
python3 "$BP/tools/bp_anyrun.py" submit ./sample.bin            # prints the briefing, REFUSES
python3 "$BP/tools/bp_anyrun.py" submit ./sample.bin --confirm-submission   # only after a yes
```

A lookup asks a question; a **submission acts**. It hands your case material to a third party and
then **reaches out and touches the target** from a fingerprintable sandbox. Neither half is
reversible — deleting the task afterwards un-sends nothing and un-notifies nobody. During triage
that is a live OPSEC failure mode, not a theoretical one:

- **Public exposure.** On a free plan every task is world-readable and searchable — sample, URL,
  screenshots, full network log. Operators monitor that feed for their own domains and hashes.
- **Tipping the operator.** A URL detonation *fetches the live target* from published ANY.RUN
  egress ranges. They see a known sandbox hit their funnel, and rotate or start cloaking.
- **A poisoned verdict.** The same filtering means a clean result may just be the decoy these
  funnels serve to datacenter IPs. **`info` is not exoneration.**
- **Third-party data handling.** The sample may carry victim PII or client data. Uploading it is a
  disclosure decision, sometimes a legal one.

**Case pipeline:** a configured `ANYRUN_API_KEY` authorizes automatic file submission in spending
runs after downloading and statically analysing a discovered APK/installer. The complete local file
is saved under `cases/<case>/bin/<sha256>.<extension>` and its task UUID under
`cases/<case>/anyrun/submissions.json`. `--free-only`, case `no_spend`, default free-only `loop`
(unless `--full`), or hostile/no-direct-contact posture suppresses submission. The plan gate still
refuses accounts without private quota unless `ANYRUN_ALLOW_PUBLIC=1` authorizes world-readable tasks.
**Direct CLI/MCP calls** remain ask-first: `submit()` returns a briefing without `confirm=True`.
Run static analysis and search for an existing detonation before requesting a manual upload.
Never put case IDs or analyst/client names in tags or submitted filenames.

### Reading the lookup side

- **It recovers infrastructure static extraction cannot see.** A backend assembled at runtime, or
  decrypted out of a packed payload, is absent from the strings sweep *by construction* — so a thin
  result **plus** a `binary:protection` finding is the cue to look here (and the cue that a
  detonation may genuinely be warranted; see the gate above).
- **Only observation fields map.** Hashes, contacted domains/IPs/URLs, JARM. A **signing cert, an
  APK package name and a firebase project id are identity, not observation** — those get no ANY.RUN
  query (reverse them on VirusTotal / Koodous / Triage, which the pivot already carries).
- 🚫 **A shared threat FAMILY is same-KIT, never same-operator** — the same class of signal as a
  shared packer or a shared white-label CDN. Two crews running one commodity stealer are two crews.
  Policy: `references/anyrun.json → clustering_policy` (`cluster_on` vs `context_only`), enforced by
  `grade_field()`, which **fails closed** on anything unknown.
- **Metered**, capped per run and per month against the shared ledger
  (`references/anyrun.json → request_budget`, or `ANYRUN_MAX_REQUESTS_PER_RUN` /
  `ANYRUN_MONTHLY_REQUESTS`). A TI Lookup trial is tens of requests — spend them on the two or three
  artifacts that decide the case.
- 🔑 **Without `ANYRUN_API_KEY` the layer runs at ~50%** — it still composes the correct TI Lookup
  query for every indexable artifact (right field, `ip:port` split, bounded window) and gives you
  the UI address to paste it into, but **executes nothing**. A missing ANY.RUN section therefore
  does **not** mean the sample is unknown to the sandbox world. Say so before reporting it.

## Workflow — APK/binary in a scam funnel

1. **WebPivot flags the file.** `pivot_extract.py` emits `app:apk` / `app:desktop_installer`
   pivots. The `/cti` case pipeline downloads and statically analyzes them automatically.
2. **Manual acquire + extract.** Outside that pipeline, run `analyze_artifact.py <url>` from
   non-attributable egress. Save the bytes under `$CASE/bin/` (`--keep`) and the JSON under
   `$CASE/bin/analysis/` (`-o`); never overwrite `$CASE/raw/<host>.json` with binary evidence.
3. **Pivot the identifiers.** Start with the signing cert (Koodous `cert:`), then package name,
   Firebase project, then each embedded backend host — **invoke the `WebPivot` skill** on those
   hosts (`pivot_extract.py https://<backend-host> --leads`) to map their web infrastructure.
4. **Corroborate + cluster.** Ingest manual binary JSON explicitly with
   `tools/kb/ingest_webpivot.py --kb knowledge "$CASE/bin/analysis/<file>.json"`. The KB records
   signing certs and other identifiers on the file hash; it joins the web domain only when
   that same self-hosted origin was collected as a site. Shared file hosts are provenance, not
   ownership. App-to-app links cluster on the signing cert; an embedded backend host stays a lead
   until an owner link reaches it.

5. **Report at the cluster level.** Roll the app + its web siblings into one assessment with WebPivot's
   `evidence_report.py` (see WebPivot `Workflows/Reporting.md`) — trigger: *"output full report for
   that cluster"*.

## Trigger patterns

- "analyze this APK / .exe / installer", "what IOCs are in this app"
- "what does this trading app connect to", "find its backend / C2"
- "get the signing cert / package name", "cluster these scam apps"
- "pivot from the downloaded file", "the site pushes an APK — dig into it"
- "has anyone detonated this hash", "what did it contact when it ran", "sandbox report for this
  sample", "ANY.RUN this", "the sample is packed — where are the real endpoints"

## Notes on reliability

- **Signing cert** needs `keytool` (JDK) for v2/v3 schemes; `openssl` reads the v1 `META-INF/*.RSA`
  as a fallback. If both are absent the cert is skipped (everything else still runs).
- The binary `AndroidManifest.xml` is parsed with a **bundled pure-Python AXML decoder** (no aapt).
  On any parse error it degrades gracefully and the `strings`-based IOC sweep still runs.
- Host extraction is **noise-filtered**: reverse-DNS package names (`com.x.y`), class names,
  permission constants, and resource filenames (`config.json`, `libapp.so`) are rejected; hosts
  pulled from a real `http(s)://` URL are trusted.
- **All of those tables are data, in `references/binary_indicators.json` — extend it, not the
  Python.** Protectors and installers ship new signatures far faster than this tool changes, so
  when a sample comes back `protection: none` but is obviously wrapped, add the `.so` name /
  section name / byte signature to the right group and rerun. Groups: `fake_tlds` and
  `package_prefixes` (what is a filename, not a host), `pe_section_packers`,
  `installer_signatures`, `android_protectors`. Each carries a `_comment` with its match
  semantics (exact vs regex, and which order first-hit-wins applies in).
  If the tool prints a `[refs] WARNING` it is running on a stub table — fix the file.
- Static only — dead-code strings and library boilerplate can appear; corroborate a backend host by
  actually resolving/pivoting it before asserting it's live operator infra.
- **Packer / obfuscation triage** is entropy + signature based (`protection` block in the JSON;
  `⚠ PROTECTION:` line in `--leads`; a low-confidence `binary:protection` pivot). It detects UPX,
  the common PE protectors (VMProtect/Themida/ASPack/Enigma/MPRESS/…), Windows self-extractors
  (NSIS/Inno/InstallShield/7z-SFX), and the major Android app-protectors by their `.so`/asset
  signatures (Qihoo 360 Jiagu, Tencent Legu, Bangcle/SecNeo, Ijiami, Baidu, Alibaba, DexProtector,
  Promon, Virbox…), plus generic high-entropy `classes.dex`/asset blobs (encrypted-DEX packing).
  A **packed sample legitimately yields few IOCs** — that is the signal to detonate it in an
  isolated sandbox (MobSF/Triage), not to conclude the app is clean. A shared *named* protector is
  a **weak, kit-level** link (same builder/protection service), **not** proof of a common operator
  on its own — corroborate with a signing cert before clustering on it.
