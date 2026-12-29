<div align="center">

# CTI Expert

### Cyber Threat Intelligence & OSINT Analysis Toolkit

**Transform Claude into a trained intelligence analyst — 120+ commands, 60 techniques, zero API keys required for core functionality.**

<br>

<p>
  <a href="#installation">Installation</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#quick-start">Quick Start</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#command-reference">Commands</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#contributing">Contribute</a>
</p>

<br>

<!-- Feature Badges -->
<p>
  <a href="https://github.com/7onez/cti-expert"><img src="https://img.shields.io/badge/version-2.12-0080ff?style=for-the-badge&logo=semver&logoColor=white" alt="Version 2.12"></a>&nbsp;
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-00c853?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="License: MIT"></a>&nbsp;
  <a href="#command-reference"><img src="https://img.shields.io/badge/commands-120+-ff6d00?style=for-the-badge&logo=windowsterminal&logoColor=white" alt="120+ Commands"></a>&nbsp;
  <a href="#technique-catalog"><img src="https://img.shields.io/badge/techniques-60-aa00ff?style=for-the-badge&logo=hackthebox&logoColor=white" alt="59 Techniques"></a>&nbsp;
  <a href="#installation"><img src="https://img.shields.io/badge/API_keys-none_for_core-00bfa5?style=for-the-badge&logo=shield&logoColor=white" alt="No API Keys for Core"></a>
</p>

<!-- GitHub Stats -->
<p>
  <a href="https://github.com/7onez/cti-expert/stargazers"><img src="https://img.shields.io/github/stars/7onez/cti-expert?style=flat-square&logo=github&label=Stars" alt="Stars"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/network/members"><img src="https://img.shields.io/github/forks/7onez/cti-expert?style=flat-square&logo=github&label=Forks" alt="Forks"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/releases"><img src="https://img.shields.io/github/downloads/7onez/cti-expert/total?style=flat-square&logo=github&label=Downloads&color=brightgreen" alt="Downloads"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/issues"><img src="https://img.shields.io/github/issues/7onez/cti-expert?style=flat-square&logo=github&label=Issues" alt="Issues"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/pulls"><img src="https://img.shields.io/github/issues-pr/7onez/cti-expert?style=flat-square&logo=github&label=PRs" alt="Pull Requests"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/commits"><img src="https://img.shields.io/github/last-commit/7onez/cti-expert?style=flat-square&logo=github&label=Last%20Commit" alt="Last Commit"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert"><img src="https://img.shields.io/github/repo-size/7onez/cti-expert?style=flat-square&logo=github&label=Size" alt="Repo Size"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/graphs/contributors"><img src="https://img.shields.io/github/contributors/7onez/cti-expert?style=flat-square&logo=github&label=Contributors" alt="Contributors"></a>
</p>

<!-- Language Selector -->
<p>
  🇬🇧 <a href="README.md"><b>English</b></a>&nbsp;&nbsp;·&nbsp;&nbsp;🇻🇳 <a href="README.vi.md">Tiếng Việt</a>&nbsp;&nbsp;·&nbsp;&nbsp;🇨🇳 <a href="README.zh-CN.md">中文</a>
</p>

<br>

<sub>Built by <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><b>Hieu Ngo</b></a> &bull; <a href="mailto:hieu.ngo@chongluadao.vn">hieu.ngo@chongluadao.vn</a> &bull; <a href="https://chongluadao.vn">chongluadao.vn</a></sub>
<br>
<sub>Core contributor &bull; <a href="https://github.com/Zeroska"><b>Zeroska</b></a> &bull; <a href="mailto:khuong.nguyen@chongluadao.vn">khuong.nguyen@chongluadao.vn</a></sub>

</div>

<br>

---

<br>

## 🤝 Sponsors &amp; Supporters

<div align="center">

**CTI Expert is built in the open. These organisations back the work — with data, tooling, and hard-won investigative tradecraft.**

</div>

| Supporter | What they bring | In the toolkit |
|-----------|-----------------|----------------|
| [**Rexxfield**](https://rexxfield.com) | Cybercrime investigation and victim-side casework since 2008 — the real-world tradecraft the case workflow and attribution standards are modelled on | Tradecraft &amp; methodology |
| [**APWG**](https://apwg.org) | Anti-Phishing Working Group — the global cross-industry coalition against phishing and e-crime, and host of the [eCrime research symposium](https://ecrimeresearch.org) whose 2026 papers ground eight of this toolkit's techniques | Phishing detectors (ClickFix, domain survival, kit fingerprint, visibility-aware HTML, PhishTrace, APK permission scope) · `/threat-model` AAM overlay |
| [**Hudson Rock**](https://www.hudsonrock.com) | Infostealer-infection intelligence — which machines leaked which credentials, and when | `/breach-deep` · `/stealer-log` |
| [**ParanoidLab**](https://paranoidlab.com) | Dark-web, Initial-Access-Broker and infostealer-log monitoring across forums, markets and private Telegram | Dark-web collection &amp; review |
| [**ANY.RUN**](https://any.run) | Interactive malware sandbox + **TI Lookup** — sandbox-observed C2 and real endpoints from packed samples | `/binary` · `/hash-id` |
| [**ZETAlytics**](https://zetalytics.com) | Global passive DNS with rare geographic diversity — historical resolution and co-tenancy pivots | `/webpivot` · `/cti-pivot` |
| [**IntelX**](https://intelx.io) | Intelligence X — paste sites, leaks, darknet and phonebook selector search | `/webpivot` · `/email-deep` |
| [**Shodan**](https://www.shodan.io) | Internet-connected host &amp; service intelligence — open ports, banners, tags and known CVEs, passive-first via InternetDB | `/webpivot` · `/appliance-scan` · `/cert-pivot` |
| [**Censys**](https://censys.com) | Internet-wide host &amp; certificate scanning — the server-side view; every host on an exact leaf certificate (works on the free plan) | `/censys` · `/cert-pivot` |
| [**URLScan.io**](https://urlscan.io) | Passive website scanning — what a page served and who it talked to, captured without touching the target | `/webpivot` · `/impersonate` |
| [**SerpApi**](https://serpapi.com) | Search-engine + Google Ads Transparency results API — who *paid* to send traffic, plus multi-engine dork results | `/serp` · `/search-pivot` |
| [**GrayHatWarfare**](https://grayhatwarfare.com) | Open cloud-bucket &amp; exposed-file search (S3/Azure/GCS/Spaces), the link-shortener corpus (historical long URLs behind goo.gl/bit.ly links) and the public-git corpus (committers, token-in-code, leaked-secret files) — graded **exposure**, not a same-operator pivot | `/grayhatwarfare` · `/secrets` · `/docleak` · auto-fired per apex in `pipeline open` |
| [**Social Links**](https://sociallinks.io) | OSINT investigation platform — 1000+ methods across social media, blockchain and the dark web (SL Professional / Crimewall, Maltego transforms) | OSINT methodology &amp; data |
| [**Validin**](https://validin.com) | DNS + certificates + favicon + response-body hashes in one graph — passive DNS, subdomain enumeration, reverse-IP and host-response hash pivots on a free community key | Native in `/webpivot` (domain lookup, reputation, cert &amp; favicon hosts) · MO-neighbour source · `/cti-pivot` |
| [**Netlas**](https://netlas.io) | Independent internet-asset index — DNS, scan responses, WHOIS and certificate collections behind one key; `domains a:<origin-ip>` reverses a non-CDN origin to every apex with dates | `/webpivot` MO-neighbour source · `intel.py netlas` · entitlement probe |

> [!IMPORTANT]
> **ANY.RUN lookups are read-only; case binary submissions are automatic when keyed.** `/cti` downloads APK/installer links to `cases/<case>/bin/`, runs static analysis and, when `ANYRUN_API_KEY` is set in a spending run, submits each complete file through the private-by-default sandbox client. `--free-only`, case `no_spend`, default `loop` (unless `--full`) and hostile/no-direct-contact posture block submission; plan checks and privacy read-back still apply. A public-only account is refused unless `ANYRUN_ALLOW_PUBLIC=1`; public tasks are world-readable and irreversible. Direct `anyrun_submit` remains ask-first and requires `HARNESS_ALLOW_SUBMIT=1`. See [`SKILL.md`](SKILL.md).

<sub>Listing here reflects support for the project and does <b>not</b> imply affiliation, endorsement, or any verification of this tool by the organisations named. Integrations marked above are optional and key-gated — <b>every core technique still runs with zero API keys</b>. Always respect each provider's terms of service. The full list of open-source projects and free public-interest services this skill depends on is in <a href="#-acknowledgments--credits">Acknowledgments &amp; Credits</a>.</sub>

<br>

---

<br>

## What is CTI Expert?

A **Claude Code skill** that transforms Claude into a trained cyber threat intelligence and open-source intelligence analyst. It runs structured intelligence collection using **120+ commands** across **60 techniques** — no API keys required for core functionality. To take full advantage, add your own **free *or* paid** API keys to the skill's `.env` — each is **auto-detected** and unlocks higher-tier access (e.g., Wigle, VirusTotal, URLScan.io, Shodan, Censys, SecurityTrails, WhoisXML).

> [!TIP]
> **Keyless by default, more powerful with your keys.** Every core technique runs with zero API keys. Add any free or paid keys to `.env` (or run `/apikeys set <service> <KEY>`) and the skill auto-detects them, unlocking higher-tier pivots: reverse favicon→host, passive DNS, certificate search, sibling-domain discovery. A missing or bad key never breaks a run — it just degrades to a note. Setup guide: [handbook/api-keys.md](handbook/api-keys.md).

> [!TIP]
> **One skill, two layers.** cti-expert is the *broad collector* — the wide net (`/sweep`, `/webpivot`, `/subdomain`, `/username`, `/email-deep`…). Built into the repo is a *deep pipeline* (`intel_engine/`) that turns raw collection into a real case: a persistent knowledge base, versioned cases, cross-case correlation, and calibrated assessment. The flow reads like a sentence — **collect broadly → "seen this operator before?" → cluster → filter false positives → assess.** No external setup: the backend resolves to `SELF`, and **as of v2.9 the bundled installer (`scripts/install.{sh,ps1}`) provisions the deep layer automatically** (or by hand: `uv venv && uv pip install -r requirements.txt`). Architecture: [connectors/intel-backend.md](connectors/intel-backend.md).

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

**Demo:** [a full case end to end](https://github.com/7onez/cti-expert/releases/download/demo-media/demo-full-case.gif) · [building the CTI report](https://github.com/7onez/cti-expert/releases/download/demo-media/demo-cti-report.gif)

<br>

---

<br>

## What's New — unreleased (next version)

> **The release that makes the analyst's judgement checkable.** Published research and tradecraft become operating procedures with their limits written in, an identity claim now has to climb a ladder rung by rung, every capture a finding rests on carries a custody record, and the report gains the sections an organisation-risk engagement needs — risk by domain, supplier and partner exposure, threat events, and an honest list of what was checked and came back empty. New collectors stay passive: `/suppliers` reads the case's stored raws and `/appliance-scan` never contacts the target.

| Category | What's New | Details |
|----------|-----------|---------|
| **Research-grounded tradecraft** | 19 papers plus Heuer's *Psychology of Intelligence Analysis* rewritten as procedures in the modules that own the topic | Each idea lands as trigger → steps → confounders → abstention; `[Pxx …]` text restates the source, *(adaptation)* marks how cti-expert applies it, and a number quoted from a paper describes that paper's dataset — never a threshold for a case. Lands in: ACH (8 steps) + bias checks B1–B10 in `handbook/analytic-standards.md`; Diamond events, activity threads/groups, Pyramid-of-Pain pivot priority and ATT&CK mapping limits in the new [`handbook/intrusion-modeling.md`](handbook/intrusion-modeling.md); passive-DNS maliciousness checks with confounders and the **temporal pivot rule** (co-resolution links only on overlapping windows) in `fx-dns-cert-history.md` §2.6–2.7; NXDOMAIN/DGA triage as a lead generator and botnet/C2 estate reconstruction from independent vantage points in `domain-advanced.md`; darknet measurement, review and alias-linkage limits; the on-chain evidence ladder. Older advice the sources contradict was corrected in the same pass — e.g. a shared username no longer reads as the same person (claim ladder), "IDENTITY CONFIRMED (87%)" became one likelihood term, Jaccard > 0.35 is no longer a "strong authorship link", a wallet counts as operator-grade only after it spends outside a service cluster, two domains on one IP mean shared infrastructure rather than co-ownership, and `maliciously_registered` is a leading hypothesis to corroborate, not "safe to cluster". Every source, its read status and where it landed: [`docs/research-sources.md`](docs/research-sources.md). No paper's classifier is implemented |
| **Identity claim ladder** | Same handle ≠ same person — four rungs, each with its own evidence bar | `username-osint.md` §7: **L1 string → L2 controller → L3 person → L4 named identity**. A handle rarity grade (GENERIC / MODERATE / RARE — never a per-handle probability) now caps username-pivot priority in `pivot_suggest` (generic → low, rare → high; `scripts/references/handle_rarity.json`). The limits are written in: stylometry only ranks a stated candidate set, graph-topology linkage false-matches neighbours, and a pre-aged or resold account's history is not its current controller |
| **Chain of custody** | Captures a finding rests on are hashed, sealed and logged | Append-only, hash-chained `cases/<case>/evidence/custody.jsonl` (`utc`, `action`, `actor`, `item`, `sha256`, `note`, `prev`). `/screenshot --verify` / `capture_evidence verify=true` re-hash a capture against the **first digest logged for it** and **seal** it read-only (a mismatch is TAMPERED and never sealed); `working_copy=true` copies it to `evidence/work/`; `fixity_sample=N [seed=S]` re-hashes a random sample; manual hand-offs via `wp_capture.py --custody transfer\|export\|cite`, inside the case only. Outputs carry a `custody_head` (`SHA256:COUNT`): keep it elsewhere and check it with `--check-log --expected-head` to detect a cut or rewritten tail. Each screenshot records collector (a case-salted pseudonym unless `CTI_COLLECTOR` is set), persona, egress_ip, clock_sync and browser/tool versions. New [`handbook/collection-preservation.md`](handbook/collection-preservation.md), built on the **Berkeley Protocol** (OHCHR 2022): pre-collection risk check, per-item capture fields, three-part verification. An ad-hoc `--outdir` capture outside the case store has no custody log and is not sealed |
| **STIX 2.1 conformance · TLP 2.0** | The IOC bundle follows the OASIS spec; every label is FIRST TLP 2.0 | The STIX exporter (`generate-cti-iocs.py`) emits SCO UUIDv5 ids, millisecond `Z` timestamps, the indicator required fields, resolvable refs and the official TLP 2.0 marking ids (checked by a local conformance test). TLP 2.0 everywhere — IntelReport, `/report`, `/misp-export`, the STIX markings: `clear` · `green` · `amber` · `amber+strict` (recipient organisation only) · `red`; CLEAR replaces WHITE. The STIX and MISP marking is the most restrictive one across the case fields, bare or `TLP:`-prefixed; an unreadable marking stops the export unless `--tlp` sets it, a RED case needs `--allow-red`, and an explicit `--tlp` looser than the case marking needs `--allow-downgrade` (and still warns) |
| **Relationship card maps** | Who the subject is connected to, as a hub-and-panel figure | Subject at the top, grouped panels of cards — name, role, dates, country-code chip, relation chip, Admiralty badge; **dashed = claim not confirmed**. The house report draws a **person** map (`subject_profile` + `relationships` rows), a **threat-landscape** map (`actors`, grouped by type) and a **suppliers** map (`cases/<id>/suppliers.json`) — only when that data exists — and the maps also ship in REPORT.json / HTML / DOCX. Card text passes the report's scrub/masking, and e-mail, phone and birth-date patterns are stripped from cards (pattern-based, not guaranteed anonymisation); `--mask` reduces person names to initials. Standalone: `card_map.py spec.json -o map.svg --png map.png [--mask]` |
| **Organisation risk by domain** | `/exposure --model organisation` — ten domains, each rated by the analyst | affiliates · impersonation · edge · insider · personnel · actors · credentials · suppliers · mail_dns · code_docs, each **exploitability 0–3 × harm 0–3** (rationale required at harm 3) → domain score 0–10; overall = mean of rated domains, Critical ≥8 · High ≥6 · Medium ≥4 · Low, P1 7d / P2 30d / P3 90d. Unrated domains are listed as coverage gaps (warning below half) and never compared across coverage. `--case` writes `cases/<id>/exposure_organisation.json`, the report's `risk_assessment` (overall risk in the Executive Summary, rating scales in Methodology, exposure charts in Findings). Analyst judgement, not a probability |
| **New report sections** | `/report-sections` carries the organisation, threat and person blocks | Each renders only when present: `key_findings` {n, finding, severity, priority} in the Executive Summary; partner exposure — `affiliate_exposure` {org, country, infected_hosts, latest_infection, stealer_family, portal} and `leak_claims` with a **"K of N proven"** tally; `threat_events` {event, start, end, location, why_it_raises_risk, local_legal_notes, grade}; `email_services` {email, service, evidence, date} in Findings; `usernames_to_reserve` {platform, handle, available\|taken_by_other\|reserved} in Recommendations; `negative_checks` as **"Checked — nothing found"** in Sources checked |
| **Supplier exposure** | `/suppliers` — the subject's supplier map from what the case already collected | TXT verification tokens, SPF includes, MX, NS, **CNAME chains** (`artifacts.cnames` from `wp_recon.detect_cnames` on the collected host, plus guessed `www`/`sso`/`mail`/`status` under an apex on organisation cases only — those probes are visible to the target's authoritative DNS), cert issuer and same-site document metadata → `cases/<id>/suppliers.json` (high/medium/low). Then per-supplier breach / KEV / stealer checks and the suppliers card map. A supplier is a relationship of the subject, never an operator link; `--kb` writes facts only. Technique: [`techniques/fx-supplier-exposure.md`](techniques/fx-supplier-exposure.md) |
| **`/appliance-scan`** | Passive edge/VPN appliance scan — the target is never contacted | Shodan InternetDB keyless and first; Shodan host / Censys when keyed, only for IPs where InternetDB showed a catalogue product, port or tag, at most 4 IPs, planned credits printed before spending (skipped under `--free-only` or scope `no_spend`, metered calls ledgered). Citrix/F5/Cisco ASA+Expressway/Ivanti/FortiGate/PAN-OS/Exchange and peers from CPEs and stored banners → CISA KEV family matches → patch lag in days after a **verified** advisory (rows without a source URL are ignored; `--advisory` supplies your own), plus index uptime → "no reboot since" with the 497.1-day wrap caveat. **CRITICAL** only when the analyst confirms the version (`--version-confirmed`) and a verified advisory puts it below the fix for a KEV CVE; a CPE- or index-read version stays **TENTATIVE**, and a branch-only version (`13.1` vs fix `13.1.49.15`) is `branch_only`, never pre-fix. Never says "vulnerable"; not auto-run by `/case`; `--case` writes `cases/<id>/appliances.json` |
| **Evaluation hygiene · judgement fixtures** | Any claim that something works needs an evaluation card | [`docs/evaluation-hygiene.md`](docs/evaluation-hygiene.md): the ten ML-in-security pitfalls (Arp et al.) become rules — temporal split, stated base rate, baselines; no card → the claim is an untested heuristic, and "not evaluated" beats a number. From CTIBench: a benchmark score ≠ case accuracy, evidence-span citation, abstention as a scored outcome. Five synthetic judgement fixtures (span-required TTPs, masked-actor abstention, shared infra ≠ operator, temporal holdout, CVSS computed by code from the vector) scored by `claim_scorer.py` — **local-only**, not shipped in the repository |
| **Actor Threat Score** | `/exposure --model actor` — one actor against one organisation, 0–1 | intent / capability / sectoral_reach / org_exposure in 0.25 steps, each with a rationale (intent ≥ 0.75 must cite evidence); Opportunity = 0.6·reach + 0.4·exposure; Score = 0.5·I + 0.25·C + 0.25·O; **Intent floor rule** (I = 0 → 0). Bands Critical ≥ 0.85 / High ≥ 0.60 / Medium ≥ 0.35 / Low ≥ 0.10 / Negligible (needs a written rationale), each with a standing posture and review date. `--case` keeps `cases/<id>/actor_scores.json` with re-score history (a shift > 0.10 without a reason is flagged). An organisation-specific lead, never attribution; analyst judgement, not a probability. Adapted from the MIT-licensed Packt companion repository *Advanced Cyber Threat Intelligence and Hunting* (2026) — see [`docs/research-sources.md`](docs/research-sources.md) |
| **Severity Tier Matrix** | `/exposure --model tier` — threat severity × exposure → P1–P4 | P1 7d / P2 30d / P3 90d / P4 track only; **P1 needs both axes** and **nothing auto-closes**. `--case` + `item=` keeps `cases/<id>/tier_log.json`, and a re-tier must name its trigger. Key findings accept **P4** ("track only — no deadline"); the roadmap stays P1–P3. Rules in `handbook/severity-tiers.md` and `analysis/weight-engine.md` §10 (same Packt companion repo) |
| **Emerging-threat response workflow** | A CVE, vendor advisory, campaign, actor profile or supply-chain trigger, answered for a defended organisation | [`workflows/wf-emerging-threat.md`](workflows/wf-emerging-threat.md): Admiralty-graded intake, Axis 1 → provisional tier, five-dimension exposure (passive vs consumer-owned), Axis 1 × Axis 2 tier (`/exposure --model tier --case`), Threat Advisory then the house-report Threat Assessment, a hunt package, acknowledgments in `cases/<id>/distribution.jsonl`, +7/+30-day re-runs (same Packt companion repo) |
| **Actor threat-profile report** | One **Actor Profile** chapter after Findings — in the house report, REPORT.json, HTML and DOCX, in the same order | `actor_profile` in the report block (name, aliases, attribution {assessment, likelihood term, confidence, dissent}, activity timeline, intent, capability, victimology, persona/OPSEC, tempo summary) plus `claim_confidence`, `pivot_opportunities`, a `playbook` row per ATT&CK tactic, `hunt_hypotheses` (HH-nn) and `telemetry_priorities`, with a derived ATT&CK coverage table. Attribution always prints its ICD-203 likelihood term and confidence, and **every dissent line is shown**. The Threat Score is read only from `actor_scores.json` — a lead, never attribution. Lint flags attribution without likelihood or confidence, intent without evidence, a High claim without sources, a hunt hypothesis without telemetry, a playbook ATT&CK id without evidence and a Critical key finding at P4. Synthetic example: `handbook/report-template.md` |
| **Operator tempo** | `case_timeline --tempo` — when the operator works, as a lead only | `operator_tempo` in the evidence ledger: an hour × weekday UTC histogram of **operator-chosen** timestamps only (non-bot commit author times, operator post/message/panel events, manually issued certs, registrations — ACME certs, crawls, scans, observation windows and date-only stamps are dropped with a reason), the UTC offsets whose local Mon–Fri 09:00–18:00 window holds most events, a second-rhythm flag, `insufficient` below 30 events / 10 distinct days, and its confounders. Never feeds attribution, clustering or KB edges ("consistent with UTC+N business hours — lead"; `handbook/intrusion-modeling.md` §10) |
| **Hunt-package library** | 67 published hunting queries, **linked, never copied**, for a consumer who holds telemetry | `intel_engine/IntelAnalysis/references/hunt_packages.json` indexes the Packt companion repo's ES\|QL / EQL / KQL / Sigma / SPL queries, pinned to one commit, in 13 ATT&CK tactic groups — each with an ABLE hypothesis, CAR-style telemetry, prerequisites, method and false-positive notes. Pick by ATT&CK id → tactic → the consumer's telemetry; every query is validated in the consumer's environment against their own baselines, and cti-expert never runs them. Includes the **Time-Terrain-Behavior** diversity score and its velocity extension for machine-speed activity. Procedure: `workflows/wf-threat-analyst.md` Phase 5 |
| **REA 6.9.0** | The deep-static binary layer moves its pin from 6.7.0 to 6.9.0 | `/binary` runs REA by default (static commands only; `rea-agents@6.9.0` installed by hand, Node ^22.23.4 / ^24.22.1 / >=26.12.1; `--no-rea` / `rea=false` skips). **Go binaries** (PE, ELF, Mach-O) now also yield their embedded **string literals** (`inspect-go-binary --include-string-literals`, capped at 2000, cited `go string @<file offset>`) into the IOC sweep, so URLs compiled into a Go build become **leads**; a dotted literal counts only with a scheme, `@`, `host/path` or `ip:port`, so Go runtime names are not read as hosts. REA 6.9.0's new error format (only `code`/`category`, no result, exit 1) is reported as an error instead of being misread as a successful run |
| **Yamato Security hunt handoff** | A second **link-only** hunt index for a consumer who holds Windows or cloud logs | `intel_engine/IntelAnalysis/references/hunt_rules_yamato.json` maps **389 ATT&CK techniques** to Yamato Security's Sigma rules — **hayabusa-rules** (Windows event logs) and **suzaku-rules** (AWS / Azure / M365 / Google Workspace), both DRL 1.1 with each rule's author kept on any shared rule or reported match — plus **187 Senrigan hunts** (AGPL-3.0: CloudTrail, Suzaku-timeline, VPC Flow Log). Every document of a Sigma correlation file is indexed and is a valid `hunt_package_ref`. Titles and metadata only — **no detection logic**. The consumer runs Hayabusa / Takajō, Suzaku or Senrigan on their own logs; cti-expert never bundles or runs them |
| **Windows logging baseline** | "Does the consumer even log this?" — answered before any hunt | `intel_engine/IntelAnalysis/references/telemetry_baselines.json` maps each telemetry need to its Windows audit subcategory, the Windows default, what the Yamato, Microsoft and ASD baselines set, and the minimum log size — adapted from Yamato Security's EventLog-Baseline-Guide (MIT, pinned). Actor-profile `telemetry_priorities` rows may carry `baseline_ref`, printed as "— Windows audit setting: <name> (<event IDs>)" in every report output; an unresolved ref is a lint warning, never a failure. The emerging-threat workflow (`wf-emerging-threat.md` §2, §3.4) starts its detection-exposure check with this question |
| **`--passive` is archive-only** | `cti --passive` no longer sends a single request to the target | The domain pipeline now collects with `pivot_extract --no-live`: page content from Wayback captures and stored urlscan DOMs only; no live fetch, render, crawl, probe, asset download, Save-Page-Now or urlscan submission. CT, passive DNS, WHOIS/RDAP and scan corpora still run. A case scoped hostile / no-direct-contact now collects through proxy exits or archives on `open`/`loop` too, never direct |
| **False-positive rails** | Four more ways a scan result can look like the subject's when it is not | **Soft-404:** a sensitive-path hit whose body equals the home page (CDX digest/length or a passed baseline) is `soft404_baseline`, not a finding — Quarry path hits included. **Misplaced DMARC:** a `v=DMARC1` string on the bare domain is flagged `dmarc_misplaced` and graded as no policy. **Rotating cloud addresses:** a hostname label or exposure on an AWS/GCP/Azure elastic or load-balancer address binds only when the certificate of the same observation names a case host; a customer-chosen load-balancer name is a fact, never an edge. **Manual certificate reissue:** a managed certificate replaced off its renewal lead is a `cert_manual_reissue` timing event, corroborate only |
| **Report QA** | A brief that contradicts its report gets flagged | `report-sections lint-brief BRIEF.md --report REPORT.md`: a key judgment restated with another likelihood/confidence or an inverted verdict, a below-naming-bar `candidates` row named or given a phone/e-mail/address, a source claim with no source, a non-standard grading key. `lint-prose`: graded tables without a linked Source, sentences over 40 words, undefined abbreviations, middle dots, handling labels — the house report runs both on itself. Split Admiralty grades (`B2 (website: A1)`) are kept, never averaged. New sections `exposed_services` (every scanner warning resolved) and `missing_evidence` (the records that would settle each open judgment) |
| **Investor due diligence** | Stealth start-ups and their unnamed founders | `tpl-due-diligence.md --focus investor`: claims vs the record, the sham-start-up warning-sign matrix, the document-request list with what each item settles, a 7/30/90-day watch. `email-osint.md` predicts a team's mailboxes with negative controls; `username-osint.md` §7.7 keeps candidates unnamed below the naming bar; registry craft (file-number formation dating, refused registers as manual searches, negative checks as results) and registrar-vs-registry expiry |
| **Vietnamese reports** | Every Vietnamese deliverable is written under the `bao-cao-tieng-viet` skill | Register, number/date format, first-use term glosses and *Thuật ngữ* appendix from [tadyuh76/bao-cao-tieng-viet](https://github.com/tadyuh76/bao-cao-tieng-viet) (MIT, companion install); a `--lang vi` render runs its `kiem_tra.py` and saves `<stem>.kiem_tra.json`. Vietnam research notes: court-judgment portal limits, CCCD/CMND structure, tax lookup by ID number, licensed multi-level-selling list, and never the social-insurance lookup (it contacts the subject) |
| **Full report + executive brief** | Every export ships the full report and its executive brief together, in the same formats | The brief is **derived** from the finished full report (`report_brief.py`), never written separately: bottom line, Key judgments with the same likelihood and confidence words, key findings, limits of the evidence and recommendations — links, citations, grade codes, source columns and appendices stripped, a closing pointer to the full report, checked with `lint-brief` against it. `house-report` writes `CTI-BRIEF-<case>-<date>.{house.md,pdf,docx}` beside `CTI-REPORT-…` (`--no-brief` to skip); `generate-cti-docx-hybrid.py` writes `<out>-BRIEF.docx/.pdf`; `scripts/generate-cti-brief.py <full .md> <stem> --format md\|pdf\|docx\|html\|all [--lang vi]` covers hand-written reports and the HTML path |
| **Fresh-VPS install, everything at latest** | `bash scripts/install.sh --all` finishes with 0 failures on fresh Ubuntu 24.04, Debian 13 and Ubuntu 22.04 | **Node.js** latest LTS from nodejs.org when missing or below REA's range (^22.23.4 / ^24.22.1 / ≥26.12.1); **Go** latest from go.dev when missing, `GOTOOLCHAIN=auto` for tools that need newer; **Python** venv on 3.12+ (uv provides CPython 3.14 on older systems; an existing older venv is rebuilt beside the original and kept as a backup, never deleted); **pandoc** 3.0+ (upstream release in front of an older distro one). Every downloaded archive (Node, Go, pandoc, gh, PhoneInfoga, TruffleHog) is checked against the checksum its upstream publishes. npm 12 blocks install scripts, so only `camofox-browser` gets `--allow-scripts` (its script downloads and validates the Camoufox engine). Amass moved to `owasp-amass/amass/v5`, Blackbird to `antoniaci/blackbird`. Python deps, uv tools and the public suffix list refreshed; CI uses `actions/checkout@v7`. The house PDF builds on pandoc ≥3.2 (xcolor option clash fixed) |
| **REA 7.0.0** | The deep-static binary layer moves its pin from 6.9.0 to 7.0.0 | `rea-agents@7.0.0` installed by hand (Node ^22.23.4 / ^24.22.1 / ≥26.12.1; npm install scripts may stay blocked, only frida needs them). REA 7.0.0 returns a summary without results once a record passes 32 KiB, so the managed, Go and JavaScript steps pass `--detail complete`, and `--no-retain` keeps sample evidence out of REA's cache; a summary reply is an error, never an empty result. Malformed or truncated samples (`failure_kind`) are errors, not "not applicable". Evidence files are named from REA's new `subject.identity` hash. Dart `package:` import paths are no longer misread as backend hosts |
| **Renderers at latest** | Camofox 2.5.0, Pele 1.13.0, Archify 3.3.4, Diagram Design refreshed | **Camofox** 2.5.0 (npm `camofox-browser`, pinned in `intel_engine/WebPivot/references/camofox.json`; egress through plain-http proxies with credentials, a SOCKS proxy refused rather than sent direct). **Pele** 1.13.0 (sha512-pinned; a cluster linked outside itself now follows the parent direction, as Mermaid does). **Archify** re-vendored at v3.3.4 under **Apache-2.0** (NOTICE and the earlier MIT grant kept; remote brand capture still gated; feedback footer off). **Diagram Design** refreshed: new accent colours, 4.5:1 text contrast, per-character text-width fitting incl. CJK |
| **One browser engine — Camofox** | Every browser the skill drives is now one engine, installed by default | [Camofox](https://github.com/redf0x1/camofox-browser) — a local REST server around [Camoufox](https://github.com/daijro/camoufox), a Firefox fork that spoofs its fingerprint inside the C++ engine and clears Cloudflare managed challenges — does every `--render`, the `--solve-cf` escalation (Camofox's longer challenge wait first, **FlareSolverr** as the fallback), evidence screenshots, renderer confirmation, Engage and the masothue / OpenCorporates sessions. The installers add it by default from npm (opt out `NO_CAMOFOX=1`; the `--headless` flag is gone); the loopback server starts on demand (`CAMOFOX_URL`, `CAMOFOX_API_KEY` for a server you run with a key, `CAMOFOX_BIN`). Camoufox's Firefox fingerprint is kept — no User-Agent override; browser steps take plain-http proxies only and refuse a SOCKS proxy rather than go direct; render_confirm's clipboard hook is installed once the page is ready (Camofox has no document-start hook). Analyst CLI: `camofox` — see [`techniques/camofox-browser.md`](techniques/camofox-browser.md) |
| **`/filmot` — search inside YouTube** | Find the videos whose subtitles *say* a selector, and a channel's rename history | [Filmot](https://filmot.com) API v1 behind one command and one MCP tool (`filmot`), seven modes: `subtitles` (videos whose transcripts, auto-captions included, say a handle, wallet, domain — also as read aloud, "example dot com" — phone or e-mail), `titles` (title/metadata search, **unlisted** videos included), `channel-lookup`, `channel` (profile plus previous names, handles, descriptions and countries, with observation dates), `channel-videos`, `videos` (metadata or raw captions) and `discover`. Keyed (`FILMOT_API_KEY`, monthly credits): every call is charged at the published price in the credit ledger, `--case` answers a repeat from `cases/<id>/filmot/` for 0 credits, `--free-only` sends nothing. The `/cti` loop offers `filmot.subtitles` / `filmot.titles` for Telegram handles, wallets, the case's own domains, phones, e-mails and usernames through the per-round approval step. A hit is a **mention** — KB facts only, never an edge or an operator name |
| **Automatic updates** | cti-expert keeps its own tools and dependencies current, in the background | Every entry point — the Claude Code SessionStart hook, the `scripts/backend/intel.py` dispatcher (Codex, omp and other agents) and the MCP server — checks [`scripts/autoupdate.py`](scripts/autoupdate.py). When a run is due (24 h after the last good one, 6 h after a failed one) it re-runs the installer with the opt-in groups this machine already uses (`--go`, `--telegram`, `--ghunt`, `--camofox-mcp`) and then `scripts/smoke-test.sh` when that script and Bash are present, at low CPU/IO priority. One run at a time; a 3-hour cap stops a hung step and everything it started. Logs in `intel_engine/MEMORY/autoupdate/`, state in `intel_engine/MEMORY/autoupdate.json`; the next session's start notice reports the result and quotes any failed lines. Pinned versions (Camofox, Pele) are brought **to their pin**, not past it; REA is upgraded by hand, and the skill's own code is never `git pull`ed. `python3 scripts/autoupdate.py status` / `now`; `CTI_AUTOUPDATE=0` turns it off (schedule in `scripts/references/autoupdate.json`) |
| **Spamhaus blocklists over HTTPS** | Is this IP or domain listed **right now** — the primary Spamhaus feed of `/threat-check` and `/scam-check` | The Spamhaus Web Query Service (`SPAMHAUS_QUERY_KEY`): an IP is checked on **ZEN** (SBL, CSS, XBL, DROP, PBL) and **AUTHBL**, a domain on **DBL** (the host and its registrable domain) and **ZRD** (first seen in the last 24 h). An abuse listing is one signal; a hijacked-legitimate DBL listing is scored with a note that the owner is a victim; PBL and ZRD are notes. The Spamhaus Intelligence API stays the fallback for listing history and reputation tags, and the two together are never more than **one** Spamhaus signal — a listing partly built from abuse.ch data never double-counts an abuse.ch hit. Return codes live in `scripts/osint/references/spamhaus_wqs.json`; a refused key is `unavailable`, never "not listed" |
| **REA 7.2.0** | The deep-static binary layer moves its pin from 7.0.0 to 7.2.0 | `rea-agents@7.2.0` installed by hand, same Node range. `/binary` results are unchanged: ELF, PE, Mach-O, .NET, Flutter APK and `.asar` samples give the same output as on 7.0.0 |
| **Safer collection, new free sources** | The skill now protects *you*, and asks four more sources | **Safety:** a scam page can no longer redirect the fetchers into your own network; with a proxy on, DNS lookups go through it too; `/egress-report` shows what a case exposed of you; `/opsec` prints a real [checklist](handbook/opsec-checklist.md). **Sources, no key:** `/tor-history` (was this IP a Tor relay that day), Feodo Tracker and opt-in OpenPhish in `/threat-check`, `/breach-names`, and `/c2pa` for an image's Content Credentials. **Engage** can finish a confirmed sign-up: simple CAPTCHAs, a temporary e-mail or public phone number, and a question to you when that fails |
| **Community contributions** | A free page-source search, Nano wallets and a second traffic rank | **ScanMalware** (`corpus-search` route `scanmalware.source`, no key): which publicly scanned pages carry a kit string or file name, so a free-only run can search page source too. Hits are kit leads, never owner links, and no match is not evidence of absence. **Nano (XNO)** balances in `crypto_balance`. **`/traffic --netapi`** adds the NetAPI Top 1M, only when asked; subdomains are looked up as their registrable domain |
| **Social post search and backend mapping** | Find who posts a handle, wallet or domain on social media, and which servers a page really calls | **`/social-search`** — Reddit, TikTok and YouTube through free sources ([Monid](https://monid.ai) free calls, the keyless [PullPush](https://pullpush.io) archive), then X, Telegram, Facebook, Threads, LinkedIn and Instagram through paid ones (Monid, [SocialListeningAPI](https://sociallisteningapi.com)); [THINKPOL](https://think-pol.com)'s archive with deleted Reddit posts on its paid plan. `/cti` runs it too: free sources in every case, paid ones when a key is set and the case may spend. Mentions only, never attribution. **`/api-map`** — opens a page once and lists the backends it calls while loading; nothing is clicked or replayed. **Filmot** links now also offer its second domain, filmot.org |
| **`/discord` — account, invite and server lookup** | What is behind a Discord ID, an invite (even a dead one) or a server, and which servers name a brand | Free without a key: Discord's own invite data, [Disdex](https://disdex.io), [JAPI](https://docs.japi.rest/) and [Lanyard](https://github.com/Phineas/lanyard). A free [CordCat](https://cord.cat) key adds breach records for an ID (e-mail, IP, ASN, country); a paid [DisDog](https://dis.dog) plan adds past names, servers and messages. [Disboard](https://disboard.org) and other directories are searched through a search engine. `/cti` now takes a Discord ID or invite and resolves the invites a site links to. Leads, never attribution. Free and paid alternatives: [`social-media-platforms.md`](techniques/social-media-platforms.md) §5 |
| **`/cti` runs far more by itself** | The unattended run now fires the lookups the docs said were automatic but nothing started | A full run now enumerates subdomains, searches certificates, checks open buckets and classifies related sites on the default path too, and looks up every domain, IP, handle, file hash, AdSense id and app id it holds: reputation, Microsoft 365 tenant, mail spoofing, traffic rank, handle presence, web search, payee, app developer, page backends. Hosts found in later rounds get the free lookups as well. Results are leads, never attribution; a service that did not answer stays open. Sign-ups, public scans and publishing still ask first. Details: [`technique-activation.md`](handbook/technique-activation.md) |

<details>
<summary><b>What's New in v2.12</b></summary>

## What's New in v2.12

> **The release where the premium keys start pulling their weight — and the report writes itself.** v2.11 shipped detectors. v2.12 turns an eight-finding audit of the paid vendors into behaviour (every metered leg gated, bought **once per case** instead of once per host), adds **Netlas** as an independent index, makes the editorial PDF/DOCX a **deterministic composition** from the case directory, and closes the last honesty gap in the ANY.RUN docs: detonation exists, and it is gated five ways.

| Category | What's New | Details |
|----------|-----------|---------|
| **Cross-type auto-pivot loop** | Every selector type is a frontier node; `/cti` auto-approves metered spend by default (`--review` restores the per-round digest-bound approval) | Typed nodes (`selector_types` + `rungs.json` owner/kit/neighbour) → `case_state.propose` → required Plan phase (`PLAN_TOOLS`, read-only) → auto free/urlscan pivots with ≤ **N=25** hits, else `proposal.json` gated in `audit.gate` — auto-approved in AUTO mode (`approved_by: auto` in `proposal.json` + ledger; `engage_account` · `webamon_scan` · `misp_publish` · `misp_push` never), or `harness approve` · `case_approve` · TTY under `--review`. Dispatcher ops `propose` + `corpus-search` (`corpus_search` tool). Assessment gains additive `kit_siblings` / `neighbours` / `mentions` — collected, never attributed. Rail: collecting ≠ attributing |
| **MO-neighbour pivot** | Reverse a non-CDN origin to its co-tenants — and only ever seed on a registrant join key | `wp_mo_neighbours.discover` reverses the estate's non-CDN origin IP (also the MX origin) through **Netlas · Validin · urlscan**, WHOIS-verifies each candidate apex, and classifies it `same_registrant` (current registrant e-mail/phone join key only — a proxied record contributes **no** phone) / `same_mo` (reference-data policy) / `unrelated` / `unverifiable`. **Only `same_registrant` seeds the frontier**; same-MO personas render as a rung-10 *Related personas* table in the report (`--mask-personas` to aggregate). A bulk-hosting guard fires *before* any spend; per-origin lock + disk cache + a per-run WhoisXML ledger hold across collector subprocesses, so an origin is bought once per case. RULE 5 rails intact: facts-only KB ingest, never an edge, never an `operator_lead` |
| **WHOIS eras · urlscan Pro lifecycle** | The timeline now knows who held the name *before* this operator | WHOIS history is an explicit `--whois-history purchase` scoped to seeds and cluster members (the render path never buys it); the house report renders a **Registrant eras** table (same-day flaps folded, registrar placeholders classed) and uses the current era's start as the archive-capture cutoff. urlscan **Pro** supplies the hostname lifecycle index — A/NS eras, CT and zonefile firsts, left-censored on a truncated walk — feeding the temporal view; verdict rows appear only on signal, and the API key is sent to urlscan.io only |
| **Entitlement measured, not assumed** | A key measured *free* skips the calls that would 403 | `wp_capabilities.discover_plans` probes each vendor's **free account endpoint** (urlscan quotas, Netlas plan, SecurityTrails/DNSLytics usage, IntelX `/authenticate/info`, Validin `/api/paths`) once per case into `cases/<id>/capability_plans.json`; `enrich_live` reads the store and gates **only on a positive `free`** verdict — unknown keeps the productive call as the probe. Censys search records its own verdict. A failed probe is reported this run and never frozen, so the next process re-measures |
| **Netlas + the rest of the vendor wiring** | Every registered key now has a pivot behind it | [`wp_netlas.py`](intel_engine/WebPivot/tools/wp_netlas.py) — Bearer client over the `domains` · `responses` · `whois_domains` · `whois_ip` · `certs` collections (search, count, facet, reverse-IP, plan), keyless query builder + web-UI links, ledgered, Cloudflare-safe UA; `intel.py netlas ip\|ns\|spf\|domain\|san\|title\|plan\|raw`. Live-measured: `domains a:<origin>` returned **32 apexes** on a 32-domain estate (15 members + same-MO siblings under other personas). Alongside: **SecurityTrails** DNS-history eras + DSL reverse-WHOIS (diffed against WhoisXML), **DNSLytics** reverse-IP under its own co-tenancy-routed key, **GrayHatWarfare** exposure lead + report section, **Shodan** cert/JARM search, once-per-case **Censys** cert search with a shared-cert fan-out guard, **IntelX** auto-fire in `pipeline open` (loop: `--full` only; role mailboxes excluded), and **Validin** wired natively (domain lookup, reputation, cert and favicon hosts). Frontier ranks owner-link candidates above lookalikes |
| **The house report, composed deterministically** | The editorial PDF/DOCX no longer needs a model to write it | `intel.py house-report <CASE-ID>` composes the IntelReport document from the case dir: sections I–XI, both confidence scales + the **ICD-203 × Admiralty scatter**, relationship graph + **entity-relationship map**, attribution inference chain, temporal view + **registration heatmap** + **domain × shared-indicator matrix** (which honours the §2.5 false-positive control and carries the WHOIS join keys), a **landing-page capture** per estate host (proxy-gated egress; a page that will not render falls back to the newest public **web-scan**, then a **web-archive** snapshot — captioned, dated by the archive, and labelled a *previous owner's page* when it predates the current registration), per-domain **dossiers**, a glossary, Appendices **A–E**. Rule 12 scrub of tool/vendor/path names; third parties masked through one gate ([`scripts/cti_third_party_mask.py`](scripts/cti_third_party_mask.py)). One figure source ([`scripts/cti_report_figures.py`](scripts/cti_report_figures.py)) feeds both the dashboard DOCX and the house PDF, so the two deliverables cannot disagree. `--no-screenshots` is fully offline; `--no-archive-fallback` forbids the stand-ins |
| **ANY.RUN: the gate is real, and the docs now say so** | Detonation exists — behind five gates, each of them code | SKILL.md, the README callouts, `.env.example` and the key registry claimed "no submit path". False since the gated layer landed. `anyrun_submit` is gated by: per-submission confirmation (a `confirm=false` **briefing** first — a data-driven `approval_briefing` exemption in `tool_policy.json` now lets that step through the MCP approval gate, fail-closed to fully gated if the file is unreadable); **private by default**, `public` refused unless `ANYRUN_ALLOW_PUBLIC=1` grants a *standing* authorization, and then only as an explicit, recorded downgrade; a **fail-closed plan check** (`/user` private quota — zero is denied and no attestation overrides it — else a prior private task, else `--i-have-a-paid-plan`); a **polled post-submit privacy read-back** that withdraws and flags a task that still landed public (`verify-privacy <uuid>` finishes the check if the task outlives the wait); and the harness deny unless `HARNESS_ALLOW_SUBMIT=1`. 103 stubbed checks in `test_intelx_anyrun` §7b–7c; `test_tool_gate` §2 pins briefing-allowed / confirm-denied / fail-closed |
| **Repo hygiene** | The tree checks itself for pasted keys | `audit.sh` §5b greps every tracked file for vendor key shapes and `KEY=value` lines — proven to fire on a planted value and clean on the tree, so a key can only live in `.env`. [AGENTS.md](AGENTS.md) rewritten as the cross-agent *Repository Guidelines*. Key-alias registries reconciled with every tool's `_secret()` lookup and locked (`tests/test_key_alias_registry.py`); SecurityTrails / DNSLytics / CertSpotter registered so the capability banner stops going silent on keys it uses. The three workflow diagrams re-rendered from current sources — 79 `@tool`s, 9 commands, Netlas, gated ANY.RUN |
| **Every documented command is real** | 26 SKILL.md commands that had no code behind them now resolve to a tool — or say what they are | 18 new keyless-first CLIs under [`scripts/osint/`](scripts/osint/) (`hash_id` — MD5 vs NTLM *before* you submit, `vuln_check`, `username_enum`, `phone_osint`, `github_osint`, `reputation_check`, `msft_recon`, `cn_recon`, `traffic_rank`, `sharelink_resolve`, `dork_builder`, `exposure_score`, `signature_scan`, `kb_crossref`, `case_drift`, `deep_profile`, `wifi_ssid` …) plus 8 existing `scripts/webpivot/` shims (`cert_pivot`, `email_hygiene`, `wayback_fetch/harvest`, `rank_relations`, `sensitive_paths`, `pivot_suggest`, `crypto_balance`) registered as `@tool`s and `intel.py` ops; every SKILL.md command row now names its **T2** CLI and **T1** tool, or is labelled `[model]` / `[unimplemented]`. **79 `@tool`s**, and the SDK allowlists are locked to the decorated set (`test_tool_registry.py`). Clustering enforces the **two-artifact rule**: each cluster carries `corroboration`, and one shared artifact is flagged `LEAD ONLY`, never an attributed estate. The vendored engine's own tests now run in `audit.sh` §9–10 and CI — they ran nowhere before |
| **ChongLuaDao in the pipeline · subdomains · one timeout ceiling** | The first-party feeds grade every host, live subdomains join the case, and no call hangs a run | `wp_cld.py` runs per collected host inside `enrich_live` — denylist verdict + IoC analysis land as **reputation facts** (never a cluster edge) and CLD WHOIS is the **primary source for `.vn`** names. `subdomain_enum` unions subfinder (auto-keyed from `.env`), amass, assetfinder and findomain, DNS-verifies the names into `cases/<id>/subenum/<apex>.json`, and the frontier queues the **live** ones for the next round (hoster plumbing is a fact, not a seed). A single per-call ceiling — `CTI_CALL_TIMEOUT`, default **18000 s** from `WebPivot/references/timeouts.json` (env → `.env` → references) — floors every fetch, vendor call, collector and renderer subprocess, but inside a harness phase no call outlives the phase deadline (`HARNESS_PHASE_TIMEOUT`, default 18000 s, minus 120 s): a timed-out call's whole process group is killed and the tool returns an error; a phase that runs out of time is ingested and marked `partial`, not a failed round. Raw DNS/TLS probes keep their fail-fast bounds, and a running MCP server keeps its value until restarted |
| **Registrable apexes · landlord IPs · kit binders** | The frontier and the KB agree on what an apex is and which IP is a landlord | A vendored **Public Suffix List** (`public_suffix_list.json`, `wp_psl_update.py`) drives one `_registrable()` reducer, so `shop.id.vn` and `panel.co.uk` fold to the right apex everywhere — frontier, ingest, report, Blueprint. `shared_hosting_max_cohosts` (12) is the **one** number that marks an IP as shared/bulk hosting: its `hosted_on` edges become facts, the cluster partition ignores them, and co-tenants are held back as leads. Expansion depth is anchored: a host owner-linked to a *previous hop* is `related_hosts`, never a member. Scraped social links resolve to the **account** — per-network reserved paths, second-segment routers and library/vendor credit accounts are reference data, and a bare platform apex (`t.me`, `facebook.com`) is never a handle |
| **Blueprint folds to apex level** | A hundred-host estate no longer silently drops the HTML report's architecture tab | Archify's architecture type draws ≤ 12 nodes · 18 edges, so [`cti_archify.py`](scripts/cti_archify.py) now **collapses hosts under their registrable apex** (`Estate · N hosts`), folds the long tail into `+N more apexes`, ranks finding-bearing apexes first and places the operator hub mid-row with spokes above and below. `CTI_ARCHIFY=1` (auto: full graph if it fits, else the fold) · `force` (the widest 25-node grid) · `0`; `--plan` prints both outcomes offline, and every HTML export now confirms the Blueprint mode first (Step C — `--yolo` keeps Auto). Locked by `tests/test_archify_blueprint.py` |
| **`/cti` on every coding agent** | One registration step wires the commands into every agent on the machine, not only Claude Code | [`scripts/register_agents.py`](scripts/register_agents.py) (run by `register.sh`) registers the 9 commands with **omp · pi · OpenCode · Gemini CLI · Qwen Code · Factory droid · Windsurf** and installs `/cti` as the shared `~/.agents/skills/cti` skill for **Cursor · Copilot CLI** (`/cti`), **Codex** (`$cti` — Codex removed custom prompts in 0.117, so the old `codex/cti-expert.md` is gone) and the **ChatGPT desktop app** (`@cti`). Every file is a pointer stub to this clone, so a `git pull` updates all agents at once. Install and `--uninstall` touch only what they wrote — marked stubs, and `~/.claude` symlinks that resolve into this repo — never a same-named command or skill of yours. Locked by `tests/test_register_agents.py` |
| **Mermaid figures without a browser** | mermaid-cli + Puppeteer + headless Chrome replaced by one ~700 KB module | IntelGraph's `render_mermaid.py` now lays every Mermaid figure out with [Pele](https://github.com/obsidianmd/pele) (MIT) under Node 20+ or Bun — labels as real SVG `<text>`, no `<foreignObject>`, roughly 3–70 ms per figure. The npm release is pinned in `IntelGraph/references/pele.json`, sha512-verified and fetched into the gitignored `IntelGraph/vendor/pele/` (as `pele.mjs`, so every Node 20 loads it as ESM) by the installers (default install, no longer behind `--all`) or on first render. Pele's CSS variables are resolved to the house theme (`theme.PELE_VARS`) so the SVG renders the same in librsvg, cairosvg, pandoc and Word; PNG + vector PDF come from `rsvg-convert` (librsvg, now a default install) → headless Chrome/Edge → cairosvg. That order keeps the node type icons (🌐 💬 📧): cairosvg draws a label in one font and drops every glyph it lacks, so it is the last resort and warns. `references/diagram.css` and the mmdc flag shims are gone, and `render_mermaid.py` drops `--theme` / `--css` / `--no-css` / `--puppeteer-config` |

</details>

<details>
<summary><b>What's New in v2.11</b></summary>

## What's New in v2.11

> **The eCrime-2026 follow-up batch — planned, then cooked.** Four deferred phases from the v2.10 research pass ship as keyless, offline, tested modules (planned in `plans/260826-1935-ecrime-2026-followup-analyzers/`, implemented via `/ak:cook`). Same contracts: zero-dep tests in `audit.sh`, attribution-safety (RULE 5). Full mapping: [docs/ecrime-research-integration.md](docs/ecrime-research-integration.md) §6.

| Category | What's New | Details |
|----------|-----------|---------|
| **APK permission-scope scoring** | On-device-fraud capability from the manifest | [`scripts/apk_permission_scope.py`](scripts/apk_permission_scope.py) scores dangerous-permission **combinations** (accessibility+overlay+SMS = banking-trojan profile) — the combination is the signal, not any single grant, so banking/AV apps aren't blindly flagged; result is **capability, not guilt**. Handles plaintext manifests and binary AXML (UTF-8 **and** UTF-16 string pools; a zero-permission decode degrades to a note, never a false "clean"). Extends BinaryPivot. Grounded in *"The 'Allow' Reflex"* (Kandagadla Srinivasamurthy, Dupuis — UW). See [`techniques/apk-permission-scope.md`](techniques/apk-permission-scope.md) |
| **Kit-template attribution** | Same-kit lineage across rotating hosts | [`scripts/kit_template_fingerprint.py`](scripts/kit_template_fingerprint.py) fingerprints DOM structure + harvest-form field-set + asset skeleton and grades similarity — but a **commodity template** (WordPress/Wix/Shopify) match is graded *noise*, not a same-operator link (§2.5 trap), and no grade ever auto-merges. Grounded in the Vicomtech *tree-structured attribution* paper. See [`techniques/kit-template-attribution.md`](techniques/kit-template-attribution.md) |
| **Renderer-level confirmation** | Dynamic confirmation of the static ClickFix/visibility verdicts | [`scripts/render_confirm.py`](scripts/render_confirm.py) feeds renderer-captured **runtime clipboard writes** and **computed-style hidden elements** into the existing detectors (via new additive seams) and reconciles static vs rendered — promoting a JS-assembled payload the static pass missed, or weighing a static-only HIGH. The renderer (Camofox) is optional and **degrades to a note**. Grounded in *PasteJacked* + *Visibility-Aware HTML*. See [`techniques/renderer-confirmation.md`](techniques/renderer-confirmation.md) |
| **PhishTrace dynamic features** | Characterize a page from its runtime trace | [`scripts/phishtrace_features.py`](scripts/phishtrace_features.py) turns a runtime trace (requests, redirects, form POSTs, cloaking) into a verdict + **exfil-endpoint IOCs** — where a thin/cloaked trace on a flagged page reads as **cloaked, never benign**, and exfil hosts are pivot leads, not attribution. Grounded in *"PhishTrace"* (Islam, Mannan). See [`techniques/phishtrace-dynamic-features.md`](techniques/phishtrace-dynamic-features.md) |
| **AAM actor-modeling overlay** | Anticipate the next move, not just attribute the past | [`handbook/aam-actor-modeling.md`](handbook/aam-actor-modeling.md) adds an optional `/threat-model` overlay (OODA faces + Mirror/Twin/Opposite/Lever) alongside ACH. Grounded in ISECOM's *"Modeling Adversaries Through Chaos"* training. Docs-only |
| **Tested & gated** | Four more zero-dep suites in `audit.sh` | `test_apk_permission_scope` (combo-vs-single + benign control + AXML zero-perm degrade), `test_kit_template_fingerprint` (commodity-trap RULE 5 guard + never-auto-merge), `test_render_confirm` (promotion + seam-additivity + no-renderer degrade), `test_phishtrace_features` (cloaked-not-benign) |

</details>

<details>
<summary><b>What's New in v2.10</b></summary>

## What's New in v2.10

> **The release that turns APWG eCrime 2026 research into working, tested detectors.** Three keyless, offline, deterministically-tested analyzers land at the Enrich→Assess boundary, each mapped to a named eCrime 2026 paper — closing the two audited gaps: page-content threat classification, and an explicit maliciously-registered-vs-compromised call. Full mapping + repo audit: [docs/ecrime-research-integration.md](docs/ecrime-research-integration.md).

| Category | What's New | Details |
|----------|-----------|---------|
| **Phishing-domain survival profiling** | Registration/DNS strategy → maliciously-registered vs **compromised**, plus takedown-resilience | [`scripts/phish_domain_survival.py`](scripts/phish_domain_survival.py) turns collected WHOIS/DNS into a two-axis, fully auditable judgement (every signal carries a weight + reason; seed lists tunable via `--refs`). The compromised/malicious split is attribution-safety: a long-lived domain at an established registrar serving unrelated legitimate content is a **victim**, never named as the operator (RULE 5). Grounded in *"Built to Last? Registration and DNS Strategies in Phishing Domain Survival"* (Lim et al., eCrime 2026). See [`techniques/phishing-domain-survival.md`](techniques/phishing-domain-survival.md) |
| **ClickFix / PasteJacking detection** | Clipboard-hijack lures + `-EncodedCommand` decode → C2 IOCs | [`scripts/clickfix_detect.py`](scripts/clickfix_detect.py) scores three co-occurring families (clipboard write · social lure · OS-command payload) so a coupon "copy" button or the word *powershell* in prose never reads as HIGH; it decodes PowerShell `-enc` UTF-16LE base64 to surface the hidden C2 URL, and maps to ATT&CK T1204.004/T1059. Grounded in *"PasteJacked: Detection and Characterization of Clipboard-Hijacking Attacks"* (Nabeel, Melicher, Starov — Palo Alto, eCrime 2026). See [`techniques/clickfix-clipboard-hijack.md`](techniques/clickfix-clipboard-hijack.md) |
| **Visibility-aware HTML analysis** | Surface hidden credential forms / off-origin links / off-screen brand text | [`scripts/html_visibility_analysis.py`](scripts/html_visibility_analysis.py) catches inline + class-based hiding a naive parser misses, severity-ranked by concealed intent + origin (a hidden off-origin credential form is HIGH; a benign `type=hidden` CSRF field is **not** flagged). Static approximation with the renderer-level path (Camofox, via `render_confirm.py`) as the upgrade. Grounded in *"Visibility-Aware HTML Analysis through Renderer-Level Extraction"* (Betts et al., Auckland, eCrime 2026). See [`techniques/visibility-aware-html.md`](techniques/visibility-aware-html.md) |
| **Tested & gated** | Three zero-dep suites wired into `audit.sh` | `tests/test_phish_domain_survival.py`, `tests/test_clickfix_detect.py`, `tests/test_html_visibility_analysis.py` — with explicit false-positive guards (coupon-copy, prose mention, CSRF field) and the RULE 5 compromised/malicious split — run in [`scripts/audit.sh`](scripts/audit.sh) §6 |

</details>

<details>
<summary><b>What's New in v2.9</b></summary>

## What's New in v2.9

> **The release where "install it" and "install everything" become the same command — and the pivot loop stops leaving identifiers on the floor.** v2.8 moved the safety rails to where the harness runs. v2.9 fixes the layer *beneath* the collector: the bundled installer now provisions the whole two-layer stack, not just the light collector — and the last four auto-pivot dead-ends, where a collected identifier was typed but never chased, are wired shut.

| Category | What's New | Details |
|----------|-----------|---------|
| **The installer provisions the deep layer** | "Install once" now installs the pipeline, not just the collector | Both `scripts/install.{sh,ps1}` installed **only** `scripts/requirements.txt` (the light collector) and never the **root** `requirements.txt` — so the IntelHarness Agent-SDK pipeline (`claude-agent-sdk`, `pydantic`, `rich`), the typed MCP server, and IntelGraph's `graphviz` render path were declared, imported, then **silently absent** on a fresh box. The installer now runs the root manifest unconditionally (small, pure-Python), so `/harness`, the MCP surface, and link-graph rendering work out of the box |
| **`--all` = everything, including the heavy renderers** | The engines pandoc/IntelGraph shell out to are installable now | `dot` (Graphviz binary — IntelGraph link graphs) and `gh` (the GitHub CLI the whole `/github-osint` workflow calls) install on **every** platform now — `gh` was Windows-only before. The browser engine (**Camofox**: post-JS render, screenshot evidence, Engage automation) installs by default. `--all` adds the two heavy ones — **mermaid-cli** (`mmdc`, flow/kill-chain diagrams) and **xelatex** (IntelReport PDF) — behind the flag because each is hundreds of MB and DOCX/HTML need neither |
| **Auto-pivot: the last dead-ends wired shut** | A typed identifier that never spawns a pivot is a silent hole in the spider-map | Four fixes in [`scripts/pivot_orchestrator.py`](scripts/pivot_orchestrator.py): (1) **altcoin wallets** — TRON/LTC/XMR are scraped by `pivot_extract` and traceable by `crypto_balance.py`, yet only BTC/ETH were typed; all three now classify, re-enter the frontier, and run on-chain flow. (2) **breach passwords** no longer mis-seed — a recovered password fell through to the username regex and got enumerated across 3000+ platforms; it is dropped from the breach yields. (3) **`/email-deep`** infrastructure (domain/IP) and (4) **`/gdoc`** share links now carry edge-matrix entries, so both feed discoveries back into the loop instead of ending at a leaf. Company names get a documented `type:"org"` tagging rule — `classify()` cannot tell an org from a person |
| **46 → 52 MCP tools** | The typed intel surface grew; the changelog now says so | `intel_engine/harness/tools.py` registers **52** `@tool`s (24 collect + 28 analyze) — six past the v2.8 figure, added with the engine sync but never recorded. No new install step; they surface through the same `intel` MCP server |
| **Command count corrected** | The badge undersold the toolkit | §3 now carries **120+** commands (measured: 145 rows, ~123 unique base commands) — the "75+" badge predated three releases of additions |

</details>

<details>
<summary><b>What's New in v2.8</b></summary>

## What's New in v2.8

> **The release where the engine caught up and the safety rails moved to where the harness can see them.** v2.7 landed the deep pipeline. v2.8 brings the vendored engine **~30 commits forward** — **24 → 46 MCP tools**, a new engagement skill, and a case loop that runs to convergence — and then fixes the layer underneath it: two safety properties were being enforced at a moment Claude Code never reaches. Both now fire where the work actually happens.

| Category | What's New | Details |
|----------|-----------|---------|
| **Engine sync — 24 → 46 MCP tools** | A three-way merge, not a copy — and that distinction is the whole story | The vendored `intel_engine/` was ~30 commits behind. Rather than trust a remembered list of local patches, every vendored file was classified by **blob identity against all upstream history**: 114 pure copies, **15 deliberately patched**, **6 cti-expert-only**. A plain `rsync` would have silently reverted three real behaviours — `wp_common`'s extra `.env` depth (cti-expert nests one level deeper, so upstream's version resolves **every API key to empty**, and a keyless run then reports *"no siblings"* as a fact about the operator), `pivot_extract`'s reverse-WHOIS-on default, and the `collect_core` single-sourcing — plus destroyed `email_permute` and turned three RULE 4 shims back into copies. **48 → 69** CLI ops, all resolving |
| **Engage — the authentication surface** | Find the login; then, only on explicit confirmation, get **inside** | Detection is passive and free: locate the login form, the password field and the registration page, and classify by **FIELDS** rather than by label — a confirm-password means *register*, an invite code is a **pivot, not an OTP**. Beyond that, `engage_account` creates a **synthetic-persona** account and reads the members area the public page hides (panel, deposit/withdraw flow, affiliate tree, support handles). It refuses a non-synthetic persona, and refuses direct egress. Once you confirm, it clears simple CAPTCHAs, uses a temporary e-mail or public phone number when a code is needed, and asks you when that fails. Account creation is outbound, attributable and irreversible — **gated exactly like a sandbox submission** |
| **The case loop** | Judge the **cluster**, not the case — and run to convergence, not to an arbitrary depth | `/clusters` partitions a case into same-operator components *before* anything is judged, showing each binding indicator's **KB-wide prevalence** — so an indicator that binds 3 domains here but sits on 400 KB-wide reads as noise, not an owner link. `/frontier` reports the unresolved gaps: free next seeds already discovered, plus the **deferred metered leads** held for approval. `/loop` runs collect → assess until the case converges; `/reopen` re-opens a converged case on new seeds; `/scope` derives the intake — no-touch class, victim ownership, egress gate — up front instead of assuming it mid-run |
| **Six new collection layers** | Each one closes a specific way the old answer was wrong | **`/liveness`** — a 200 parking/default/suspended/soft-404 page is **not** live and a 404/403/bot-wall is **not** dead; only NXDOMAIN reports dead, and every still-controlled name sets `reuse_watch`. **`/pssl`** — passive SSL runs the historical **cert → IP** direction that recovers an origin from behind a CDN, with the base-rate rail that keeps a shared CDN certificate (915 addresses in live measurement) out of the clustering. **`/paths`** — the URL *path* as an indicator (`path_kit:`) for an operator who rotates hosts and selects the template by directory; a generic path emits nothing. **`/serp`** — Ads Transparency identifies who **paid** (a verified, billed advertiser), with a cloaking probe that has a falsification control. **`/docmeta`** — PDF `/Info` + XMP, EXIF incl. GPS, PNG chunks. **`/victims`** — infer the **access vector** from the victim set |
| **RULE 1 now fires at write time** | The leak gate was enforced at a moment an agent harness rarely reaches | `leakcheck.sh` ran only as a *git* pre-commit hook. Claude Code writes files continuously and commits rarely, so a leaked indicator could sit in the working tree all session — and `git commit --no-verify` skips the gate outright. [`hooks/leakguard.py`](hooks/leakguard.py) moves the check to **PreToolUse on `Write`/`Edit`**, where that flag does not exist. It **does not reimplement the patterns** — it shells out to `leakcheck.sh`, because a second copy would drift and a drifted guard reports clean. Scope is narrow on purpose: it denies only inside a cti-expert checkout on a path git does not ignore, so writing case data into `intel_engine/cases/` — the correct thing to do — is never blocked |
| **The outbound gates moved above the vendored code** | A gate only a bad merge stands between is not a gate | `submit()` refuses without `confirm=True`; the Engage tools refuse a non-synthetic persona. Those gates are real — and they live in `intel_engine/`, which is **vendored**. Re-syncing it is a three-way merge over ~150 files where a deliberate local behaviour is reverted *silently*; three such reversions were caught by hand in this very release. [`hooks/actionguard.py`](hooks/actionguard.py) sits above the tools, in cti-expert's own tree, and fires on the tool **name**. It returns **ask** with a risk briefing, never a hard block — a rail you must disable to work is a rail that gets disabled. Dual-mode tools gate on the **flag**, not the tool: ordinary collection is silent, only `--submit` prompts |
| **The stale-MCP failure has a name now** | A session was driving a four-week-old tool surface with no error anywhere | Claude Code resolves an MCP server's tool list when it **connects** and keeps it for the session. A session was found holding **17** tools while the engine on disk served **46** — and nothing said so; the model simply never saw the new tools and worked around their absence. [`hooks/sessionguard.py`](hooks/sessionguard.py) reports the resolved backend tier at SessionStart and warns when the `@tool` count has **changed since last session**, which is precisely when a cached registration went stale |
| **Installable as a Claude Code plugin** | Skill + commands + MCP + hooks as **one** unit | `register.sh` symlinks the skill, the commands and the MCP server — but it cannot install **hooks**, and that is where the two rails above live. [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json) bundles all four: `/plugin marketplace add <clone>` then `/plugin install cti-expert`. Hook paths use exec form with `${CLAUDE_PLUGIN_ROOT}`, so nothing is hardcoded to one machine and no path is shell-parsed. Both PreToolUse hooks **fail open** — a hook bug must never brick your repo; `audit.sh` and the git pre-commit hook remain the backstop |
| **The OPSEC gate was met, not relaxed** | Upstream grew a submission path, so the test had to be satisfied honestly | ANY.RUN's API is mostly a *submission* API, and the upstream engine added a gated path to it — which failed `tests/test_no_sample_submission.py`, by design. The fix was not to weaken the assertion: the `REQUIRES_ANALYST_CONFIRMATION` marker was placed on `submit()` itself, the four submission-lifecycle endpoints were listed **explicitly** (an unreviewed new key still fails), and the test now demands the marker **and the refusal it claims** — so the marker cannot decay into a magic string. Verified by planting each failure: remove the marker → fail; remove the refusal → fail; restore → pass |
| **The re-sync procedure was the one that breaks the repo** | Documented advice that fails *silently* is worse than none | [STRUCTURE.md](STRUCTURE.md) told the next person to "copy into `intel_engine/`, then re-apply the 5 shims". That is wrong, and its failure has no error message: the collectors keep running, they just stop finding things. It now documents the procedure that holds — classify by **blob identity**, three-way merge off the minimum-distance base, check for the duplicate `@tool` blocks a stale base produces — plus the `zsh` word-splitting trap that turns an unquoted `rsync` exclude list into **no exclusions at all**. The vendored engine's own **17 gates** now ship and run alongside cti-expert's 6, and `audit.sh` gained a check that every path `hooks.json` registers still resolves, because a renamed script disables its hook silently |

</details>

<details>
<summary><b>What's New in v2.7</b></summary>

## What's New in v2.7

> **The release where the deep pipeline landed.** v2.6 sharpened the collector. v2.7 makes cti-expert a **two-layer system** — a broad collector *plus* a built-in, self-contained intelligence pipeline with a persistent knowledge base — reachable from a cold prompt by one command, and guarded by a gate that checks the repo against its own rules on every push.

| Category | What's New | Details |
|----------|-----------|---------|
| **One skill, two layers** | The deep pipeline is now **built in** — no external backend to stand up | `intel_engine/` vendors the whole **Collect → Correlate → Assess** pipeline: a persistent **knowledge base**, versioned cases, cross-case correlation, calibrated assessment and rendering (WebPivot · IntelAnalysis · IntelGraph · IntelReport · BinaryPivot). `/backend` resolves to **SELF** — nothing to configure, nothing to host. Install the deep-layer deps once with `uv venv && uv pip install -r requirements.txt`. The tree regrouped from **22 top-level directories to 14** behind a single `SKILL.md`. See [STRUCTURE.md](STRUCTURE.md) |
| **8 registered commands** | `/cti` works **from a cold prompt, in any project** | Commands used to require the skill be loaded first. [`scripts/register.sh`](scripts/register.sh) symlinks the skill and `commands/*.md` into `~/.claude/` and writes the per-machine `.mcp.json`, so `/cti`, `/cti-recall`, `/cti-case`, `/cti-pivot`, `/cti-cluster`, `/cti-check`, `/cti-report` and `/cti-status` are available immediately. **There is now one command to remember — `/cti <target>`** — which routes by target type (domain · IP · email · username · phone · wallet · hash · APK) and runs the right chain. Everything else remains a convention command |
| **`--deep` is genuinely parallel** | Sub-agent fan-out on **both** collection *and* assessment | `/cti --deep` spawns one sub-agent per discovered frontier seed — pruned through recall and false-positive control first, **≤6 concurrent, depth-capped at 2 hops**, with `--passive` propagating to every child — then converges them into one case. New here: when convergence yields **2+ clusters**, the *Assess* phase fans out too, one agent per cluster (ACH, confidence, risk, scoped to that cluster), while the **cross-cluster judgment stays central** in the orchestrator. Breadth in parallel; synthesis in one place |
| **IntelX + ANY.RUN** | Leak/darknet selector search and sandbox-observed C2 — with the evidence **graded, not merged** | `intelx_search` reaches pastes, stealer logs, darknet and historical WHOIS. Critically, hits are **graded**: a breach-corpus or stealer-log sighting is **exposure evidence and explicitly not clusterable** — two addresses in one combolist share a *victim pool*, not an operator. Soft selectors are refused locally so a vague name never burns a query unit. `anyrun_lookup` answers what samples carrying an indicator actually *did* — the real endpoints a packed binary contacts — and is **read-only: this skill never submits a sample**, enforced by `tests/test_no_sample_submission.py` |
| **Evidence archiving was silently off** | The wrapper was dropping **22 flags**, including `--archive-missing` | The vendored engine had been left half-migrated — the modular `wp_*` layer was in place but the live collector was still the pre-split 2,274-line monolith, so the harness's `--help` probe filtered out flags the collector no longer advertised. **Evidence archiving was therefore not running at all.** `collect_core` now drops **zero** flags and the supported surface went **19 → 42**. Dropped flags remain visible in the tool result by design: a silent drop is precisely the failure mode this class of bug hides in |
| **Keyless answers stay honest** | Capability accounting — an absent key is never reported as a finding | `wp_capabilities` names **the evidence class each missing key costs**, so a keyless run that finds no siblings reports *"not queried"* — never *"no siblings exist."* Shipping alongside it: **Censys** (keyless CenQL builder, free-plan lookups, monthly credit guard), **asset discovery** (JS bundles, source maps, SPA routes, well-known files), **impersonation hunting**, **JARM** TLS-stack fingerprinting, and a multi-engine `search_pivot`. Every denylist, provider registry and permutation table moved out of code into analyst-tunable `references/*.json` |
| **Nothing dead-ends** | Six identifier types were classified but had no pivot | The spider-map recognised `document`, `image`, `youtube_channel`, `coordinates`, `vin` and `ipv6` — then silently stopped on them. Now wired: **documents** → exiftool + oletools authorship → person/email/org; **images** → EXIF GPS → coordinates, with reverse-image and face search graded **LOW and held pending corroboration, never an auto-merge**; YouTube channels → about-panel links; **coordinates and VIN enrich only, deliberately producing no new seed**, so they cannot invent a false attribution; IPv6 → reverse/passive DNS + ASN, mirroring IPv4. Kept fixed by an invariant test: *every classifiable type must have at least one pivot* |
| **The repo checks itself** | `audit.sh` + CI + a pre-commit leak scan | [`scripts/audit.sh`](scripts/audit.sh) is the gate: every `DISPATCH` op resolves to a real script, all five shared collectors are one canonical file + one re-export shim, the `@tool` count matches the contributor rules, modules byte-compile, tests pass. It runs in **GitHub Actions on every push and PR**, scanning only the PR's *added* lines so curated example values are never re-flagged. [`scripts/install-hooks.sh`](scripts/install-hooks.sh) wires the identifier leak scan as a **pre-commit hook**. Five zero-dependency suites ship with it — collection core, indicator classification, the false-positive ledger, no-sample-submission, and email-candidate containment |
| **Every collection turn leads with a table** | Scannable yield, before the prose | Collection surfaced results only in prose plus the durable file exports; nothing guaranteed a per-domain summary in the conversation itself. A new output rule puts a markdown table **first** on every collection turn — **Resolves · Top pivots · Risk · Cluster · Seen-before** — so you see the yield at a glance instead of reading for it |
| **Portable & framework-free** | No assistant-framework coupling left in the skill | The mandatory voice-notification block is gone and the customization directory moved from a framework-specific path to a neutral `~/.config/cti-expert/` (repo/cwd `.env` still wins). Also in this release: a **Sponsors &amp; Supporters** section — Rexxfield · Hudson Rock · ParanoidLab · ANY.RUN · ZETAlytics · IntelX — and the workflow diagrams rebuilt as **SVG**, including a new end-to-end tool-and-skill sequence diagram |

</details>

<details>
<summary><b>What's New in v2.6</b></summary>

## What's New in v2.6

| Category | What's New | Details |
|----------|-----------|---------|
| **`/case` runs unattended** | Pivot loop defaults to **`autonomy=auto`**; the new recon commands auto-fire | The spider-map now **expands to closure without approval prompts** — the confidence gate, not a human prompt, is what keeps expansion tight (exact-match links auto-pursue, weak links held, dedup + depth caps unchanged). Depth summaries still print, so the run stays auditable. And the v2.6 recon commands are in the pipeline with **no flags**: `/icp` on every domain/URL/org target, `/cn-corp` on any company name or USCC found, `/iban` on any payment detail, `/hash-id` on every hash (before `/hash`) — and all three discovery-driven ones feed their yields **back into the loop as new seeds**. `/redact` stays **opt-in** (`--redact`): a redacted report is a weaker artifact, so producing one should be a deliberate call. Narrow with `--checkpoint`, `--no-cn`, `--reach balanced\|focused`, `--depth N` |
| **China / Sinophone recon** | `/icp` + `/cn-corp` — the attribution layer Western registries can't reach | **ICP filing (工信部备案)** maps a domain to its registered PRC entity, and the **licence serial** reverse-pivots to every sibling site under the same filing — a same-operator link as strong as a shared GA ID. Then the registry chain: **GSXT** (ground truth) → TianYanCha/QCC/Aiqicha → **信用中国** blacklist → UBO, with USCC validation and revoked-status flags. Adds **Quake (360)** and **ZoomEye** as independent cyberspace indexes, a **Baidu tier** for `/dork-sweep` (tiers 1–4 index almost no CN content), and **CJK variant generation** — pinyin, Simplified↔Traditional and company-name stems — as a new `/pivot-suggest` axis. See [`techniques/china-recon.md`](techniques/china-recon.md) |
| **Fiat payment rails** | `/iban` — bank accounts become selectors, like wallets already were | Most victims never touch crypto — they make a bank transfer. [`iban_analyze.py`](scripts/iban_analyze.py) runs **ISO 7064 mod-97** validation (proving a "bank account" on a payment page is fabricated *without contacting anyone*), decomposes the BBAN into bank/branch/account, and flags **jurisdiction mismatch** — the classic beneficiary-abroad mule pattern. Validated accounts export as `financial/iban` IOCs; invalid ones are recorded as behavioural findings. Covers **VN/SEA non-IBAN rails** too: VietQR/NAPAS BIN, card BIN, e-wallets, BIC. See [`techniques/fiat-payment-osint.md`](techniques/fiat-payment-osint.md) |
| **Shareable reports** | `/redact` — reversible PII redaction | [`redact.py`](scripts/redact.py) replaces PII with **stable numbered placeholders** (`[EMAIL_1]` means one address across the whole case) and writes a **reversible JSON map**, so a report can leave the organisation and still be reconstituted for evidence. Handles `.md`/`.json`/`.csv`; round-trip is byte-exact. Infrastructure is *not* redacted by default — in a CTI report the actor's domains are the analysis, not incidental PII |
| **Analytic rigor** | Probability-anchored likelihood + 5W1H + ACH | Judgments now carry **likelihood terms with probability bands** (*almost no chance* → *almost certain*) reported alongside evidence confidence, because "MODERATE" alone means a 30-point-different thing to writer and reader. `/coverage` gains a **5W1H pass** — a technique matrix measures effort, so a case could score 96% while answering no **Why** or **How**. `/threat-model` now requires an **ACH matrix** for attribution: rival hypotheses scored by *inconsistency*, runner-up named, and the evidence that would change the ranking stated. See [`handbook/analytic-standards.md`](handbook/analytic-standards.md) |
| **Hash typing** | `/hash-id` — before any hash lookup | 32 hex is MD5 **or NTLM** — one is a file hash, the other is credential material, and querying the wrong service returns a confident "unknown sample" that reads as exculpatory. Routes file hashes to MalwareBazaar/VT and credential hashes to `/breach-deep`, never a public cracking service |

</details>

<details>
<summary><b>What's New in v2.5</b></summary>

## What's New in v2.5

| Category | What's New | Details |
|----------|-----------|---------|
| **Recursive pivoting** | `/case` is a **spider-map** — expands the whole network | `/case` now runs a recursive BFS pivot engine ([`pivot_orchestrator.py`](scripts/pivot_orchestrator.py) + [`engine/pivot-orchestration.md`](engine/pivot-orchestration.md)): every discovered identifier (email/domain/IP/username/wallet/…) becomes a new seed and the relationship graph expands hop-by-hop **until the frontier is exhausted**. Confidence-gated (exact-match links auto-pursue, weak/PII links held), cycle-safe (dedup + depth caps), with **per-depth checkpoints**. Defaults: active · exhaustive · checkpoint-per-depth |
| **Archive IOC harvest** | `/webpivot --harvest` — every selector the site ever exposed | [`wayback_harvest.py`](scripts/webpivot/wayback_harvest.py) runs the full extractor over a domain's **entire Wayback history**, merging **emails, phones, crypto wallets, tracking/verification IDs, SaaS-operator IDs and socials** with first-seen/last-seen — recovering selectors a network later scrubbed. Emits case-schema `indicators[]` straight into the IOC bundle; auto-runs in `/case` for domain/URL targets. `/webpivot` now also extracts **phone numbers** (`tel:` + formatted) as ranked pivot leads |
| **Archive access** | Fetch archived pages Claude Code's WebFetch can't reach | WebFetch is blocked from `web.archive.org` (robots.txt at the fetch layer). [`wayback_fetch.py`](scripts/webpivot/wayback_fetch.py) routes around it — CDX lookup → nearest-snapshot resolve → raw `id_` fetch, with retry/backoff (`--near`, `--list`, `--url-only`, `--json`) |
| **Web pivoting** | `/webpivot` — map the infra behind a page | Favicon **mmh3**, GA/GTM/AdSense IDs, wallets & SaaS-operator tokens from a page's DOM → ranked pivots; same-operator correlation via `/rank-relations` (weighted scoring + noise denylist), `/cert-pivot`, `/pivot-suggest`, `/crypto-balance`, `/email-hygiene`, `/sensitive-paths`. Auto-runs in `/case` for domain/URL targets |
| **Keyless by default** | 100% free — no key, no signup | crt.sh (certificate transparency) + passive DNS + anonymous urlscan **always run**; full pivoting at zero cost, nothing to configure |
| **Premium auto-detect** | Drop in a key → it upgrades itself | `/webpivot` **auto-detects** any premium key you've set (Shodan, Censys, FOFA, Hunter.how, DNSLytics, SecurityTrails, urlscan-PRO, WhoisXML) and unlocks its higher tier — no flag, no re-run; a missing/bad key degrades to a note, never breaks the run. Manage keys with `/apikeys` |
| **Attack surface** | `/appliance-scan` — edge/VPN appliance → KEV mapping | Passive-first fingerprint of internet-facing Citrix/F5/Cisco/Ivanti/Forti/Palo Alto/Exchange appliances (Shodan InternetDB/Censys) → matched **CISA KEV/CVE** list; feeds `/vuln-check` + `/threat-model` |
| **Identity fabric** | `/saas-map` — SaaS tenancy + IdP surface | DNS-TXT tenancy tokens (Google/Atlassian/Zscaler/Salesforce/Workday…), non-Microsoft IdP fingerprint (Okta/Auth0/OneLogin/Ping/Keycloak/ADFS), unauthenticated API/GraphQL/OpenAPI-spec discovery |
| **Credentials** | Read-only liveness validation | A discovered key is confirmed live via identity-only endpoints (AWS STS, GitHub scopes, Slack `auth.test`, `…/v1/models`) — never a mutating call — upgrading it to CRITICAL with account/scope evidence |
| **Integrity** | Evidence-gated analysis | every asserted claim cites a resolvable finding; untrusted collected data is tagged, never executed |
| **Recon** | Native `asn` command | Keyless IP/ASN/domain lookups (ipwho.is + RDAP) on Windows; full nitefood/asn auto-installed on Linux/macOS/WSL |
| **System tools** | `whois` + `dig` + `asn` auto-install on Windows | winget `Microsoft.Sysinternals.Whois` + `ISC.Bind`; previously manual steps |
| **Reliability** | Windows PowerShell 5.1 hardening | Fixes native-stderr script aborts, the `OSArchitecture` probe crash, and maigret via `uv tool --force`; installs clean on WinPS 5.1 |
| **Packaging** | Auto-PATH for CLI tools | `~/.local/bin` (uv tools + `asn`) added to PATH automatically — current session **and** persistent |

</details>

<details>
<summary><b>What's New in v2.4</b></summary>

## What's New in v2.4

| Category | What's New | Details |
|----------|-----------|---------|
| **Platform** | Cross-platform OS detection (Windows/macOS/Linux) | OS-aware auto-install; self-healing DOCX (UTF-8 + auto-located pandoc) |
| **Packaging** | uv-first toolchain | `uv venv` / `uv pip` / `uv tool`; PEP 723 `uv run` zero-setup scripts; pip/pipx/venv fallback |
| **Portability** | Cross-agent support | Runs in Claude Code **and** OpenAI Codex via `AGENTS.md` + a ready-to-copy `/cti-expert` Codex prompt |
| **CTI** | Infostealer-log analyzer (`/stealer-log`) | Family ID, victim-vs-operator profiling, cross-log actor correlation, IOC + raw-artifact extraction |
| **Recon** | Admin / sensitive-endpoint detection | Subdomain-prefix + path + CJK classifier (`admin`, `adm`, `kef`, `ador`, `panel`…) |
| **Collection** | Interactive browser | Analyst-driven browsing with the `camofox` CLI: accessibility-tree snapshots, clicks, form fills, screenshots; no API key |
| **Collection** | Media & vision analysis | Image/A-V evidence is content-analyzed: OCR + sign/landmark/logo/face read and A/V transcription, with FFmpeg keyframe/audio preprocessing; extracted text/GPS/entities re-enter the pivot loop. **Keyless by default** — the agent's own vision + `tesseract` OCR + local Whisper; a `GEMINI_API_KEY` upgrades quality/scene-reading. Standalone (`npx` multix + `ffmpeg`). See [`techniques/media-vision-analysis.md`](techniques/media-vision-analysis.md) |
| **Reliability** | Fresh-VPS install hardening + CI | root/sudo + prereq bootstrap; smoke test + GitHub Actions on a minimal root Ubuntu container |

<details>
<summary><b>What's New in v2.3</b></summary>

## What's New in v2.3

| Category | What's New | Details |
|----------|-----------|---------|
| **WHOIS** | Universal WHOIS for all TLDs | whoisdomain + CLI + Whoxy API; .vn, .th, .sg, .kr, 27+ ccTLD servers |
| **WHOIS** | Reverse & historical WHOIS (free) | Whoxy reverse API, historical lookup, ViewDNS |
| **Web Collection** | Adaptive web collection | 3-tier: static → anti-bot → JS rendering; browser auto-open |
| **Web Collection** | Browser auto-open default | JS-heavy sites auto-detected and rendered in the browser |
| **Orchestration** | AgentFlow parallel enrichment | DAG-based parallel pivot expansion for 3+ subjects |
| **Platform** | Python 3.10+ minimum (3.12+ venv since the dependency refresh) | Required by AgentFlow |

<details>
<summary><b>What's New in v2.2</b></summary>

## What's New in v2.2

| Category | What's New | Details |
|----------|-----------|---------|
| **Image Forensics** | Face search, reverse image, manipulation detection, AI geolocation | FaceCheck.id, TinEye, FotoForensics, Forensically, picarta.ai, GeoSpy, Pic2Map |
| **Blockchain** | Crypto wallet tracing, transaction graphs, scam detection | Blockchair, Etherscan, WalletExplorer, OXT.me, Chainabuse, Breadcrumbs |
| **Transport** | Aircraft tracking (unfiltered), vessel AIS, vehicle VIN lookup | ADS-B Exchange, Flightradar24, Marine Traffic, VesselFinder, NICB VINCheck |
| **Darknet** | Tor search, ransomware monitoring, onion service discovery | Ahmia.fi, onionsearch, DarknetLive, ransomwatch |
| **Social Media** | Reddit, Instagram, TikTok, Telegram investigation | Osintgram, instaloader, toutatis, RedditMetis, TGStat, TelegramDB, Bellingcat TikTok Timestamp |
| **People Search** | US people search engines, free reverse lookups | TruePeopleSearch, FastPeopleSearch, IDCrawl, That's Them |
| **Mega-Dorks** | 11 cross-platform Google dork templates covering 73 unique domains | Social, Telegram ecosystem, dev platforms, forums, paste sites, darknet, breach DBs, business, image, messaging, jobs |
| **IoT** | Webcam directories, IoT device search | Insecam, Thingful |

<details>
<summary><b>What's New in v2.1</b></summary>

| Category | New Commands | What It Does |
|----------|-------------|--------------|
| **Intelligence** | `/render threat-path`, `/render attack-surface` | Attack path flow + infrastructure exposure visualization |
| **Intelligence** | `/snapshots`, `/diff` | Wayback Machine snapshots and version diffing |
| **Intelligence** | `/drift`, `/report ioc` | Temporal risk tracking + IOC export (STIX 2.1) |
| **UX** | `/onboard`, `/clarify`, `/quality` | First-time tutorial, finding explanation, quality scoring |
| **UX** | `/blind-spots`, `/source-check` | Gap analysis + batch URL verification |
| **UX** | `/workspace diff` | Compare two saved investigation sessions |
| **Data Model** | Source Reliability A-F | Complements trust scores with source-level grading |
| **Data Model** | 4 new entity types | Device, Image, Crypto Address, Custom |
| **Data Model** | HIGH conflict severity | 4-level severity: CRITICAL/HIGH/NOTABLE/MINOR |

</details>

</details>

</details>

</details>

<br>

---

<br>

## Installation

> **Recommended:** Use **Claude Code CLI** — it gives you the full terminal workflow, persistent sessions, and direct skill invocation. [Download here](https://docs.anthropic.com/en/docs/claude-code/overview) or run `npm install -g @anthropic-ai/claude-code`.

### Option A &mdash; Install as a Claude Code plugin

The repository is its own plugin marketplace (`.claude-plugin/marketplace.json`):

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
# inside a session: /plugin marketplace add 7onez/cti-expert, then /plugin install cti-expert@7onez
```

This installs the skill, the nine `/cti*` commands, the safety hooks and the `intel` MCP server in one unit. `claude plugin marketplace update 7onez` picks up new releases. The engine's Python dependencies are not part of the plugin, so run `bash scripts/install.sh` once from a clone (Option B below). It builds `~/.claude/skills/.venv`, which the plugin's MCP server uses. See [Plugin disclosure](#plugin-disclosure--what-it-runs-sends-and-fetches) for everything the plugin runs and contacts.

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

A clone (Option B) is never relinked: its stores stay in the checkout and `git pull` leaves them alone.

### Option B &mdash; Clone and run the installer (full workflow)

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

---

### Step 1 &mdash; Install Claude Code CLI

```bash
npm install -g @anthropic-ai/claude-code
```

> Requires Node.js 22+. Full docs: [docs.anthropic.com/en/docs/claude-code/overview](https://docs.anthropic.com/en/docs/claude-code/overview)

---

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

---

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
| *(none)* | Python packages, whois, dig, asn, jq, exiftool, maigret, sherlock, holehe, h8mail, theHarvester, waymore, xeuledoc, agentflow, Camofox browser (npm `camofox-browser` + the Camoufox engine it downloads; opt out `NO_CAMOFOX=1`) | ~50 MB + ~2.6 GB browser |
| `--go` | subfinder, amass, gau, gitleaks, httpx, trufflehog, phoneinfoga | +150 MB |
| `--telegram` | telethon, opentele2, qrcode[pil], python-socks[asyncio] into the venv (then, in your terminal with a dedicated research account: `python3 scripts/backend/intel.py telegram login --qr --profile desktop`; TELEGRAM_API_ID/HASH optional with opentele2; against Telegram's API terms) | +10 MB |
| `--ghunt` | GHunt as an isolated CLI (then `ghunt login` with a research Google account) | +30 MB |
| `--all` | Everything (opt out per component: `NO_CAMOFOX=1`, `NO_TELEGRAM=1`, `NO_GHUNT=1`) | ~2.9 GB |

> **Routine updates run automatically.** After the first install, once a day (6 h after a failed run) the session start, the dispatcher or the MCP server re-runs the installer in the background with the groups this machine already uses, then the smoke test when `scripts/smoke-test.sh` and Bash are present. A failed or skipped run is reported at the next session start; run the installer by hand to fix what it names. `python3 scripts/autoupdate.py status` shows the last and next run, `python3 scripts/autoupdate.py now` runs one in the foreground, and `CTI_AUTOUPDATE=0` turns it off.

---

### Step 3 &mdash; Register the commands with Claude Code and every other agent

`install.sh` installs the OSINT *tools*. This one-time step wires the **skill, the 9 `/cti*` slash commands, and the MCP tools** into Claude Code so they work from a cold prompt in any project — it symlinks `commands/*.md` into `~/.claude/commands/` and writes the per-machine `.mcp.json`. It then registers `/cti` with every other coding agent it detects on the machine (see [Use in other agents](#use-in-other-agents-codex--chatgpt--cursor--gemini--omp--pi-)). It's idempotent, so it's safe to re-run after a `git pull`.

```bash
# Register the skill + 9 commands + write the per-machine .mcp.json + other detected agents
bash ~/.claude/skills/cti-expert/scripts/register.sh

# Recommended: install the built-in deep-pipeline (intel_engine) deps once
cd ~/.claude/skills/cti-expert && uv venv && uv pip install -r requirements.txt
```

> **Windows (native PowerShell):** run `register.sh` from **Git Bash** — its `~` is `%USERPROFILE%`, where Windows-native Claude Code, Codex, Cursor, Gemini … read their config. **Not WSL:** inside WSL `~` is the Linux home, so a WSL run registers only agents that themselves run inside WSL. Git Bash's `ln -s` silently copies by default, so `register.sh` asks for real Windows symlinks (they need **Developer Mode** or an admin shell) and, when Windows refuses, writes pointer stubs instead — either way the commands follow `git pull`; enable Developer Mode and re-run to upgrade stubs to links. Stubs and the other agents need Python 3.10+ — the repo `.venv` (`.venv\Scripts\python.exe`), `python3`, `python` or the `py` launcher, tried in that order; if none runs, `register.sh` prints **Registration INCOMPLETE** and exits 1 instead of claiming success. The other-agent step alone also runs natively with `py scripts\register_agents.py`. Then, on every platform, **restart each agent** so the skill and commands load at startup.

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

---

### Verify Installation

```bash
claude              # open Claude Code CLI, then type:
/cti-status         # health check — backend tier, MCP tools, API-credit balances
/cti example.com    # …or just start investigating
```

> `/cti-status` confirms the backend, MCP tools, and API-credit balances in one shot. If the `/cti*` commands aren't recognized, re-run **Step 3** (`register.sh`) and restart the agent; `python3 scripts/register_agents.py --list` shows which agents were detected and where each command lives. In Codex the command is `$cti`. You can also type `/cti-expert` (Claude Code) to load the skill directly, then describe your goal in plain English.

---

### Use in other agents (Codex · ChatGPT · Cursor · Gemini · omp · pi …)

CTI Expert is portable: the analyst logic is plain Markdown and the scripts are OS-detecting Python/shell, so it runs in any [`AGENTS.md`](AGENTS.md)-aware coding agent, not just Claude Code. [`scripts/register_agents.py`](scripts/register_agents.py) (run by `register.sh`) registers `/cti` with every agent it detects:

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
- **[`AGENTS.md`](AGENTS.md)** is the cross-agent runtime contract (OS detection, uv, paths). Codex auto-concatenates it from the repo root; you can also reference it from `~/.codex/AGENTS.md`.
- **MCP tools** for Codex and omp: `python3 scripts/backend/intel.py mcp --host codex|omp|all --write`. Without them every command still runs through the CLI dispatcher (Tier 2).
- **Plain ChatGPT on the web (no code execution):** there is no slash-command registry; the reasoning, query generation, and report drafting all work (load `SKILL.md`/`AGENTS.md` as instructions or Custom-GPT knowledge); only local steps (DOCX build, CLI tool runs) need a code-capable harness.

> Paths are resolved relative to the skill directory (the folder containing `SKILL.md`), so nothing assumes the Claude-specific `~/.claude/skills/` location.

---

### Alternative &mdash; Claude Code Desktop (macOS / Windows)

> Download: [claude.ai/download](https://claude.ai/download) &mdash; available for **macOS** and **Windows**

**Step-by-step (no terminal needed):**

1. **Install Claude Code Desktop** &mdash; Download from [claude.ai/download](https://claude.ai/download) and install the app
2. **Download CTI Expert** &mdash; Go to the [GitHub repository](https://github.com/7onez/cti-expert), click the green **"Code"** button, then select **"Download ZIP"**
3. **Extract to your skills folder** &mdash; Unzip the downloaded file, then move the extracted folder to your skills directory and rename it to `cti-expert`:

   | Platform | How to navigate |
   |----------|----------------|
   | **macOS** | Open **Finder** &rarr; Press **Shift + Cmd + G** &rarr; Type `~/.claude/skills/` &rarr; Press **Go** &rarr; Move the folder here |
   | **Windows** | Open **File Explorer** &rarr; Type `%USERPROFILE%\.claude\skills\` in the address bar &rarr; Press **Enter** &rarr; Move the folder here |

   > **Note:** If the `skills` folder does not exist, create it inside the `.claude` folder first.

4. **Run the installer + register** &mdash; Open the Claude Code Desktop terminal and run:

   ```bash
   bash ~/.claude/skills/cti-expert/scripts/install.sh      # OSINT tools
   bash ~/.claude/skills/cti-expert/scripts/register.sh     # skill + 9 commands + MCP + other agents
   ```

   Or on Windows PowerShell (Python deps + the other agents; run `register.sh` from Git Bash — not WSL — for the Claude Code links):

   ```powershell
   pip3 install -r "$env:USERPROFILE\.claude\skills\cti-expert\scripts\requirements.txt"
   py "$env:USERPROFILE\.claude\skills\cti-expert\scripts\register_agents.py"   # /cti for the other agents
   ```

5. **Restart Claude Code Desktop** &mdash; Close and reopen the app
6. **Verify** &mdash; Type `/cti-status` in the chat to confirm the skill and commands loaded (or `/cti-expert` to load the skill directly)

<details>
<summary><b>System Requirements</b></summary>
<br>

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
| git | Any | Clone the repository |

</details>

<br>

---

<br>

## Quick Start

> [!TIP]
> **New here, or on a fresh VPS?** The steps below take you from an empty box to a finished case in a couple of minutes. No API keys needed for core.

```bash
# 1 — install the tools (Linux/macOS): Python + ffmpeg + Node + all OSINT tools
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh
# 2 — register the skill + 9 /cti* commands + MCP with Claude Code and every other agent found, then RESTART them
bash ~/.claude/skills/cti-expert/scripts/register.sh
#     (Windows: run register.sh from Git Bash, not WSL — WSL's ~ is the Linux home. Codex: the command is $cti.)
# 3 — investigate anything (keyless, runs to closure):
/cti example.com
# 4 — optional: unlock reverse pivots + image vision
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

<br>

---

<br>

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

<br>

---

<br>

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

<br>

---

<br>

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

<br>

### Workflow diagrams

**End-to-end tool &amp; skill flow** — one `/cti` call runs recall, intake, an optional Quarry reuse, collection, the cross-type enrich loop (paid pivots auto-approved by default; `--review` for per-round approval), assessment and delivery across both layers: 9 registered commands and 60 techniques in Layer 1, and 117 harness `@tool`s over the vendored `intel_engine` (claude, codex, omp or any OpenAI-compatible backend):

<div align="center">
<img src="assets/workflow-skills.svg" alt="cti-expert end-to-end tool and skill flow — sequence diagram across both layers" width="900">
</div>

**Full `/cti` · `/case` pipeline (AEAD)** — a recursive Acquire → Enrich → Assess → Deliver loop: every collector records a per-layer outcome (a failed layer is re-runnable, never "empty"), free pivots with 25 hits or fewer run on their own, metered or oversized pivots go through `proposal.json` — auto-approved in the default AUTO mode, waiting for approval under `--review` — and only owner-linked results become new seeds:

<div align="center">
<img src="assets/workflow-case.svg" alt="cti-expert /case pipeline (AEAD)" width="820">
</div>

**`/webpivot` + correlation + premium API-key flow** — a keyless baseline always runs, plus the free-keyed ChongLuaDao, Validin and Webamon; metered engines join only when their key is set and `--free-only` / `no_spend` is off; usage thresholds warn but never block, so a vendor's HTTP 402/429 is the only limit:

<div align="center">
<img src="assets/workflow-apikeys.svg" alt="cti-expert /webpivot + correlation + API-key workflow" width="820">
</div>

<sub>Sources: <a href="workflow-skills.puml"><code>workflow-skills.puml</code></a> · <a href="workflow-case.puml"><code>workflow-case.puml</code></a> · <a href="workflow-apikeys.puml"><code>workflow-apikeys.puml</code></a> — rendered with <a href="https://plantuml.com">PlantUML</a> to <b>SVG</b> in <a href="assets/"><code>assets/</code></a> (vector, so it stays sharp at any zoom and needs no Git-LFS). Re-render after editing a source:</sub>

```bash
plantuml -tsvg -o assets workflow-case.puml workflow-apikeys.puml workflow-skills.puml
# add -tpng if you need raster copies for slides
```

<sub>See also the <a href="handbook/api-keys.md">API-keys &amp; webpivot guide</a>.</sub>

<br>

---

<br>

## Command Reference

> The tables below are **convention commands** — the full technique vocabulary, available once the skill is loaded (via `/cti` or `/cti-expert`). The 9 registered entry commands (`/cti`, `/cti-recall`, `/cti-case`…) are in [Quick Start](#quick-start) above. For the authoritative reference, see **[SKILL.md](SKILL.md)**.

<details>
<summary><b>Acquire</b> — Data collection commands</summary>
<br>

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
<br>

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
<br>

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
<br>

| Command | Purpose |
|---------|---------|
| `/report` | Technical INTSUM report |
| `/report brief` | Executive summary |
| `/brief` | Plain-language summary |
| `/workspace save` | Persist case workspace state (resume later) |

</details>

<details>
<summary><b>Web-Infra Pivoting & Correlation</b> — infrastructure & same-operator analysis</summary>
<br>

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
<br>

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
<br>

| Command | Purpose |
|---------|---------|
| `/redact [file]` | Shareable report variant — stable `[EMAIL_1]` placeholders + reversible JSON map (`.md`/`.json`/`.csv`). Opt-in; the base data bundle stays unredacted |
| `/hash-id [hash]` | Identify a hash's algorithm before lookup — file hash vs credential material |

</details>

<details>
<summary><b>Deep Pipeline &amp; Knowledge Base</b> — built-in (vendored <code>intel_engine</code>)</summary>
<br>

Built into the skill under `intel_engine/` (`intel_engine/harness/`, `tools/`, `knowledge/`, `cases/`). `/backend` resolves to SELF — no setup. Install the deep-layer deps once: `uv venv && uv pip install -r requirements.txt`. See [connectors/intel-backend.md](connectors/intel-backend.md).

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

<br>

---

<br>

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

<br>

---

<br>

## Technique Catalog

<details>
<summary><b>60 techniques</b> — click to expand full catalog</summary>
<br>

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

<br>

---

<br>

## Report Formats

You never have to ask for output. Every `/report`, `/brief`, and `/case` writes the full set automatically — one interactive web page to explore the case, plus machine-readable files for tooling and evidence. Need to share a report outside your team? Add `--redact` and PII is swapped for stable placeholders (and can be reversed later).

<table>
<tr>
<td width="50%" valign="top">

### 🌐 Interactive HTML report — *the one you'll actually read*

A single self-contained file — no internet, no server, opens in any browser.

- **Dashboard** — KPIs, an exposure gauge, and pie / bar / donut charts
- **Entity graph** — drag, zoom, and click any node to inspect it
- **Infrastructure & timeline** — topology map plus an interactive event history
- **Indicators & Selectors** — every IOC, contact, handle, and wallet, with actor ↔ victim attribution
- **Navigation** — global search, category menus, dark / light theme, print-to-PDF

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

<br>

---

<br>

## Architecture

<details>
<summary><b>Project structure</b> — click to expand</summary>
<br>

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
│   ├── autoupdate.py           Background re-install + smoke test when due (daily; CTI_AUTOUPDATE=0 off)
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

<br>

---

<br>

## Professional Workflows

| Workflow | Audience | File |
|----------|----------|------|
| **Journalist Source Verification** | Reporters, fact-checkers | `workflows/wf-journalist.md` |
| **HR Screening** | HR professionals, recruiters | `workflows/wf-hr-screening.md` |
| **Cyber Threat Intelligence** | Security analysts, IR teams | `workflows/wf-threat-analyst.md` |
| **Emerging-Threat Response** | CTI analysts answering a CVE, advisory, campaign or actor trigger | `workflows/wf-emerging-threat.md` |
| **Private Investigator** | Licensed PIs, legal teams | `workflows/wf-private-investigator.md` |

> Activate with `/flow [type]` for interactive guided prompts.

<br>

---

<br>

## Plugin disclosure — what it runs, sends and fetches

Installing CTI Expert as a plugin (or cloning it) gives Claude Code the following. Nothing here runs until you invoke a command, start a session, or approve a tool call — except the automatic update, which a session start, a command or the MCP server starts in the background once a day (see below; `CTI_AUTOUPDATE=0` turns it off).

**Local processes it starts**

- **Hooks** (`hooks/hooks.json`, all `python3`):
  - `leakguard.py` — before `Write` / `Edit` / `NotebookEdit`, blocks a write that would put case data (operator e-mails, case domains, case IDs) into a tracked file.
  - `actionguard.py` — before `Bash` and MCP tool calls, asks for confirmation on outbound actions (sandbox detonation, account creation, MISP publishing).
  - `sessionguard.py` — at session start, reports which backend tier is available, whether the MCP tool count changed, and the result of the last automatic update, and starts an update when one is due. It writes `intel_engine/MEMORY/hook_state.json`.
- **MCP server** `intel` — `intel_engine/harness/mcp-server`, a bash shim that runs `mcp_server.py` (stdio JSON-RPC) under the skill venv. It only runs locally.
- **Scripts** under `scripts/` and `intel_engine/` that the skill tells Claude to run (collection, knowledge base, report rendering). `scripts/install.sh` installs Python packages with uv and pip, the Camofox browser from npm, and can add optional binaries (pandoc, Graphviz, Node.js). It runs when you run it, and through the automatic update.
- **Automatic update** — `scripts/autoupdate.py`, checked by the SessionStart hook, the `scripts/backend/intel.py` dispatcher and the MCP server. When due (24 h after the last good run, 6 h after a failed one) it re-runs the installer with the opt-in groups this machine already uses, then `scripts/smoke-test.sh` when that script and Bash are present, in the background at low priority, capped at 3 hours. It never updates the skill's own code. Logs in `intel_engine/MEMORY/autoupdate/`, state in `intel_engine/MEMORY/autoupdate.json`; `CTI_AUTOUPDATE=0` turns it off.

**Network destinations — only for a target you give it**

- **The target itself** — the pages, DNS records and TLS certificates of the domain, URL or IP under investigation. A hostile target is fetched only passively or through your configured proxy.
- **Keyless public sources** — certificate transparency (crt.sh), RDAP/WHOIS (the ChongLuaDao WHOIS endpoint for `.vn`), the Internet Archive Wayback Machine, passive DNS (CIRCL, HackerTarget), AlienVault OTX, urlscan.io search, CIRCL cve-search and NVD, Shodan InternetDB, GLEIF, Tranco, ScanMalware page-source search (`CTI_SCANMALWARE=0` turns it off), the PullPush Reddit archive (`CTI_PULLPUSH=0` turns it off), abuse.ch Feodo Tracker, Tor Metrics (ExoneraTor, Onionoo), PGP keyservers, public blockchain explorers, public container registries, and the search engines queried by `search_pivot`. With a proxy configured, DNS lookups go through it to Google and Cloudflare DNS-over-HTTPS. Asked only when you say so: XposedOrNot (`/breach-names`), the NetAPI Top 1M (`/traffic --netapi`) and OpenPhish (`CTI_OPENPHISH_OPT_IN=1`).
- **Keyed vendors — only when you add their key to `.env`**. Each receives only the selector you are pivoting on. [`scripts/apikeys/registry.json`](scripts/apikeys/registry.json) maps keys to what they unlock. They include ANY.RUN, Censys, Cert Spotter, ChongLuaDao, UK Companies House, DNSlytics, Filmot, FOFA, GrayHatWarfare, Hudson Rock, Hunter.how, Intelligence X, IPinfo, Monid (which passes the search on to the vendor behind each endpoint), Netlas, OpenCorporates, OSINT Industries, CIRCL Passive DNS, PublicWWW, Quake, Quarry, SecurityTrails, SerpApi, Shodan, SocialListeningAPI, Spamhaus (blocklists via HTTPS and the Intelligence API), Telegram (your own research account), THINKPOL, urlscan.io, Validin, VirusTotal, AbuseIPDB, Webamon, WhoisXML, WiGLE and ZoomEye. `--free-only` (or `no_spend` in a case scope) turns off every metered call.
- **Update sources — only through the installer** (yours or the automatic update): PyPI, npm, nodejs.org, go.dev and the Go module proxy, GitHub releases and the public-suffix list; each downloaded archive is checked against its upstream checksum.
- **Gated outbound actions** — detonating a sample in ANY.RUN or Webamon, creating an account on a target (`engage_account`, which may use a public temporary-mail or SMS service), and pushing or publishing to MISP. Each tool refuses without explicit confirmation, and `actionguard.py` asks again.

**What it never does**: no telemetry and no analytics, and nothing is sent to the author. API keys are read from your environment or the gitignored `.env` and go only to the vendor they belong to. Case data stays on disk: in a clone under `intel_engine/cases/`, `intel_engine/knowledge/` and `intel_engine/MEMORY/`, all gitignored; in a plugin install under the data root `~/.config/cti-expert/` (or `$CTI_DATA_HOME`), linked from those paths.

<br>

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

<br>

---

<br>

## Contributing

We welcome research contributions, new techniques, and workflow improvements.

<details>
<summary><b>Contribution guidelines</b></summary>
<br>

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

<br>

---

<br>

## License

**MIT License** + Ethical Use Addendum

You are free to use, modify, and distribute this skill under the MIT license, provided that you include original attribution, comply with the ethical use guidelines above, and clearly mark any derivatives.

See [LICENSE](LICENSE) for full text.
Third-party material, its licences and the notices they require are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

<br>

---

<br>

## 🙏 Acknowledgments & Credits

CTI Expert stands on the shoulders of the open-source community and free, public-interest data providers. A huge thank-you to every project, vendor, and free API below — this skill simply would not exist without your work. *(Listing here does not imply affiliation or endorsement; always respect each provider's terms of service.)*

| Category | Projects & free services we're grateful to |
|----------|---------------------------------------------|
| **Agents & runtime** | [Anthropic — Claude Code](https://claude.com/claude-code) · [Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python) · [OpenAI — Codex](https://developers.openai.com/codex) · [Astral — uv](https://docs.astral.sh/uv/) · [Python](https://www.python.org) · [Node.js](https://nodejs.org) · [Bun](https://bun.sh) · [Rust](https://www.rust-lang.org) · [Pydantic](https://docs.pydantic.dev) · [Rich](https://github.com/Textualize/rich) · [python-socks](https://github.com/romis2012/python-socks) · [ipify](https://www.ipify.org) (egress-IP check behind `/cti-proxy`) · local model backends [Ollama](https://ollama.com) · [vLLM](https://github.com/vllm-project/vllm) · [LM Studio](https://lmstudio.ai) · OpenAI-compatible hosts such as [DeepSeek](https://www.deepseek.com) · [Moonshot AI](https://www.moonshot.cn) · agents `/cti` also registers into: [OpenCode](https://opencode.ai) · [Gemini CLI](https://github.com/google-gemini/gemini-cli) · [Qwen Code](https://github.com/QwenLM/qwen-code) · [Cursor](https://cursor.com) · [GitHub Copilot CLI](https://github.com/features/copilot/cli) · [Windsurf](https://windsurf.com) · [Factory Droid](https://factory.ai) · omp · pi · [Go](https://go.dev) · [Homebrew](https://brew.sh) |
| **Browser & web collection** | [Camofox — redf0x1](https://github.com/redf0x1/camofox-browser) · [Camoufox — daijro](https://github.com/daijro/camoufox) · [Requests](https://requests.readthedocs.io) · [FlareSolverr](https://github.com/FlareSolverr/FlareSolverr) · [cloudscraper](https://github.com/venomous/cloudscraper) · [Brotli](https://github.com/google/brotli) · [camofox-browser — jo-inc](https://github.com/jo-inc/camofox-browser) (optional MCP browser) |
| **Username, people & social** | [Maigret](https://github.com/soxoj/maigret) · [Sherlock](https://github.com/sherlock-project/sherlock) · [Blackbird](https://github.com/antoniaci/blackbird) · [instaloader](https://github.com/instaloader/instaloader) · [Osintgram](https://github.com/Datalux/Osintgram) · [toutatis](https://github.com/megadose/toutatis) · [ShareTrace](https://github.com/7onez/sharetrace) · [Telethon](https://github.com/LonamiWebs/Telethon) · [opentele2 — DedInc](https://github.com/DedInc/opentele2) · [GHunt — mxrch](https://github.com/mxrch/GHunt) · [Telegram API](https://core.telegram.org/api) · [TGStat](https://tgstat.com) · [Telemetr.io](https://telemetr.io) · [Keybase](https://keybase.io) · [Gravatar](https://gravatar.com) · [Disdex](https://disdex.io) · [CordCat](https://cord.cat) · [DisDog](https://dis.dog) · [Disboard](https://disboard.org) · [JAPI](https://docs.japi.rest/) · [Lanyard](https://github.com/Phineas/lanyard) · [FamilySearch](https://www.familysearch.org) · [FreeBMD](https://www.freebmd.org.uk) · [Filmot](https://filmot.com) (YouTube subtitles & channel history) · [Monid](https://github.com/monid-ai/monid) · [SocialListeningAPI](https://sociallisteningapi.com) · [PullPush](https://pullpush.io) · [THINKPOL](https://think-pol.com) · [reverse-api-engineer — kalil0321](https://github.com/kalil0321/reverse-api-engineer) (idea behind `/api-map`; no code copied) · [WhatsMyName — WebBreacher](https://github.com/WebBreacher/WhatsMyName) · [CreationDate — WizardLoop](https://github.com/WizardLoop/CreationDate) (MIT, Telegram account-age data) · [TelegramDB](https://telegramdb.org) · [Lyzem](https://lyzem.com) · [Tokcount](https://tokcount.com) · [InstaHunt](https://instahunt.co) · [RedditMetis](https://redditmetis.com) · [Reddit Comment Search](https://www.redditcommentsearch.com) · [Reddit User Analyser](https://reddit-user-analyser.netlify.app) · [IDCrawl](https://www.idcrawl.com) · [Epieos](https://epieos.com) · [BillionGraves](https://billiongraves.com) · [Find a Grave](https://www.findagrave.com) |
| **Email & breach data** | [Holehe](https://github.com/megadose/holehe) · [h8mail](https://github.com/khast3x/h8mail) · [theHarvester](https://github.com/laramies/theHarvester) · [Have I Been Pwned](https://haveibeenpwned.com) · [Hudson Rock](https://www.hudsonrock.com) · [Intelligence X](https://intelx.io) · [OSINT Industries](https://www.osint.industries) · [LeakCheck](https://leakcheck.io) · [Lunar Domain Exposure](https://lunarcyber.com) · [keys.openpgp.org](https://keys.openpgp.org) · [Ubuntu keyserver](https://keyserver.ubuntu.com) · [Proton OpenPGP keyserver](https://proton.me) · [XposedOrNot](https://xposedornot.com) (breach names behind `/breach-names`) · [Guerrilla Mail](https://www.guerrillamail.com) · [Maildrop](https://maildrop.cc) (temporary inboxes for a confirmed `/engage`) · [EmailRep](https://emailrep.io) · [Hunter.io](https://hunter.io) · [MXToolbox](https://mxtoolbox.com) · [Kickbox](https://kickbox.com) · [IntelBase](https://intelbase.is) · [Reverse Contact](https://www.reversecontact.com) |
| **Domains, DNS, certificates & infrastructure** | [Subfinder](https://github.com/projectdiscovery/subfinder) · [Amass](https://github.com/owasp-amass/amass) · [assetfinder](https://github.com/tomnomnom/assetfinder) · [findomain](https://github.com/Findomain/Findomain) · [httpx](https://github.com/projectdiscovery/httpx) · [GAU](https://github.com/lc/gau) · [crt.sh](https://crt.sh) · [Shodan](https://www.shodan.io) (search · [InternetDB](https://internetdb.shodan.io) · [CTL](https://ctl.shodan.io)) · [Censys](https://censys.io) · [Netlas](https://netlas.io) · [Validin](https://validin.com) · [SecurityTrails](https://securitytrails.com) · [DNSlytics](https://dnslytics.com) · [ZETAlytics / ZoneCruncher](https://zetalytics.com) · [SSLMate CertSpotter](https://sslmate.com/certspotter/) · [crt.name](https://crt.name) · [agniops](https://app.agniops.in) · [CIRCL Passive DNS / Passive SSL](https://www.circl.lu/services/) · [WhoisXML API](https://whoisxmlapi.com) · [Whoxy](https://www.whoxy.com) · [whoisdomain](https://github.com/mboot-github/WhoisDomain) · [IPinfo](https://ipinfo.io) · [ipwho.is](https://ipwho.is) · [ViewDNS](https://viewdns.info) · [HackerTarget](https://hackertarget.com) · [Tranco](https://tranco-list.eu) · [Mozilla Public Suffix List](https://publicsuffix.org) · [CertKit](https://certkit.io) · [CertIndex](https://ctindex.io) · [IANA RDAP bootstrap](https://data.iana.org/rdap/) · [Hurricane Electric BGP Toolkit](https://bgp.he.net) · [ip-api](https://ip-api.com) · [JARM — Salesforce](https://github.com/salesforce/jarm) · [mmh3](https://github.com/hajimes/mmh3) · [BIND `dig` — ISC](https://www.isc.org/bind/) · [Sysinternals Whois](https://learn.microsoft.com/sysinternals/downloads/whois) · [psycopg](https://www.psycopg.org) (crt.sh PostgreSQL fallback) · [Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) (1.1.1.1 resolver for mail and CNAME checks) · [NetAPI Top 1M](https://netapi.com) (`/traffic --netapi`) · [Majestic Million](https://majestic.com) · [Google Public DNS](https://dns.google) · [Cloudflare 1.1.1.1](https://one.one.one.one) (DNS-over-HTTPS behind a proxy) · [RDAP.org](https://rdap.org) · [ARIN](https://www.arin.net) · [RIPE NCC](https://www.ripe.net) · [VNNIC](https://vnnic.vn) · [bgp.tools](https://bgp.tools) · [who.is](https://who.is) · [mnemonic Passive DNS](https://www.mnemonic.no) · [Netcraft](https://www.netcraft.com) · [BuiltWith](https://builtwith.com) · [HypeStat](https://hypestat.com) · [StatsCrop](https://www.statscrop.com) · [web-check — Lissy93](https://github.com/Lissy93/web-check) · [SynapsInt](https://synapsint.com) |
| **Threat intelligence & sandboxing** | [ChongLuaDao](https://chongluadao.vn) (first-party feeds, Shield & WHOIS) · [VirusTotal](https://www.virustotal.com) · [urlscan.io](https://urlscan.io) · [ScanMalware](https://scanmalware.com) · [Webamon](https://webamon.com) · [ANY.RUN](https://any.run) · [GreyNoise](https://www.greynoise.io) · [AbuseIPDB](https://www.abuseipdb.com) · [AlienVault OTX](https://otx.alienvault.com) · [abuse.ch](https://abuse.ch) (URLhaus · ThreatFox · MalwareBazaar · Feodo Tracker) · [CIRCL cve-search](https://www.circl.lu) · [NVD](https://nvd.nist.gov) · [ransomware.live](https://www.ransomware.live) · [MISP](https://www.misp-project.org) · [PublicWWW](https://publicwww.com) · [Spamhaus](https://www.spamhaus.org) · [OpenPhish](https://openphish.com) (opt-in) · [Tor Metrics — The Tor Project](https://metrics.torproject.org) (ExoneraTor & Onionoo behind `/tor-history`) · [PhishTank](https://phishtank.org) · [ScamAdviser](https://www.scamadviser.com) · [destroy.tools](https://destroy.tools) · [Fox-IT](https://www.fox-it.com) (NetScaler version-hash research) · vendor security advisories from Cisco, Citrix, F5, Fortinet and Palo Alto Networks |
| **Search engines & ads** | [SerpApi](https://serpapi.com) · [Bright Data SERP API](https://brightdata.com) · [Brave Search](https://search.brave.com) · [DuckDuckGo](https://duckduckgo.com) · [grep.app](https://grep.app) · [Google Ads Transparency Center](https://adstransparency.google.com) · [Common Crawl](https://commoncrawl.org) · [Google sellers.json](https://iabtechlab.com/sellers-json/) (IAB Tech Lab) · [DorkSearch](https://dorksearch.com) · [Sogou](https://www.sogou.com) |
| **Secrets, code & exposure** | [TruffleHog](https://github.com/trufflesecurity/trufflehog) · [Gitleaks](https://github.com/gitleaks/gitleaks) · [GitHub CLI](https://cli.github.com) · [GrayHatWarfare](https://grayhatwarfare.com) · [Docker Hub](https://hub.docker.com) · [GitHub Container Registry](https://ghcr.io) · [Quay.io](https://quay.io) · [Sourcegraph](https://sourcegraph.com) · [GitDorker — obheda12](https://github.com/obheda12/GitDorker) |
| **Phone** | [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) · FreeCNAM · WhoCalld · [NumVerify](https://numverify.com) · [Twilio Lookup](https://www.twilio.com) · [Moriarty Project — AzizKpln](https://github.com/AzizKpln/Moriarty-Project) · [receive-sms-free.cc](https://receive-sms-free.cc) · [receive-sms.cc](https://receive-sms.cc) (public numbers for a confirmed `/engage`) |
| **Geolocation & WiFi** | [OpenStreetMap](https://www.openstreetmap.org) · [what3words](https://what3words.com) · [Overpass Turbo](https://overpass-turbo.eu) · [WiGLE](https://wigle.net) · [MAC Vendors](https://macvendors.com) · [GeoSpy](https://geospy.web.app) · [EarthCam](https://www.earthcam.com) |
| **Image, media & vision** | [ExifTool](https://exiftool.org) · [TinEye](https://tineye.com) · [FaceCheck.id](https://facecheck.id) · [FotoForensics](https://fotoforensics.com) · [picarta.ai](https://picarta.ai) · [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) · [FFmpeg](https://ffmpeg.org) · [ImageMagick](https://imagemagick.org) · [RMBG](https://huggingface.co/briaai/RMBG-1.4) · [rmbg-cli — mrgoonie](https://github.com/mrgoonie/rmbg) · [multix CLI — mrgoonie](https://github.com/mrgoonie/multix-cli) · [Google Gemini](https://ai.google.dev) · [pyzbar](https://github.com/NaturalHistoryMuseum/pyzbar) / [ZBar](https://github.com/mchehab/zbar) · [whisper-ctranslate2](https://github.com/Softcatala/whisper-ctranslate2) · [Yandex Images](https://yandex.com/images) · [Bing Visual Search](https://www.bing.com/visualsearch) · [Google Lens](https://lens.google) · [PimEyes](https://pimeyes.com) · [python-qrcode](https://github.com/lincolnloop/python-qrcode) · [Face2social](https://face2social.com) · [Forensically — 29a.ch](https://29a.ch/photo-forensics/) · [Pic2Map](https://www.pic2map.com) · [Metadata Remover](https://metadataremover.ai) · [c2pa-rs / c2patool — Content Authenticity Initiative](https://github.com/contentauth/c2pa-rs) (optional signature check behind `/c2pa`) |
| **Blockchain** | [Blockchair](https://blockchair.com) · [Etherscan](https://etherscan.io) · [Blockscout](https://www.blockscout.com) · [litecoinspace.org](https://litecoinspace.org) · [Koios (Cardano)](https://www.koios.rest) · [Subscan](https://subscan.io) · [WalletExplorer](https://www.walletexplorer.com) · [Chainabuse](https://www.chainabuse.com) · [Blockstream Esplora](https://blockstream.info) · [Tronscan](https://tronscan.org) · [CoinGecko](https://www.coingecko.com) (price conversion) · [SomeNano](https://somenano.com) (public Nano node) · [Nanexplorer](https://nanexplorer.com/nano) · [Breadcrumbs](https://www.breadcrumbs.app) · [Blockchain.com](https://www.blockchain.com/explorer) · [BscScan](https://bscscan.com) · [Polygonscan](https://polygonscan.com) · [Snowtrace](https://snowtrace.io) · [Solscan](https://solscan.io) · [Ransomwhere](https://ransomwhe.re) |
| **China / Sinophone recon** | [ENScan_GO](https://github.com/wgpsec/ENScan_GO) · [Kunyu](https://github.com/knownsec/Kunyu) · [fofax](https://github.com/xiecat/fofax) · [PyDork](https://github.com/blacknon/pydork) · [MediaCrawler](https://github.com/NanmiCoder/MediaCrawler) · [pypinyin](https://github.com/mozillazg/python-pinyin) · [OpenCC](https://github.com/BYVoid/OpenCC) · [jieba](https://github.com/fxsjy/jieba) · [FOFA](https://fofa.info) · [Quake (360)](https://quake.360.net) · [ZoomEye](https://www.zoomeye.ai) · [Hunter.how](https://hunter.how) · [GSXT](https://www.gsxt.gov.cn) · [信用中国](https://www.creditchina.gov.cn) · [Cninfo](http://www.cninfo.com.cn) · [MIIT ICP register](https://beian.miit.gov.cn) · vvhan ICP mirror (`api.vvhan.com`, offline since 2026-11) · [Tianyancha](https://www.tianyancha.com) · [Qichacha](https://www.qcc.com) · [Baidu](https://www.baidu.com) |
| **Payment rails & hashes** | [ISO 13616 / ISO 7064](https://www.iso.org) (IBAN + mod-97 standards) · [NAPAS / VietQR](https://vietqr.vn) · [name-that-hash](https://github.com/HashPals/Name-That-Hash) |
| **Business & app registries** | [masothue.com](https://masothue.com) · [hsctvn.com](https://hsctvn.com) · [doanhnghiep.biz](https://doanhnghiep.biz) · [thuvienphapluat.vn](https://thuvienphapluat.vn) · [infocom.vn](https://infocom.vn) · [tratencongty.com](https://www.tratencongty.com) (Vietnamese tax-code / company registries) · [GLEIF](https://www.gleif.org) · [UK Companies House](https://find-and-update.company-information.service.gov.uk) · [OpenCorporates](https://opencorporates.com) · [recherche-entreprises (France)](https://recherche-entreprises.api.gouv.fr) · [Brønnøysund Register Centre (Norway)](https://data.brreg.no) · [PRH (Finland)](https://avoindata.prh.fi) · [SEC EDGAR](https://www.sec.gov/edgar) · [Google Play](https://play.google.com) (app developer legal name) · [Bundesanzeiger (Germany)](https://www.bundesanzeiger.de) · [BODACC (France)](https://www.bodacc.fr) · [FINRA BrokerCheck](https://brokercheck.finra.org) · [Apple App Store](https://apps.apple.com) |
| **Tradecraft & methodology** | [Rexxfield](https://rexxfield.com) · [ParanoidLab](https://paranoidlab.com) · [Social Links](https://sociallinks.io) · [SOsintOps — Speculator Project](https://github.com/SOsintOps/Speculator-Project) · [Wukong](https://github.com/SOsintOps/Wukong) (China-layer tool survey & access-reality matrix) · [Exploratores](https://github.com/SOsintOps/Exploratores) (reversible-redaction and IBAN-analysis *techniques* — independently reimplemented from its published documentation; that project is AGPL-3.0 and **no code was copied**) · [APWG eCrime research](https://ecrimeresearch.org) (the 2026 papers behind eight techniques) · [ISECOM](https://www.isecom.org) (Pete Herzog's adversary-modelling framework behind the AAM overlay) · [Bellingcat](https://www.bellingcat.com) (historical analytics-ID pivoting and TikTok Timestamp) · [OSINT-BIBLE — AlexandreVandamme59](https://github.com/AlexandreVandamme59/OSINT-BIBLE) · [OPSEC — 0xbitx](https://github.com/0xbitx/OPSEC) · [OPSEC-OSINT-Tools — airborne-commando](https://github.com/airborne-commando/OPSEC-OSINT-Tools) (the last three for ideas only; **no text or code was copied**) |
| **Binary analysis** | [REA — morluto](https://github.com/morluto/rea) (npm `rea-agents`, MIT; pinned 7.2.0, static commands only — the deep-static layer behind `/binary`) · [Koodous](https://koodous.com) (APK reputation lookups) |
| **Detection content & hunting (linked, never copied)** | [Yamato Security](https://github.com/Yamato-Security): [Hayabusa](https://github.com/Yamato-Security/hayabusa) · [Takajō](https://github.com/Yamato-Security/takajo) · [Suzaku](https://github.com/Yamato-Security/suzaku) · [Senrigan](https://github.com/Yamato-Security/senrigan) (AGPL-3.0 — named and linked only, never bundled or run) · [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) · [suzaku-rules](https://github.com/Yamato-Security/suzaku-rules) (Detection Rule License 1.1 — each rule's author is kept in `hunt_rules_yamato.json` and must stay on any reported match) · [EventLog-Baseline-Guide](https://github.com/Yamato-Security/EventLog-Baseline-Guide) (MIT — adapted into `telemetry_baselines.json`) · [SigmaHQ](https://github.com/SigmaHQ/sigma) (Sigma rule format and the upstream rules in hayabusa-rules) · [Packt — *Advanced Cyber Threat Intelligence and Hunting* companion repo](https://github.com/PacktPublishing/Advanced-Cyber-Threat-Intelligence-and-Hunting) (MIT, © 2026 Packt — actor scoring, severity tiers, emerging-threat response and actor-profile methods adapted; 67 hunting queries linked) · [MITRE Cyber Analytics Repository](https://car.mitre.org) · [PEAK threat hunting — Splunk SURGe](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html) · [IOK rules — phish.report](https://github.com/phish-report/IOK) (ODbL-1.0, downloaded only when you ask, never bundled) |
| **Research & analytic tradecraft** | Richards J. Heuer Jr., [*Psychology of Intelligence Analysis*](https://www.cia.gov/resources/csi/books-monographs/psychology-of-intelligence-analysis-2/) (CIA CSI — ACH and bias checks) · Caltagirone, Pendergast & Betz, [*The Diamond Model of Intrusion Analysis*](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf) · Strom et al., [*MITRE ATT&CK: Design and Philosophy*](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf) · Daszczyszak et al., [*TTP-Based Hunting*](https://www.mitre.org/news-insights/publication/ttp-based-hunting) (MITRE) · David J. Bianco, [*The Pyramid of Pain*](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) · OHCHR & UC Berkeley Human Rights Center, [*Berkeley Protocol on Digital Open Source Investigations*](https://www.ohchr.org/sites/default/files/2024-01/OHCHR_BerkeleyProtocol.pdf) · papers: [EXPOSURE](https://www.ndss-symposium.org/ndss2011/exposure-finding-malicious-domains-using-passive-dns-analysis/) (Bilge et al.) · [Notos](https://www.usenix.org/conference/usenixsecurity10/building-dynamic-reputation-system-dns) and [Understanding the Mirai Botnet](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) (Antonakakis et al.) · [FANCI](https://www.usenix.org/conference/usenixsecurity18/presentation/schuppen) (Schüppen et al.) · [anonymous-marketplace measurement](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/soska) (Soska & Christin) · [darknet/deepnet mining](https://arxiv.org/abs/1607.08583) (Nunes et al.) · [underground appraisal systems](https://www.ndss-symposium.org/ndss-paper/understanding-and-analyzing-appraisal-systems-in-the-underground-marketplaces/) (Li & Liao) · [fraudulent-account trafficking](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/thomas) (Thomas et al.) · [internet-scale author identification](https://intelli-sec.cs.berkeley.edu/papers/sp12.pdf) (Narayanan et al.) · [de-anonymizing social networks](https://www.cs.utexas.edu/~shmat/shmat_oak09.pdf) (Narayanan & Shmatikov) · *How Unique and Traceable Are Usernames?* (Perito et al., PETS 2011) · [*A Fistful of Bitcoins*](https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf) (Meiklejohn et al.) · [ransomware tracking](https://research.google/pubs/tracking-ransomware-end-to-end/) (Huang et al.) · [anonymity in Zcash](https://www.usenix.org/conference/usenixsecurity18/presentation/kappos) (Kappos et al.) · [*Dos and Don'ts of ML in Computer Security*](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) (Arp et al.) · [CTIBench](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf) (Alam et al.) · [CTI2TTP](https://arxiv.org/abs/2605.25836v2) (Cheng et al., preprint) — full citations and what each one shaped: [`docs/research-sources.md`](docs/research-sources.md) · extracted with [book-to-skill — virgiliojr94](https://github.com/virgiliojr94/book-to-skill) (MIT) |
| **Transport tracking** | [ADS-B Exchange](https://www.adsbexchange.com) · [Flightradar24](https://www.flightradar24.com) · [MarineTraffic](https://www.marinetraffic.com) · [VesselFinder](https://www.vesselfinder.com) · [FlightAware](https://www.flightaware.com) · [Icarus Flights](https://icarus.flights) · [LiveATC](https://www.liveatc.net) · [NICB VINCheck](https://www.nicb.org/vincheck) · [FAXVIN](https://www.faxvin.com) · [Plate Recognizer](https://platerecognizer.com) |
| **Darknet** | [Ahmia](https://ahmia.fi) · [OnionSearch](https://github.com/megadose/OnionSearch) · [ransomwatch](https://github.com/joshhighet/ransomwatch) · [OnionScan — s-rah](https://github.com/s-rah/onionscan) · [darknetlive](https://darknetlive.com) · [DDoSecrets](https://ddosecrets.org) |
| **Cloud & documents** | [MSFTRecon](https://github.com/Arcanum-Sec/msftrecon) · [Xeuledoc](https://github.com/Malfrats/xeuledoc) · [oletools](https://github.com/decalage2/oletools) · [poppler](https://poppler.freedesktop.org) · [qpdf](https://github.com/qpdf/qpdf) · [mat2](https://0xacab.org/jvoisin/mat2) · [The Sleuth Kit](https://www.sleuthkit.org) · [LiME](https://github.com/504ensicsLabs/LiME) (Linux memory capture) |
| **Web archives** | [Internet Archive — Wayback](https://web.archive.org) · [archive.today](https://archive.today) · [Common Crawl](https://commoncrawl.org) · [Waymore](https://github.com/xnl-h4ck3r/waymore) · [wayback-google-analytics — Bellingcat](https://github.com/bellingcat/wayback-google-analytics) |
| **Reporting, diagrams & rendering** | [pandoc](https://pandoc.org) · [TeX Live / XeLaTeX](https://tug.org/texlive/) · [MiKTeX](https://miktex.org) · [LibreOffice](https://www.libreoffice.org) · [python-docx](https://github.com/python-openxml/python-docx) · [openpyxl](https://openpyxl.readthedocs.io) · [Matplotlib](https://matplotlib.org) · [NumPy](https://numpy.org) · [NetworkX](https://networkx.org) · [Graphviz](https://graphviz.org) · [Mermaid](https://mermaid.js.org) · [Pele — Obsidian](https://github.com/obsidianmd/pele) (the Mermaid → SVG renderer) · [librsvg](https://gitlab.gnome.org/GNOME/librsvg) · [Cytoscape.js](https://js.cytoscape.org) + [fCoSE · cose-base · layout-base — iVis@Bilkent](https://github.com/iVis-at-Bilkent/cytoscape.js-fcose) (interactive network graph) · [PlantUML](https://plantuml.com) · [diagrams](https://diagrams.mingrammer.com) · [CairoSVG](https://cairosvg.org) · [Pillow](https://python-pillow.org) · [Noto fonts](https://fonts.google.com/noto) · [DejaVu fonts](https://dejavu-fonts.github.io) · [jq](https://jqlang.github.io/jq/) · [ASN](https://github.com/nitefood/asn) · [bao-cao-tieng-viet — tadyuh76](https://github.com/tadyuh76/bao-cao-tieng-viet) (Vietnamese report-writing companion skill) |
| **Vendored & adapted (MIT / Apache-2.0)** | [Archify — tt-a1i](https://github.com/tt-a1i/archify) v3.3.4 (Apache-2.0, trimmed renderer for the HTML report's Blueprint diagram; NOTICE and historical MIT grant kept) · [Diagram Design — Cathryn Lavery](https://github.com/cathrynlavery/diagram-design) (MIT, retained style guide and checker; adapted editorial entity / topology SVG rules) · [Diagram AI Generator — carlosmgv02](https://github.com/carlosmgv02/diagram-ai-generator) (MIT, adapted cloud-architecture approach; attribution only, no upstream code bundled) — pins, licences and trim notes: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) · [DeadRecon — getdeadrecon](https://github.com/getdeadrecon/deadrecon) (MIT, redirect guard, DNS behind the proxy and `/egress-report` adapted from it) |
| **Standards & frameworks** | [OWASP](https://owasp.org) · [MITRE ATT&CK](https://attack.mitre.org) · [STIX 2.1 (OASIS)](https://oasis-open.github.io/cti-documentation/) · [ICD 203 — Analytic Standards (ODNI)](https://www.dni.gov/files/documents/ICD/ICD-203.pdf) · Admiralty / NATO source-reliability code · [FIRST TLP 2.0](https://www.first.org/tlp/) · [FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document) · [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r2/final) · [CWE](https://cwe.mitre.org) · [Sigma specification](https://sigmahq.io) · [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) · [AWS Threat Technique Catalog](https://aws-samples.github.io/threat-technique-catalog-for-aws/) · [C2PA Content Credentials](https://c2pa.org) · [IPTC digital source types](https://iptc.org) |

### Contributors

Thank you to everyone who sent code, fixes and ideas:

| Who | What |
|-----|------|
| [Zeroska](https://github.com/Zeroska) | the WebPivot toolkit and intel engine, and the first `/cti` command set ([#6](https://github.com/7onez/cti-expert/pull/6), [#7](https://github.com/7onez/cti-expert/pull/7)) |
| [Slava Olesik](https://github.com/slavaolesik) | NetAPI Top 1M and stricter rank checks in `/traffic` ([#15](https://github.com/7onez/cti-expert/pull/15)) |
| [dhyabi2](https://github.com/dhyabi2) | Nano (XNO) wallet balances ([#17](https://github.com/7onez/cti-expert/pull/17)) |
| [songwenlei](https://github.com/songwenlei) | browser-local metadata viewer ([#10](https://github.com/7onez/cti-expert/pull/10)) |
| [hung-vietnix](https://github.com/hung-vietnix) | macOS installer fix ([#8](https://github.com/7onez/cti-expert/pull/8)) |
| [jkirk-ctr](https://github.com/jkirk-ctr) | README fix ([#3](https://github.com/7onez/cti-expert/pull/3)) |
| [davidanderson-f2s](https://github.com/davidanderson-f2s) | Face2social entry ([#12](https://github.com/7onez/cti-expert/pull/12)) |
| [jonaslejon](https://github.com/jonaslejon) | proposed ScanMalware page-source search ([#19](https://github.com/7onez/cti-expert/issues/19)) |
| [rangeva](https://github.com/rangeva) | proposed Lunar Domain Exposure ([#4](https://github.com/7onez/cti-expert/issues/4)) |

> Built something here we should credit, or want your project's listing changed/removed? Open an issue or PR — we'll fix it fast. 💙

<br>

---

<br>

<div align="center">

### Made with purpose by [Hieu Ngo](https://www.linkedin.com/in/hieu-minh-ngo-hieupc/)

<p>
  <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><img src="https://img.shields.io/badge/LinkedIn-Hieu_Ngo-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>&nbsp;
  <a href="mailto:hieu.ngo@chongluadao.vn"><img src="https://img.shields.io/badge/Email-hieu.ngo%40chongluadao.vn-0080ff?style=for-the-badge&logo=gmail&logoColor=white" alt="Email"></a>&nbsp;
  <a href="https://chongluadao.vn"><img src="https://img.shields.io/badge/Web-chongluadao.vn-00c853?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Website"></a>&nbsp;
  <a href="https://github.com/7onez"><img src="https://img.shields.io/badge/GitHub-7onez-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"></a>&nbsp;
  <a href="https://github.com/Zeroska"><img src="https://img.shields.io/badge/Contributor-Zeroska-6f42c1?style=for-the-badge&logo=github&logoColor=white" alt="Contributor: Zeroska"></a>
</p>

<sub>If this tool helps your work, consider giving it a star. It helps others find it.</sub>

</div>
