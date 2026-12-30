<div align="center">

<img src="https://github.com/7onez/cti-expert/releases/download/demo-media/hero-en.webp" width="100%" alt="CTI Expert: one clue, one full report">

<p><b>A free, open-source Claude Code skill for threat intelligence and OSINT</b></p>

<p>
<a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-2.12-1d8bff?labelColor=0b1b33" alt="Version 2.12"></a>&nbsp;
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1d8bff?labelColor=0b1b33" alt="MIT license"></a>&nbsp;
<a href="handbook/api-keys.md"><img src="https://img.shields.io/badge/API_keys-optional-1d8bff?labelColor=0b1b33" alt="API keys: optional"></a>&nbsp;
<a href="https://github.com/7onez/cti-expert/stargazers"><img src="https://img.shields.io/github/stars/7onez/cti-expert?style=flat&label=stars&color=ff8a1f&labelColor=0b1b33" alt="GitHub stars"></a>
</p>

<p><b>English</b> &nbsp;|&nbsp; <a href="README.vi.md">Tiếng Việt</a> &nbsp;|&nbsp; <a href="README.zh-CN.md">中文</a></p>

<sub>Built by <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><b>Hieu Ngo</b></a> &bull; <a href="mailto:hieu.ngo@chongluadao.vn">hieu.ngo@chongluadao.vn</a> &bull; <a href="https://chongluadao.vn">chongluadao.vn</a></sub><br>
<sub>Core contributor &bull; <a href="https://github.com/Zeroska"><b>Zeroska</b></a> &bull; <a href="mailto:khuong.nguyen@chongluadao.vn">khuong.nguyen@chongluadao.vn</a></sub>

</div>

<br>

Give CTI Expert a link, email address, username, phone number, crypto wallet or file. It collects public records, finds related sites and accounts, and rules out false matches. Then it writes a report, with a source and a grade for every finding. You can start without an API key.

<p align="center">
<a href="#install"><b>Install</b></a> &nbsp;|&nbsp;
<a href="#a-real-case-from-one-link"><b>Sample report</b></a> &nbsp;|&nbsp;
<a href="#commands"><b>Commands</b></a> &nbsp;|&nbsp;
<a href="docs/guide.md"><b>Full guide</b></a> &nbsp;|&nbsp;
<a href="CHANGELOG.md"><b>Changelog</b></a>
</p>

https://github.com/user-attachments/assets/cfc8e2f4-123f-4c41-a362-e14318c67014

## A real case, from one link

The link led to a fake WhatsApp Web sign-in page. Scanning its QR code would have linked the scammer's device to the victim's account.

<table>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-network-en.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-network-en.webp" width="100%" alt="The 48 domains, all joined to 1 buyer"></a><br>One buyer registered 48 domains in 6 weeks, all under the same customer code.</td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-calendar-en.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-calendar-en.webp" width="100%" alt="Calendar of the 48 purchases: 34 came after the first suspension"></a><br>Suspending domains one at a time did not stop the campaign.</td>
</tr>
</table>

**6 related domains had not been suspended** as of 29 December 2026. The report recommends reporting them to their registrars within the week.

<p align="center">
<a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.pdf"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-pages.webp" width="100%" alt="Pages of the sample report in front of the network it describes"></a>
</p>

**Open the full sample:** [PDF, 44 pages](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.pdf) | [Word](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.docx) | [4-page brief](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-brief.pdf) | [Web version](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.html)

<table>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-key-judgments.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-key-judgments.webp" width="100%" alt="Key judgments"></a><br><b>Key judgments</b><br><sub>The answer comes first, with confidence and a grade for each point</sub></td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-linked-domains.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-linked-domains.webp" width="100%" alt="Linked domains"></a><br><b>Linked domains</b><br><sub>Grouped by the customer code or certificate they share</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-same-page.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-same-page.webp" width="100%" alt="The same fake page"></a><br><b>The same fake page</b><br><sub>30 captures side by side, with the QR codes hidden</sub></td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-attribution.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-attribution.webp" width="100%" alt="Reasoning"></a><br><b>Reasoning</b><br><sub>What supports it, what was rejected, what is still open</sub></td>
</tr>
</table>

<p align="center">
<img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-web.webp" width="100%" alt="The web version of the same report: search it, or open the network graph, the timeline and the evidence.">
<br><sub>The web version of the same report: search it, or open the network graph, the timeline and the evidence.</sub>
</p>

## Install

One command installs everything: CTI Expert, the tools it uses and the `/cti` commands. It takes about 15 minutes and up to 12 GB of disk space, most of it for the browser CTI Expert uses to open web pages and the software that makes the PDF.

**macOS, Linux and WSL**

```bash
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
```

**Windows PowerShell**

```powershell
irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex
```

Restart [Claude Code](https://code.claude.com/docs/en/overview), then type:

```text
/cti example.com
```

If you don't have Claude Code yet, the installer offers to install it. It also adds `/cti` to Codex, Cursor, Gemini CLI, GitHub Copilot CLI and other coding agents it finds on your computer. In Codex, type `$cti`.

To update, run the same command again.

<details>
<summary><b>Install step by step</b></summary>
<br>

macOS, Linux and WSL:

```bash
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh     # tools and Python packages
bash ~/.claude/skills/cti-expert/scripts/register.sh    # adds the /cti commands
```

Windows PowerShell:

```powershell
git clone https://github.com/7onez/cti-expert.git "$env:USERPROFILE\.claude\skills\cti-expert"
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\cti-expert\scripts\install.ps1"
```

Then open Git Bash (not WSL) and run `bash ~/.claude/skills/cti-expert/scripts/register.sh`.

</details>

<details>
<summary><b>Claude Code plugin</b></summary>
<br>

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
```

The plugin includes the skill, the commands, the MCP server and the safety hooks. Install the Python packages separately: clone this repository and run `bash scripts/install.sh` once.

</details>

The [installation guide](docs/guide.md#installation) covers installer options, the desktop app and other coding agents.

## What you can investigate

<table>
<tr>
<td width="50%" valign="top"><img src="assets/targets/domain.svg" width="44" alt=""><br><b>Domain or link</b><br><code>/cti example.com</code><br>Registration, hosting, certificates, related sites</td>
<td width="50%" valign="top"><img src="assets/targets/ip.svg" width="44" alt=""><br><b>IP address</b><br><code>/cti 203.0.113.10</code><br>Network owner, open services, other sites on the same server</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/email.svg" width="44" alt=""><br><b>Email address</b><br><code>/cti user@example.com</code><br>Accounts, data breaches and domains linked to it</td>
<td width="50%" valign="top"><img src="assets/targets/username.svg" width="44" alt=""><br><b>Username</b><br><code>/cti @username</code><br>Profiles on 3,000+ platforms and what connects them</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/phone.svg" width="44" alt=""><br><b>Phone number</b><br><code>/cti +12025550123</code><br>Carrier, reputation, public mentions</td>
<td width="50%" valign="top"><img src="assets/targets/discord.svg" width="44" alt=""><br><b>Discord account or invite</b><br><code>/cti discord.gg/example</code><br>Creation date, profile, breach records and the server behind an invite</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/wallet.svg" width="44" alt=""><br><b>Crypto wallet</b><br><code>/cti &lt;address&gt;</code><br>Balance, incoming and outgoing payments, possible cash-out points</td>
<td width="50%" valign="top"><img src="assets/targets/app.svg" width="44" alt=""><br><b>App or program</b><br><code>/cti ./app.apk</code><br>Servers, permissions and signing certificate, without running the file</td>
</tr>
</table>

Use `--quick` for one round or `--deep` for more. With `--passive`, CTI Expert uses only public snapshots and never contacts the target.

## How it works

<table>
<tr>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-recall.webp" width="100%" alt=""><br><b>1. Recall</b><br><sub>Checks whether the target appears in your earlier cases</sub></td>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-collect.webp" width="100%" alt=""><br><b>2. Collect</b><br><sub>Searches public records, page scan results, web archives and accounts</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-connect.webp" width="100%" alt=""><br><b>3. Connect</b><br><sub>Finds shared codes, certificates and accounts, then rules out false matches</sub></td>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-report.webp" width="100%" alt=""><br><b>4. Report</b><br><sub>Writes each finding with its source, grade and confidence level</sub></td>
</tr>
</table>

## Commands

There are 9 registered slash commands. `/cti` is the only one you need to remember.

| Command | Use it to |
|---|---|
| [`/cti <target>`](commands/cti.md) | Investigate any target and let CTI Expert choose the steps |
| [`/cti-recall <target>`](commands/cti-recall.md) | Check whether a target appears in your earlier cases |
| [`/cti-case <ID> <targets>`](commands/cti-case.md) | Run a full investigation of one or more targets |
| [`/cti-pivot <url or IP>`](commands/cti-pivot.md) | Collect clues from a single site |
| [`/cti-cluster <domain>`](commands/cti-cluster.md) | Find other sites run by the same operator |
| [`/cti-check <indicator>`](commands/cti-check.md) | Tell a real connection from a coincidence |
| [`/cti-report <ID>`](commands/cti-report.md) | Create the report in PDF and Word |
| [`/cti-status`](commands/cti-status.md) | Check that CTI Expert is working properly |
| [`/cti-proxy`](commands/cti-proxy.md) | Send all requests through a proxy |

Once the skill loads, you can use more than 120 short commands, such as `/breach-deep` and `/report brief`. See the [command reference](handbook/command-reference.md).

## Report formats

| Format | Best for |
|---|---|
| PDF and Word | Sharing with managers, partners or police |
| Web page | Exploring the network graph, timeline and evidence offline, in a single file |
| Markdown, JSON and CSV | Importing data into your own tools and spreadsheets |
| STIX 2.1 and indicator lists | Importing indicators into SIEM and threat intelligence platforms |

Before you share the Markdown, JSON or CSV files, use `/redact` to replace email addresses, phone numbers and other personal data with placeholders.

## Privacy and safety

- **API keys are optional.** Add your own free or paid keys for more detailed searches. CTI Expert sends each key only to the service that issued it. [Set up API keys](handbook/api-keys.md)
- **Case files stay on your computer.** CTI Expert does not collect usage data. Your AI agent reads the case files during the investigation, so its provider's privacy terms apply.
- **Paid keys use credits automatically.** Use `--review` to approve the paid follow-up searches in each round, or `--free-only` to spend no credits.
- **ANY.RUN uploads are public by default.** If you add an ANY.RUN key, `/cti` uploads the app and program files it finds to that sandbox, where anyone can see them. Use `--review` to keep uploads private, or `--free-only` to upload nothing.
- **Supporting tools update once a day in the background.** The skill's own code does not update automatically. Set `CTI_AUTOUPDATE=0` to turn this off.

[Everything the plugin runs, sends and downloads](docs/guide.md#plugin-disclosure--what-it-runs-sends-and-fetches)

> [!IMPORTANT]
> Use CTI Expert only for lawful research and authorized investigations. Never use it to harass, stalk or secretly monitor anyone, or to expose someone's personal information. You are responsible for following the law and each service's terms. [Permitted and prohibited uses](docs/guide.md#ethics--responsible-use)

## Sponsors & Supporters

CTI Expert is built in the open. These organisations back the work — with data, tooling, and hard-won investigative tradecraft.

| Supporter | What they bring | In the toolkit |
|-----------|-----------------|----------------|
| [**Rexxfield**](https://rexxfield.com) | Cybercrime investigation and victim-side casework since 2008 — the real-world tradecraft the case workflow and attribution standards are modelled on | Tradecraft &amp; methodology |
| [**APWG**](https://apwg.org) | Anti-Phishing Working Group — the global cross-industry coalition against phishing and e-crime, and host of the [eCrime research symposium](https://ecrimeresearch.org) whose 2026 papers ground eight of this toolkit's techniques | Phishing detectors (ClickFix, domain survival, kit fingerprint, visibility-aware HTML, PhishTrace, APK permission scope), `/threat-model` AAM overlay |
| [**Hudson Rock**](https://www.hudsonrock.com) | Infostealer-infection intelligence — which machines leaked which credentials, and when | `/breach-deep`, `/stealer-log` |
| [**ParanoidLab**](https://paranoidlab.com) | Dark-web, Initial-Access-Broker and infostealer-log monitoring across forums, markets and private Telegram | Dark-web collection &amp; review |
| [**ANY.RUN**](https://any.run) | Interactive malware sandbox + **TI Lookup** — sandbox-observed C2 and real endpoints from packed samples | `/binary`, `/hash-id` |
| [**ZETAlytics**](https://zetalytics.com) | Global passive DNS with rare geographic diversity — historical resolution and co-tenancy pivots | `/webpivot`, `/cti-pivot` |
| [**IntelX**](https://intelx.io) | Intelligence X — paste sites, leaks, darknet and phonebook selector search | `/webpivot`, `/email-deep` |
| [**Shodan**](https://www.shodan.io) | Internet-connected host &amp; service intelligence — open ports, banners, tags and known CVEs, passive-first via InternetDB | `/webpivot`, `/appliance-scan`, `/cert-pivot` |
| [**Censys**](https://censys.com) | Internet-wide host &amp; certificate scanning — the server-side view; every host on an exact leaf certificate (works on the free plan) | `/censys`, `/cert-pivot` |
| [**URLScan.io**](https://urlscan.io) | Passive website scanning — what a page served and who it talked to, captured without touching the target | `/webpivot`, `/impersonate` |
| [**SerpApi**](https://serpapi.com) | Search-engine + Google Ads Transparency results API — who *paid* to send traffic, plus multi-engine dork results | `/serp`, `/search-pivot` |
| [**GrayHatWarfare**](https://grayhatwarfare.com) | Open cloud-bucket &amp; exposed-file search (S3/Azure/GCS/Spaces), the link-shortener corpus (historical long URLs behind goo.gl/bit.ly links) and the public-git corpus (committers, token-in-code, leaked-secret files) — graded **exposure**, not a same-operator pivot | `/grayhatwarfare`, `/secrets`, `/docleak`, auto-fired per apex in `pipeline open` |
| [**Social Links**](https://sociallinks.io) | OSINT investigation platform — 1000+ methods across social media, blockchain and the dark web (SL Professional / Crimewall, Maltego transforms) | OSINT methodology &amp; data |
| [**Validin**](https://validin.com) | DNS + certificates + favicon + response-body hashes in one graph — passive DNS, subdomain enumeration, reverse-IP and host-response hash pivots on a free community key | Native in `/webpivot` (domain lookup, reputation, cert &amp; favicon hosts), MO-neighbour source, `/cti-pivot` |
| [**Netlas**](https://netlas.io) | Independent internet-asset index — DNS, scan responses, WHOIS and certificate collections behind one key; `domains a:<origin-ip>` reverses a non-CDN origin to every apex with dates | `/webpivot` MO-neighbour source, `intel.py netlas`, entitlement probe |

<sub>Listing here reflects support for the project and does <b>not</b> imply affiliation, endorsement, or any verification of this tool by the organisations named. Integrations marked above are optional and key-gated — <b>every core technique still runs with zero API keys</b>. Always respect each provider's terms of service. The full list of open-source projects and free public-interest services this skill depends on is in <a href="#acknowledgments--credits">Acknowledgments &amp; Credits</a>.</sub>

## Acknowledgments & Credits

CTI Expert stands on the shoulders of the open-source community and free, public-interest data providers. A huge thank-you to every project, vendor, and free API below — this skill simply would not exist without your work. *(Listing here does not imply affiliation or endorsement; always respect each provider's terms of service.)*

<details>
<summary><b>Show every project and service</b></summary>
<br>

| Category | Projects & free services we're grateful to |
|----------|---------------------------------------------|
| **Agents & runtime** | [Anthropic — Claude Code](https://claude.com/claude-code), [Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python), [OpenAI — Codex](https://developers.openai.com/codex), [Astral — uv](https://docs.astral.sh/uv/), [Python](https://www.python.org), [Node.js](https://nodejs.org), [Bun](https://bun.sh), [Rust](https://www.rust-lang.org), [Pydantic](https://docs.pydantic.dev), [Rich](https://github.com/Textualize/rich), [python-socks](https://github.com/romis2012/python-socks), [ipify](https://www.ipify.org) (egress-IP check behind `/cti-proxy`), local model backends [Ollama](https://ollama.com), [vLLM](https://github.com/vllm-project/vllm), [LM Studio](https://lmstudio.ai), OpenAI-compatible hosts such as [DeepSeek](https://www.deepseek.com), [Moonshot AI](https://www.moonshot.cn), agents `/cti` also registers into: [OpenCode](https://opencode.ai), [Gemini CLI](https://github.com/google-gemini/gemini-cli), [Qwen Code](https://github.com/QwenLM/qwen-code), [Cursor](https://cursor.com), [GitHub Copilot CLI](https://github.com/features/copilot/cli), [Windsurf](https://windsurf.com), [Factory Droid](https://factory.ai), omp, pi, [Go](https://go.dev), [Homebrew](https://brew.sh) |
| **Browser & web collection** | [Camofox — redf0x1](https://github.com/redf0x1/camofox-browser), [Camoufox — daijro](https://github.com/daijro/camoufox), [Requests](https://requests.readthedocs.io), [FlareSolverr](https://github.com/FlareSolverr/FlareSolverr), [cloudscraper](https://github.com/venomous/cloudscraper), [Brotli](https://github.com/google/brotli), [camofox-browser — jo-inc](https://github.com/jo-inc/camofox-browser) (optional MCP browser) |
| **Username, people & social** | [Maigret](https://github.com/soxoj/maigret), [Sherlock](https://github.com/sherlock-project/sherlock), [Blackbird](https://github.com/antoniaci/blackbird), [instaloader](https://github.com/instaloader/instaloader), [Osintgram](https://github.com/Datalux/Osintgram), [toutatis](https://github.com/megadose/toutatis), [ShareTrace](https://github.com/7onez/sharetrace), [Telethon](https://github.com/LonamiWebs/Telethon), [opentele2 — DedInc](https://github.com/DedInc/opentele2), [GHunt — mxrch](https://github.com/mxrch/GHunt), [Telegram API](https://core.telegram.org/api), [TGStat](https://tgstat.com), [Telemetr.io](https://telemetr.io), [Keybase](https://keybase.io), [Gravatar](https://gravatar.com), [Disdex](https://disdex.io), [CordCat](https://cord.cat), [DisDog](https://dis.dog), [Disboard](https://disboard.org), [JAPI](https://docs.japi.rest/), [Lanyard](https://github.com/Phineas/lanyard), [FamilySearch](https://www.familysearch.org), [FreeBMD](https://www.freebmd.org.uk), [Filmot](https://filmot.com) (YouTube subtitles & channel history), [Monid](https://github.com/monid-ai/monid), [SocialListeningAPI](https://sociallisteningapi.com), [PullPush](https://pullpush.io), [THINKPOL](https://think-pol.com), [reverse-api-engineer — kalil0321](https://github.com/kalil0321/reverse-api-engineer) (idea behind `/api-map`; no code copied), [WhatsMyName — WebBreacher](https://github.com/WebBreacher/WhatsMyName), [CreationDate — WizardLoop](https://github.com/WizardLoop/CreationDate) (MIT, Telegram account-age data), [TelegramDB](https://telegramdb.org), [Lyzem](https://lyzem.com), [Tokcount](https://tokcount.com), [InstaHunt](https://instahunt.co), [RedditMetis](https://redditmetis.com), [Reddit Comment Search](https://www.redditcommentsearch.com), [Reddit User Analyser](https://reddit-user-analyser.netlify.app), [IDCrawl](https://www.idcrawl.com), [Epieos](https://epieos.com), [BillionGraves](https://billiongraves.com), [Find a Grave](https://www.findagrave.com) |
| **Email & breach data** | [Holehe](https://github.com/megadose/holehe), [h8mail](https://github.com/khast3x/h8mail), [theHarvester](https://github.com/laramies/theHarvester), [Have I Been Pwned](https://haveibeenpwned.com), [Hudson Rock](https://www.hudsonrock.com), [Intelligence X](https://intelx.io), [OSINT Industries](https://www.osint.industries), [LeakCheck](https://leakcheck.io), [Lunar Domain Exposure](https://lunarcyber.com), [keys.openpgp.org](https://keys.openpgp.org), [Ubuntu keyserver](https://keyserver.ubuntu.com), [Proton OpenPGP keyserver](https://proton.me), [XposedOrNot](https://xposedornot.com) (breach names behind `/breach-names`), [Guerrilla Mail](https://www.guerrillamail.com), [Maildrop](https://maildrop.cc) (temporary inboxes for a confirmed `/engage`), [EmailRep](https://emailrep.io), [Hunter.io](https://hunter.io), [MXToolbox](https://mxtoolbox.com), [Kickbox](https://kickbox.com), [IntelBase](https://intelbase.is), [Reverse Contact](https://www.reversecontact.com) |
| **Domains, DNS, certificates & infrastructure** | [Subfinder](https://github.com/projectdiscovery/subfinder), [Amass](https://github.com/owasp-amass/amass), [assetfinder](https://github.com/tomnomnom/assetfinder), [findomain](https://github.com/Findomain/Findomain), [httpx](https://github.com/projectdiscovery/httpx), [GAU](https://github.com/lc/gau), [crt.sh](https://crt.sh), [Shodan](https://www.shodan.io) (search, [InternetDB](https://internetdb.shodan.io), [CTL](https://ctl.shodan.io)), [Censys](https://censys.io), [Netlas](https://netlas.io), [Validin](https://validin.com), [SecurityTrails](https://securitytrails.com), [DNSlytics](https://dnslytics.com), [ZETAlytics / ZoneCruncher](https://zetalytics.com), [SSLMate CertSpotter](https://sslmate.com/certspotter/), [crt.name](https://crt.name), [agniops](https://app.agniops.in), [CIRCL Passive DNS / Passive SSL](https://www.circl.lu/services/), [WhoisXML API](https://whoisxmlapi.com), [Whoxy](https://www.whoxy.com), [whoisdomain](https://github.com/mboot-github/WhoisDomain), [IPinfo](https://ipinfo.io), [ipwho.is](https://ipwho.is), [ViewDNS](https://viewdns.info), [HackerTarget](https://hackertarget.com), [Tranco](https://tranco-list.eu), [Mozilla Public Suffix List](https://publicsuffix.org), [CertKit](https://certkit.io), [CertIndex](https://ctindex.io), [IANA RDAP bootstrap](https://data.iana.org/rdap/), [Hurricane Electric BGP Toolkit](https://bgp.he.net), [ip-api](https://ip-api.com), [JARM — Salesforce](https://github.com/salesforce/jarm), [mmh3](https://github.com/hajimes/mmh3), [BIND `dig` — ISC](https://www.isc.org/bind/), [Sysinternals Whois](https://learn.microsoft.com/sysinternals/downloads/whois), [psycopg](https://www.psycopg.org) (crt.sh PostgreSQL fallback), [Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) (1.1.1.1 resolver for mail and CNAME checks), [NetAPI Top 1M](https://netapi.com) (`/traffic --netapi`), [Majestic Million](https://majestic.com), [Google Public DNS](https://dns.google), [Cloudflare 1.1.1.1](https://one.one.one.one) (DNS-over-HTTPS behind a proxy), [RDAP.org](https://rdap.org), [ARIN](https://www.arin.net), [RIPE NCC](https://www.ripe.net), [VNNIC](https://vnnic.vn), [bgp.tools](https://bgp.tools), [who.is](https://who.is), [mnemonic Passive DNS](https://www.mnemonic.no), [Netcraft](https://www.netcraft.com), [BuiltWith](https://builtwith.com), [HypeStat](https://hypestat.com), [StatsCrop](https://www.statscrop.com), [web-check — Lissy93](https://github.com/Lissy93/web-check), [SynapsInt](https://synapsint.com) |
| **Threat intelligence & sandboxing** | [ChongLuaDao](https://chongluadao.vn) (first-party feeds, Shield & WHOIS); [VirusTotal](https://www.virustotal.com); [urlscan.io](https://urlscan.io); [ScanMalware](https://scanmalware.com); [Webamon](https://webamon.com); [ANY.RUN](https://any.run); [GreyNoise](https://www.greynoise.io); [AbuseIPDB](https://www.abuseipdb.com); [AlienVault OTX](https://otx.alienvault.com); [abuse.ch](https://abuse.ch) (URLhaus; ThreatFox; MalwareBazaar; Feodo Tracker); [CIRCL cve-search](https://www.circl.lu); [NVD](https://nvd.nist.gov); [ransomware.live](https://www.ransomware.live); [MISP](https://www.misp-project.org); [PublicWWW](https://publicwww.com); [Spamhaus](https://www.spamhaus.org); [OpenPhish](https://openphish.com) (opt-in); [Tor Metrics — The Tor Project](https://metrics.torproject.org) (ExoneraTor & Onionoo behind `/tor-history`); [PhishTank](https://phishtank.org); [ScamAdviser](https://www.scamadviser.com); [destroy.tools](https://destroy.tools); [Fox-IT](https://www.fox-it.com) (NetScaler version-hash research); vendor security advisories from Cisco, Citrix, F5, Fortinet and Palo Alto Networks |
| **Search engines & ads** | [SerpApi](https://serpapi.com), [Bright Data SERP API](https://brightdata.com), [Brave Search](https://search.brave.com), [DuckDuckGo](https://duckduckgo.com), [grep.app](https://grep.app), [Google Ads Transparency Center](https://adstransparency.google.com), [Common Crawl](https://commoncrawl.org), [Google sellers.json](https://iabtechlab.com/sellers-json/) (IAB Tech Lab), [DorkSearch](https://dorksearch.com), [Sogou](https://www.sogou.com) |
| **Secrets, code & exposure** | [TruffleHog](https://github.com/trufflesecurity/trufflehog), [Gitleaks](https://github.com/gitleaks/gitleaks), [GitHub CLI](https://cli.github.com), [GrayHatWarfare](https://grayhatwarfare.com), [Docker Hub](https://hub.docker.com), [GitHub Container Registry](https://ghcr.io), [Quay.io](https://quay.io), [Sourcegraph](https://sourcegraph.com), [GitDorker — obheda12](https://github.com/obheda12/GitDorker) |
| **Phone** | [PhoneInfoga](https://github.com/sundowndev/phoneinfoga), FreeCNAM, WhoCalld, [NumVerify](https://numverify.com), [Twilio Lookup](https://www.twilio.com), [Moriarty Project — AzizKpln](https://github.com/AzizKpln/Moriarty-Project), [receive-sms-free.cc](https://receive-sms-free.cc), [receive-sms.cc](https://receive-sms.cc) (public numbers for a confirmed `/engage`) |
| **Geolocation & WiFi** | [OpenStreetMap](https://www.openstreetmap.org), [what3words](https://what3words.com), [Overpass Turbo](https://overpass-turbo.eu), [WiGLE](https://wigle.net), [MAC Vendors](https://macvendors.com), [GeoSpy](https://geospy.web.app), [EarthCam](https://www.earthcam.com) |
| **Image, media & vision** | [ExifTool](https://exiftool.org), [TinEye](https://tineye.com), [FaceCheck.id](https://facecheck.id), [FotoForensics](https://fotoforensics.com), [picarta.ai](https://picarta.ai), [Tesseract OCR](https://github.com/tesseract-ocr/tesseract), [FFmpeg](https://ffmpeg.org), [ImageMagick](https://imagemagick.org), [RMBG](https://huggingface.co/briaai/RMBG-1.4), [rmbg-cli — mrgoonie](https://github.com/mrgoonie/rmbg), [multix CLI — mrgoonie](https://github.com/mrgoonie/multix-cli), [Google Gemini](https://ai.google.dev), [pyzbar](https://github.com/NaturalHistoryMuseum/pyzbar) / [ZBar](https://github.com/mchehab/zbar), [whisper-ctranslate2](https://github.com/Softcatala/whisper-ctranslate2), [Yandex Images](https://yandex.com/images), [Bing Visual Search](https://www.bing.com/visualsearch), [Google Lens](https://lens.google), [PimEyes](https://pimeyes.com), [python-qrcode](https://github.com/lincolnloop/python-qrcode), [Face2social](https://face2social.com), [Forensically — 29a.ch](https://29a.ch/photo-forensics/), [Pic2Map](https://www.pic2map.com), [Metadata Remover](https://metadataremover.ai), [c2pa-rs / c2patool — Content Authenticity Initiative](https://github.com/contentauth/c2pa-rs) (optional signature check behind `/c2pa`) |
| **Blockchain** | [Blockchair](https://blockchair.com), [Etherscan](https://etherscan.io), [Blockscout](https://www.blockscout.com), [litecoinspace.org](https://litecoinspace.org), [Koios (Cardano)](https://www.koios.rest), [Subscan](https://subscan.io), [WalletExplorer](https://www.walletexplorer.com), [Chainabuse](https://www.chainabuse.com), [Blockstream Esplora](https://blockstream.info), [Tronscan](https://tronscan.org), [CoinGecko](https://www.coingecko.com) (price conversion), [SomeNano](https://somenano.com) (public Nano node), [Nanexplorer](https://nanexplorer.com/nano), [Breadcrumbs](https://www.breadcrumbs.app), [Blockchain.com](https://www.blockchain.com/explorer), [BscScan](https://bscscan.com), [Polygonscan](https://polygonscan.com), [Snowtrace](https://snowtrace.io), [Solscan](https://solscan.io), [Ransomwhere](https://ransomwhe.re) |
| **China / Sinophone recon** | [ENScan_GO](https://github.com/wgpsec/ENScan_GO), [Kunyu](https://github.com/knownsec/Kunyu), [fofax](https://github.com/xiecat/fofax), [PyDork](https://github.com/blacknon/pydork), [MediaCrawler](https://github.com/NanmiCoder/MediaCrawler), [pypinyin](https://github.com/mozillazg/python-pinyin), [OpenCC](https://github.com/BYVoid/OpenCC), [jieba](https://github.com/fxsjy/jieba), [FOFA](https://fofa.info), [Quake (360)](https://quake.360.net), [ZoomEye](https://www.zoomeye.ai), [Hunter.how](https://hunter.how), [GSXT](https://www.gsxt.gov.cn), [信用中国](https://www.creditchina.gov.cn), [Cninfo](http://www.cninfo.com.cn), [MIIT ICP register](https://beian.miit.gov.cn), vvhan ICP mirror (`api.vvhan.com`, offline since 2026-11), [Tianyancha](https://www.tianyancha.com), [Qichacha](https://www.qcc.com), [Baidu](https://www.baidu.com) |
| **Payment rails & hashes** | [ISO 13616 / ISO 7064](https://www.iso.org) (IBAN + mod-97 standards), [NAPAS / VietQR](https://vietqr.vn), [name-that-hash](https://github.com/HashPals/Name-That-Hash) |
| **Business & app registries** | [masothue.com](https://masothue.com), [hsctvn.com](https://hsctvn.com), [doanhnghiep.biz](https://doanhnghiep.biz), [thuvienphapluat.vn](https://thuvienphapluat.vn), [infocom.vn](https://infocom.vn), [tratencongty.com](https://www.tratencongty.com) (Vietnamese tax-code / company registries), [GLEIF](https://www.gleif.org), [UK Companies House](https://find-and-update.company-information.service.gov.uk), [OpenCorporates](https://opencorporates.com), [recherche-entreprises (France)](https://recherche-entreprises.api.gouv.fr), [Brønnøysund Register Centre (Norway)](https://data.brreg.no), [PRH (Finland)](https://avoindata.prh.fi), [SEC EDGAR](https://www.sec.gov/edgar), [Google Play](https://play.google.com) (app developer legal name), [Bundesanzeiger (Germany)](https://www.bundesanzeiger.de), [BODACC (France)](https://www.bodacc.fr), [FINRA BrokerCheck](https://brokercheck.finra.org), [Apple App Store](https://apps.apple.com) |
| **Tradecraft & methodology** | [Rexxfield](https://rexxfield.com), [ParanoidLab](https://paranoidlab.com), [Social Links](https://sociallinks.io), [SOsintOps — Speculator Project](https://github.com/SOsintOps/Speculator-Project), [Wukong](https://github.com/SOsintOps/Wukong) (China-layer tool survey & access-reality matrix), [Exploratores](https://github.com/SOsintOps/Exploratores) (reversible-redaction and IBAN-analysis *techniques* — independently reimplemented from its published documentation; that project is AGPL-3.0 and **no code was copied**), [APWG eCrime research](https://ecrimeresearch.org) (the 2026 papers behind eight techniques), [ISECOM](https://www.isecom.org) (Pete Herzog's adversary-modelling framework behind the AAM overlay), [Bellingcat](https://www.bellingcat.com) (historical analytics-ID pivoting and TikTok Timestamp), [OSINT-BIBLE — AlexandreVandamme59](https://github.com/AlexandreVandamme59/OSINT-BIBLE), [OPSEC — 0xbitx](https://github.com/0xbitx/OPSEC), [OPSEC-OSINT-Tools — airborne-commando](https://github.com/airborne-commando/OPSEC-OSINT-Tools) (the last three for ideas only; **no text or code was copied**) |
| **Binary analysis** | [REA — morluto](https://github.com/morluto/rea) (npm `rea-agents`, MIT; pinned 7.2.0, static commands only — the deep-static layer behind `/binary`), [Koodous](https://koodous.com) (APK reputation lookups) |
| **Detection content & hunting (linked, never copied)** | [Yamato Security](https://github.com/Yamato-Security): [Hayabusa](https://github.com/Yamato-Security/hayabusa), [Takajō](https://github.com/Yamato-Security/takajo), [Suzaku](https://github.com/Yamato-Security/suzaku), [Senrigan](https://github.com/Yamato-Security/senrigan) (AGPL-3.0 — named and linked only, never bundled or run), [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules), [suzaku-rules](https://github.com/Yamato-Security/suzaku-rules) (Detection Rule License 1.1 — each rule's author is kept in `hunt_rules_yamato.json` and must stay on any reported match), [EventLog-Baseline-Guide](https://github.com/Yamato-Security/EventLog-Baseline-Guide) (MIT — adapted into `telemetry_baselines.json`), [SigmaHQ](https://github.com/SigmaHQ/sigma) (Sigma rule format and the upstream rules in hayabusa-rules), [Packt — *Advanced Cyber Threat Intelligence and Hunting* companion repo](https://github.com/PacktPublishing/Advanced-Cyber-Threat-Intelligence-and-Hunting) (MIT, © 2026 Packt — actor scoring, severity tiers, emerging-threat response and actor-profile methods adapted; 67 hunting queries linked), [MITRE Cyber Analytics Repository](https://car.mitre.org), [PEAK threat hunting — Splunk SURGe](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html), [IOK rules — phish.report](https://github.com/phish-report/IOK) (ODbL-1.0, downloaded only when you ask, never bundled) |
| **Research & analytic tradecraft** | Richards J. Heuer Jr., [*Psychology of Intelligence Analysis*](https://www.cia.gov/resources/csi/books-monographs/psychology-of-intelligence-analysis-2/) (CIA CSI — ACH and bias checks); Caltagirone, Pendergast & Betz, [*The Diamond Model of Intrusion Analysis*](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf); Strom et al., [*MITRE ATT&CK: Design and Philosophy*](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf); Daszczyszak et al., [*TTP-Based Hunting*](https://www.mitre.org/news-insights/publication/ttp-based-hunting) (MITRE); David J. Bianco, [*The Pyramid of Pain*](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html); OHCHR & UC Berkeley Human Rights Center, [*Berkeley Protocol on Digital Open Source Investigations*](https://www.ohchr.org/sites/default/files/2024-01/OHCHR_BerkeleyProtocol.pdf); papers: [EXPOSURE](https://www.ndss-symposium.org/ndss2011/exposure-finding-malicious-domains-using-passive-dns-analysis/) (Bilge et al.); [Notos](https://www.usenix.org/conference/usenixsecurity10/building-dynamic-reputation-system-dns) and [Understanding the Mirai Botnet](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) (Antonakakis et al.); [FANCI](https://www.usenix.org/conference/usenixsecurity18/presentation/schuppen) (Schüppen et al.); [anonymous-marketplace measurement](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/soska) (Soska & Christin); [darknet/deepnet mining](https://arxiv.org/abs/1607.08583) (Nunes et al.); [underground appraisal systems](https://www.ndss-symposium.org/ndss-paper/understanding-and-analyzing-appraisal-systems-in-the-underground-marketplaces/) (Li & Liao); [fraudulent-account trafficking](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/thomas) (Thomas et al.); [internet-scale author identification](https://intelli-sec.cs.berkeley.edu/papers/sp12.pdf) (Narayanan et al.); [de-anonymizing social networks](https://www.cs.utexas.edu/~shmat/shmat_oak09.pdf) (Narayanan & Shmatikov); *How Unique and Traceable Are Usernames?* (Perito et al., PETS 2011); [*A Fistful of Bitcoins*](https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf) (Meiklejohn et al.); [ransomware tracking](https://research.google/pubs/tracking-ransomware-end-to-end/) (Huang et al.); [anonymity in Zcash](https://www.usenix.org/conference/usenixsecurity18/presentation/kappos) (Kappos et al.); [*Dos and Don'ts of ML in Computer Security*](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) (Arp et al.); [CTIBench](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf) (Alam et al.); [CTI2TTP](https://arxiv.org/abs/2605.25836v2) (Cheng et al., preprint) — full citations and what each one shaped: [`docs/research-sources.md`](docs/research-sources.md); extracted with [book-to-skill — virgiliojr94](https://github.com/virgiliojr94/book-to-skill) (MIT) |
| **Transport tracking** | [ADS-B Exchange](https://www.adsbexchange.com), [Flightradar24](https://www.flightradar24.com), [MarineTraffic](https://www.marinetraffic.com), [VesselFinder](https://www.vesselfinder.com), [FlightAware](https://www.flightaware.com), [Icarus Flights](https://icarus.flights), [LiveATC](https://www.liveatc.net), [NICB VINCheck](https://www.nicb.org/vincheck), [FAXVIN](https://www.faxvin.com), [Plate Recognizer](https://platerecognizer.com) |
| **Darknet** | [Ahmia](https://ahmia.fi), [OnionSearch](https://github.com/megadose/OnionSearch), [ransomwatch](https://github.com/joshhighet/ransomwatch), [OnionScan — s-rah](https://github.com/s-rah/onionscan), [darknetlive](https://darknetlive.com), [DDoSecrets](https://ddosecrets.org) |
| **Cloud & documents** | [MSFTRecon](https://github.com/Arcanum-Sec/msftrecon), [Xeuledoc](https://github.com/Malfrats/xeuledoc), [oletools](https://github.com/decalage2/oletools), [poppler](https://poppler.freedesktop.org), [qpdf](https://github.com/qpdf/qpdf), [mat2](https://0xacab.org/jvoisin/mat2), [The Sleuth Kit](https://www.sleuthkit.org), [LiME](https://github.com/504ensicsLabs/LiME) (Linux memory capture) |
| **Web archives** | [Internet Archive — Wayback](https://web.archive.org), [archive.today](https://archive.today), [Common Crawl](https://commoncrawl.org), [Waymore](https://github.com/xnl-h4ck3r/waymore), [wayback-google-analytics — Bellingcat](https://github.com/bellingcat/wayback-google-analytics) |
| **Reporting, diagrams & rendering** | [pandoc](https://pandoc.org), [TeX Live / XeLaTeX](https://tug.org/texlive/), [MiKTeX](https://miktex.org), [LibreOffice](https://www.libreoffice.org), [python-docx](https://github.com/python-openxml/python-docx), [openpyxl](https://openpyxl.readthedocs.io), [Matplotlib](https://matplotlib.org), [NumPy](https://numpy.org), [NetworkX](https://networkx.org), [Graphviz](https://graphviz.org), [Mermaid](https://mermaid.js.org), [Pele — Obsidian](https://github.com/obsidianmd/pele) (the Mermaid → SVG renderer), [librsvg](https://gitlab.gnome.org/GNOME/librsvg), [Lucide](https://lucide.dev) (line icons of the HTML report), [Cytoscape.js](https://js.cytoscape.org) + [fCoSE, cose-base, layout-base — iVis@Bilkent](https://github.com/iVis-at-Bilkent/cytoscape.js-fcose) (interactive network graph), [PlantUML](https://plantuml.com), [diagrams](https://diagrams.mingrammer.com), [CairoSVG](https://cairosvg.org), [Pillow](https://python-pillow.org), [Noto fonts](https://fonts.google.com/noto), [DejaVu fonts](https://dejavu-fonts.github.io), [jq](https://jqlang.github.io/jq/), [ASN](https://github.com/nitefood/asn), [bao-cao-tieng-viet — tadyuh76](https://github.com/tadyuh76/bao-cao-tieng-viet) (Vietnamese report-writing companion skill) |
| **Vendored & adapted (MIT / Apache-2.0)** | [Archify — tt-a1i](https://github.com/tt-a1i/archify) v3.3.4 (Apache-2.0, trimmed renderer for the HTML report's Blueprint diagram; NOTICE and historical MIT grant kept); [Diagram Design — Cathryn Lavery](https://github.com/cathrynlavery/diagram-design) (MIT, retained style guide and checker; adapted editorial entity / topology SVG rules); [Diagram AI Generator — carlosmgv02](https://github.com/carlosmgv02/diagram-ai-generator) (MIT, adapted cloud-architecture approach; attribution only, no upstream code bundled) — pins, licences and trim notes: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); [DeadRecon — getdeadrecon](https://github.com/getdeadrecon/deadrecon) (MIT, redirect guard, DNS behind the proxy and `/egress-report` adapted from it) |
| **Standards & frameworks** | [OWASP](https://owasp.org), [MITRE ATT&CK](https://attack.mitre.org), [STIX 2.1 (OASIS)](https://oasis-open.github.io/cti-documentation/), [ICD 203 — Analytic Standards (ODNI)](https://www.dni.gov/files/documents/ICD/ICD-203.pdf), Admiralty / NATO source-reliability code, [FIRST TLP 2.0](https://www.first.org/tlp/), [FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document), [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r2/final), [CWE](https://cwe.mitre.org), [Sigma specification](https://sigmahq.io), [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), [AWS Threat Technique Catalog](https://aws-samples.github.io/threat-technique-catalog-for-aws/), [C2PA Content Credentials](https://c2pa.org), [IPTC digital source types](https://iptc.org) |

</details>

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

## Contributing and license

Ideas, fixes and new techniques are welcome. Open an [issue](https://github.com/7onez/cti-expert/issues) or read the [contribution guidelines](docs/guide.md#contributing).

CTI Expert is released under the [MIT License with an ethical use addendum](LICENSE). Third-party licenses are listed in the [notices](THIRD_PARTY_NOTICES.md).

<div align="center">
<br>
<sub>If you find CTI Expert useful, star the project to help others find it.</sub>
</div>
