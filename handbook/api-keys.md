# API Keys — Premium/Pro Tier (`/apikeys`)

cti-expert runs **keyless/free by default** and always will. Premium API keys are
**strictly additive**: they upgrade existing techniques (higher rate limits, reverse-lookup
endpoints, richer feeds) and never gate the keyless path. `/apikeys` is the single control
surface. Tool: `scripts/apikeys/apikeys.py`; catalog: `scripts/apikeys/registry.json`.

## Key store

- **File:** the skill-root `.env` → `$SKILL_DIR/.env` (`~/.claude/skills/cti-expert/.env`),
  written `chmod 600` and **gitignored**. Override the location with `CTI_API_KEYS_ENV`.
- **Resolution order (everywhere):** OS **environment variable first**, then the `.env`, then
  keyless. An env var always overrides the file.
- **Values are always masked** in output (only length + last 2 chars). The plaintext key is
  never printed. Never commit the `.env`.

## The `/apikeys` command

```bash
AK="$SKILL_DIR/scripts/apikeys/apikeys.py"
uv run "$AK"                       # status (default): which keys are set + what they unlock
uv run "$AK" status --all          # include every supported service + how to get a key
uv run "$AK" set shodan <KEY>      # store a key (accepts service id OR the ENV_VAR name)
uv run "$AK" set shodan            # read the value from stdin (avoids it on the command line)
uv run "$AK" unset shodan          # remove a key
uv run "$AK" test [shodan]         # live-probe validity of one/all keys that have a probe
uv run "$AK" unlocks               # list the capabilities your current keys unlock
uv run "$AK" path                  # print the .env path + permissions
```

`test` reports `🟢 valid` / `🔴 invalid` (401/403) / `🟠 error` / `⚪ no-test`.

## Supported services

Keyless equivalents exist for most of these (crt.sh, anonymous urlscan, free Shodan web, etc.);
the key unlocks the higher-tier or reverse-lookup capability noted.

| Service | Env var | Tier | Unlocks in cti-expert | Get a key |
|---|---|---|---|---|
| **Infrastructure / host search** ||||
| Shodan | `SHODAN_API_KEY` | freemium | `/webpivot`: reverse favicon **mmh3** → hosts; host/service intel | account.shodan.io |
| Censys | `CENSYS_API_KEY` (+`CENSYS_ORG_ID`) | freemium | `/webpivot`: reverse favicon **MD5** → hosts; cert + host search | accounts.censys.io |
| FOFA | `FOFA_KEY` (+`FOFA_EMAIL`) | freemium | `/webpivot`: reverse `icon_hash` + tracker body → hosts; IP reverse | fofa.info |
| urlscan.io PRO | `URLSCAN_API_KEY` | freemium | `/webpivot`,`/scam-check`: authenticated DOM search, related domains, submit | urlscan.io/user/apikey |
| Hunter.how | `HUNTERHOW_API_KEY` | freemium | `/webpivot`,`/cert-pivot`: independent CN cyberspace index — reverse favicon **mmh3** / cert / `web.body` / domain / IP → hosts (a FOFA/Quake/ZoomEye peer) | hunter.how/search-api |
| Quake (360) | `QUAKE_API_KEY` | freemium | `/webpivot`: reverse favicon **mmh3** → hosts; independent CN-dense cyberspace index (FOFA/Hunter.how peer) | quake.360.net |
| ZoomEye | `ZOOMEYE_API_KEY` | freemium | `/webpivot`: reverse favicon **iconhash (mmh3)** → hosts; independent cyberspace index | zoomeye.ai/profile |
| Netlas | `NETLAS_API_KEY` | freemium | `/webpivot` MO-neighbour source, `intel.py netlas`: independent DNS + scan + WHOIS + cert index — `domains a:<origin-ip>` reverses a non-CDN origin to every apex with dates; `ns:`/`txt:spf` provider reverses as counts; per-domain registrar/created cross-check. Plan probed once per case (entitlement). Paid plans unlimited; free metered, 60 req/min | app.netlas.io/profile |
| **DNS / certs / WHOIS** ||||
| SecurityTrails | `SECURITYTRAILS_API_KEY` (+`_FALLBACK`) | freemium | `/webpivot`,`/dns-history`: passive DNS, subdomains, DNS/WHOIS history | securitytrails.com |
| Validin | `VALIDIN_API_KEY` (+`_FALLBACK`) | free (Community) | `/webpivot`,`/cti-pivot`,`/impersonate`: passive DNS + subdomains, reverse-IP, favicon/cert/body-hash → co-hosted hosts, quick reputation, lookalikes; MO-neighbour source. Runs even under `--free-only` (unmetered key); WHOIS history is paid-tier | app.validin.com |
| WhoisXML | `WHOISXML_API_KEY` | freemium | `/webpivot --whois`,`/whois`: current + historic + reverse WHOIS | whoisxmlapi.com |
| SSLMate CertSpotter | `CERTSPOTTER_API_KEY` | free-tier | `/cert-history`,`/webpivot`: higher-rate CT lookups | sslmate.com/certspotter |
| ZoneCruncher/zetalytics | `ZONECRUNCHER_API_KEY` | freemium | `/breach-deep`,`/email-deep`: reverse registrant/SOA email and passive A. Sent when the key is set. `apikeys test` spends one query | zetalytics.com/feb20/hands-on.html |
| **Analytics-ID pivot** ||||
| DNSLytics | `DNSLYTICS_API_KEY` | freemium | `/webpivot`: reverse AdSense (`ca-pub-`) / legacy GA (`UA-`) → sibling domains | dnslytics.com/api |
| **Breach / leak / darknet** ||||
| Hudson Rock | `HUDSONROCK_API_KEY` | freemium | `/breach-deep`,`/email-deep`: Cavalier v3 infostealer search. Sent when the key is set. Passwords stripped | hudsonrock.com |
| OSINT Industries | `OSINT_INDUSTRIES_API_KEY` | paid (1 credit/lookup, +3 premium) | `/osint-industries`,`/email-deep`: account existence for an email/phone/username/name/wallet — registered platforms, self-declared names, masked hints, HIBP + WHOIS rows. Held under `--free-only`; `--case` saves and reuses the response. **Leads only**: a hit never links domains or names an operator, masked hints are not identity evidence, current phone holders are never pivoted | docs.osint.industries |
| abuse.ch | `ABUSE_CH_API_KEY` | free-tier | `/threat-check`,`/scam-check`: URLhaus + ThreatFox + MalwareBazaar. `Auth-Key` header required since 2024; absent key → NOT CONSULTED, never scored clean | auth.abuse.ch |
| Spamhaus blocklists (HTTPS) | `SPAMHAUS_QUERY_KEY` (alias `SPAMHAUS_DQS_KEY`) | paid (subscription / trial) | `/threat-check`,`/scam-check` **primary**: is the IP listed now on ZEN (SBL, CSS, XBL, DROP, PBL) or AUTHBL; is the host / registrable domain on DBL (spam, phishing, malware, C&C, hijacked-legitimate); did ZRD first see the domain in the last 24 h. An abuse listing is one scored signal; PBL and ZRD are notes; together with SIA never more than one Spamhaus signal | portal.spamhaus.com |
| Spamhaus SIA | `SPAMHAUS_USERNAME` + `SPAMHAUS_PASSWORD` | free (Developer License: 6 months, 5,000 queries/month) | `/threat-check`,`/scam-check` **fallback** — queried only when the primary feeds did not corroborate MALICIOUS: IP → XBL/CSS/BCL listing history (active = signal, expired = note), domain → DBL listing or abuse tag on a negative score (sinkhole/neverlist tags override, compromised/abused = victim note). No credits, so it runs under `--free-only`; the vendor's 429 is the only limit. A lapsed licence fails login → `unavailable`, never clean. 24 h token cached in `.spamhaus-token.json`; 1 query/IP, 2/domain | spamhaus.com/data-access/intelligence-api-developer-license |
| **ChongLuaDao** ⭐ | `CHONGLUADAO_API_KEY` | premium | **first-party** — `/cld`,`/scam-check`,`/threat-check`,`/phone`,`/breach-deep`,`/email-deep`,`/vuln-check`,`/impersonate`,`/webpivot --whois`: URL/IP/hash/email/phone/bank IoC verdicts (server-side + passive), 20M-URL denylist search, data-leak/breach exposure, deep AI URL analysis, brand lookalikes, CVE/KEV feeds. See [`connectors/chongluadao-api.md`](../connectors/chongluadao-api.md) | chongluadao.vn |
| Intelligence X | `INTELX_API_KEY` | freemium | `/breach-deep`, darknet: dark-web/paste/leak selectors | intelx.io |
| GrayHatWarfare | `GRAYHATWARFARE_API_KEY` | freemium | `/grayhatwarfare`,`/secrets`,`/docleak`: open S3/Azure/GCS/Spaces buckets + files; **shortener corpus** (hosts + historical long URLs behind goo.gl/bit.ly links; a Telegram/WhatsApp handle's short links); **git corpus** (committers on a self-hosted mail domain, repo files carrying a token, TruffleHog-flagged files) — **EXPOSURE / leads, never a same-operator pivot** | grayhatwarfare.com/account |
| ANY.RUN | `ANYRUN_API_KEY` | freemium | `/anyrun` is TI Lookup (separate licence). Keyed `/cti` spending runs automatically download, statically analyse and submit discovered APKs/installers. **In the default automatic mode the task is public: anyone can see the file, and it cannot be recalled.** `--review` submits privately; `--free-only`, `no_spend`, default `loop` and hostile/no-direct-contact posture suppress uploads. Under `--review` a public-only plan is refused unless `ANYRUN_ALLOW_PUBLIC=1`; direct `anyrun_submit` stays ask-first and harness-gated by `HARNESS_ALLOW_SUBMIT=1`. | app.any.run/profile |
| **Code / repos** ||||
| GitHub token | `GITHUB_TOKEN` | free | `/github-osint`,`/secrets`: higher limits, repo/code discovery | github.com/settings/tokens |
| **Video / social content** ||||
| Monid | `MONID_API_KEY` | freemium | `/social-search` + the `/cti` loop's `social.free` / `social.paid` routes: free post search on Reddit, TikTok and YouTube and free public profiles (50 calls an hour, 200 a day); paid search on X, Telegram, Facebook, Threads and LinkedIn, usually well under one US cent a call. A free call is sent with a zero price limit the server enforces. **Mentions only**, never attribution; not for credit, insurance, job or housing decisions (its terms) | app.monid.ai/access/api-keys |
| SocialListeningAPI | `SOCIALLISTENING_API_KEY` | freemium (100 credits, then prepaid) | `/social-search`: paid fallback when Monid does not answer, plus Instagram account search and X profiles. 1 credit a search; LinkedIn and Reddit comments 2, **Facebook 7**. Held under `--free-only`. **Mentions only** | app.sociallisteningapi.com |
| THINKPOL | `THINKPOL_API_KEY` + `THINKPOL_MCP_URL` (+ `THINKPOL_SEARCH_TOOL`) | paid (Pro plan) | `/social-search thinkpol` + the `thinkpol.search` route: Reddit since 2005 with deleted posts, public Instagram and Threads, over its MCP server. Its terms exclude competing data providers. Keyless → links to its free lookup pages. **Mentions only** | think-pol.com/pricing |
| CordCat | `CORDCAT_API_KEY` | free (Premium $2.50 a month) | `/discord user`: breach records for a Discord ID (e-mail, IP with ASN and country), FiveM records, EU DSA sanctions, number of indexed servers. 1,000 lookups a day, 1 a second; one server-list reveal or name search a day (`--reveal`), unlimited on Premium. Without a key: 25 lookups a day by hand on the website. **Leads only**, never attribution | cord.cat/register |
| DisDog | `DISDOG_API_KEY` | paid (Hound €5 or Alpha €15 for 30 days, crypto, no refunds) | `/discord user`, `name`, `invite`: past names, servers, messages, voice, linked accounts, Roblox, guns.lol, FiveM. A free key has no API access (10 searches a day by hand). Held under `--free-only`. The key is also your login. **Leads only**, never attribution | dis.dog/pricing |
| Disboard | none exists | free | `/discord search`: public servers that name a text. Its listings are found through a search engine, never fetched from the site. `SERPAPI_KEY` answers when the free engine refuses | no sign-up |
| Filmot | `FILMOT_API_KEY` | paid (monthly credits) | `/filmot` + the `/cti` loop's `filmot.subtitles` / `filmot.titles` routes: search YouTube transcripts (auto-captions too) and titles, unlisted included, for a handle/wallet/domain/phone/e-mail; channel profiles with rename history; channel uploads; video metadata + raw captions. Held under `--free-only`; `--case` saves and reuses the response; keyless → filmot.com links. **Mentions only**, never attribution | filmot.com/api-keys |
| **Search-engine dorking** ||||
| SerpAPI | `SERPAPI_KEY` | freemium | `/webpivot --serp`: Google Ads Transparency (VERIFIED paying-advertiser identity behind a domain's ads) + SERP ads. `/dork-sweep` · `/query` · `/search-pivot --run`: **fallback only** — DuckDuckGo (free) answers first; SerpApi Google runs (1 search/query) only for queries the free path could not answer; never under `--free-only` | serpapi.com |
| Bright Data SERP | `BRIGHTDATA_SERP_KEY` | paid | `/dork-sweep`: SerpAPI alternative + residential SERP | brightdata.com |
| **AI / vision** ||||
| Google Gemini | `GEMINI_API_KEY` | freemium | `media-vision-analysis` (multix, `npx @mrgoonie/multix`): image OCR + sign/landmark/logo/face read, structured selector extraction, A/V transcription | aistudio.google.com/apikey |

> **⭐ ChongLuaDao is the first-party key.** cti-expert is built by chongluadao.vn, so a CLD
> premium key is the single highest-leverage upgrade: it adds first-party VN scam/phishing
> verdicts and breach/exposure data across the scam, threat, phone, breach, whois, vuln and
> impersonation commands, and its `checkurl`/`analyze`/`ioc url` calls run **server-side +
> passive** (the analyst's egress never touches the target). Entry point `/cld <target>`; full
> catalog + AEAD placement in [`connectors/chongluadao-api.md`](../connectors/chongluadao-api.md).

> **Certificate Transparency is free.** CT lookups never require payment: **crt.sh** works with
> no key at all (it's just often slow/overloaded). The optional `CERTSPOTTER_API_KEY` (SSLMate) is a
> *reliability + rate-limit* upgrade — a faster, more reliable CT endpoint used as a crt.sh
> **fallback**; CertSpotter's free tier also works keyless at a low rate. You never need a key to
> query CT.

`registry.json` is the machine-readable source of truth (`apikeys.py` reads it). Keep the two
in sync when adding a service.

## How premium keys upgrade the infra pivot

When keys are present, `pivot_extract.py`'s live-enrichment (`enrich_live`) automatically
escalates from the keyless baseline (crt.sh, HackerTarget passive DNS, anonymous urlscan) to
premium reverse-lookups — **Shodan** (favicon mmh3 → hosts; **cert-SHA1 / JARM search**, Membership-
gated, degrades to a named skip), **Censys** (favicon MD5 → hosts; lookups on Free; **one case-level
cert search** over the estate's leaf-cert SHA-256s, run unless the case already recorded the plan as
`free` — the search is its own probe), **FOFA** (icon_hash + tracker body), **Hunter.how**
(favicon/body/domain → hosts, independent CN index), **Quake**/**ZoomEye** (favicon mmh3 → hosts),
**DNSLytics** (GA/AdSense → sibling domains; **reverse-IP** on the origin under its own key, routed
through the co-tenancy filter — bulk hosting is a lead, never a seed), **SecurityTrails** (subdomains;
**DNS history** → dated hosting eras on the timeline; **DSL reverse-WHOIS** for the CURRENT registrant
e-mail, diffed against WhoisXML; capped per CASE at `SECURITYTRAILS_MAX_CALLS_PER_CASE`, default 20
of the 50/month Free key), **urlscan PRO** (content search; **hostname lifecycle** — pre-registration
NS/A eras, left-censored when the walk is truncated; verdict rows), **WhoisXML** (reverse WHOIS;
**WHOIS history** is explicit opt-in — `--whois-history purchase`, seeds/cluster members only, ~50 DRS
per domain; the render path never buys it), **IntelX** (auto-fires in `pipeline open`; in the loop
only under `--full`; a selector is searched once per CASE), **GrayHatWarfare** (auto-fires per apex in
`pipeline open`, loop only under `--full`: buckets + shortener hosts/URLs + committers — exposure and
leads, never a same-operator pivot).

Two cross-cutting rules. **Entitlement is measured, not assumed:** free account probes (urlscan
quotas, Netlas plan, SecurityTrails/DNSLytics usage, IntelX `/authenticate/info`, GrayHatWarfare
`/api/account`, Validin
`/api/paths`) fill `meta.capability.plans` once per case (`cases/<id>/capability_plans.json`); a key
measured `free` on urlscan skips the Pro calls that would 403. **Bought once per case, not once per
host:** the collector runs one process per host, so per-origin reverse-IP verification, IntelX
selectors, SecurityTrails reverse-WHOIS terms and the Censys cert search are memoised on disk under
the case (`mo_neighbours/`, `intelx/`, `securitytrails/`, `censys_search.json`). **Reused across
cases, for two answers only** (`wp_respcache`, policy `references/response_cache.json`): the
urlscan count probe that sizes a proposed pivot (24 h, and only a count above the auto-run
threshold — a smaller count decides that a pivot runs without approval, so it is always asked
fresh) and the verdict of a urlscan scan that is at least two days old (7 days; 24 h when it
carries no engine verdict). Answers are stored per API key. A hit makes no request and appears in
`api-usage report --yield` under `cached`. No live search is cached: the knowledge base dates a
sighting from the day it is collected, so a reused search answer would be recorded as seen today.
`CTI_RESPONSE_CACHE=0` turns the reuse off for a run. Each hit is attached
to the pivot as `live_results` and shown inline in `--leads`. See
[`techniques/web-pivot.md`](../techniques/web-pivot.md) § Premium tier. No keys → keyless mode,
identical to before; `--free-only` / a `no_spend` posture keeps every metered leg off.

## Security

- The `.env` is `chmod 600` + gitignored — never commit it. On Windows, filesystem perms differ;
  the `.gitignore` entry is the primary safeguard.
- Prefer setting sensitive keys via the **environment** (or a secrets manager) on shared machines;
  env vars override the file and leave nothing extra on disk.
- `set … <KEY>` puts the key on the command line (shell history). Use `set <service>` with the
  value on **stdin** to avoid that: `printf %s "$KEY" | uv run "$AK" set shodan`.
