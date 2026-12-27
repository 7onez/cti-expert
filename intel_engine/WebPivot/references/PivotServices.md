# Pivot Services — reverse-lookup engines (verified 2025-2026)

Grouped by artifact. `API` = scriptable; note key requirements. Flags mark
services that recently changed — verify before relying.

## 1. Favicon hash
| Service | Query field | Hash algo | Cost | API |
|---|---|---|---|---|
| **Shodan** | `http.favicon.hash:<int>` | **mmh3** | Paid (favicon filter needs membership) | REST + py lib, key |
| **FOFA** | `icon_hash="<int>"` | **mmh3** | Freemium (heavy paid gating) | REST, key |
| **ZoomEye** (zoomeye.ai) | `iconhash:"<mmh3>"` | **mmh3** | Freemium credits | REST, key |
| **Quake** (360, quake.360.net) | `favicon:"<mmh3>"` | **mmh3** | Freemium credits | REST, key — independent CN index |
| **Hunter.how** (hunter.how) | `favicon_hash="<mmh3>"` | **mmh3** | Freemium quota | REST, key — independent CN index |
| **Censys** (Platform API) | `web.endpoints.http.favicons.hash_md5=<md5>` | **MD5** | Free plan = **no search API** (UI only, 5 credits/query); Starter+ for the API | REST, PAT ⚠️ **CenQL, not Legacy Search** — the old `services.http.response.favicons.md5_hash` no longer runs |
| **Netlas** | `http.favicon.hash_sha256` | **SHA-256** | Freemium + 14-day trial | REST, key |
| **Validin** | favicon in host-response graph | body hashes | Free community + free API | REST, free key |

Helper tools that build cross-engine queries: `favihunter`, `favihash`, osint.sh favicon tool.

## 2. Tracking / analytics / ad IDs
| Service | Input | Cost | API |
|---|---|---|---|
| **DNSlytics** reverse-adsense / reverse-analytics | UA/G/pub ID | Freemium | REST, key |
| **HackerTarget** reverse-analytics-search | GA/AdSense ID | Free (rate-limited) + paid | REST |
| **AnalyzeID** | GA, AdSense, Amazon-affiliate, email, IP | Free web | no official API |
| **SpyOnWeb** (spyonweb.net) | GA/AdSense/IP/NS | Free | ⚠️ churned owners, thinner results |
| **osint.sh** /analytics /adsense | GA/AdSense ID | Free web | API sponsors-only |
| **PublicWWW** | any source string incl. `fbq('init','id')`, `pub-…` | Freemium (paid export) | REST, key |
| **ScanMalware** (scanmalware.com) | any literal page text (`html:"…"`) | Free, keyless (coverage since Nov 2026) | REST, no key |
| **BuiltWith** Relationships | GA/AdSense/pixel | Mostly paid | REST, key |
| **hunt.io** | tracker IDs as threat-graph pivots | Paid | HuntSQL, key |
| **urlscan.io** | search DOM for the ID | Free tier + paid | REST, free key |

⚠️ GA `UA-` shut down Jul 2023 — historical only. Live: `G-` (GA4), `GTM-`. FB Pixel has no dedicated reverse service → use PublicWWW / urlscan.

## 3. Source-code / HTML string search
| Service | Query | Cost | API |
|---|---|---|---|
| **FOFA** — served-HTML body | `body="<literal string>"` | Freemium | REST, key |
| **PublicWWW** — literal HTML/JS/CSS string | the string | Freemium | REST, key |
| **ScanMalware** — public URL scan corpus | `html:"<literal>"` or `title:"…"` (final page title only) | Free, keyless | REST, no key |
| **NerdyData** — source + company data | the string | Paid (trial) | REST, key |
| **Intelligence X** (intelx.io) — code/tracker selectors, bundles AnalyzeID GA/AdSense tabs | the string | Freemium | REST, key |
| **Hunter.how** — live-asset source | `web.body="<string>"` / `header.*` | Freemium | REST, key |

**ScanMalware (`scanmalware.com`, keyless)** — the free fallback for page-source search: the
corpus route `scanmalware.source` asks its public search API (no key; `CTI_SCANMALWARE=0` turns it
off). Only URLs someone submitted to ScanMalware are covered (since Nov 2026), so no match is never
evidence of absence; its index also holds frames and pages passed through on redirects, so a hit
stays a **kit-rung lead** whatever text was searched. `title:"…"` checks only the final page's
title. Every row keeps its `scan_url`; name ScanMalware as the source when publishing.

**Runtime backends (`wp_apimap.py`, `/api-map`)** — when the page's JavaScript names no API host
(built at run time, or fetched from a config call), open the page once and read which servers it
calls. An off-site backend seen behind several fronts is a **kit lead**: search it with
`urlscan.links` or passive DNS before calling it one operator.

**FOFA `body=` is the HTML-search pivot** — when IntelAnalysis flags a high-value keyword/phrase
(a slogan, brand string, distinctive class/template literal), reverse it with `body="<phrase>"`
(combine with `&&`, e.g. `body="a" && body="b"`) to find every host serving that HTML. It often
beats PublicWWW on freshly-registered domains FOFA has crawled but PublicWWW hasn't indexed.
`pivot_extract` auto-emits a FOFA `body=` query for every HTML-string artifact (verification /
tracker / description / footer / SaaS id) and takes analyst keywords via `--fofa-keyword "<phrase>"`
(repeatable) — searched live when a `FOFA_KEY` is set.

**Unique subdomain label** (e.g. `svc-a.site-a.example`) — a distinctive, non-generic leftmost label is
an operator naming convention. Reverse it across other apexes: FOFA `host="<label>."`, crt.sh
`<label>.%`, Censys `host.dns.names:"<label>"` (tokenised `:`, **not** `=` — the value is a label, not
a whole hostname). `pivot_extract` emits this as a `subdomain` pivot automatically. Shodan host search
(`ssl.cert.subject.cn:` / `hostname:`) is **not** a CT source — it indexes certificates presented by
scanned hosts and token-matches (measured: 0 hits on small domains, an unrelated company's private-CA
fleet on a large one); keep Shodan for `ssl.cert.fingerprint:` / `http.favicon.hash:` / `http.html:`.

## 4. Certificate Transparency
| Service | Query | Cost | API |
|---|---|---|---|
| **crt.sh** | `%.domain`, cert hash | Free | JSON `?output=json`, no key ⚠️ often overloaded/down — retried with backoff, then its public PostgreSQL (`guest@crt.sh/certwatch`, optional `psycopg`) |
| **Shodan CTL** ⭐ | domain | Free | keyless CT mirror, **~1 year** — first backup when crt.sh is degraded/empty |
| **Certspotter** (SSLMate) | domain | Free tier + paid | REST, free key (low quota), **~1 year** — merged with Shodan CTL |
| **CertKit Discovery** | domain | Free account | no API: web-login CSV export (`CERTKIT_EMAIL`/`CERTKIT_PASSWORD`), ~1 year incl. expired, day-only dates; breaks on MFA |
| **CertIndex** | domain | Free tier, **non-commercial only** | `CERTINDEX_API_KEY`, ~1 year (valid certs), 10 domain lookups/hour account-wide — quota read free via `/v1/usage` |
| **Netlas** | `certificate.names:<d>` | Metered | only when crt.sh **failed**; multi-year but sparse; token-matches look-alikes (name-filtered) |
| **Censys** ⭐ | `cert.fingerprint_sha256=<sha256>` (search, Starter+) — **or the certificate LOOKUP, which works on the FREE plan and returns the cert's own `names` list**; as a CT backup `cert.names="<d>"` is the last resort | Free (1 credit/lookup, 100/month) | Platform API, PAT · `wp_censys.py cert <sha256>` |
| **Cloudflare Merkle Town / Azul** | dashboard | Free | limited |
| **crt.name** (aggregated index) | `apex=<eTLD+1>` | Free | `/v1/search`, no token, 100/IP/day — **text one-per-line by default; add `&format=json`**; **fallback below every CT source** |
| **agniops** (aggregated index) | `domain=<apex>` | Free | `/v1/search`, no token — **text one-per-line**; same posture as crt.name — **fallback below every CT source** |

**Shodan CTL (keyless, no Shodan account needed)** — a CT mirror holding about one year, so it covers
crt.sh's outages for recent certificates but never replaces crt.sh's full history. Two endpoints:
```
https://ctl.shodan.io/api/v1/domain/<domain>            # cert objects: hash (sha256), subject_cn,
                                                         #   issuer_cn, not_before/after (epoch), san_dns_names
https://ctl.shodan.io/api/v1/domain/<domain>/hostnames  # flat JSON array of every hostname → subdomains
```
Every CT lookup goes through `WebPivot/tools/wp_ct.py`: crt.sh first (web, then PostgreSQL); **only
when crt.sh is degraded or empty** the backups above run (keyless first), each reported with its own
status and window, and one completeness line ("Full CT history" only when crt.sh answered). Rows are
deduplicated across sources by serial / sha256 / precert-final twin. A cert whose SAN list covers a
*different registrable domain* is a strong same-operator link. See
`../../../techniques/fx-dns-cert-history.md` §3 for the full chain and status contract.

> **crt.name / agniops are fallbacks, not peers of crt.sh.** Both are **aggregated** subdomain
> indexes (crt.name = CT logs **plus** Common Crawl, ICANN CZDS, ProjectDiscovery Chaos, HaGeZi;
> agniops = feeds of undisclosed provenance), so a name they return is **not CT-log-attributable evidence** the way a
> crt.sh row is. Rank them *below* crt.sh, tag results `source:crt.name(aggregated)` /
> `source:agniops(aggregated)`, and validate before any such name enters a report.
> **OPSEC:** querying either discloses the target apex to an unknown third-party operator — crt.sh and
> CertSpotter are established CT operators; these are not.
> **Auto-wiring:** `wp_ct.ct_search()` calls both — but **only as the last fallback** when every CT
> source (keyed ones and Censys included) left no name, and their names land in a **separate**
> `aggregated_subdomains` / `aggregated_sources` channel, never merged into the CT-attributable
> `subdomains`, never counted toward completeness. crt.name's remote
> `/mcp` endpoint stays deliberately **not** wired in — an unvetted remote MCP server is exactly the
> supply-chain / prompt-injection surface `../../../techniques/prompt-injection-audit.md` warns against.

### 4b. Cert-fingerprint pivots — find OTHER hosts serving the SAME cert

CT enumeration (above) lists a domain's own certs. **Cert-fingerprint pivoting** goes the
other direction: take one leaf cert's fingerprint and find every host that presents it — a
strong same-operator signal — and mine the cert's **SAN list** for sibling domains.
Automated by [`cert_pivot.py`](../../../scripts/webpivot/cert_pivot.py) (`intel.py cert-pivot`).

| Engine | Query field | Hash algo | Notes |
|---|---|---|---|
| **Shodan** | `ssl.cert.fingerprint:<hash>` | **SHA-256** (SHA-1 alt) | key → live hosts; web link keyless |
| **Censys** | `web.cert.fingerprint_sha256=<hex>` / `host.services.cert.fingerprint_sha256=<hex>` (Platform CenQL; `cert.` = the cert record, no hosts) | **SHA-256** | `CENSYS_PAT`/`CENSYS_API_KEY` (+`CENSYS_ORG_ID`) |
| **FOFA** | `cert.sn="<decimal x509 serial>"` | **serial** (hex → decimal) | base64-wrapped web query. `cert="<sha256>"` matches **nothing** (Quarry, live-verified 2026-10), so no fingerprint query is emitted. Only a REAL serial qualifies: the served leaf's (parsed from its DER), an explicit `--serial`, or a CT record backed by a source in `ct_sources.json → real_serial_sources` (crt.sh / CertKit / Netlas). CertSpotter (issuance id), CertIndex, Shodan CTL and Censys surrogates are skipped — no real serial = no FOFA query, with a note. A serial containing `"`, `\` or a control char is never embedded (the target controls its cert fields) |
| **Hunter.how** | `cert.subject="<domain>"` | — (subject/domain string) | `cert="…"` is refused (440 "[cert] Invalid query"); there is **no** hash/serial cert field, so a fingerprint or serial yields no Hunter.how query. API window = last **365 days** (an older start is clamped; a "cannot exceed one year" refusal is retried once with the start one day later) |
| **crt.sh** | `?id=<n>` / `?serial=<hex>` / `?q=<sha256>` | — | keyless; SANs = sibling domains |

The leaf-cert fingerprint is computed **keyless** from a live TLS handshake (stdlib `ssl`);
no key is needed to obtain it or to build the clickable pivot links — keys only run the
searches server-side.

## 5. Passive DNS / shared IP / shared infra
| Service | Cost | API |
|---|---|---|
| **IPinfo.io** — ASN, org, PTR hostname, geo, hosting/privacy flags, abuse contact | Free tier (richer with token) | REST, `IPINFO_TOKEN` |
| **FOFA** `ip="<ip>"` — open ports, service banners, co-hosted domains (passive) | Freemium | REST, `FOFA_KEY` |
| **Shodan** host — ports, services, hostnames | Paid (host API needs key) | REST, `SHODAN_KEY` |
| **Validin** — DNS + certs + favicon + response-body hashes, one graph | **Free community + free API** | REST, free key ⭐ standout |
| **SecurityTrails** — passive DNS, subdomains, reverse-IP, WHOIS history | Freemium (50/mo) | REST, key |
| **DNSlytics** — reverse-IP, shared hosting, DNS history | Freemium | REST, key |
| **ViewDNS** reverseip | Free web + paid API | REST, key for API |
| **Netlas** — DNS + host responses | Freemium | REST, key |
| **Silent Push** — infra pivots, live scans, attack clustering | Mostly paid + community | REST, key |
| **HackerTarget** — reverse IP / DNS | Free (limited) + paid | REST |
| **Hunter.how** — domain/ip/`cert.subject`/favicon/body asset search, CN-dense, last 365 days only | Freemium | REST, key |

**IPPivot noise control** — WebPivot's `wp_ippivot.py` classifies each IP as an *origin candidate*
(reverse-IP co-tenants = same-operator leads) or *noise* (shared CDN/cloud edge / bulk hosting,
where reverse-IP returns unrelated tenants). Noise providers are skipped as pivots but their ASN +
abuse contact is banked to `references/asn_registry.json` (generic provider facts only) for later
enrichment and takedown routing. A bare IP into `pivot_extract.py` runs this passive flow
(IPinfo + FOFA `ip=` + Shodan + `dig` MX/NS/TXT/PTR) — never a packet to the target.

## 6. URL/page scan & historical DOM
| Service | Cost | API |
|---|---|---|
| **urlscan.io** — full DOM, resources, screenshots, IPs, cookies, searchable corpus | Free + paid | REST, free key |
| **Wayback / CDX** — historical snapshots + capture index | Free | CDX API, no key |
| **VirusTotal** — detections, relations, historical resolutions | Freemium (500/day) | REST v3, key |
| **URLhaus / ThreatFox** (abuse.ch) — malware URL listings | Free | REST ⚠️ auth-key now required (2024+) |
| **PhishTank** — verified-phish status | Free | API ⚠️ registration/feed access restricted |
| **OpenPhish** — phishing feed | Free community + paid | feed |

## 7. Crypto-address pivoting
| Service | Cost | API |
|---|---|---|
| **Chainabuse** (absorbed Bitcoinabuse) — community scam reports | Free | Public API v1.2, free key |
| **Block explorers** — etherscan/blockchain.com/blockstream/tronscan/bscscan | Free | REST, free-tier key |
| **Breadcrumbs** — visual wallet-clustering | Freemium | REST, key |
| **Arkham Intelligence** — entity attribution/clustering | Free web + paid | limited API |
| **Chainalysis / TRM / Elliptic** — pro clustering, sanctions | Enterprise | gated |
| **OFAC SDN crypto list** — sanctioned-address match | Free | data download |

## 8. China: ICP filings, PRC registries, CN cyberspace indexes

Full tradecraft in [`techniques/china-recon.md`](../../../techniques/china-recon.md). Reverse-pivot
the **licence serial** (not the province prefix) to find sibling sites under one filing.

| Service | Input → output | Cost | API |
|---|---|---|---|
| **beian.miit.gov.cn** | domain → filing entity, licence, approval date | Free | none — CAPTCHA, Chinese-only ⚠️ authoritative |
| **ICP_Query** / beian mirrors (chinaz, aizhan) | domain → cached filing | Free | scriptable; mirrors go stale → trust 2 until MIIT-confirmed |
| **PublicWWW / NerdyData** | `"ICP备<serial>号"` → sibling domains | Freemium | REST, key |
| **FOFA / Quake / ZoomEye** | `body="ICP备<serial>"` → hosts | Freemium | REST, key |
| **ENScan_GO** | company 中文全名 → ICP filings, domains, apps, mini-programs | Free tool | CLI; needs aggregator cookies |
| **GSXT** (gsxt.gov.cn) | USCC / 中文全名 → registration, legal rep, capital, status | Free | none — slider CAPTCHA ⚠️ ground truth |
| **信用中国** (creditchina.gov.cn) | company → penalties, 失信 blacklist | Free | limited |
| **TianYanCha / QCC / Aiqicha** | company → shareholders, officers, branches, related firms | Freemium | ⚠️ **IP-blocked outside mainland**; needs CN egress + +86 account |
| **Cninfo** (cninfo.com.cn) | listed company → official filings | Free | listed companies only |
| **Sayari / Datenna** | company → cross-border UBO, sanctions | Enterprise | REST, key |

## Scriptable-API cheat sheet
- **No key:** crt.sh, Wayback CDX, Cloudflare Merkle Town, ViewDNS (web), Cninfo, 信用中国.
- **Free-tier key:** Shodan, FOFA, **Quake**, ZoomEye, **Hunter.how**, **Censys** (⚠️ free = **lookup endpoints only**, 100 credits/month; search is Starter+ — see `Setup.md`), Netlas, **Validin**, SecurityTrails, DNSlytics, VirusTotal, urlscan.io, Certspotter, PublicWWW, Intelx, Chainabuse, block explorers, abuse.ch.
- **Free but not scriptable (CAPTCHA / manual):** beian.miit.gov.cn, GSXT.
- **Geo-gated:** TianYanCha, QCC, Aiqicha — CN egress required; log a collection gap otherwise.
- **Paid/enterprise:** BuiltWith, NerdyData, hunt.io, Silent Push, Chainalysis/TRM/Elliptic.
- **No official API (scrape/manual):** AnalyzeID, osint.sh, SpyOnWeb.

Store your keys in a `chmod 600` `.env` at the repo root, or export them (never commit). See
`references/Setup.md`.

---

> **Canonical copy.** Single source of truth for pivot services; the repo-root
> `handbook/pivot-services.md` is a pointer to it. Merged 2026-08-27 from two copies that had
> drifted apart. The root copy still taught the **retired** Censys query
> `services.http.response.favicons.md5_hash`; §1 above carries the CenQL replacement. Kept from
> the root copy and NOT present upstream: Quake, §4b cert-fingerprint pivots, §8 China registries.
