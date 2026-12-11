# Web Collection — static fetch → Camofox render

> **Module ID:** WEB-COL-001
> **Version:** 2.0.0
> **Phase:** Enhancement Module
> **Classification:** Adaptive Web Data Collection

---

## 1. Overview

Page content is collected with the cheapest method that returns the real page, escalating only
when the cheaper one demonstrably failed. Plain HTTP first; a browser only for a JS-built page or
a challenge. The one browser is **Camofox** (Camoufox, a Firefox fork with engine-level
fingerprint spoofing — see [`camofox-browser.md`](camofox-browser.md)); it is installed by default
and its loopback server starts on demand.

**When to use:** Any time web page content needs to be collected during investigation.

---

## 2. Collection Cascade

### Tier 1: Static fetch (no browser)

For: static HTML pages, APIs returning HTML/JSON, simple forms. WebFetch, `curl`, or the engine's
own fetch (`pivot_extract.py <url>`, `requests` when present, else stdlib `urllib`, through the
research-egress proxy policy).

```bash
python3 intel_engine/WebPivot/tools/pivot_extract.py https://example.com/ --pretty
```

### Tier 2: Camofox render (JavaScript)

For: React/Vue/Angular SPAs, infinite scroll, client-rendered content — a raw body that is an
empty shell (`<div id="root"></div>`, `<div id="app"></div>`) or far smaller than the page it
claims to be.

```bash
python3 intel_engine/WebPivot/tools/pivot_extract.py https://example.com/ --render
python3 intel_engine/WebPivot/tools/pivot_extract.py https://example.com/ --screenshot  # implies --render
```

Interactive (analyst-driven) reading of the same page uses the CLI:

```bash
camofox open https://example.com/ --user analyst
camofox wait networkidle
camofox get-text
camofox screenshot --full-page --output evidence.png
```

### Tier 3: Cloudflare / anti-bot — `--solve-cf`

For: a Cloudflare managed challenge or interstitial. Every Camofox render already waits for a
challenge to clear; `--solve-cf` retries with the longer escalation wait
(`cloudflare.escalation_wait_seconds` in `intel_engine/WebPivot/references/camofox.json`), then
falls back to **FlareSolverr** when one is configured (`--flaresolverr URL` /
`$FLARESOLVERR_URL`). A page still challenged after both is recorded as the challenge — never as
the page. A residential `--proxy` is the next lever.

```bash
python3 intel_engine/WebPivot/tools/pivot_extract.py https://example.com/ --solve-cf --proxy http://proxy.example:8080
```

---

## 3. Auto-Escalation Logic

When collecting data from a URL:

1. Static fetch — if the response carries the content, use it.
2. Empty shell / JS placeholder → Camofox render (`--render`).
3. Challenge / bot wall → `--solve-cf` (Camofox escalation wait, then FlareSolverr).
4. All fail → archive (Wayback) → web search; log the failure as a collection gap.
5. Tag finding: `[fetch]` (static) / `[browser]` (Camofox).

**JS-heavy detection heuristic:**
- Response body contains `<div id="root"></div>` or `<div id="app"></div>` with no content
- Response body < 1KB but Content-Length header suggests larger page
- Known JS-heavy domains: social media, modern OSINT tools, dashboards

---

## 4. Browser Policy

| Condition | Method | Browser? |
|-----------|--------|----------|
| Static content (HTML with data) | static fetch | No |
| JS-heavy/SPA detected | `--render` / `camofox open` | Camofox |
| Cloudflare challenge / bot wall | `--solve-cf` | Camofox, then FlareSolverr |
| Screenshot needed | `--screenshot` / `camofox screenshot` | Camofox |

Browser constraints that shape the result (details in [`camofox-browser.md`](camofox-browser.md)):
Camoufox's Firefox fingerprint and User-Agent are kept (no UA override); only plain
`http://` proxies work for a browser step — an `https://` (TLS-to-proxy) or SOCKS proxy is refused rather
than downgraded or sent direct; a
TLS certificate error is a failed navigation, not a capture.

---

## 5. Session Management

For multi-page collection (paginated results, login-required), keep one Camofox profile: every
tab opened with the same `--user` shares its cookies, storage and Cloudflare clearance, and they
persist across runs.

```bash
camofox open "https://example.com/results?page=1" --user analyst-results
camofox navigate "https://example.com/results?page=2" --user analyst-results
camofox cookie export --path cookies.json --user analyst-results   # the session's cookies, if a script needs them
```

---

## 6. Integration with Existing Techniques

| Technique | Use |
|-----------|-----|
| `scam-check.md` | Steps 2-7: PhishTank, CheckPhish lookups (render JS-only result pages) |
| `phone-osint.md` | USPhoneBook lookups behind a bot wall |
| `fx-visitor-intelligence.md` | SimilarWeb data extraction |
| `image-forensics` | FaceCheck.id result reading |
| `social-media-platforms.md` | Profile data extraction |
| `whois-universal.md` | who.is web scrape fallback (Layer 4) |

---

## 7. Full Fallback Cascade

```
static fetch → Camofox render → --solve-cf (Camofox escalation → FlareSolverr) → Wayback → WebSearch
```

---

## 8. Confidence Ratings

| Collection Method | Tag | Confidence |
|-------------------|-----|-----------|
| Camofox render / interactive | [browser] | HIGH |
| Static fetch (engine, WebFetch) | [fetch] | MEDIUM |
| WebSearch | [search] | MEDIUM |
| curl | [manual] | MEDIUM |
