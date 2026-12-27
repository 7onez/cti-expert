# Email OSINT Module

> **Module ID:** EML-OSINT-001
> **Version:** 1.0.0
> **Phase:** 5 - Enhancement Modules
> **Classification:** Deep Email Intelligence & Account Enumeration

---

## 1. Overview

Email OSINT maps an email address to platform registrations, breach exposure, professional presence, and identity signals. Use when a target email is known and you need to enumerate linked accounts, verify validity, or assess breach history.

**Cross-references:** `fx-email-header-analysis.md` (header/routing analysis), `fx-breach-discovery.md` (HIBP deep dive).
**Key use cases:** Account discovery, breach correlation, identity verification, phishing source investigation.

---

## 2. Tool Inventory

### Automated — `email_hygiene.py` (domain grading, keyless)

Before enumerating accounts, grade the address's domain — a deterministic 0–100 + A–F score
from disposable/no-MX/free/role signals. A throwaway or MX-less sender domain used on a
"professional" platform is itself a compartmentalization finding (see CBR-02 in
[`analysis/auto-branch-rules.md`](../analysis/auto-branch-rules.md)).

```bash
WP="$SKILL_DIR/scripts/webpivot"
uv run "$WP/email_hygiene.py" admin@site.top ceo@site.top --pretty
printf 'a@x.com\nb@y.org\n' | uv run "$WP/email_hygiene.py" --stdin
```

Penalties: disposable −60, no-MX −30, free −15, role local-part (`info@`,`admin@`…) −10; MX
checked keyless via DNS-over-HTTPS. Grades A≥85 / B≥70 / C≥55 / D≥40 / F<40. Optional burner
API key enhances disposable detection; the built-in list works with no key.

### Primary — Holehe (120+ sites)
```bash
pip3 install holehe
```

### Secondary — h8mail (breach hunting + chasing)
```bash
pip3 install h8mail
```

### Tertiary — GHunt (Google account leads)
```bash
pipx install ghunt   # or: uv tool install ghunt
ghunt login         # analyst's dedicated research account; GHunt's own login flow
```

### Domain-wide — theHarvester
```bash
# Install from git — the PyPI `theHarvester` is an abandoned 0.0.1 placeholder
# that ships no CLI and squats the top-level `discovery` and `lib` module names.
uv tool install "git+https://github.com/laramies/theHarvester.git"
# or: already included in Kali Linux
```

### API Tools (no install)
```bash
# EmailRep — free, no key required for basic tier
curl https://emailrep.io/user@example.com

# Hunter.io — 50 requests/month free
curl "https://api.hunter.io/v2/email-finder?domain=example.com&api_key=YOUR_KEY"

# HIBP web — no API key needed for manual checks
# https://haveibeenpwned.com/
```

### Breach names — XposedOrNot (`scripts/osint/breach_names.py <email>`, keyless)

Returns breach names, dates and the exposed data classes only, never passwords or records.
`not_found` (HTTP 404) means no breach on record in this source, not proof of none; an outage,
a rate limit (429) or an unreadable answer is `unavailable`. Running it sends the address to a
third party, so it runs only when you ask: no collector calls it automatically. Free-tier caps
are 25 checks an hour and 100 a day per IP.

---

## 3. Investigation Workflow

```
Step 1: Validate email format and domain MX
  └─ Confirm deliverable before investing scan time

Step 2: Run Holehe (account enumeration across 120+ sites)
  └─ Fastest signal for platform registration footprint

Step 3: Run EmailRep API (reputation + breach flag)
  └─ Returns risk score, known breaches, deliverability

Step 4: Check HIBP manually or via h8mail
  └─ h8mail --chase flag follows breach chains

Step 5: Run theHarvester on the email's domain
  └─ Discovers other addresses at same org

Step 6: If Gmail — run GHunt for Google ecosystem data
  └─ Maps Google Photos, Maps reviews, Calendar visibility

Step 7: Cross-reference breach-intel.md findings
  └─ Correlate breach dates with platform registration timeline
```

---

## 4. CLI Commands & Expected Output

### Holehe
```bash
# Standard account scan
holehe user@example.com

# Export results to CSV
holehe user@example.com --only-used --csv

# Verbose output
holehe user@example.com -v
```

**Expected output:**
```
[+] adobe.com        - user@example.com - USED
[+] twitter.com      - user@example.com - USED
[-] github.com       - user@example.com - NOT USED
[+] spotify.com      - user@example.com - USED
[*] Rate limit hit   - instagram.com    - SKIPPED
...
[*] 23 used, 89 not used, 8 skipped
```

**Holehe rate-limit handling:**
```bash
# Add delay between requests
holehe user@example.com --timeout 3

# If blocked: rotate IP or wait 15-30 minutes
# Instagram, Twitter enforce stricter limits — expect SKIPPED results
```

### h8mail
```bash
# Basic breach search
h8mail -t user@example.com

# Chase mode — follows breach data to find linked emails/passwords
h8mail -t user@example.com --chase

# Use local breach file (e.g., downloaded combo list)
h8mail -t user@example.com -bc /path/to/breach.txt

# Multiple targets from file
h8mail -t targets.txt
```

**Expected output:**
```
[>] TARGET: user@example.com
[>] SOURCE: HaveIBeenPwned
    [!] Breach: LinkedIn (2016) — email, password hash
    [!] Breach: Adobe (2013)   — email, username, encrypted password
[>] SOURCE: LeakCheck
    [!] Found: 3 entries
[*] Saved results to h8mail_results.json
```

### GHunt — Google account leads

Use the wrapper (email addresses need not end in Gmail):
```bash
# One-time setup, performed by the analyst; never pass cookies or tokens to the wrapper
pipx install ghunt   # alternatively: uv tool install ghunt
ghunt login         # analyst's dedicated research Google account

python3 intel_engine/WebPivot/tools/wp_google.py operator@example.com --dry-run --json
python3 intel_engine/WebPivot/tools/wp_google.py operator@example.com --json
python3 intel_engine/WebPivot/tools/wp_google.py 000000000000000000000 --mode gaia --json
# Offline mapping of an analyst-saved GHunt JSON export:
python3 intel_engine/WebPivot/tools/wp_google.py operator@example.com --input-json /tmp/ghunt.json
```

The wrapper maps GHunt's `PROFILE_CONTAINER` JSON into Gaia ID, public display name
(if returned), profile/cover photos and default-photo flag, last profile edit, Maps
contribution link/counts, public Calendar flag, Play Games, reachable services and
personal/Workspace account type. Gaia mode does not query Calendar or Play Games;
unavailable fields remain `null`, not false. YouTube is only a name-based channel
search guess, never a verified Gaia-to-channel link.

Not installed or not logged in returns `skipped` and `setup`; a supplied Gaia ID
still yields the keyless Maps contribution URL without making a network request.
`--dry-run` checks only executable/session-file presence, never credential contents
or validity. No account credentials are accepted as arguments. GHunt owns its
authenticated HTTP transport; the wrapper itself makes no direct HTTP requests.

Every account result is `rung: "lead"` with a caveat (RULE 5), never a KB edge or
operator attribution. A Maps review indicates a place visited or claimed, **not
residence**. Profile names/photos are self-declared. An empty result can reflect
privacy, provider failure or an expired session; it is not proof of absence.


### theHarvester (domain-wide)
```bash
# Harvest all emails from a domain
theHarvester -d example.com -b google,bing,duckduckgo

# With LinkedIn source
theHarvester -d example.com -b linkedin

# Export to HTML report
theHarvester -d example.com -b all -f report.html

# Limit results
theHarvester -d example.com -b google -l 200
```

### EmailRep API
```bash
# Basic reputation check (no key for 10 req/day)
curl https://emailrep.io/user@example.com

# With API key header (higher limits)
curl -H "Key: YOUR_API_KEY" https://emailrep.io/user@example.com
```

**Expected JSON response:**
```json
{
  "email": "user@example.com",
  "reputation": "high",
  "suspicious": false,
  "references": 24,
  "details": {
    "blacklisted": false,
    "malicious_activity": false,
    "malicious_activity_recent": false,
    "credentials_leaked": true,
    "credentials_leaked_recent": false,
    "data_breach": true,
    "days_since_domain_creation": 4521,
    "first_seen": "07/2015",
    "last_seen": "03/2024",
    "domain_exists": true,
    "domain_reputation": "high",
    "new_domain": false,
    "free_provider": false,
    "disposable": false,
    "deliverable": true,
    "spoofable": false,
    "spf_strict": true,
    "dmarc_enforced": true,
    "profiles": ["twitter", "linkedin", "github"]
  }
}
```

---

## 5. Fallback Cascade

```
Holehe rate-limited?
  └─> Wait 15 min or rotate IP via VPN/Tor
  └─> Run manually on top 20 sites (Twitter, Instagram, GitHub, Adobe, Spotify)

h8mail no results?
  └─> Check HIBP manually: https://haveibeenpwned.com/
  └─> Try DeHashed (paid) or IntelX (limited free)

GHunt OAuth broken?
  └─> Use Google search: site:google.com/maps/contrib "<email>"
  └─> Check calendar: https://calendar.google.com/calendar/embed?src=<email>

theHarvester blocked?
  └─> Google dork: site:example.com "@example.com" -www
  └─> LinkedIn: company search + employee filter

EmailRep quota hit (10/day free)?
  └─> Use Hunter.io email verifier (50/month free)
       curl "https://api.hunter.io/v2/email-verifier?email=user@example.com&api_key=KEY"
  └─> MXToolbox deliverability check: https://mxtoolbox.com/emailhealth/
```

---

## 6. Output Interpretation

### Holehe Result Signals
```
USED     → Email registered on that service (strong signal)
NOT USED → No account or account uses different email
SKIPPED  → Rate limited or site structure changed

False positives: Some sites return USED for any input (bad detection logic)
Verify top hits manually by attempting password reset flow
```

### EmailRep Tier Behavior
```
Free (no key):  10 requests/day, basic fields only
Basic key:      1000/month, full details including profiles[]
Commercial:     Unlimited, real-time breach feeds included

Key field to check: "profiles" array — reveals linked social accounts
Risk signals: disposable=true, credentials_leaked_recent=true, spoofable=true
```

### h8mail Chase Feature
```
--chase follows breach entries to discover:
  - Linked emails (same password used on breached service)
  - Password patterns (even if hash, shows reuse)
  - Additional accounts tied to same credential set

Use chase output to feed back into Holehe for new email addresses found
```

### Cross-Reference with breach-intel.md
```
After h8mail run:
  1. Note breach names and dates
  2. Open breach-intel.md → Section 5: Exposure Timeline
  3. Build timeline: when was this email first exposed?
  4. Cross with Holehe hits: accounts created after breach date
     may use fresh credentials; accounts before = higher reuse risk

Cross-reference with email-forensics.md:
  If analyzing received email from target, combine:
    - Holehe account list (what services they use)
    - Header analysis (sending server, timezone)
    - GHunt Google profile data
  → Builds full sender identity picture
```

---

## 7. Confidence Ratings

| Finding Type | Confidence | Notes |
|---|---|---|
| Email deliverability | HIGH | MX record + SMTP verify |
| Holehe account hit | MEDIUM | Verify via password reset manually |
| EmailRep reputation score | HIGH | Aggregated from multiple feeds |
| Breach membership (HIBP) | HIGH | Cryptographic k-anonymity model |
| h8mail credential chain | MEDIUM | Depends on source database quality |
| GHunt Google profile | HIGH | Direct Google API data |
| theHarvester domain emails | MEDIUM | May include outdated/former employees |
| Linked social profiles (EmailRep) | MEDIUM | Feed freshness varies |

---

## 8. Proton Mail Account Intelligence

**Tool (preferred):** `intel_engine/WebPivot/tools/wp_pgp.py` — keyless; queries Proton's HKP only for proton.me / protonmail.com / protonmail.ch / pm.me addresses and parses the key with a stdlib OpenPGP reader (no gpg needed).

```bash
python3 intel_engine/WebPivot/tools/wp_pgp.py username@proton.me --json
# -> proton_account_age {account_created_utc_approx, rung, account_exists, ca_certified_by, caveat}
```

**Decoy keys — read before trusting a date.** Proton's HKP now answers *every* address on its domains, including ones that do not exist, with a well-formed key carrying a plausible past creation date (anti-enumeration; random addresses return a stable decoy). A key alone therefore proves neither that the account exists nor when it was made. `wp_pgp.py` reports the date as `rung: "lead"` / `account_exists: true` only when a UID carries a third-party certification whose Signer's User ID is a Proton CA UID (`references/pgp.json -> sources.proton.ca_signer_uids`); otherwise `rung: "unverified"`, `account_exists: null`. Absence of the CA certification does **not** prove the account is fake — corroborate existence elsewhere (holehe-class checks, breach data, the address appearing in the case) before putting the date on a timeline.

**Manual fallback** (tool unavailable):

```bash
# Step 1: Fetch raw PGP public key for any Proton email
curl -s "https://mail-api.proton.me/pks/lookup?op=get&search=username@proton.me"

# Step 2: Parse key creation timestamp + certifications
# Primary-key creation date ≈ Proton account creation date (only if the account is real — see decoys above)
curl -s "https://mail-api.proton.me/pks/lookup?op=get&search=username@proton.me" | gpg --show-keys --with-sig-list 2>/dev/null
# A certification from the Proton CA UID on the address UID corroborates a real account

# Step 3: Alternative — use online decoder
# Visit: https://kriztalz.sh/proton-date/
# Paste the raw PGP key to extract account creation timestamp
```

**What it reveals:**

| Field | Forensic Value | Confidence |
|---|---|---|
| Account creation date | When Proton account was created (UTC) — CA-certified keys only | MEDIUM (lead); UNVERIFIED without CA certification |
| Key algorithm | RSA vs ECC — technical sophistication indicator | LOW |
| Key size | 2048 vs 4096 — security consciousness indicator | LOW |
| Associated emails | If multiple UIDs on key, reveals alt addresses | MEDIUM |

**Integration:** Feed a `rung: "lead"` creation date into `/timeline`. If the Proton account was created shortly before suspicious activity, this is a temporal correlation signal — a lead, never on its own an identity link (RULE 5). A key rotation or added address resets the date.

---

## 9. PGP Key Search (Technical Targets)

**Tool (preferred):** `intel_engine/WebPivot/tools/wp_pgp.py` — keyless, one call across keys.openpgp.org (VKS `by-email` / `by-fingerprint` / `by-keyid`), keyserver.ubuntu.com (HKP `op=get` + `op=index&options=mr`) and Proton (Proton addresses only). Endpoints live in `intel_engine/WebPivot/references/pgp.json`.

```bash
python3 intel_engine/WebPivot/tools/wp_pgp.py user@example.com --json
python3 intel_engine/WebPivot/tools/wp_pgp.py "<40-hex fingerprint, spaces ok>" --json
python3 intel_engine/WebPivot/tools/wp_pgp.py 0x0123456789ABCDEF --json   # long key id
python3 intel_engine/WebPivot/tools/wp_pgp.py --file key.asc --json        # offline: parse a key you already hold
# -> {selector, selector_type, normalized, sources[], keys[], pivots[], proton_account_age, caveats[]}
```

Each `sources[]` entry is tri-state (`found` true / false / null + `error`, or `skipped`). `keys[]` is the merged view, deduped by fingerprint: `{fingerprint, key_id, algo, bits|curve, created_utc, expires_utc, usage, revoked, uids[{uid, name, comment, email, self_sig_created_utc, certifiers[], certifier_uids[]}], subkeys[], sources[]}`. `pivots[]` lists every new e-mail and name seen in a UID and every third-party certifier key id as `rung: "lead"` — UIDs are self-asserted by whoever made the key (only keys.openpgp.org verifies the mailbox it serves), and signatures are parsed, not cryptographically verified. Never an edge, never an operator on this signal alone (RULE 5).

**Manual fallback** (tool unavailable):

```bash
# Search by email address
curl -s "https://keys.openpgp.org/vks/v1/by-email/user@example.com" | gpg --show-keys

# Ubuntu keyserver (HKP; machine-readable index lists every key for the term)
curl -s "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=user@example.com"
curl -s "https://keyserver.ubuntu.com/pks/lookup?op=get&search=user@example.com" | gpg --show-keys --with-sig-list

# Search on MIT keyserver (broader, older keys)
# WebSearch: site:pgp.mit.edu "user@example.com"
```

**What it reveals:**

| Field | Forensic Value | Confidence |
|---|---|---|
| Key creation date | When key was generated (account origin timeline) | HIGH (for the key; LEAD for the person) |
| User IDs (UIDs) | Names, emails, comments embedded in key — self-asserted | LEAD |
| Key signatures | Who signed their key = trust network / associates | LEAD |
| Keyserver upload date | When they published the key | MEDIUM |

**When to use:** Target is a developer, security professional, journalist, or technically sophisticated individual. PGP keys are uncommon for general users but reveal rich identity data for technical targets. Also run it on any fingerprint found in a page, a commit signature, a `security.txt` `Encryption:` field or a document's metadata.

---

## 10. Email Permutation Generation

**Method:** Pure logic — Claude generates permutations, no external tool needed.

Given a discovered name (e.g., "John Smith") and domain (e.g., "company.com"), generate:

```
Common patterns (test all with email verifier):
  john.smith@company.com
  johnsmith@company.com
  john_smith@company.com
  jsmith@company.com
  j.smith@company.com
  smithj@company.com
  smith.john@company.com
  john.s@company.com
  johns@company.com
  john@company.com
  smith@company.com
```

**Verification:** After generating permutations, verify each with service-side checks that send
nothing to the holder:
1. Holehe (account check)
2. EmailRep API (reputation)
3. Gravatar `?d=404` (exact-address existence)

Never verify by SMTP `RCPT TO` (including "SMTP check" verifier services): it touches the target's
mail server and a catch-all domain accepts everything — see *Verification — `--verify`* below. For a
company whose site names nobody, use *Stealth company — predicting the team's mailboxes* below.

**When to use:** When you know a person's name and their employer/domain but not their exact email format. Especially useful for corporate email discovery.

**Web-based permutators (manual fallback):**
- Thunderbit: https://thunderbit.com/tool/email-permutator
- Mailmeteor: https://mailmeteor.com/email-permutator
- Metric Sparrow: http://metricsparrow.com/toolkit/email-permutator

---

## 11. Forgot Password Account Verification

**Method:** Use password reset pages to confirm account existence. **Never complete the reset — observe response only.**

| Platform | Reset URL | Positive Signal | Negative Signal |
|---|---|---|---|
| **Facebook** | https://www.facebook.com/login/identify | Shows partial info / reset options | "No account found" |
| **Instagram** | https://www.instagram.com/accounts/password/reset | Sends reset link / shows partial email | "No user found" |
| **Google** | https://accounts.google.com/signin/usernamerecovery | Shows recovery options | "Couldn't find account" |

**Reverse technique (phone → email):**
```
Google Account Recovery: https://accounts.google.com/signin/usernamerecovery
→ Enter phone number → may reveal associated Gmail address and name
```

**IMPORTANT:** This technique requires manual execution (CAPTCHAs, JS rendering). Claude generates the URLs and instructions; the analyst visits them.

**Ethics:** Do NOT complete password resets. Do NOT attempt unauthorized access. This is strictly for existence verification.

### Recovery-hint correlation (masked e-mail / phone)

Password-reset and login flows often show the account's recovery selector MASKED —
`op*****@example.com`, `j***@e*****.com`, `*******08`, `+84 *** *** *12`, `•••• 4321`. A hint
cannot be searched, but it can be TESTED against selectors the case already holds
(**T2:** `intel.py masked-hint`, **T1:** `masked_hint_match`):

    python3 intel_engine/tools/masked_hint.py --hints "op*****@example.com,*******08" --case CASE-0001
    python3 intel_engine/tools/masked_hint.py --hints "..." --candidates "operator@example.com,+84900000008"

- Mask characters `* • · ●` always mask; `x X _` mask in digit hints, and in e-mail hints only as a
  run of 3+. Mask runs are UNKNOWN length by default: Microsoft/Google/Apple/Facebook/Instagram/PayPal
  pad with a fixed-width run, so the asterisk count is not the hidden length. Use
  `--provider generic_exact` only for a display verified to be one mask character per hidden character.
- Phones are compared as digits in E.164 and national (with/without trunk 0) forms; a hint that
  starts with `+` is matched against E.164 only.
- Verdicts: `corroborates` = exactly one known candidate fits AND enough discriminating characters
  are visible (letters of a common mail domain such as gmail.com do not count); `consistent` = several fit,
  or one fits on too few characters; `no_match`. Thresholds and provider semantics live in
  `intel_engine/tools/kb/references/masked_hint.json`.
- RULE 5: a hint match is CORROBORATING only. It can raise confidence in a selector the case already
  links by real evidence (registrant WHOIS, a breach record); it is never a join key, never a KB edge,
  and never names an operator. Two visible characters plus a mail domain fit thousands of strangers —
  `no_match` against a strong candidate is the more informative result (it contradicts the link).

---

## 12. Manual Reference Tools (Web UI Only)

These tools provide valuable intelligence but require manual browser interaction. Claude generates URLs with the target pre-filled where possible.

| Tool | URL | What It Reveals | Automation |
|---|---|---|---|
| **Epieos** | https://epieos.com | Google ID, social links, breaches — multi-source aggregator | Manual (JS) |
| **IntelBase** | https://intelbase.is | Registered accounts, breach data, profile metadata | Manual (JS) |
| **Reverse Contact** | https://app.reversecontact.com | Social media profiles from email | Manual (JS) |
| **Mailmeteor Reverse** | https://mailmeteor.com/tools/reverse-email-lookup | Linked social accounts | Manual (JS) |
| **Mailmeteor Verifier** | https://mailmeteor.com/email-checker | Email deliverability check | Manual (JS) |
| **Gmail OSINT Tool** | https://gmail-osint.activetk.jp | Gravatar image, Google profile from username | Manual (JS) |
| **Google Chat** | https://chat.google.com | Profile picture from email (requires Google login) | Manual (login) |
| **Microsoft OneDrive** | https://onedrive.live.com | Share file with email → reveals real name | Manual (login) |

**Workflow integration:** During `/email-deep`, Claude lists applicable manual URLs for the analyst to check in parallel while automated tools run.

---

## 13. Limitations

1. **Holehe rate limiting** — Instagram, Twitter, Facebook aggressively throttle; expect gaps
2. **EmailRep free tier** — 10 req/day; "profiles" field empty without API key
3. **Hunter.io quota** — 50 searches/month free; domain searches consume quota faster
4. **GHunt OAuth dependency** — Requires valid Google account login; breaks on Google policy changes
5. **h8mail public sources only** — Does not access dark web dumps; misses private breach markets
6. **HIBP API key** — v3 API requires paid key for programmatic access; web UI is free
7. **Disposable email detection** — New disposable providers not immediately flagged; check domain age
8. **False negatives** — Target may use email aliases (+tag, dots in Gmail) that Holehe won't match

---

## 14. Command Reference

| Command | Purpose | Input |
|---|---|---|
| `/email-deep [email]` | Full enumeration + breach + reputation + Proton/PGP + manual URLs | Email address |
| `/email-accounts [email]` | Holehe account discovery only | Email address |
| `/email-breach [email]` | h8mail + HIBP breach history | Email address |
| `/email-rep [email]` | EmailRep reputation score | Email address |
| `/email-harvest [domain]` | theHarvester domain-wide email collection | Domain name |
| `/email-permute [name] [domain]` | Generate email permutations from name + domain | Name and domain |
| `/proton-check [email]` | Proton Mail account creation date via PGP key | Proton email |
| `/pgp-lookup [email]` | PGP key search — creation date, UIDs, signatures | Any email |

---

*Email OSINT Module v1.1.0*
*Part of CTI Expert Skill*
*For authorized investigation and educational purposes only*

---

## Email Permutation — deriving an address you were never given

An operator's mailbox is rarely published. It is usually **derivable**: mail hosts use a small,
stable set of local-part conventions, so a name or handle plus a domain that matters to the case
narrows the address space from "unknowable" to a couple of dozen testable guesses.

Run it via `/email-permute`, `intel.py email-permute`, or the `email_permute` MCP tool.

### When to fire it

A **real person's name** or a **username** enters the case **and** you already hold a case-relevant
domain. That second condition is the whole discipline: name × the operator's own domain is a narrow,
high-prior question; name × `gmail.com` is volume with no prior behind it.

### Pattern priors

`prior` grades how often a convention appears in the wild (0-100). It is a property of the
**pattern**, never confidence in the address:

| Prior | Patterns |
|---|---|
| 95-80 | `first.last` · `flast` · `first` |
| 72-50 | `firstlast` · `first_last` · `f.last` · `firstl` · `last` |
| 44-24 | `first-last` · `last.first` · `lastfirst` · `first.l` · `lastf` · `last_first` |
| 22-12 | `l.first` · `lfirst` · initials · the middle-name forms |

### Locale — where generic permutators break

Two failures, both silent, both producing addresses that *look* correct:

1. **Letters Unicode will not decompose.** NFKD strips accents, but a handful of Latin letters are
   atomic codepoints with no decomposition and survive folding unchanged — Vietnamese/Croatian
   `đ`, Polish `ł`, Nordic `ø`, `æ`/`œ`, German `ß`, thorn/eth, Turkish dotless `ı`. Each is folded
   explicitly.
2. **Family-name-first order.** Vietnamese, Chinese and Korean names put the surname first. Read
   left-to-right, `first.last` inverts: *Nguyễn Văn Hiếu* yields `nguyen.hieu@` instead of
   `hieu.nguyen@`. Detected from a surname table; override with `--order`.

### Verification — `--verify`

| Check | What it proves | Who it touches |
|---|---|---|
| **MX gate** (DNS-over-HTTPS) | The domain can receive mail at all. **RFC 7505 null MX (`0 .`) is a present record meaning the domain accepts NO mail** — treated as a hard drop, not a pass | A public resolver |
| **Gravatar** `?d=404` | A `200` means *that exact address* is registered with Gravatar — genuine existence evidence | Gravatar |
| ~~SMTP `RCPT TO`~~ | **Refused.** It connects to the target's mail server, which the egress posture exists to prevent; and a catch-all domain answers `250` for every address ever tried, so it fabricates confidence rather than measuring it | — |

The MX gate is the cheapest noise reduction available: one DNS lookup kills every candidate under a
domain that cannot receive mail.

### The invariant

A permuted address is a **hypothesis**, and stays one. It never enters the knowledge base, never
becomes a spider-map seed, and never appears in a report as a discovered address. A fabricated
address that reaches `kb_ingest` becomes a shared indicator, and a shared indicator merges two
operator clusters — the tool would stop enriching the case and start naming innocent people.

Only entries in the tool's `promote` list — corroborated by *independent* evidence — may be treated
as a real email seed, and promoting one is an analyst decision. Report the split honestly:
*"12 candidates, 0 corroborated"* is a result; presenting those 12 as findings is not.

### Stealth company — predicting the team's mailboxes

**Trigger:** a company (typically one soliciting investment) whose site describes a team —
"founded by former platform engineers", "two prior exits" — but names nobody, and the case needs
to know who stands behind it.

**Inputs:** every domain the company sends mail from (each passes the MX gate first); the site's
team claims, captured verbatim with an archived copy and date; candidate names reached
**independently** of the company's mail space — the followers or members of its code-host
organisation, a predecessor start-up's archived team page, co-presenters on a conference
programme. Record for every candidate how it was reached.

**Steps:**

1. **Claims first.** Copy each team claim word for word into the claim table of
   `username-osint.md` §7.7. They are claims to test, never facts about anyone.
2. **Write the prediction register before any lookup.** For each candidate, the top-prior
   patterns on each company domain — `first@`, `first.last@`, `f.last@` (`email_permute` with the
   domain) — each marked *expected hit*.
3. **Add negative controls to the same register,** each marked *expected miss*: the same pattern
   built from a surname or first-name variant that should not exist (for candidate Alice Example:
   `alicia@`, `a.exemplar@`), and one random local part (`qz7-control@`). Controls run through the
   same services, on the same day, as the predictions.
4. **Test with service-side account-existence lookups that send nothing to the holder** — Gravatar
   `?d=404`, Holehe-class registration-endpoint checks, keyless provider existence checks. Never
   SMTP `RCPT TO` (refused above), never a password-reset flow that sends a code or link, never a
   sign-in attempt. In investor due diligence take no step the subject could notice.
5. **Read the controls before the hits.** Any control that hits means the domain or the service
   accepts everything (catch-all, wildcard alias, a service that answers "exists" by default):
   every hit from that service on that domain is void.
6. **Report hits as predictions that came true, with the denominator:** "3 of 3 predicted
   addresses hit, 0 of 4 controls" — not "found alice@". A single hit among thirty guesses is a
   multiple-comparison artefact, not a finding; show every pattern tried.
7. **Last-activity timestamps** some lookups return (last profile change, last seen) grade
   Admiralty **B3** at best. Use them only to time administrative actions — the order in which
   mailboxes were set up, a tenant's provisioning day — never as evidence of who holds a mailbox or
   when someone joined.

**Output:** one row per address — address · pattern · candidate · how the candidate was reached ·
service · date · expected (hit/miss) · observed · control (y/n) — and the tally line from step 6.
A first-name mailbox hit (`alice@`) says only that a mailbox with that local part exists; the person
step (career fit, departure timing, naming bar) is `username-osint.md` §7.7.

**Confounders:** catch-all and wildcard routing; role aliases and distribution lists (`alice@` can
be a shared inbox); mailboxes pre-provisioned for hires who never started; a domain that changed
hands (compare the registration date with the account age the service implies); stale caches at
the lookup service; a candidate list rebuilt from the hits themselves (circular — the list must
exist before step 4).

**Abstain** — report "mailbox prediction inconclusive" — when any control hits, when the
candidate list was not fixed before testing, or when only one service answered. The invariant
above still holds: predicted addresses never enter the knowledge base and never appear in a
deliverable as discovered addresses.

Synthetic example (CASE-0001, domain `acme-labs.example`): candidates Alice Example and Bob Sample
came from the company's code-host organisation followers. Register: `alice@`, `alice.example@`,
`a.example@`, `bob@`, `bob.sample@`, `b.sample@` (expected hit); `alicia@`, `a.exemplar@`,
`robert.sampel@`, `qz7-control@` (expected miss). Observed: `alice.example@` and `bob.sample@` hit
at two services — one hit per candidate, both on the same `first.last` convention — and every
control missed → "2 of 6 predictions hit (one per candidate, one shared convention), 0 of 4
controls; candidates stay candidates (§7.7)".
