# Phone OSINT Module

> **Module ID:** PHN-OSINT-001
> **Version:** 1.0.0
> **Phase:** 5 - Enhancement Modules
> **Classification:** Phone Number Intelligence & Carrier Analysis

---

## 1. Overview

Phone OSINT extracts carrier, location, line type, and registration intelligence from phone numbers. Use when a target's phone number is known and you need to determine validity, owner identity, geographic origin, or VoIP/disposable status.

**Key use cases:** Fraud detection, identity verification, social engineering awareness, contact tracing, disposable number detection.

---

## 2. Tool Inventory

### Primary — PhoneInfoga
```bash
# Docker (recommended)
docker pull sundowndev/phoneinfoga
docker run --rm sundowndev/phoneinfoga scan -n "+12025551234"

# Go install
go install github.com/sundowndev/phoneinfoga/v2/cmd/phoneinfoga@latest
```

### Secondary — FreeCNAM (US CallerID)
```bash
# Free, no key required — US numbers only
curl "https://freecnam.org/dip?q=2025551234"
```
Returns caller ID name for US phone numbers. Lightweight, fast, no authentication.

### Tertiary — WhoCalld (Phone Type + Carrier Scraping)
```bash
# No install required — scrape phone type, carrier, location
curl "http://whocalld.com/+12025551234" | python3 -c "
from bs4 import BeautifulSoup; import sys
soup = BeautifulSoup(sys.stdin.read(), 'html.parser')
for div in soup.find_all('div', class_='info'): print(div.text.strip())
"
```
Returns phone type (mobile/virtual/unknown), carrier, location. Complements PhoneInfoga.

### Quaternary — USPhoneBook (Reverse Person Lookup)
```bash
# Requires cloudscraper (pip3 install cloudscraper)
# Search by phone number — returns name, addresses, relatives, emails
python3 -c "
import cloudscraper, json
from bs4 import BeautifulSoup
s = cloudscraper.create_scraper()
r = s.get('https://usphonebook.com/202-555-1234', headers={'Referer': 'https://www.google.com/'})
soup = BeautifulSoup(r.text, 'html.parser')
for script in soup.find_all('script', type='application/ld+json'):
    data = json.loads(script.string)
    if 'name' in data: print(json.dumps(data, indent=2))
"
```
US-only. Extracts: name, current/previous addresses, related persons, emails, phone numbers from JSON-LD structured data. Useful for identity correlation and pivot chaining.

**Also supports name-based search:**
```bash
# Search by name + state (optional city)
# URL: https://usphonebook.com/{fullname}/{state}/{city}
```

### Quinary — Moriarty-Project
```bash
git clone https://github.com/AzizKpln/Moriarty-Project
cd Moriarty-Project
pip3 install -r requirements.txt
python3 moriarty.py
```

### Senary — NumVerify API (free tier: 100 requests/month)
```bash
# Free key at apilayer.com/marketplace/number_verification-api
curl "http://apilayer.net/api/validate?access_key=YOUR_FREE_KEY&number=+12025551234&format=1"
```

### Septenary — Hudson Rock Cavalier (infostealer exposure — free, no key)
```bash
# Free, no API key (50 req/10s). Exact-string match on stealer-log username fields, so query
# MULTIPLE formats — one variant false-negatives. "+" MUST be %2B-encoded (a literal "+"
# decodes to a space), or use --data-urlencode.
for u in "%2B12025551234" "12025551234" "2025551234"; do   # +E164, bare-digits E164, national
  curl -s "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username=$u"
done
# equivalently: curl -s -G ".../search-by-username" --data-urlencode "username=+12025551234"
```
Checks whether the number appears in **infostealer** malware logs. A hit (`stealers[]`
non-empty) means the number's **owner is a victim** — grade it **EXPOSURE, never attribution**
(see `techniques/fx-breach-discovery.md`); a shared combolist proves shared victims, not a
shared operator. On a hit: mark **CRITICAL** (active credential theft) and record
`date_compromised` / `stealer_family`. **Exact-match limitation:** the endpoint matches the
stored username string literally, so a miss across all variants means **"not found in these
formats," not "clean"** (absence ≠ clean).

### Web Fallback — Google Dork
```
No install required; manual browser search
```

---

## 3. Investigation Workflow

```
Step 1: Normalize to E.164 format
  └─ +[country code][number] — no spaces, dashes, or parentheses
  └─ Example: (202) 555-1234 → +12025551234

Step 2: Validate format and carrier lookup
  └─ PhoneInfoga scan confirms country, carrier, line type

Step 3: CallerID lookup (US numbers)
  └─ FreeCNAM: curl "https://freecnam.org/dip?q={number}"
  └─ WhoCalld: scrape phone type, carrier, location from whocalld.com

Step 4: Reverse person lookup (US numbers)
  └─ USPhoneBook: name, addresses, relatives, emails
  └─ Enables identity correlation and pivot chaining

Step 5: Check NumVerify for line type classification
  └─ Distinguishes mobile / landline / VoIP / toll-free

Step 5b: Infostealer exposure check (Hudson Rock — free, no key)
  └─ curl ".../search-by-username?username=%2B{E164}"  (literal "+" decodes to a space → use %2B)
  └─ Exact-match endpoint → also query bare-digits E164 and national format; a miss ≠ clean
  └─ Hit (stealers[] non-empty) = owner is an infostealer VICTIM → EXPOSURE, CRITICAL; record date_compromised

Step 6: Run Moriarty for social/app registrations
  └─ Checks WhatsApp, Telegram, Signal presence

Step 7: Google dork for public references
  └─ Pastes, forums, classifieds, WHOIS contact records

Step 8: Assess disposable/VOIP risk
  └─ Flag Twilio, Google Voice, TextNow, Hushed prefixes
```

---

## 4. CLI Commands & Expected Output

### PhoneInfoga
```bash
# Basic scan
phoneinfoga scan -n "+12025551234"

# Scan with HTTP server for web UI
phoneinfoga serve -p 8080
# Then visit: http://localhost:8080

# JSON output
phoneinfoga scan -n "+12025551234" --output json > phone_results.json
```

**Expected output:**
```
Results for +12025551234
├── Raw local: 2025551234
├── Local: (202) 555-1234
├── E.164: +12025551234
├── International: +1 202-555-1234
├── Country: United States (US)
├── Carrier: AT&T Mobility
├── Line type: mobile
└── Timezone: America/New_York

Google search: "2025551234" OR "+12025551234"
Bing search: https://www.bing.com/search?q=%2B12025551234
...
```

### NumVerify API
```bash
# Validate and classify line type
curl "http://apilayer.net/api/validate?access_key=FREE_KEY&number=+12025551234&format=1"
```

**Expected JSON response:**
```json
{
  "valid": true,
  "number": "12025551234",
  "local_format": "2025551234",
  "international_format": "+12025551234",
  "country_prefix": "+1",
  "country_code": "US",
  "country_name": "United States",
  "location": "Washington D.C.",
  "carrier": "AT&T Mobility LLC",
  "line_type": "mobile"
}
```

### Google Dork Fallback
```bash
# Paste into browser
"+12025551234"
site:pastebin.com "+12025551234"
"+12025551234" contact OR listing OR owner
intext:"202-555-1234" -site:yellowpages.com
```

### Moriarty (interactive)
```bash
cd Moriarty-Project
python3 moriarty.py
# Enter phone number when prompted
# Checks: WhatsApp, Telegram, Instagram, Snapchat, Twitter
```

---

## 5. Fallback Cascade

```
PhoneInfoga unavailable (no Docker/Go)?
  └─> FreeCNAM (US only): curl "https://freecnam.org/dip?q={number}"
  └─> WhoCalld scrape: curl "http://whocalld.com/+1{number}"

CallerID/carrier found but need identity?
  └─> USPhoneBook reverse lookup (US): cloudscraper → usphonebook.com/{phone}
  └─> Returns: name, addresses, relatives, emails — excellent for pivot chaining

Number tied to a person and you want exposure risk?
  └─> Hudson Rock Cavalier (free, no key): search-by-username?username=%2B{E164} ("+" decodes to space → use %2B)
  └─> Exact-match → also try bare-digits E164 and national; a miss across all = "not found," not clean
  └─> stealers[] non-empty = owner is an infostealer victim → EXPOSURE, CRITICAL

NumVerify quota exhausted?
  └─> Use Twilio Lookup (free trial credits)
       curl -X GET "https://lookups.twilio.com/v1/PhoneNumbers/+12025551234" \
            -u ACCOUNT_SID:AUTH_TOKEN

No API keys available?
  └─> Google dork: "+12025551234" site:truecaller.com
  └─> Check: sync.me, whitepages.com, spokeo.com (manual)

All automated tools blocked?
  └─> WHOIS dork: the number as contact in domain registrations
       intext:"+12025551234" site:who.is
```

---

## 6. Output Interpretation

### Line Type Significance
```
mobile    → SIM card; can receive SMS 2FA; trackable via SS7
landline  → Fixed location; geo-reliable; not SMS-capable
voip      → Internet-based; low geographic reliability; often anonymous
toll-free → Business/service number; rarely tied to individual
premium   → Pay-per-call; often scam infrastructure
unknown   → Ported number or carrier data unavailable
```

### Disposable Number Detection
```
High-risk carriers (VoIP/disposable):
  - Google Voice (US: 646/929/850 area codes common)
  - Twilio (multiple ranges; check carrier name = "Twilio")
  - TextNow / TextFree
  - Hushed / Burner app
  - MySudo
  - NumberBarn

Detection signal: carrier name contains "LLC" + unknown location
```

### VoIP vs. Mobile Significance
```
VoIP findings mean:
  - Number may be ephemeral (cancel anytime)
  - Owner likely privacy-conscious
  - Geographic location unreliable
  - Cannot receive SS7-based location pings

Mobile findings mean:
  - Tied to physical SIM
  - More reliable geo (based on area code/MNP)
  - Likely registered to an identity (KYC in most countries)
```

### E.164 Normalization Rules
```
Input variations to normalize before scanning:
  (202) 555-1234    → +12025551234
  202.555.1234      → +12025551234
  +44 20 7946 0958  → +442079460958
  0044 20 7946 0958 → +442079460958

Rule: strip all non-digits, prepend "+" and country code
```

### Vietnam (+84): Zalo, prefix allocation, registry reverse
```
phone_osint.py +84900000000
  messaging_links.zalo       https://zalo.me/0900000000      (domestic form)
  messaging_links.zalo_intl  https://zalo.me/84900000000     (E.164 digits)
  messaging_note             Zalo shows a profile only if the account allows
                             search-by-phone: "not found" is NOT absence; the
                             profile name is self-declared.
  prefix_allocation          {allocated_block: mobile, prefix: 090,
                              originally_allocated_to: MobiFone, mvno_host,
                              ported_caveat}
  not_determined.carrier     unchanged — still needs a metered HLR/MNP lookup
```
- `prefix_allocation` is the network the prefix block was ORIGINALLY assigned to
  (table: `scripts/osint/references/phone_osint.json`). Vietnam has had mobile number
  portability since 2021 and MVNOs (Itelecom 087, Reddi 055) ride host networks, so
  never report it as the carrier. Quote `ported_caveat` with it.
- A 02x number reports `allocated_block: fixed_line` with the area code (024 Ha Noi,
  028 TP Ho Chi Minh, ...). That is where the number was allocated, not where the
  subscriber is; VoIP and hosted PBX services also issue geographic numbers.
- Registry reverse: `wp_vncorp.py --by-phone 0900000000` lists companies whose
  REGISTERED contact phone is the number. infocom.vn's listing masks the last digits,
  so a listing hit is `listing_phone_masked` (consistent, not exact) until the
  doanhnghiep.biz record page confirms `record_phone_exact`. Registration agents and
  accounting firms file their own number for many clients: several exact hits set
  `summary.shared_number`. Every row is a LEAD (RULE 5), never an operator attribution.
- Person reverse: `wp_vncorp.py --by-person "<full name>" --corroborate "province=..,phone=.."`
  (doanhnghiep.biz representative search + tratencongty.com). Names repeat at very high
  rates: rows stay `candidate` unless an exact representative name AND a second datum
  (address, province, dob, phone) match on the same record with none contradicting;
  only then `linked: true`.
- Forward MST / name lookups behind Cloudflare: masothue.com and thuvienphapluat.vn both wall
  datacenter egress, and each walled mirror is reported as its own error with `cf_retry`.
  `--solve-cf` (opt-in, slow) retries masothue through the Camofox search-box step first
  (a Camoufox/Firefox tab in the persistent `cti-vncorp` profile, which clears its Cloudflare
  challenge), a mirror without a search-box config through a Camofox render, then FlareSolverr.
  - DECOY: masothue answers a DIRECT `/Search/?q=<MST>` URL, even with the form's hidden token,
    with a different, freshly registered company. So the Camofox step never opens a search
    URL: it types the query into the home-page search box and presses Enter, as a visitor
    would. The tax-code guard still applies to every page: a record whose tax code is not the
    queried MST is `unmatched`, never merged.
  - Setup: the `camofox-browser` npm package (installed by `scripts/install.sh`); the local
    server is auto-started on first use, or point `CAMOFOX_URL` at one you run. Without it,
    `cf_retry.reason` says so and the retry falls through to FlareSolverr.
  - Egress: the step opens a DIRECT session unless `--proxy` is given (plain-http only — a
    SOCKS proxy is refused, never silently direct), because the proxy pool's datacenter exit
    kept the challenge up. thuvienphapluat.vn hard-blocks datacenter IPs
    ("Sorry, you have been blocked") in every mode; it needs a residential `--proxy`.

---

## 7. Confidence Ratings

| Finding Type | Confidence | Notes |
|---|---|---|
| Country code identification | HIGH | E.164 standard |
| Carrier name | HIGH | MNP database lookup |
| Line type (mobile/landline) | HIGH | Carrier-reported |
| VoIP classification | HIGH | Carrier name match |
| Geographic location | MEDIUM | Area code; may be ported |
| Owner identity | LOW | Requires public records |
| Social app registration | MEDIUM | App-dependent; may be stale |
| Disposable number flag | MEDIUM | Known carrier list only |
| Infostealer exposure (Hudson Rock) | HIGH | Cavalier hit = owner is a victim; EXPOSURE, not attribution |

---

## 8. Limitations

1. **Number portability** — MNP means area code no longer implies geography
2. **Free API quotas** — NumVerify free = 100/month; Twilio requires account
3. **Privacy laws** — GDPR, CCPA restrict carrier data disclosure in some regions
4. **WhatsApp/Telegram checks** — Moriarty requires target to have accepted terms; may trigger alerts
5. **Spoofed caller ID** — Caller ID ≠ actual originating number; SIP trunking allows any display
6. **Prepaid SIMs** — Often unregistered in countries without KYC requirements
7. **PhoneInfoga Docker** — Requires Docker daemon running; add user to docker group

---

## 9. Command Reference

| Command | Purpose | Input |
|---|---|---|
| `/phone [number]` | Full phone intelligence scan | Phone number (any format) |
| `/phone-validate [number]` | Format validation + carrier lookup only | Phone number |
| `/phone-type [number]` | Classify VoIP / mobile / landline | Phone number |

---

*Phone OSINT Module v1.0.0*
*Part of Free OSINT Expert Skill - Phase 5*
*For authorized investigation and educational purposes only*
