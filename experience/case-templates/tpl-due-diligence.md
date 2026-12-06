# tpl-due-diligence

7-phase company evaluation workflow. Produces a risk-scored report.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `due-diligence` |
| Category | business |
| Skill tier | Practitioner |
| Duration | 15–25 min (standard) · 30–45 min (deep) |
| Required inputs | Company name, domain |
| Optional inputs | Country/region, industry sector |
| Output | Risk score 0–10, prioritized findings |

---

## Activation

```
/case-template run due-diligence

Inputs:
  Company name: _
  Domain:       _
  Region:       _ (optional)
  Industry:     _ (optional)
```

Flags:
- `--depth deep` — extended leadership and financial research
- `--depth quick` — surface only (5–10 min, core checks)
- `--focus legal` — expanded litigation and regulatory coverage
- `--focus investor` — a company soliciting investment: adds the *Investor Due Diligence* section
  below (claims vs the record, warning-sign matrix, document requests, follow-up watch)

---

## Phases

### Phase 1 — Entity Registration

**Goal:** Confirm legal existence and registration status.

| Signal | Healthy | Risk Flag |
|--------|---------|-----------|
| Registry record | Found in official registry | No record |
| Registration age | 2+ years | Under 6 months |
| Registered address | Physical address | PO box only |
| Standing | Active / Good standing | Dissolved / Suspended |
| Name changes | Stable | Multiple recent changes |

```
/sweep {{company_name}} --type registration
/dork "{{company_name}}" ("registered" OR "incorporated" OR "Ltd")
/dork "{{company_name}}" "business registration" {{region}}
```

A register that refuses or challenges the research egress is a manual search under
Recommendations, never "No record"; a register that answered with nothing is recorded as a
negative result (searched key + date). Formation date hidden but file numbers sequential: bracket
and interpolate. All three: `techniques/people-records-global.md` *Registry craft*.

### Phase 2 — Online Footprint

**Goal:** Map web presence and verify cross-platform consistency.

| Platform | Check | Risk Signal |
|----------|-------|-------------|
| Website | Domain age, completeness | New domain, placeholder content |
| LinkedIn | Employee count, post activity | 0–2 employees, stale |
| Twitter/X | Follower growth pattern | Fake follower cluster |
| Facebook | Reviews, engagement | No reviews, inactive |

```
/sweep {{domain}}
/dork site:{{domain}} "about us" OR "team" OR "contact"
/dork "{{company_name}}" (LinkedIn OR Twitter)
/chrono "{{domain}}" --years 5
```

### Phase 3 — Key Personnel

**Goal:** Verify executives exist and have credible backgrounds.

| Check | Healthy | Risk Flag |
|-------|---------|-----------|
| LinkedIn presence | Complete history | No profile found |
| Prior employment | Verifiable | Gaps or unverifiable |
| Education claims | Confirmed institution | Unknown school |
| Affiliations | Related experience | Unrelated, missing |
| Press mentions | Neutral or positive | Negative investigations |

```
/sweep "{{exec_name}}"
/dork "{{exec_name}}" {{company_name}} LinkedIn
/dork "{{exec_name}}" (lawsuit OR fraud OR scandal)
```

Site names nobody? Run the stealth-company method — mailbox prediction with negative controls
(`techniques/email-osint.md` *Stealth company*), then the claim table, departure dating and naming
bar (`techniques/username-osint.md` §7.7). Candidates below the naming bar are never named in the
deliverable.

### Phase 4 — Legal Record

**Goal:** Surface active litigation, regulatory action, or financial distress.

```
/dork "{{company_name}}" (lawsuit OR litigation OR "legal action")
/dork "{{company_name}}" (SEC OR regulatory OR penalty)
/dork "{{company_name}}" bankruptcy OR insolvency
```

| Record | Normal | Concern |
|--------|--------|---------|
| Minor litigation | 1–2 small claims | Multiple large suits |
| Regulatory filings | Standard disclosures | Enforcement actions |
| Bankruptcy | None | Recent or repeated |
| IP disputes | Occasional | Frequent infringement |

### Phase 5 — Reputation Signals

**Goal:** Assess customer sentiment, media tone, and industry standing.

```
/dork "{{company_name}}" review OR rating
/dork "{{company_name}}" scam OR fraud OR complaint
/dork "{{company_name}}" site:bbb.org OR site:trustpilot.com
/news "{{company_name}}" --sentiment
```

| Source | Target Range | Risk Threshold |
|--------|-------------|----------------|
| BBB | A or B | F + unresolved complaints |
| Trustpilot | 3.5+ | Below 2.0 |
| Reddit | Balanced discussion | Complaint pattern threads |
| Glassdoor | 3.0+ | Below 2.5 + CEO comments |

### Phase 6 — Financial Indicators

**Goal:** Validate funding claims and assess stability signals.

```
/dork "{{company_name}}" (funding OR "Series" OR "raised")
/dork "{{company_name}}" "annual report" OR revenue
/dork "{{company_name}}" Crunchbase OR Pitchbook
```

| Indicator | Positive | Red Flag |
|-----------|----------|----------|
| Funding | Named investors, verifiable rounds | Unverifiable claims |
| Revenue | Consistent across sources | Wildly varying |
| Growth | Steady trajectory | Declining or erratic |
| Disclosure | Transparent | Evasive |

### Phase 7 — Risk Score

**Scoring matrix:**

| Category | Weight | Score (1–10) |
|----------|--------|--------------|
| Registration | 20% | _ |
| Online footprint | 15% | _ |
| Personnel | 20% | _ |
| Legal | 20% | _ |
| Reputation | 15% | _ |
| Financial | 10% | _ |

**Score interpretation:**

| Score | Level | Action |
|-------|-------|--------|
| 0–2 | Very Low | Proceed standard |
| 3–4 | Low | Document gaps |
| 5–6 | Medium | Extended research recommended |
| 7–8 | High | Legal review before proceeding |
| 9–10 | Very High | Avoid or extreme caution |

---

## Auto-Flags

```
Critical (auto-highlighted):
  !! No legal registration found
  !! Active fraud claims
  !! Fabricated executive profiles
  !! Recent bankruptcy

Warning (review recommended):
  ⚠ Company under 6 months old
  ⚠ Unverifiable funding
  ⚠ Pattern of customer complaints
```

---

## Investor Due Diligence (`--focus investor`)

For a company that is asking the client for money. The founders and officers of such a company
are legitimate subjects, but take no step they could notice: no signed-in profile views, no
forms, no password-reset or sign-in checks, no contact before the client decides to make it.

### Claims vs the record

Copy every claim the company makes — deck, site, e-mails, call notes — verbatim, one row each.
Fill this table before scoring Phases 1–6; the score cites it.

| # | Claim (verbatim, where made) | What the record shows | Status | Source | Grade |
|---|---|---|---|---|---|
| 1 | "Incorporated in 2023" (deck p.2) | Formation window May–June 2025 (file-number interpolation) | contradicted | registry + filing exhibits | Admiralty B2 (window) |
| 2 | "Team from leading payment firms" (site) | One candidate's published career fits; no record names anyone | consistent-if (candidate confirmed) | archived pages | C3 |
| _ | | | | | |

Status values, nothing else: **verified** (a record shows it) · **partly** (a record shows part of
it) · **consistent-if** (the record fits *if* a named unverified condition holds — state the
condition) · **not verifiable** (no record the case could reach would show it either way) ·
**contradicted** (a record shows otherwise). "Not verifiable" is not "false"; "contradicted"
needs the contradicting record cited.

### Sham start-up warning signs

Mark every row Present / Absent / Not assessed. One sign alone proves nothing; the pattern
carries the judgment.

| Sign | How checked | Present means | Absent means |
|---|---|---|---|
| Anonymous team | Site, deck, registry officers; stealth-company method | Nobody accountable can be identified; ask for the founder documents below | People are named — still verify each one (Phase 3) |
| No legal entity | Registry search under every name variant (Phase 1) | No one to contract with or sue; money would go to a person | An entity exists — check standing and formation date against the claims |
| No real product | Live demo, app-store listings, code-host activity, customer evidence | The offer is the pitch itself | A product exists — size it against the claims |
| Requests for money, urgency, promised returns | Messages, deck terms ("closing Friday", "guaranteed 3×") | Pressure and promised returns are fraud markers, not start-up practice | Normal round terms with time to review |
| Copied content or borrowed branding | Text search of site copy, reverse image search of team photos and logos | Content or faces lifted from elsewhere — treat every other claim as unverified | Original material |
| Look-alike domains or fake profiles | `impersonation_hunt`, CT logs, profile age and history (`username-osint.md` §7.5) | The company, or someone posing as it, built a decoy layer | No decoy layer found (record searched keys) |
| Regulator warnings or complaints | SEC, FINRA, state securities regulators, consumer bodies, court records — searched key + date | A warning or action exists — escalate to legal review | Negative result recorded as a result (searched key + date) |
| Forgeable e-mail (no SPF / DKIM / DMARC, or DMARC `p=none`) | `email_hygiene`, DNS TXT | Anyone can send as `founder@` the company's domain — see the rule below | Mail claiming the domain can be authenticated |

**Spoofable-domain rule:** when the company's domain is forgeable, confirm any investment
approach, wire instruction or document request through an independent channel — a phone number
or address taken from a registry or a record the client already holds, never one supplied in the
message itself.

### Documents to request from the company

| Request | What it settles |
|---|---|
| Identity documents of each founder, their roles and shareholdings | Who stands behind the company; lifts candidates over the naming bar |
| Certificate of incorporation and a current certificate of good standing | The entity exists, when it was formed, and that it is in good standing now |
| Bylaws and board consents authorising the round | The people asking have authority to issue the securities |
| Capitalisation table, plus every SAFE and convertible note | Who owns what, and what the client's money converts into |
| The securities exemption relied on, and the Form D (or local equivalent) | Whether the offer is made lawfully and on file |
| Invention and IP assignment agreements from founders and contractors | The company, not a founder or a former employer, owns the product |
| Post-service restrictions for founders from military or intelligence service (pre-publication review, export-control limits) | Whether a founder may lawfully build or sell what is claimed |
| Customer or design-partner evidence (signed letters, contracts, invoices) | Traction claims |
| A live product demonstration under the client's control | The product exists and does what is claimed |
| Bank details for an account held in the company's own name only | Money goes to the entity, never to a person or a third party |

A refusal to provide an item is itself a finding: record it in the claims table as
**not verifiable — company declined**.

### Follow-up watch (7 / 30 / 90 days)

| Day | Check | What a change means |
|---|---|---|
| 7 | New CT hosts and look-alike domains (`/watch add`, `impersonation_hunt`) | New infrastructure or a decoy layer during the pitch |
| 30 | Form D filings (EDGAR, form type D) under every entity name; trademark filings (trademark office search) | A filed exemption and related persons — possible naming records; trademark applicant names |
| 90 | First annual report or officer statement due at the registry; repeat the regulator and court searches | Officers named on record; new warnings or actions |

Each re-run records searched key + date, like the first.

### Honesty rail for the brief

- The client brief or executive summary restates every key judgment with **the same likelihood
  term and the same confidence** as the full report. Shorten, never strengthen, never soften,
  never invert a verdict — "unlikely to be a sham (medium confidence)" never becomes
  "legitimate".
- A person below the naming bar (`techniques/username-osint.md` §7.7) is never named in a client
  deliverable and gets no personal identifier — no e-mail, handle, photo or career detail that
  singles them out. Describe them as a candidate by role.
- Claims marked *not verifiable* stay visible in the brief; they are not dropped to make it
  shorter.

---

## Report Export

```
/case-report export pdf      — full structured PDF
/case-report export csv      — findings table
/case-report export json     — machine-readable, API-ready
/case-report export actions  — priority action list only
```

---

## Related Files

- `experience/guided-flows/flow-person-lookup.md` — individual version
- `experience/case-templates/tpl-security-review.md` — domain security focus
- `techniques/username-osint.md` §7.7 — candidate persons and the naming bar
- `techniques/email-osint.md` — stealth-company mailbox prediction
- `techniques/people-records-global.md` — registry craft (formation dating, refused registers, negative results)
