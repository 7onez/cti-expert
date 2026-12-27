# tpl-executive-profile

Leadership research workflow. Builds a sourced profile of a named executive, separating claims
they or their company make from what public records corroborate.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `executive-profile` |
| Category | business |
| Skill tier | Practitioner |
| Duration | 20–30 min |
| Required inputs | Person's name, company |
| Optional inputs | Role title, company domain, public e-mail, LinkedIn/profile URL |
| Output | Profile summary, corroboration table, risk flags |

---

## Activation

```
/template run executive-profile

Inputs:
  Name:         _
  Company:      _
  Role title:   _ (optional)
  Domain:       _ (optional — improves company checks)
  Public email: _ (optional)
```

Flags:
- `--depth quick` — role confirmation and top public footprint only
- `--depth deep` — adds network, history and breach/secret exposure
- `--focus conduct` — public-record, litigation or controversy checks

---

## Phases

### Phase 1 — Identity anchors

Record what uniquely identifies this person before searching: full name, role, company,
approximate tenure, known writing or speaking, public handle. Ask the analyst which of these
are confirmed rather than merely claimed.

```
/subject "{{full_name}}"
/query "{{full_name}}" "{{company}}"
/dork-sweep "{{full_name}} {{company}}" --docs
```

When a LinkedIn or other profile URL is supplied, record it as a lead and verify role and dates
against company filings, official bios or press releases rather than the profile alone.

### Phase 2 — Role and corporate record

```
/sweep {{domain}}
/dork-sweep "{{full_name}}" site:{{domain}}
/query "{{full_name}}" "{{company}}" (appointed OR named OR appointed|leaving)
```

| Check | Healthy | Risk flag |
|-------|---------|-----------|
| Title on company materials | Matches the claimed role | Title only in a third-party database |
| Tenure / dates | Consistent across sources | Contradictory start dates |
| Registry/Director record | Name listed for the company | Name absent where an officer should be recorded |
| Credentials | Degree/certification source exists | Self-asserted only |

Use `/vn-corp`, `/cn-corp` or the relevant local company registry where the company is
registered; record refusal or absence as "not verified", not negative.

### Phase 3 — Digital footprint

```
/username {{handle}} --offline
/google-account {{email}}
/email-permute "{{full_name}}"
/github-osint {{github_user_or_org}}
/meta-transparency {{fb_page_or_ig_handle}}
/filmot subtitles "{{full_name_or_handle}}"
```

Only use the commands whose inputs are known. Validate a profile by cross-links (same photo,
biography, employer, time period) before treating it as the same person. Never merge two people
on a name alone.

### Phase 4 — Contact, breach and exposure

```
/email-deep {{email}}
/phone {{phone}}
/email-hygiene {{domain}}
```

Optionally `/breach-names {{email}}` (XposedOrNot — sends the address to a third party; only
when the analyst asks). Record data classes and dates; do not copy passwords or private
identifiers into the report. A breach hit is exposure history, not misconduct.

### Phase 5 — Network and timeline

```
/crossref
/graph
/timeline "{{full_name}}"
```

Link the executive to the company and any verified co-directors or ventures with `/link-subjects`
only when a source supports the link. Add dated facts to `/timeline`: appointments, filings,
major publications, named roles.

### Phase 6 — Discrepancy and risk screen

| Finding | Severity | Note |
|---------|----------|------|
| Contradicted role or tenure | High | Cite both dates and sources |
| No independent corroboration of key role | Medium | Official bio alone is self-reported |
| Public-record concern (litigation, sanctions, director bans) | High | Quote record and jurisdiction |
| Breach/credential exposure | Low–Medium | Exposure history, not wrongdoing |
| Many same-name individuals | Info | Disambiguation not complete |

Check public threat/scam signals only where a personal or company domain is involved:
`/threat-check {{domain}}` and `/scam-check {{domain}}`. Record the result as a property of the
domain, not of the person, unless evidence connects them.

---

## Output

```
Executive: {{full_name}} — {{role}}, {{company}}
Confirmed (source + date):
  - ...
Claimed / unverified:
  - ...
Risk flags:
  - ...
Confidence in identity merge: HIGH | MEDIUM | LOW
```

Use likelihood language from `handbook/analytic-standards.md` for judgments ("likely",
"unverified") and close with `/validate` and `/report brief`.

---

## Legal and ethical boundary

Public and professional sources only; state purpose and lawful basis when personal data is
processed. Do not infer protected characteristics, health, family details or political views
from names, photos or location data. Public availability is not consent
(`techniques/people-records-global.md`).

---

## Related Files

- `experience/case-templates/tpl-background-check.md` — full individual background check
- `experience/case-templates/tpl-vendor-verify.md` — company checks
- `techniques/people-records-global.md` — registries and public records
- `techniques/social-media-platforms.md` — platform-specific lookup craft
- `techniques/email-osint.md` — e-mail and account checks
- `techniques/github-osint.md` — GitHub identity checks
- `techniques/fx-social-topology.md` — linking accounts
- `handbook/analytic-standards.md` — likelihood and confidence wording
- `handbook/collection-preservation.md` — evidence handling
