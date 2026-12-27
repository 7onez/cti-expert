# tpl-tenant-screen

Rental applicant review. Checks an applicant's stated identity, address history, contacts and
employment claims against public sources, and produces a screening summary.

> **Scope disclaimer.** This is an OSINT screening aid from public sources, not a consumer
> report under the Fair Credit Reporting Act (or local equivalent) and not legal advice. Obtain
> the applicant's consent before searching, apply local fair-housing and data-protection law,
> and do not infer protected characteristics (race, religion, nationality, health, family
> status, etc.) from names, photos or location.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `tenant-screen` |
| Category | individual |
| Skill tier | Practitioner |
| Duration | 15–25 min |
| Required inputs | Legal name, location |
| Optional inputs | E-mail, phone, current/previous address, employer, references, handle |
| Output | Screening report with three-level recommendation and cited flags |

---

## Activation

```
/template run tenant-screen

Inputs:
  Legal name:       _
  Location:         _ (city / state / country)
  E-mail:           _ (optional)
  E-mail domain:    _ (optional — for domain checks)
  Phone:            _ (optional)
  Claimed employer: _ (optional)
  Prior addresses:  _ (optional)
```

Flags:
- `--depth quick` — identity + contact + address history only
- `--depth deep` — adds employment, online footprint and document history

---

## Phases

### Phase 1 — Identity and consent record

Record that consent was given (date, scope, what was searched) and the applicant-supplied
identifiers. Confirm that name, address and employer are stated **by the applicant**; do not
invent details from a namesake.

```
/subject "{{legal_name}}"
/register "{{legal_name}}"
```

When the applicant supplied identity documents, note that you reviewed what was supplied; this
template does not authenticate government IDs unless a document-forensics pass is added.

### Phase 2 — Contact and e-mail footprint

```
/email-hygiene {{email}}
/email-deep {{email}}
/phone {{phone}}
/sweep {{email_domain}}
```

- `/email-hygiene` grades the e-mail domain (SPF/DKIM/DMARC, MX, reputation). A low score is
  useful context but not a tenancy risk by itself.
- `/email-deep` returns linked accounts and breach context. Record breach dates and data
  classes; do not print passwords.
- `/phone` reports carrier and line type. A VoIP number is not disqualifying; note it as
  "type reported: VoIP" only.
- `/breach-names {{email}}` is optional (XposedOrNot receives the address); disclose before use.

### Phase 3 — Public records and address history

Use the region guides in `techniques/people-records-global.md`:

```
/query "{{legal_name}}" "{{location}}"
/dork-sweep "{{legal_name}} {{location}}" --docs
```

| Check | Source to record |
|-------|------------------|
| Name variations / aliases | Public profiles, court/registry indexes |
| Address stability | Public records, previous-address claims, reverse-index evidence |
| Public civil records | Court/registry portals for the jurisdiction |
| Negative checks | Record "no public record found" only after recording the searched source and date |

A records site may refuse automated access; record that as a manual follow-up, not "no record".

### Phase 4 — Employment and income claims

Applicant-provided employer details are verified against the employer's own footprint:

```
/liveness {{employer_domain}}
/sweep {{employer_domain}}
/techstack {{employer_domain}}
/dork-sweep "{{legal_name}}" "{{employer_name}}"
```

| Claim | Check | Result |
|-------|-------|--------|
| Employer exists | Domain and registration/website match the stated company name | ... |
| Person listed | Public staff page, profile or announcement names them | ... |
| Title / dates | Consistent across sources | ... |

Never contact the employer or references without the analyst's instruction. Income and rental
history documents are reviewed as submitted; mark anything unverified as "applicant-supplied".

### Phase 5 — Public online presence (optional)

Only where the applicant provides a handle or profile, and only public content:

```
/username {{handle}} --offline
/meta-transparency {{fb_page_or_ig_handle}}
/github-osint {{username}}
```

Do not use inferred demographic details in the decision. Record only material consistency
findings (for example, a claimed employer contradicted by a current profile).

### Phase 6 — Discrepancy scan

```
/threat-check {{email_domain}}
/scam-check {{email_domain}}
```

Check the applicant-related domain only if the applicant supplied one. Distinguish namesake
hits from the applicant by location, age or middle initial. Absence of results is common for
private individuals and is not a negative.

### Phase 7 — Screening summary

| Category | Status | Evidence |
|----------|--------|----------|
| Identity | Matched / Partial / Unverified | source + date |
| Address history | Consistent / Gap / Contradicted | ... |
| Contact details | Consistent / New / Unverified | ... |
| Employment claim | Confirmed / Partial / Unverified | ... |
| Public-record flags | None found / Item (severity) | ... |
| References | Provided / Missing | analyst-provided list |

| Recommendation | Rule |
|----------------|------|
| **Proceed** | Identity and key claims corroborated; no unexplained material gap |
| **Review** | One material gap or an unverified key claim; state the follow-up |
| **Insufficient / Hold** | Identity or employment cannot be corroborated from supplied information |

Use the applicant's words and sources as evidence; do not treat a negative public search as a
false statement.

---

## Output

```
Applicant: {{legal_name}} ({{location}})
Recommendation: PROCEED | REVIEW | INSUFFICIENT
Confidence: HIGH | MEDIUM | LOW

Claims verified / unverified:
  - ...
Flags (relevance, not protected characteristics):
  - ...
```

Run `/validate`, then `/report brief` if a summary is shared with the letting agent or landlord.

---

## Related Files

- `experience/case-templates/tpl-background-check.md` — full individual background check
- `techniques/people-records-global.md` — public records and registry craft
- `techniques/email-osint.md` — e-mail and domain checks
- `techniques/phone-osint.md` — phone checks
- `techniques/fx-breach-discovery.md` — breach context
- `handbook/analytic-standards.md` — likelihood and confidence wording
