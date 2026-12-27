# tpl-dating-verify

Online connection check. Tests whether a dating/online contact's story, photos and accounts are
consistent, and flags catfish or romance-scam indicators.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `dating-verify` |
| Category | individual |
| Skill tier | Practitioner |
| Duration | 15–20 min |
| Required inputs | Name or handle, platform |
| Optional inputs | Profile URL, photos, phone, e-mail, claimed city/age/job |
| Output | Low / Medium / High risk assessment with cited evidence |

---

## Activation

```
/template run dating-verify

Inputs:
  Name or handle: _
  Platform:       _
  Profile URL:    _ (optional)
  Photos:         _ (optional — original files preferred)
  Phone / e-mail: _ (optional)
  Claimed facts:  _ (location / age / job, optional)
```

Flags:
- `--depth quick` — profile, handle and reverse-image check
- `--depth deep` — adds domain/phone/email history and timeline

---

## Phases

### Phase 1 — Preserve what was given

Save the profile URL, screenshots, messages and original image files before anything changes or
the profile is deleted. Use `/snapshots {{profile_url}}` for a public web profile (it never
touches the target). Record where every artifact came from and when.

If the contact sent links, treat the domains as untrusted and check them passively before
opening them with an identity-bearing browser. `/opsec` lists the egress rules.

### Phase 2 — Identity and profile footprint

```
/username {{handle}} --offline
/query "{{name}}" "{{claimed_location}}"
/dork-sweep "{{name}} {{claimed_location}}" --docs
```

Platform-specific checks where applicable:

- Facebook page or Instagram handle: `/meta-transparency {{page_or_handle}}` (account creation,
  name changes, admin country, linked accounts — all dates, not proof of identity).
- GitHub: `/github-osint {{username}}` when technical accounts are claimed.
- Telecom claims: `/phone {{phone}}` if a number was supplied.

A profile with no history, no second platform and a name that matches thousands of people is
**unverified**, not necessarily false.

### Phase 3 — Photo and image checks

```
/reverse-image {{image_url_or_file}}
/docmeta {{image_url_or_file}}
/c2pa {{image_file}}
```

1. Run reverse image search on every distinctive photo (portrait, background, vehicle, pet).
2. Record the **earliest** occurrence and its context. A portrait that appears in news, stock
   photos, or another person's account is a high-risk flag.
3. Compare `/docmeta` fields with the claimed device/date/location; EXIF is often stripped on
   social uploads, so absence proves nothing.
4. `/c2pa` (where present) reports a Content Credentials manifest; absent means nothing on most
   platforms.
5. Face-search results are leads, never identifications
   (`techniques/image-forensics-and-face-search.md`).

### Phase 4 — Contact and domain checks

```
/phone {{phone}}
/email-deep {{email}}
/email-hygiene {{email}}
/sweep {{domain}}
/scam-check {{domain}}
/threat-check {{domain}}
```

`/breach-names {{email}}` is optional and sends the address to XposedOrNot; mention this to the
analyst first. A breach hit is exposure history, not proof of deception. For a domain claimed by
the contact, check creation date with `/sweep`, history with `/dns-history`, and impersonation
risk with `/impersonate {{domain}}`.

### Phase 5 — Consistency and timeline

Build one row per claim made by the contact:

| Claim | What was supplied | What the record shows | Status |
|-------|-------------------|-----------------------|--------|
| Name / age | profile | public sources | matches / conflicts / unknown |
| City | text | photos, phone, sources | ... |
| Job / employer | text | `/sweep` employer domain, public profiles | ... |
| Relationship status | text | public profiles / pages | ... |
| Photos | supplied | reverse-image earliest use | ... |

```
/timeline "{{name_or_handle}}"
/crossref
```

A conflict in one low-weight detail is a prompt to recheck; two material conflicts (photo from
another person + claimed city contradicted) raise the risk level.

### Phase 6 — Risk assessment

| Risk | Rule | What it means |
|------|------|---------------|
| **Low** | Every material claim the analyst checked is consistent; images have no conflicting origin; no unsolicited financial ask | Still not proof of real-world identity |
| **Medium** | Some claims unverifiable; photo has no provenance; contact details are new; thin account history | Ask for a live call or independent corroboration |
| **High** | Contradicted claims, reused photo from another person, refused calls, or requests for money/crypto/gift cards/remote access | Treat as probable deception until explained |

Romance-scam indicators (record them as observations, not verdicts): rapid emotional escalation,
refusal to video-call, sob story then urgent money request, investment/crypto coaching, gift
cards, a courier or customs fee. One indicator alone is not proof; several together raise risk.

---

## Output

```
Contact: {{name_or_handle}} on {{platform}}
Verdict: CONSISTENT | UNVERIFIED | CONTRADICTED | INSUFFICIENT
Risk: LOW | MEDIUM | HIGH
Confidence: HIGH | MEDIUM | LOW

Supporting evidence (source + date):
  - ...
Contradictions / open questions:
  - ...
```

Close with `/validate` and `/report brief` if a shareable summary is wanted. Keep the subject's
details out of public channels.

---

## Related Files

- `experience/case-templates/tpl-image-check.md` — full image authenticity check
- `experience/case-templates/tpl-background-check.md` — full individual background check
- `techniques/fx-image-verification.md` — provenance, EXIF, C2PA, shadow checks
- `techniques/image-forensics-and-face-search.md` — reverse-image tools and face-search caveats
- `techniques/username-osint.md` — handle enumeration
- `techniques/email-osint.md` — e-mail and domain checks
- `techniques/phone-osint.md` — phone number checks
- `techniques/fx-geolocation.md` — location corroboration
- `handbook/opsec-checklist.md` — safe browsing and protecting your own identity
- `handbook/analytic-standards.md` — likelihood language
