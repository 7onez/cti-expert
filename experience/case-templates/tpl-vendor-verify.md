# tpl-vendor-verify

Supplier verification workflow. Produces a Pass / Review / Fail verdict with cited evidence and flags.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `vendor-verify` |
| Category | business |
| Skill tier | Practitioner |
| Duration | 10–15 min |
| Required inputs | Supplier name, domain |
| Optional inputs | Country, claimed registration number, services supplied, contract value |
| Output | Pass / Review / Fail verdict, matched evidence, red flags |

---

## Activation

```
/template run vendor-verify

Inputs:
  Supplier name:  _
  Domain:         _
  Country:        _ (optional — improves registry lookup)
  Claimed reg #:  _ (optional)
  Services:       _ (optional)
```

Flags:
- `--depth quick` — registry, domain and reputation only (5–8 min)
- `--depth deep` — adds people, history and supplier-risk links
- `--focus payment` — adds bank/payment details checks (`/iban` when supplied)

---

## Phases

### Phase 1 — Legal existence

**Goal:** confirm the supplier is a registered entity whose legal name matches what was claimed.

| Signal | Healthy | Risk flag |
|--------|---------|-----------|
| Registry record | Exact legal name and number | No record, or name mismatch |
| Registration age | 2+ years | Under 6 months |
| Status | Active / good standing | Dissolved / suspended |
| Address | Operating address | Virtual office / PO box only |
| Ownership | Named person or company | Opaque nominee chain |

```
/sweep {{domain}}
/query "{{supplier_name}}" (registration OR "company number" OR "business registration")
/dork-sweep "{{supplier_name}}" --docs
```

Use `/vn-corp` (Vietnam), `/icp` (PRC ICP filing), `/cn-corp` (PRC company) where relevant;
for other countries search the official company register and record the register name, URL and
lookup date. A register that refused or challenged the lookup is a manual follow-up, never
"No record" (`techniques/people-records-global.md`, *Registry craft*).

### Phase 2 — Domain and infrastructure

```
/sweep {{domain}}
/liveness {{domain}}
/dns-history {{domain}}
/cert-history {{domain}}
/techstack {{domain}}
/visitors {{domain}}
/traffic {{domain}}
/takedown-watch {{domain}}
/impersonate {{domain}}
```

| Check | Question |
|-------|----------|
| Domain age | Does the registration date match the claimed trading history? |
| Nameservers / mail host | Do they fit the claimed country and size? |
| Certificate history | Any unrelated brands or sharp changes (`/cert-pivot {{domain}}`)? |
| Lookalikes | Are there typosquats or parked copies of the domain? |
| Traffic | Is there real traffic, or only a landing page? |

A domain younger than the claimed business, or a website with no link to the legal entity,
is a material flag even when the registry record exists.

### Phase 3 — Contact and reputation

```
/email-hygiene {{email}}
/email-deep {{email}}
/threat-check {{domain}}
/scam-check {{domain}}
```

`/breach-deep {{domain}}` adds breach/stealer context when keyed sources are available; run
`/breach-names {{email}}` only when the analyst permits sending the address to XposedOrNot.
Record whether a clean result means "checked, no hit" or "source not consulted" — the two are
not the same.

### Phase 4 — Supplier-side risk (deep mode)

```
/saas-map {{domain}}
/msftrecon {{domain}}
```

If the supplier already provides services to the subject, run `/suppliers <case> --subject <apex>`
and read the risk as "risk to the subject through the supplier", never as proof of compromise
(`techniques/fx-supplier-exposure.md`).

### Phase 5 — Evidence log and verdict

Log each claim as one row: **claim · source URL · retrieved date · supports / contradicts /
unverified**. Record findings with `/record-finding`, then:

| Verdict | Rule |
|---------|------|
| **Pass** | Registry matches; domain fits the claimed history; contact routes to the entity; no open threat signal |
| **Review** | One material gap, a contradictory record, or only social profiles as proof |
| **Fail** | No legal entity; identity mismatch; newly registered domain held by someone else; active scam/threat hit |

A `Review` is not an accusation: name the missing evidence and what would close it.

---

## Output

```
Supplier: {{supplier_name}} ({{domain}})
Verdict: PASS | REVIEW | FAIL
Confidence: HIGH | MEDIUM | LOW

Matched evidence (source + date):
  - ...

Open flags (with the check that would clear each):
  - ...
```

Run `/validate` and close with `/report brief` (or `/report html` for the full report).

---

## Related Files

- `experience/case-templates/tpl-due-diligence.md` — full company due diligence
- `experience/case-templates/tpl-breach-check.md` — supplier-domain exposure
- `techniques/domain-advanced.md` — domain and archive checks
- `techniques/fx-supplier-exposure.md` — supplier risk to the subject
- `techniques/people-records-global.md` — registry lookup craft
- `handbook/severity-tiers.md` — severity / response tiers
