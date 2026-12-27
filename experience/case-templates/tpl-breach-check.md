# tpl-breach-check

Data exposure check. Summarises what public breach, paste, document and credential-leak sources
show about an e-mail or domain, with severity and concrete follow-ups.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `breach-check` |
| Category | security |
| Skill tier | Practitioner |
| Duration | 5–10 min |
| Required inputs | Domain or e-mail |
| Optional inputs | Role / scope (individual or organisation), known staff e-mails |
| Output | Exposure summary, severity table, remediation actions |

---

## Activation

```
/template run breach-check

Inputs:
  Domain or e-mail: _
  Scope:            individual | organisation
  Staff e-mails:    _ (optional — organisation scope)
  Consent / lawful basis: _ (for an individual's e-mail)
```

Flags:
- `--depth quick` — e-mail breach names + domain hygiene only
- `--depth deep` — adds paste, repository, document and stealer-log sources
- `--staff` — for an organisation, include the supplied staff selectors

---

## Phases

### Phase 1 — Scope and disclosure

Confirm whose e-mail is being searched and why. Some checks send the selector to a third party:

| Command | Sends selector to |
|---------|-------------------|
| `/breach-names {{email}}` | XposedOrNot |
| `/reverse-image` / WebSearch flows | engine / provider |
| `/email-deep {{email}}` | configured vendors |

Mention the disclosure to the analyst before running `/breach-names`. Do not include passwords,
full PII or unmasked third-party e-mails in a shared summary without need.

### Phase 2 — E-mail breach history

```
/breach-names {{email}}
/breach-deep {{email}}
/email-deep {{email}}
```

Record for each hit: **breach name · date · data classes · source consulted**. A "not found"
result means this source has no entry; note sources not consulted (for example missing API
keys) explicitly instead of treating them as clean.

### Phase 3 — Domain exposure (organisation scope)

```
/email-hygiene {{domain}}
/subdomain {{domain}}
/msftrecon {{domain}}
/saas-map {{domain}}
/visitors {{domain}}
/dork-sweep {{domain}} --filetype
/dork-sweep {{domain}} --docs
/docleak {{domain}}
```

Look for: personal e-mail addresses in public documents, mail/DNS hygiene gaps, exposed staging
or admin hosts, SaaS tenancy tokens, and document hosts that leak staff names or internal paths.

### Phase 4 — Repository, paste and secret leaks

```
/secrets {{domain}}
/github-osint {{org_or_repo}}
```

When `/secrets` or GitHub results include credentials, record the source URL and a masked hint
(prefix/length, never the full secret). If you have stealer-log folders in hand, read
`techniques/stealer-log-analysis.md` and tag corporate SaaS rows; do not upload logs anywhere
without the analyst's instruction.

### Phase 5 — Severity assessment

Use the exposure severity table from `techniques/fx-breach-discovery.md`:

| Data class | Severity | Priority action |
|------------|----------|-----------------|
| E-mail only | LOW | Monitor for phishing |
| E-mail + hashed password | MEDIUM | Assess hash strength |
| E-mail + plaintext password | HIGH | Check reuse across services |
| Full PII (name, DOB, address) | HIGH | Cross-reference active accounts |
| Financial or government ID | CRITICAL | Incident-response protocol |
| Active infostealer hit | CRITICAL | Terminate sessions, rotate credentials |

Keep this relative: several LOW hits are not CRITICAL. Escalate when a credential is **plaintext**,
reused, or attached to a **currently active** service.

### Phase 6 — Actions

For each affected account or service, list the concrete follow-up:

- rotate to a unique password (never reuse);
- enable MFA / passkeys;
- revoke active sessions and API tokens;
- check mailbox forwarding and filter rules;
- warn affected staff about phishing referencing the leaked context;
- close hygiene gaps (`/email-hygiene` findings: SPF, DKIM, DMARC, MX).

Re-run `/breach-names` / `/breach-deep` on affected addresses only after the remediation date
if the analyst wants a before/after record.

---

## Output

```
Selector: {{email_or_domain}} ({{individual_or_org}})
Breaches: N (sources consulted: ...)
Highest severity: CRITICAL | HIGH | MEDIUM | LOW

| Breach / source | Date | Data class | Severity | Action |
| ...             | ...  | ...        | ...      | ...    |

Unchecked / unavailable sources:
  - ...
```

Record findings with `/record-finding`, run `/validate`, and issue `/report brief` (or
`/report html` for the full report).

---

## Related Files

- `techniques/fx-breach-discovery.md` — exposure sources and severity table
- `techniques/stealer-log-analysis.md` — infostealer log triage
- `techniques/email-osint.md` — e-mail footprint checks
- `techniques/fx-document-leak-hunt.md` — document leak platforms
- `techniques/secret-scanning.md` — repository secret checks
- `experience/case-templates/tpl-vendor-verify.md` — supplier-domain exposure check
- `techniques/fx-supplier-exposure.md` — third-party risk from breaches
