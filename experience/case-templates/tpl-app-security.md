# tpl-app-security

Application security analysis workflow. Maps an app's publisher, domain and backend footprint,
runs passive/static checks, and records findings in priority order.

> **Default is passive.** Run no active probing or exploitation. Active testing is done only
> on an app or domain you own or have written permission to test.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `app-security` |
| Category | security |
| Skill tier | Practitioner |
| Duration | 15–20 min |
| Required inputs | App name or domain |
| Optional inputs | Store URL, package ID, App Store numeric ID, APK/IPA file, platform |
| Output | Security findings table with severity and next steps |

---

## Activation

```
/template run app-security

Inputs:
  App name:     _
  Domain:       _ (optional if store ID/package given)
  Package / ID: _ (optional — Play package, App Store id, or bundle ID)
  Package file: _ (optional — local APK / IPA / asar)
  Platform:     _ (optional — web | android | ios | desktop)
```

Flags:
- `--depth quick` — store listing, publisher and domain surface
- `--depth deep` — adds binary/package analysis, leak and cloud checks
- `--authorized` — note that active checks are permitted; still run them separately and record each

---

## Phases

### Phase 1 — Store identity and publisher

```
/app-developer {{package_or_app_id}}
/query "{{app_name}}"
/sweep {{domain}}
```

From the store listing and `/app-developer`, record: app name, package/bundle ID, developer
display name, developer legal name, address, e-mail, website, and other apps from the same
account. A mismatch between the stated company and the store's legal developer name is a finding
to verify, not proof of fraud.

### Phase 2 — Web and backend surface

```
/sweep {{domain}}
/techstack {{domain}}
/subdomain {{domain}}
/dns-history {{domain}}
/cert-history {{domain}}
/visitors {{domain}}
/competitors {{domain}}
/impersonate {{domain}}
/pssl {{domain}}
```

Check the domain's hosting, CDN, analytics IDs, subdomains (admin, staging, API), historical DNS
and certificate changes (`/cert-history`), and lookalike domains (`/impersonate`). A staging or
admin subdomain is a **surface** finding; do not probe it actively without authorization.

### Phase 3 — Package and static evidence (deep mode)

For a local package file or a store download:

```
/binary {{package_file}}
/container-registry {{namespace_or_image}}
```

For an Android APK, score its permissions:

```
uv run scripts/apk_permission_scope.py {{apk_or_manifest}}
```

Record the package name, signing certificate hash, permissions and any embedded hosts or API
endpoints from `/binary`. Static extraction does not execute the app; do not install unknown
packages on the analyst's machine.

### Phase 4 — Cloud, SaaS and identity fabric

```
/saas-map {{domain}}
/msftrecon {{domain}}
/appliance-scan {{domain}}
```

These are passive lookups of DNS tenancy tokens, identity provider configuration, GraphQL/API
specs and edge/VPN appliances. Record which services are exposed only where a current evidence
source supports it; a DNS token may be stale.

### Phase 5 — Leaks and public exposure

```
/secrets {{domain}}
/dork-sweep {{domain}} --filetype
/dork-sweep {{domain}} --docs
/docleak {{domain}}
```

Look for API keys, `.env` or config files, source maps, public documents with staff names or
internal hostnames, and paste-site leaks. Treat every secret as a sensitive lead: record a masked
value and its source, never paste the live secret into the report.

### Phase 6 — Component vulnerability context

```
/vuln-check {{product_or_version}}
```

Take component and version strings from `/techstack`, `/binary` or the app's public about page,
then look them up. Quote the observed version and the source of that observation. A version match
is a lead until the vendor advisory/CVE entry and attack preconditions are checked; use
`techniques/fx-edge-appliance-recon.md` for appliance patch lag and
`handbook/severity-tiers.md` for response priority.

### Phase 7 — Findings table

| Severity | Rule | Example |
|----------|------|---------|
| **Critical** | Exposed live secret or direct admin takeover path with supporting evidence | Admin panel publicly indexed |
| **High** | Sensitive data exposure or strong elevation/movement aid | `.env` or customer export reachable |
| **Medium** | Misconfiguration or weak control requiring another step | Staging host exposed, missing security headers |
| **Low / Info** | Surface note with little immediate risk | Public analytics ID, old framework hint |

For each finding record: evidence URL/file, date observed, title, severity, confidence and next
step. Separate **confirmed** (direct evidence) from **unverified lead** (needs manual or
authorized active check).

---

## Output

```
App: {{app_name}} — {{platform}}
Publisher (store): ...
Domain: {{domain}}

Findings:
  [Critical] ... — evidence ... — next step ...
  [High]     ...
  [Medium]   ...
  [Low]      ...

Unverified leads:
  - ...
```

Record findings with `/record-finding`, run `/validate`, and close with `/report brief` (or
`/report html` for the full report). For an actively tested engagement, keep a separate log of
every request made and check `/egress-report` afterwards.

---

## Related Files

- `techniques/apk-permission-scope.md` — Android permission scoring
- `techniques/dependency-audit.md` — dependency and component checks
- `techniques/cloud-audit.md` — cloud exposure checks
- `techniques/fx-saas-identity-recon.md` — SaaS tokens and IdP fingerprint
- `techniques/fx-edge-appliance-recon.md` — KEV escalation and patch lag
- `experience/case-templates/tpl-security-review.md` — domain-focused security review
- `handbook/severity-tiers.md` — severity language
- `techniques/domain-advanced.md` — domain and archive checks
