# tpl-source-verify

News source assessment. Rates a publisher and/or a specific article on transparency, stability,
authorship, sourcing and corroboration.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `source-verify` |
| Category | media |
| Skill tier | Practitioner |
| Duration | 8–12 min |
| Required inputs | Source URL or name |
| Optional inputs | Specific article URL, author name, claim to check |
| Output | Credibility score 0–100 and a letter grade, with evidence |

---

## Activation

```
/template run source-verify

Inputs:
  Source URL / name: _
  Article URL:       _ (optional — for a single-article check)
  Claim to verify:   _ (optional)
```

Flags:
- `--depth quick` — domain, ownership and article checks
- `--depth deep` — adds archive history and claim corroboration
- `--article-only` — judge one article without grading the outlet as a whole

---

## Phases

### Phase 1 — Identify the publisher

```
/sweep {{domain}}
/query "{{source_name}}"
/dork-sweep "{{source_name}}" --docs
```

Record: legal owner/publisher, registered address, contact details, named editorial leadership,
ownership/funding disclosure, and how long the outlet claims to have operated. Use company
registries where available; note a register refusal as "not verified".

### Phase 2 — Domain and infrastructure stability

```
/liveness {{domain}}
/dns-history {{domain}}
/cert-history {{domain}}
/techstack {{domain}}
/traffic {{domain}}
/visitors {{domain}}
/takedown-watch {{domain}}
/impersonate {{domain}}
```

| Check | Signal |
|-------|--------|
| Domain age | Compare with claimed history; newly registered outlet is a caution |
| DNS/cert history | Stable history is normal; recent transfer or proxy changes are questions |
| Hosting/tech | Off-the-shelf CMS is not disqualifying; no about/contact page is a gap |
| Traffic | Real audience vs. near-zero traffic for a claimed major outlet is a question |
| Lookalikes | Typosquats of the outlet's name can cache as fake sources |

`/threat-check {{domain}}` and `/scam-check {{domain}}` add reputation context. Record a
no-source result honestly (not checked = unknown, not clean).

### Phase 3 — Editorial transparency

Use the publisher's own pages and archive history:

```
/snapshots {{about_or_contact_url}}
/archive-harvest {{domain}}
/source-check
```

Check for: about/ownership page, contact address, masthead with named editors, corrections
policy, advertising/sponsorship disclosure, author pages, and public archive. Record each as
present/absent with URL. A site that hides ownership or changes its name/domain often is a flag
(`/takedown-watch {{domain}}`).

### Phase 4 — Article-level checks

For a specific article:

1. Byline: is the author named, with a page and history? Use `/username` / `/query` when a
   handle is given (public sources only).
2. Dates: publication and update dates present and consistent?
3. Links: use `/source-check` to see which cited URLs resolve; note dead or redirecting sources.
4. Sources: primary documents, named experts, official records vs anonymous claims. Separate a
   direct quote from a paraphrase and a claim from a confirmed fact.
5. Images: run `/reverse-image {{image_url}}` on any photo that carries the story; an unrelated
   or older photo weakens the article's visual evidence.
6. Documents/video: `/docmeta {{url}}` on linked PDFs; `/c2pa {{file}}` when a local image/video
   exists; `/filmot subtitles "{{phrase}}"` for YouTube claims if a video is cited.
7. Google Docs: `/gdoc {{url}}` extracts owner metadata when a public Google document is cited.

### Phase 5 — Claim corroboration (deep mode)

For one or two key claims:

```
/query "{{claim}}"
/crossref
/timeline "{{claim_or_event}}"
```

Look for independent reporting, primary data and official statements. A later article copying
the original is not independent corroboration — note the direction of reuse.

### Phase 6 — Credibility score

Score each dimension 0–20 (total 100). If a dimension cannot be assessed, mark it N/A and say so
instead of scoring it zero.

| Dimension | Points | What earns the points |
|-----------|--------|-----------------------|
| Ownership & transparency | 20 | Named owner, funds, editorial leadership and contact |
| Domain & contact stability | 15 | Established domain, stable history, matching contact |
| Authorship & bylines | 15 | Named authors with traceable history |
| Sourcing & primary evidence | 25 | Original documents, named sources, linked evidence |
| Corrections & updates | 10 | Date/update stamps, correction policy and visible corrections |
| Track record & corroboration | 15 | Independent confirmation of past/current claims |

| Score | Grade |
|-------|-------|
| 85–100 | A — strong |
| 70–84 | B — good |
| 55–69 | C — mixed |
| 40–54 | D — weak |
| < 40 | F — poor |

Assign **Unknown / ungraded** when the essential sources are missing or inaccessible (for
example, no about page and no history). Do not let a missing source count as a negative fact.

### Phase 7 — Verdict

```
Outlet: {{source_name}} ({{domain}})
Grade: A | B | C | D | F | Unknown — score N/100
Article verdict: reliable | mixed | caution | unknown

Evidence for grade:
  - ...
Open questions:
  - ...
```

Keep outlet reputation separate from a single article's quality. Use likelihood language from
`handbook/analytic-standards.md`; say "evidence not found" rather than "fabricated".

---

## Related Files

- `techniques/fx-visitor-intelligence.md` — analytics and ownership hints
- `techniques/fx-image-verification.md` — image provenance checks
- `techniques/domain-advanced.md` — domain and archive checks
- `experience/case-templates/tpl-content-trace.md` — origin of a text or image
- `handbook/analytic-standards.md` — likelihood and confidence language
