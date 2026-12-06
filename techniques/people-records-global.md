# Public people records — global corroboration

## Purpose and evidence boundary

Use public civil, court, electoral and corporate records to corroborate a specific,
lawful identity claim, not to build indiscriminate dossiers. Coverage, access and publication
rules vary by jurisdiction and date; a search returning nothing is not evidence of absence.
Names alone never identify a person. Compare record dates, jurisdiction and independently
held identifiers; distinguish residential addresses from service/registered-office addresses.

All account, officer and relative associations remain `rung: "lead"` with a `caveat`, even
when a record explicitly states a relationship. Record claim, source URL, access date,
record date and relationship status separately. Never write these associations as KB
`add_edge` identity edges or `operator_lead` entries. Direct records can corroborate a
field; they do not prove that a web account belongs to the recorded person.

## Public sources by region

| Region | Public source / access path | What it may corroborate | Limits and interpretation |
|---|---|---|---|
| UK | [FreeBMD](https://www.freebmd.org.uk/) and the [GRO certificate/index service](https://www.gro.gov.uk/gro/content/certificates/) | Birth registration district/quarter, surname, mother's maiden surname where indexed; death age may constrain birth year; marriage index may supply spouse leads | Index coverage varies and registration is not exact birthplace/date. GRO access may require registration or payment. Order restricted certificates only through lawful entitlement, never pretexting. |
| UK | [1939 Register guidance](https://www.nationalarchives.gov.uk/help-with-your-research/research-guides/1939-register/), with licensed access through [FamilySearch](https://www.familysearch.org/) or [Ancestry](https://www.ancestry.co.uk/) where available | Historical household, address, occupation and recorded birth date; later surnames may aid maiden-name comparison | Principally England and Wales, not a UK-wide modern address index. Closed/redacted entries and provider access restrictions apply; transcription errors and historic household membership require context. |
| UK | [192.com](https://www.192.com/), legally available electoral-roll extracts, and [official register access guidance](https://www.gov.uk/electoral-register) | Dated address history, electoral registration and possible co-resident surname leads | The full register has restricted uses; the open register excludes opt-outs. No exact DOB or kinship follows from co-residence; never circumvent access or reuse restrictions. |
| UK | [Companies House](https://find-and-update.company-information.service.gov.uk/) officer records via `corp_registry` | Public officer DOB month/year, appointment dates and service-address history | Do not infer a full DOB or home address. Officers remain leads; same-name appointments and shared agents can mislead. |
| US | State vital-record offices via [CDC directory](https://www.cdc.gov/nchs/w2w/index.htm) | Public historic birth/death/marriage indexes may corroborate birth year/place and named relatives | No national unrestricted live-person vital-record search; state closure periods and certificate entitlement vary. Restricted records are not a collection fallback. |
| US | Public obituaries, including [Legacy](https://www.legacy.com/) and original publisher pages | Stated age, birthplace, surviving relatives and dated residence references | Family-submitted text can be wrong; locate the original, distinguish namesakes, and minimise incidental relatives. |
| US | State/local voter rolls where legally public, using the responsible election office | Registration/address history and age/year only if lawfully published | Access, redistribution and permitted uses differ by state; some jurisdictions prohibit non-election use. Do not acquire protected fields. |
| US | [PACER](https://pacer.uscourts.gov/) and official state court portals | Party names, case dates and explicitly stated residence/relationship facts | PACER requires an account and may charge fees; sealed/redacted material stays off limits. Allegations are not findings; party-name matches are leads. |
| US | Official county assessor/recorder/property portals | Dated property ownership, deeds and mailing-address history | Owner may be a trust/entity, mailing address need not be residence, and property co-ownership does not prove kinship. Respect protected-address exclusions. |
| EU | Official national gazettes, e.g. [Bundesanzeiger](https://www.bundesanzeiger.de/) and [BODACC](https://www.bodacc.fr/) | Corporate appointments, insolvency notices, business/service addresses and dated name variants | Coverage is publication-specific, not a general civil register; do not assume DOB, household or relatives are available. National privacy rules apply alongside GDPR. |
| Global | [FamilySearch](https://www.familysearch.org/), [BillionGraves](https://billiongraves.com/) and [Find a Grave](https://www.findagrave.com/) | Historical birth/death years, places, memorial inscriptions and proposed family links | Access may require login/onsite viewing. User trees and memorial edits are not official records; corroborate with an underlying image or civil record and consider living relatives' privacy. |
| Global | Official national company registries via `corp_registry`; official judiciary court portals | Dated office holdings, public service addresses and relationships expressly stated in records | An officer is a lead, not an operator identity. Registry fields and jurisdiction support vary; a court party is not necessarily liable or convicted. |
| SEA — Thailand | [DBD DataWarehouse](https://datawarehouse.dbd.go.th/) and [Royal Gazette](https://ratchakitcha.soc.go.th/) | Corporate registrations, disclosed officers/business addresses and official dated notices | DBD is a company source, not unrestricted personal civil records. Thai transliteration, entity changes, login/CAPTCHA and public-field restrictions require manual review. |
| SEA — Vietnam | `vn_corp` and the [court judgments portal](https://congbobanan.toaan.gov.vn/) | Business representative/address leads; public judgments may explicitly state biographical or relationship facts | `vn_corp` uses registry mirrors: check provenance and dates. Published judgments may anonymise names and identifying fields; do not reconstruct protected identities or treat allegations as findings. Search craft, ID-number structure and the tax register: [Vietnam](#vietnam--judgments-id-numbers-tax-register-mlm-licences). |
| SEA — Philippines | [SEC](https://www.sec.gov.ph/) public corporate disclosures and [PhilGEPS](https://www.philgeps.gov.ph/) procurement notices | Officers/business addresses where disclosed; supplier representatives and dated business location | Neither is an open personal civil registry. Public access, fees and document availability differ; procurement contacts do not establish private household or kinship. |

## Organisation-to-person discovery queries

`dork_builder` emits the following families for a domain or company name. It never runs
queries, fetches result pages or treats a result as evidence. Severity is potential
exposure if a hit exists, not confidence. Public staffing/hiring/profile queries are LOW;
existing document-leak families retain their separate severity scale.

| Family | What it reveals | Reading constraint |
|---|---|---|
| `staff_emails` | Offsite `"@example.com" -site:example.com`, PDF/XLSX email mentions, and LinkedIn profile mentions can reveal public staff names/contact details | Domain templates require a domain; company names get LinkedIn mentions without inventing an email domain. Verify current employment and mailbox attribution independently. |
| `jobs` | LinkedIn Jobs, Indeed, Glassdoor, JobStreet, OnlineJobs.ph, Kalibrr, JobsDB, VietnamWorks, TopCV, Infostud, Naukri, StepStone and Seek; generic careers/hiring mentions | Hiring geography and internal tools in job specs are useful contextual leads. Check posting date, recruiter/agency reposts and whether the employer actually authored the vacancy. |
| `freelancer_profiles` | Upwork, Fiverr, Freelancer, OnlineJobs and tutor/teacher marketplaces (Preply, italki, Superprof) | Self-declared client work, staff names and teaching locations are claims, not verified employment. |
| `company_socials` | Facebook, Instagram, TikTok, YouTube and public Telegram mentions | Company mentions, claimed official accounts and staff tags do not prove account control or identity. |

Example: `python3 scripts/osint/dork_builder.py 'Company A Ltd' --pretty`.
For a domain, `python3 scripts/osint/dork_builder.py example.com --pretty` adds domain-only
staff-email templates. Open any emitted query manually only when lawful and relevant.

Username numeric suffixes are still weaker: `username_enum --offline` emits `rung: "hint"`
interpretations with caveats. A number could be a jersey number, graduation year,
account-creation year or lucky number. Never import a suffix interpretation as a DOB.

## Registry craft — dating, refused registers, negative results

### Dating a company from a sequential file number

**Trigger:** a register issues entity file numbers in sequence but hides the formation date from
automated or public view, and the formation date matters (a claimed founding year, a timeline
against a founder's departure).
**Inputs:** the subject's file number; dated **formation** filings of other entities in the same
register with nearby numbers. Filing stamps on exhibits are the usual source — a certificate of
incorporation or formation attached to an SEC filing carries the register's stamp with file number
and date; find them with the SEC full-text search
([efts.sec.gov](https://efts.sec.gov/LATEST/search-index) behind
[sec.gov/edgar/search](https://www.sec.gov/edgar/search/); SEC refuses requests without a declared
User-Agent that carries a contact address).

1. Collect anchors: formation filings only — certificate of incorporation, of formation, of trust.
   **Never anchor on an amendment, merger or restatement:** it carries the older entity's original
   number with the new filing's date and drags the estimate late.
2. Bracket the subject's number between the nearest anchor below and the nearest above.
3. Interpolate linearly on number between the two anchor dates; more anchors close to the subject
   narrow the bracket and show whether issuance was steady.
4. Report the bracket and the point estimate separately: **window** graded Admiralty B2,
   **point estimate** graded Admiralty C2.

Synthetic example: subject file number 5,004,000; anchors 5,000,000 (certificate of incorporation,
stamped 2025-05-01) and 5,010,000 (certificate of formation, stamped 2025-06-10). Window
2025-05-01 – 2025-06-10 (B2); point estimate 4,000 / 10,000 of 40 days ≈ 2025-05-17 (C2). An
amendment stamped 2025-09-03 that carries number 5,003,900 is not an anchor.
**Confounders:** batch or expedited filings out of order, holidays and year-end peaks, number
blocks reserved for filing agents, a re-domesticated entity keeping an old number.
**Abstain** from a point estimate when only one anchor exists or the anchors are more than a few
months apart; give the one-sided bound ("formed after 2025-05-01").

### Registers that refuse or challenge the research egress

**Trigger:** a register answers the research egress with a geo or IP block, a 403, or a human
check (CAPTCHA, browser challenge).
1. Try the routes the case posture allows: an archived copy, the register's bulk or open dataset,
   a mirror whose provenance and date are recorded, the proxy posture (`/cti-proxy`) where the
   register's terms permit it. Never solve a human check or rotate identities to get past a
   refusal outside an opted-in, documented path.
2. If none answers, the register is **not searched**. List it under Recommendations as a manual
   search: register name and URL, the exact search key (entity name as registered, file number,
   officer name), the refusal observed (status or challenge) and the date.
3. Never write "no record", "not registered" or "nothing found" for a register that refused.

### A negative check is a result

**Trigger:** any registry or regulator search that answered and returned nothing.
**Output:** one row each — register · searched key(s), every name variant · date · result
"nothing found" · coverage note (what the register covers and since when). Typical rows for a
US-facing company: SEC company search and full-text search, Form D (EDGAR, form type D), the
trademark office, the state's business-licence datasets, sanctions lists (OFAC
[sanctions search](https://sanctionssearch.ofac.treas.gov/), UN and EU consolidated lists), broker
and adviser records ([BrokerCheck](https://brokercheck.finra.org/),
[IAPD](https://adviserinfo.sec.gov/)).
**Reading:** a negative is informative only inside the register's coverage
(`handbook/analytic-standards.md` §4 bias check B2, absence of evidence). A company soliciting US investors with
no Form D has not sold yet, filed late, relies on an exemption without a notice, or is not making
a lawful offer — the negative opens those four readings; it settles none of them.

## Vietnam — judgments, ID numbers, tax register, MLM licences

URLs checked 2026-12-06 with one HEAD request each from the research egress.

### Court judgments portal

The Supreme People's Court publishes judgments and decisions at
[congbobanan.toaan.gov.vn](https://congbobanan.toaan.gov.vn/0t15at1cvn1/Tra-cu-ban-an), searchable
by keyword without signing in.
- **What the keyword reaches:** a judgment's title, summary and party names only — never the body.
  An ID number, tax code, phone or address inside a judgment cannot be searched.
- **Truncated party names:** parties usually appear with the given name cut to an initial. Search
  the full form and the truncated form (synthetic: `Lê Văn Mẫu` and `Lê Văn M`), plus company
  names, short names, tax codes and brands.
- **Selective publication:** the portal holds only judgments a court chose to publish; no hit is
  not "no case".
- **TLS:** the certificate chain is incomplete (verification fails on 2026-12-06); read with
  `curl -k` — read-only, never submit credentials over it.
- **Attribution:** a name match is a lead. Attribute a judgment to the subject only through a hard
  identifier in its text (ID number, date of birth with place, tax code, registered address of the
  subject's company). Keep allegations, first-instance and appeal outcomes apart; record the
  counts of hits read and attributed.

### Identity-number structure

- **12-digit citizen ID (CCCD):** `PPP S YY NNNNNN` — `PPP` the province of birth registration,
  `S` sex and century (0/1 male/female born 1900s, 2/3 born 2000s), `YY` the last two digits of the
  birth year, then six serial digits. Synthetic: `PPP 1 90 NNNNNN` reads "female, born 1990,
  birth registered in province PPP". Since 1 July 2025 the same number is the personal tax code.
- **9-digit identity card (CMND):** the leading digits mark the issuing province. These cards are
  no longer valid, but old numbers persist in leaks and documents.
- Derived sex, birth year and province **corroborate** a candidate; they never identify one. ID
  numbers are personal data: keep them in case notes, mask them in deliverables.

### Individual tax register by ID number

The individual search at [tracuunnt.gdt.gov.vn](https://tracuunnt.gdt.gov.vn/tcnnt/mstcn.jsp)
answers an ID number with the taxpayer's name, managing tax office and status — it ties a number
from a leak or document to a name.
- It needs a fresh image code for every query (manual) and refuses name-only searches.
- Its chain has been reported incomplete; it verified from the research egress on 2026-12-06. Use
  `curl -k` only when verification fails, read-only.
- Records are now filed under the 12-digit number: an empty answer for an old 9-digit number is
  weak.
- The result binds an ID number to a name, not to any online account.

**Never use the social-insurance code lookup** (baohiemxahoi.gov.vn): it sends a one-time code to
the insured person's phone, which contacts the subject.

### Text layers drop accented letters

The text layer of a Vietnamese PDF or document-site page often loses accented letters
(`Nguyn` for `Nguyễn`). When matching names from such text against records, match
diacritic-insensitively and tolerate missing letters, then confirm every candidate match by eye
against the page image. An exact-only match silently misses real matches.

### Licensed multi-level selling

**Trigger:** a scheme pays members on the sales of the people they recruit (a member wallet, an
agent tree, recruitment commissions).
Search the National Competition Commission's list of companies licensed for multi-level selling
(bán hàng đa cấp), [bhdc.vcc.gov.vn](https://bhdc.vcc.gov.vn/?page=doanhnghiepdacap), under the
operating company's registered name, short name and tax code; record searched keys + date. Absence
from the list **together with** a documented recruitment tree is evidence of unlicensed
multi-level selling — not proof of fraud. Confounders: the brand trades through a licensed entity
under another name (check the tax code), a revoked or suspended licence still listed (read the
status), a scheme that is not multi-level at all.

## Legal and ethical handling

- Establish a lawful basis, permitted purpose and collection scope before using personal
  records. GDPR/UK GDPR and local civil-record, electoral and court-publication rules can
  restrict reuse even when a page is public. Public availability is not consent.
- Apply data minimisation, accuracy checks, retention limits, access control and an appropriate
  sharing audience. Keep source material in the case store, never in tracked code or examples.
- No pretexting, impersonation, restricted-register access, private-account bypass or requests
  for another person's credentials. Analyst-created research accounts do not confer extra
  entitlement to restricted records.
- Do not expand into minors' identities, schools, locations or DOBs. Exclude unnecessary
  family details and exact residential addresses from dissemination.
- Preserve the distinction between a record, a person's own statement and a third-party
  claim. Cite the original public URL directly and distinguish independent corroboration
  from mirrored/repeated content. Mark uncertainty; absence and stale records are not verdicts.

## References

The source links in the region table are the public entry points, not evidence that a
particular person's record is available. For handling principles see the
[GDPR text](https://eur-lex.europa.eu/eli/reg/2016/679/oj) and
[ICO data minimisation guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-protection-principles/a-guide-to-the-data-protection-principles/data-minimisation/).
See also [relative discovery](fx-social-topology.md#relative-discovery).
