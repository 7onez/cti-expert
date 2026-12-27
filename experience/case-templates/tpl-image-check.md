# tpl-image-check

Image authenticity check. Tests whether an image is original or authentic for its claimed
context, using provenance, metadata, Content Credentials and visual evidence.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `image-check` |
| Category | media |
| Skill tier | Practitioner |
| Duration | 5–10 min |
| Required inputs | Image file or URL |
| Optional inputs | Claimed context (who / where / when), caption, source page |
| Output | Authenticity verdict with an evidence chain |

---

## Activation

```
/template run image-check

Inputs:
  Image URL / file: _
  Claimed context:  _ (optional — event, place, date, who)
  Source page:      _ (optional)
```

Flags:
- `--depth quick` — reverse search + metadata only
- `--depth deep` — adds geolocation, shadow/sun and Content Credentials interpretation
- `--context geolocation` — focus on the claimed location

---

## Phases

### Phase 1 — Preserve the image

Keep the original file (not a screenshot or messenger copy) with its source URL and retrieval
date. Copy it before running tools so the hash is stable. If a digest is needed, record
`sha256sum {{image_file}}` beside the file.

If a URL is given, fetch the page and retain the direct image URL. Social platforms often strip
metadata; use the original source when possible.

### Phase 2 — Provenance (reverse search first)

```
/reverse-image {{image_url_or_file}}
/source-check
```

1. Run reverse search on the whole image, then crop distinctive regions (face, sign, vehicle,
   skyline) and run again.
2. Record the **earliest** publication date found and its context. That is the provenance anchor.
3. Note every context the image appears in and flag captions that disagree with the claimed event.
4. No match is common for original or private images; it is **inconclusive**, not proof of
   authenticity (`techniques/fx-image-verification.md`).

### Phase 3 — Metadata and Content Credentials

```
/docmeta {{image_url_or_file}}
/c2pa {{image_file}}
```

| Signal | What to compare |
|--------|-----------------|
| `DateTimeOriginal` | Should precede earliest publication; compare with claimed date |
| GPS coordinates | Map to claimed location; discrepancy is a finding |
| Device / Software | Camera model and editing software (Photoshop/GIMP) may explain edits |
| Author / copyright | Check copyright fields in `/docmeta` output |

`/docmeta` reports EXIF, XMP and PNG chunks. Absent or stripped metadata proves nothing.
`/c2pa` reads Content Credentials locally and reports `present` / `absent` / `unreadable`:

- `present`: generator, actions, AI declaration and claimed signer — all **claimed**; not
  cryptographically validated unless `c2patool` is installed.
- `absent`: proves nothing; many platforms strip C2PA on upload.
- `unreadable`: collection gap, not "absent".

### Phase 4 — Visual and geolocation checks (deep mode)

Use `techniques/fx-image-verification.md` and `techniques/fx-geolocation.md`:

- **Shadow and sun:** measure shadow azimuth against sun position at the claimed place/date/time
  (suncalc). Divergence > 15° is a flag; overcast/indoor images may give no signal.
- **Landmarks / signage:** identify text, plates, architecture and compare with claimed place.
- **People and faces:** face search is a lead, never an identification
  (`techniques/image-forensics-and-face-search.md`).
- **Editing artifacts:** compression inconsistencies, cloning, splice edges; note method.

### Phase 5 — AI-generation and manipulation assessment

Check the signals supported by evidence rather than guessing:

- C2PA / IPTC AI declarations (`trainedAlgorithmicMedia` and relatives);
- metadata producer/generator fields;
- visual inconsistencies (hands, text, shadows, geometry) stated as observations;
- compare the same image or frames across versions if available.

Do not claim "AI-generated" unless the evidence (declaration, generator metadata or detectable
artifact) supports it; use `inconclusive` when it does not.

### Phase 6 — Context timeline

```
/timeline "{{image_claim}}"
```

Compare the claimed event time with the earliest publication and date metadata. Record
contradictions and the sources. If the image is embedded in a document, run `/docmeta` on the
document too.

### Phase 7 — Verdict

| Verdict | Evidence needed |
|---------|-----------------|
| **Authentic for claimed context** | Earliest publication consistent with claim; metadata consistent; no manipulation evidence (state what remains unverified) |
| **Misattributed** | Image is what it claims to show, but earliest use/context predates or contradicts the claimed event |
| **Manipulated / edited** | Metadata or visual evidence shows edits; state whether edits change meaning |
| **Synthetic / AI-generated** | Generator declaration or metadata/artifacts support it |
| **Inconclusive** | No reverse match, missing metadata, no contradictory evidence |

Confidence is separate from the verdict: list which sources were checked and which were not.

---

## Output

```
Image: {{image_name_or_url}}
Claimed context: {{claimed_context}}

Provenance: earliest match YYYY-MM-DD via {{source}} — context ...
Metadata: device ... / date ... / GPS ... / software ...
C2PA: present (generator ..., signed ...) | absent | unreadable

Verdict: ...
Confidence: HIGH | MEDIUM | LOW
Evidence chain:
  - ...
```

Run `/validate`, then `/report brief` or `/report html` if a shareable result is needed.

---

## Related Files

- `techniques/fx-image-verification.md` — full provenance, EXIF, C2PA and shadow workflow
- `techniques/fx-metadata-parsing.md` — EXIF/XMP field reference
- `techniques/fx-geolocation.md` — geolocation corroboration
- `techniques/image-forensics-and-face-search.md` — reverse-image and face-search tools
- `techniques/media-vision-analysis.md` — video and OCR analysis
- `techniques/fx-document-forensics.md` — images inside documents
- `experience/case-templates/tpl-dating-verify.md` — image check inside a contact assessment
