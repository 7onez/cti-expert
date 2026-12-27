# tpl-content-trace

Content origin trace. Finds the earliest known source of a text, image or document, maps the
reposting chain, and reports what the evidence does and does not establish.

---

## Template Metadata

| Field | Value |
|-------|-------|
| ID | `content-trace` |
| Category | media |
| Skill tier | Practitioner |
| Duration | 10–15 min |
| Required inputs | Text excerpt, URL, or image |
| Optional inputs | Claimed author/source, claimed date, context of first sighting |
| Output | Source attribution: original or earliest known source, chain, confidence |

---

## Activation

```
/template run content-trace

Inputs:
  Content:       _ (text excerpt, URL, or image path)
  Claimed source: _ (optional)
  Claimed date:   _ (optional)
  Where seen:     _ (optional)
```

Flags:
- `--depth quick` — exact-phrase search + archive snapshot only
- `--depth deep` — adds repost chain, metadata and modification comparison
- `--type text | image | document` — skips irrelevant phases

---

## Phases

### Phase 1 — Freeze the content

Record an exact copy of the text (verbatim, including punctuation), the source URL, retrieval
date and any image file's hash. Do not paraphrase before searching. For a URL, capture the
current page before it changes:

```
/snapshots {{url}}
/docmeta {{url}}
```

If a public Google document is the source, `/gdoc {{url}}` returns its metadata.

### Phase 2 — Exact-phrase search (text)

```
/query "{{exact_phrase}}"
/dork-sweep {{domain}} --docs --filetype
```

Run exact-phrase search on multiple engines without altering spelling. Record every result
with URL and date. Quote-only search results may be scraped or syndicated; check the page's
own canonical/OG/date tags to distinguish the original from a copier.

For a YouTube claim or transcript:

```
/filmot subtitles "{{exact_phrase}}"
```

Filmot searches transcripts, including auto-captions. Record the video ID, channel, upload date
and description source; a re-upload is not the original upload.

### Phase 3 — Image origin (image)

```
/reverse-image {{image_url_or_file}}
/docmeta {{image_url_or_file}}
/c2pa {{image_file}}
```

1. Reverse-search the whole image and distinctive crops.
2. Record the earliest occurrence and its context; compare with the claimed date/source.
3. Read `/docmeta` for source device, software, GPS or author fields (often stripped).
4. Read `/c2pa` for Content Credentials; absent proves nothing.
5. Distinguish exact matches from visually similar or edited versions.

Image provenance is a lead, not attribution of authorship (`techniques/image-forensics-and-face-search.md`).

### Phase 4 — Earliest page and domain history

```
/archive-harvest {{domain}}
/dns-history {{domain}}
/cert-history {{domain}}
/takedown-watch {{domain}}
/liveness {{domain}}
```

For a web page, `/archive-harvest` shows old captures and changed page contents. Record the
earliest capture found and the earliest `DateTime`/date metadata on the page itself. A domain
that changed hands or names can host the same content under a different operator later.

### Phase 5 — Reposting chain and attribution (deep mode)

| Row | URL / account | Published | Claimed source | Notes |
|-----|---------------|-----------|----------------|-------|
| 1 | ... | ... | ... | exact match / excerpt / edit |
| 2 | ... | ... | ... | ... |

```
/timeline "{{content_or_phrase}}"
/crossref
```

Look for: canonical attribution (`Source:`, `via`, `credit`), original author byline, syndication
agreement and timestamps. A repost with a credit line is evidence of the credited source, not
proof the credited source is the author. Use `/source-check` for cited links that may be dead or
redirected.

### Phase 6 — Modification check

Compare early and later copies: text changes, added/removed quotes, image crops, watermark or
caption changes. Use diff of saved texts or image side-by-side. For a document:

- `/docmeta {{document_url}}` for author/producer fields;
- `techniques/fx-document-forensics.md` for document structure and metadata;
- `/docleak {{domain}}` when an organisation's leaker channel may have published a copy.

### Phase 7 — Verdict

| Verdict | Meaning |
|---------|---------|
| **Original source identified** | Strong evidence that a named author/publisher first created it (byline + date + original context) |
| **Earliest known source** | The earliest copy found so far; may not be the author |
| **Repost chain only** | Only copies found; original not located |
| **Unresolved / inconclusive** | No reliable match, or evidence conflicts |

State confidence (HIGH / MEDIUM / LOW) and list the search engines, archives and date ranges
checked. Never write "this user wrote it" from an earlier URL alone; write "earliest copy found
is URL (date), attributed to ...".

---

## Output

```
Content: {{text_or_image_ref}}
Claimed source: ...
Earliest known source: {{url_or_account}} ({{date}})
Chain:
  1. {{url}} — {{date}} — {{notes}}
  2. ...
Verdict: ORIGINAL SOURCE IDENTIFIED | EARLIEST KNOWN SOURCE | REPOST CHAIN ONLY | UNRESOLVED
Confidence: HIGH | MEDIUM | LOW
```

Close with `/validate` and `/report brief` or `/report html`.

---

## Related Files

- `techniques/fx-dork-sweep.md` — dork and exact-phrase search discipline
- `techniques/fx-document-forensics.md` — document metadata and `.git`/timestamp forensics
- `techniques/fx-image-verification.md` — image provenance and metadata
- `techniques/media-vision-analysis.md` — OCR and video transcript analysis
- `experience/case-templates/tpl-source-verify.md` — rate the publisher
- `handbook/collection-preservation.md` — evidence preservation rules
