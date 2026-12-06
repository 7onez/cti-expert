---
name: cti-report
description: "Render case deliverables — relationship graph (PNG/SVG/Mermaid) and a polished PDF/DOCX assessment. Usage: /cti-report <CASE-ID> [--graph|--pdf]"
argument-hint: "<CASE-ID> [--graph|--pdf]"
---

# /cti-report — render deliverables

Load the `cti-expert` skill, then render for: `$ARGUMENTS`

**Graph** (editable .mmd + SVG + hi-res/thumb PNG):

```bash
python3 scripts/backend/intel.py graph "$PWD/<case_graph.json>" "$PWD/<out-stem>" --legend
```

Pass **absolute paths** — the dispatcher runs with its own working directory and relative paths
will not resolve.

**House report** (the editorial PDF + DOCX, composed deterministically from the case dir — sections
I–XI, both confidence scales + confidence scatter, relationship graph + entity map, inference chain,
temporal view + heatmaps, landing-page captures (web-scan / web-archive stand-ins for dead pages),
per-domain dossiers, Appendices A–E incl. glossary; from the analyst `report` block when present:
overall risk score + domain table + rating scales, numbered key findings, affiliate infostealer
exposure (counts + charts), dark-web/Telegram claims with the proven tally, services registered by
e-mail, events that raise the threat, usernames to reserve, and "Checked — nothing found"
(handbook/report-template.md); third-party selectors masked, internal tool/path
names scrubbed; the landing-page step is the only egress — proxy-gated, `--no-screenshots` to skip,
`--no-archive-fallback` to forbid the stand-ins):

```bash
python3 scripts/backend/intel.py house-report <CASE-ID>          # → cases/<CASE-ID>/report/CTI-REPORT-<CASE-ID>-<date>.{pdf,docx,house.md}
                                                                  #   + CTI-BRIEF-<CASE-ID>-<date>.{pdf,docx,house.md}
```
The house markdown is written as `.house.md` so it never overwrites the base bundle's analyst `.md`.
The same run writes the **executive brief** beside the full report, derived from it (bottom line,
key judgments with the same likelihood and confidence, key findings, limits, recommendations; no
grades, sources or links) and checked with `lint-brief` against it; `--no-brief` skips it. Exit 2
means the full report was written but the brief was not (stderr says why) — never ignore it. The
HTML / DOCX generators write `<out>-BRIEF.*` the same way; with no case dir:
`uv run "$SKILL_DIR/scripts/generate-cti-brief.py" <full .md> <brief stem> --format all`.
Two optional analyst files in the case dir steer what a shareable report shows:
`report_keep.json` — a JSON list of the operator's OWN identifiers that are not in WHOIS (tax id,
support e-mail/phone) to keep in clear; `report_exclude.json` — values that must never become an
IOC (e.g. an unverified "marketing partner" named on the page). Everything else outside the
current-registration WHOIS identity is masked.

**Raw render** (when you have hand-authored house-rules markdown yourself):

```bash
python3 scripts/backend/intel.py report <assessment.md> <out-stem> --pdf --docx
```

`intel.py report` is the **IntelReport** renderer (xelatex/pandoc PDF + DOCX) applied to markdown you
wrote; `house-report` composes that markdown for you from `assessment.json`/`assessment.md`, `whois/`,
`raw/`, `clusters.json` and the ledgers. For the **flat-JSON deliverable bundle** — interactive HTML,
the IOC/selector exports (STIX/CSV/JSONL/TXT), and the chart-rich dashboard DOCX/PDF for cases with no
case dir — build the report JSON deterministically first, then run the generators (see `handbook/report-export.md`):

```bash
uv run "$SKILL_DIR/scripts/build_report_data.py" "${INTEL_HOME:-$SKILL_DIR/intel_engine}/cases/<CASE-ID>" -o "CTI-REPORT-<CASE-ID>-<DATE>.json"
# after any analyst merge onto the JSON — the CSV must carry the imported rows
uv run "$SKILL_DIR/scripts/build_report_data.py" --from-report "CTI-REPORT-<CASE-ID>-<DATE>.json" --csv "CTI-REPORT-<CASE-ID>-<DATE>.csv"
```

Before rendering, confirm the assessment: states confidence on both axes (Admiralty per finding,
ICD-203 per judgment — High/Moderate/Low, no hyphenated hybrids); tags each link with its evidence
rung; reports empty findings as empty; and includes alternative hypotheses wherever attribution
reaches a named individual.

**Inherit the source's TLP marking.** A TLP:RED case must not be published to an Artifact or any
hosted URL. Labels are FIRST TLP 2.0. With no marking on the case, `house-report` and the STIX IOC
export default to `TLP:AMBER`:

| Label | Recipients may share with |
|---|---|
| `TLP:CLEAR` | anyone, publicly (replaces the TLP 1.0 label WHITE) |
| `TLP:GREEN` | their community, not via public channels |
| `TLP:AMBER` | their organisation and its clients, need-to-know |
| `TLP:AMBER+STRICT` | their organisation only, need-to-know |
| `TLP:RED` | the named recipients only, no further disclosure |
