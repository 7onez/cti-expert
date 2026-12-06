# Vendored: archify (render-only subset)

- **Upstream:** https://github.com/tt-a1i/archify
- **Version:** 3.3.4 — tag `v3.3.4` (annotated tag object `6505e18b86000b064598a3019c3d943766bd9375`),
  commit `0bca221f87be336615c56f1e93dcb16a038e5ec7` (2026-12-01). Every shipped file except
  `renderers/shared/brand-marks.mjs` (see Local changes) is byte-identical to that tag's
  `archify/` tree (git blob hashes compared 2026-12-06).
- **License:** Apache-2.0 (see `LICENSE` and `NOTICE` in this directory). Upstream re-licensed
  from MIT to Apache-2.0 on 2026-10-25 (commit `9c306ee`, "adopt Apache-2.0 while preserving
  historical MIT grants"); `LICENSE-MIT` carries the preserved historical MIT notice and
  `THIRD_PARTY_NOTICES.md` the upstream third-party notices (Simple Icons marks, JetBrains Mono).
  The renderer reads all four files at render time and embeds them in every diagram it writes.
- **Why vendored:** the CTI HTML report embeds an Archify `architecture` diagram of
  the case entity graph inline (see `scripts/cti_archify.py` and
  `scripts/generate-cti-html.py`). Archify is zero-dependency Node.js (`engines.node >=18`;
  rendering verified on Node 18, 20, 22 and 26), so a trimmed copy is committed to keep the
  report build self-contained (Node.js required).

## What is included (only what `archify render architecture` needs at runtime)

The set is the files `node bin/archify.mjs render architecture <ir.json> <out.html>` opens,
traced with `strace` on synthetic IRs (auto, apex-fold and forced widest grid); rendering the
same IRs with this subset and with the full upstream tree gives byte-identical HTML.

- `bin/archify.mjs` — CLI entry (only the `render` path is used)
- `renderers/architecture/` and `renderers/shared/` — the files the architecture renderer
  imports (validators and brand marks are code-generated into `renderers/shared/`, so no
  schema or catalog JSON is read at render time)
- `assets/template.html` — the standalone interactive viewer runtime (the JetBrains Mono
  subsets are embedded as data, so it loads no web font)
- `locales/manifest.json`, `locales/en.json` — the viewer's message catalog (only the default
  `en` locale is shipped; `meta.locale` is never set by the CTI converter)
- `LICENSE`, `NOTICE`, `LICENSE-MIT`, `THIRD_PARTY_NOTICES.md` — read and embedded at render time
- `package.json` — version and `engines` record (not read at render time)

## What was pruned (not needed for render)

`renderers/{class,dataflow,erd,explainer,lifecycle,sequence,timeline,tree,waterfall,workflow}/`,
the unused `renderers/shared/` files (`svg-export.mjs`, `svg-bake.mjs`, `sidecar-path.mjs`,
`owned-temp-directory.mjs`, `atomic-output.md`),
`schemas/`, the other `locales/` catalogs, `assets/JetBrainsMono-OFL.txt` (the same licence
text is embedded in `template.html`), `bin/` helpers other than `archify.mjs`, `brand-marks/`,
`delta/`, `examples/`, `explainer/`, `migrations/`, `modules/`, `pr/`, `recipes/`,
`references/`, `scripts/`, `story/`, `SKILL.md` and the release metadata.

## Local changes (cti-expert, 2026-12-06)

These are modifications to the Apache-2.0 licensed 3.3.4 copy, not upstream changes. The
upstream `LICENSE`, `NOTICE`, `LICENSE-MIT` and `THIRD_PARTY_NOTICES.md` remain unchanged.

- `renderers/shared/brand-marks.mjs` (the one deviation from the tag; the changed lines carry a
  comment saying so, per Apache-2.0 §4(b)): gated the common `checkedFetch` entry before DNS
  resolution or HTTP(S) requests. Remote brand capture is disabled by default; only
  `ARCHIFY_BRAND_REMOTE=1` explicitly enables it. Preset embedded marks still work. At 3.3.4
  `render` still re-captures every digest-pinned `brand: {url, sha256}` over the network
  (`prepareDiagramBrandMarks`), so the gate is still needed to keep report rendering offline.
- Integration in `scripts/generate-cti-html.py` (outside the vendor copy): the
  Blueprint subprocess always sets `ARCHIFY_BRAND_REMOTE=0`, overriding inherited
  opt-ins so report builds stay offline. Regression coverage renders through this
  invocation with a network guard and checks the resulting HTML for remote assets.
- No longer needed at 3.3.4: the 2.16.0 copy also removed the Google Fonts links from
  `assets/template.html`; upstream now embeds the font, so the template ships unmodified.

## History

- 2.16.0 (tag `v2.16.0`, commit `c826e6c3a7abad19c0f3cd1ca57207d54b1ad8de`, vendored
  2026-11-17 as a 39-file subset) was MIT-licensed, and that copy kept upstream's MIT
  `LICENSE` with these notices, which `LICENSE-MIT` still carries:
  > Copyright (c) 2026 tt-a1i (Archify)
  > Copyright (c) 2025 Cocoon AI (original "architecture-diagram-generator")
- 3.3.4 (this copy, 2026-12-06): Apache-2.0. CTI-facing IR changes: `meta.output` (a portable
  relative `.html` path) is now required — the CLI's explicit output argument still decides
  where the file is written — and `meta.feedback_links: false` hides the new Archify
  star/feedback footer in the embed. `scripts/cti_archify.py` emits both.

## Updating

Re-clone upstream at the desired tag, re-trace the files `render architecture` opens (for
example `strace -f -e trace=openat node bin/archify.mjs render architecture <ir> <out>`
on IRs from `scripts/cti_archify.py`), and copy exactly those files. Compare every shipped
file with `git hash-object` against `git rev-parse <tag>:archify/<path>`; only
`renderers/shared/brand-marks.mjs` may differ, by the gate above. Reapply and review the local
change before updating; the report invocation must remain offline (audit.sh §3b scans this
tree). Bump the version here, in `THIRD_PARTY_NOTICES.md` and in the README credits row.
