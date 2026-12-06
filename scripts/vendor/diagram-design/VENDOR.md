# Vendored: diagram-design (style guide + self-check)

- **Upstream:** https://github.com/cathrynlavery/diagram-design
- **Pinned:** commit `d493a68c765801dc4dd656f023d30534df41f51a` (2026-12-05, "chore(release): bump
  plugin manifests to 2.6.193", upstream `main` on 2026-12-06). The two files last changed upstream
  in `3c988387d159ae79dfcebc37067bd130f5a6d406` (2026-11-30). On 2026-12-06 all three files were
  compared by git blob hash and are byte-identical to the pinned commit.
- **History:** first copied 2026-08-30 at `b52a33bfeef85d43995193ee52c13b485154b7b4` ("feat(charts):
  consolidate reviewed variants and hardening (#160)"); refreshed 2026-12-06.
- **License:** MIT (see `LICENSE` in this directory; identical to upstream `LICENSE`, unchanged
  since the first copy)

## What is included

| File here | Upstream path |
|-----------|---------------|
| `style-guide.md` | `skills/diagram-design/references/style-guide.md` |
| `self_check.py` | `skills/diagram-design/scripts/self_check.py` |
| `LICENSE` | `LICENSE` |

Both files are unmodified. `style-guide.md` is the editorial rule set that
`scripts/cti_diagram_design.py` adapts (its own code, not a copy) for the entity and topology SVG
figures; `self_check.py` is kept as the upstream reference checker. Nothing in the report build
imports or executes either file. The 2026-12-06 refresh carried three rule changes into the
adaptation: the darker light-skin `accent` (`#bf4520`) and `soft` (`#5a6580`) tokens, the contrast
contract (every text token at 4.5:1 against the surface it sits on), and the per-character width
budget that `self_check.py` now enforces for text inside any visible box. The font-source
(`web`/`system`) rule needs no change: the adaptation already uses system font stacks only.

## What was pruned

Everything else upstream: the plugin manifests, the other skills and references, the diagram
type templates, the repository lint/verify gates, tests and docs.

## Updating

Copy the two files from the desired upstream commit, re-compare (`git hash-object`), and update
the pinned commit above together with `THIRD_PARTY_NOTICES.md`.
