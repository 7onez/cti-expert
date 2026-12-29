#!/usr/bin/env python3
"""report_brief.py — derive the executive brief from a finished full-report markdown.

    report_brief.py <full.md> <brief.md> [--full-name NAME] [--lang en|vi] [--case <id-or-dir>]

compose_brief(full_md, *, full_name, lang=None) -> str
    The brief is COPIED from the full report, never rephrased, so it cannot contradict it: every
    judgment keeps its likelihood and confidence words. Three blocks, in order, each fed by the
    full report's top-level sections whose heading matches the block's needles
    (references/report_brief.json `blocks`; English and Vietnamese headings):
      What we found           purpose line, bottom line, the Key judgments table, Overall risk,
                              Key findings
      Limits of the evidence  the opening paragraph / list of Gaps and limitations, Missing evidence
      What we recommend       the roadmap and recommendation tables / lists (P1 first), without
                              the excluded subsections (action notices, next pivots, usernames)
    then a closing line naming the full report. The evidence apparatus is stripped: Grade /
    Admiralty / Source / Basis / Link columns, links (to their text), [n] citations, bare URLs,
    parenthesised Admiralty grades ('(B2)', '(A1 for the register; C2 for the link)'), figures
    (unless allowed), References, appendices and the glossary. Tables and lists are capped. The
    frontmatter is the full report's, with `audience: executive` (the cover then says what it is).
    A below-naming-bar candidate cannot appear unless the full report already carries it — the
    brief only copies.

write_brief(full_md, brief_path, *, full_name, lang=None, sections=None, lint_path=None) -> dict
    compose_brief, write the markdown, run report_sections.lint_brief(brief, full_md, sections) and
    lint_prose(brief), save the warnings to <brief stem>.lint.json, print the count. Returns
    {markdown, lint, warnings}. Never blocks on a lint warning.

Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KB_TOOLS = os.path.join(HERE, "kb")
for _p in (HERE, KB_TOOLS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from kb_refs import load_ref  # noqa: E402 — the shared RULE 3 loader
except Exception:  # noqa: BLE001 — degrade, never block
    def load_ref(path, fallback):
        print("[report_brief] WARNING: kb_refs unavailable; report_brief.json not read — "
              "running on the minimal embedded fallback.", file=sys.stderr)
        return dict(fallback)

# Conservative minimum: the house report's English headings only, tighter caps, English furniture.
_REF_FALLBACK = {
    "blocks": {
        "found": {"needles": {"en": ["executive summary", "key judgment"]},
                  "keep_subsections": ["key findings", "overall risk"], "preamble": "all",
                  "max_rows": 5, "max_items": 5},
        "limits": {"needles": {"en": ["gaps and limitations"]}, "keep_subsections": ["missing evidence"],
                   "preamble": "first", "max_rows": 3, "max_items": 3},
        "recommend": {"needles": {"en": ["recommendation"]}, "keep_subsections": ["priority"],
                      "preamble": "all", "max_rows": 5, "max_items": 5},
    },
    "exclude_subsections": ["action notices", "next pivots", "usernames to reserve", "subject identity card",
                            "key questions"],
    "drop_columns": {"pattern": r"(?i)\b(?:grade|admiralty|source|sources|basis|evidence|links?|refs?|url)\b"},
    "strip": {"grade_parenthesis": r"\s*\(\s*[A-F][1-6]\b(?:[^()]|\([^()]*\))*\)",
              "stop_headings": ["references", "glossary", "appendix"], "keep_figures": []},
    "furniture": {"en": {"found": "What we found", "limits": "Limits of the evidence",
                         "recommend": "What we recommend", "label": "Executive briefing",
                         "closing": "The full report, {full_name}, holds the evidence, sources and grades."}},
    "frontmatter_keys": ["case_id", "classification", "date", "basis", "lang"],
}
_REF = load_ref(os.path.join(KB_TOOLS, "references", "report_brief.json"), _REF_FALLBACK)
BLOCKS = {k: v for k, v in (_REF.get("blocks") or {}).items() if isinstance(v, dict)}
BLOCK_ORDER = ("found", "limits", "recommend")
EXCLUDE = [str(x).lower() for x in _REF.get("exclude_subsections") or []]
DROP_COL_RE = re.compile(str((_REF.get("drop_columns") or {}).get("pattern")
                             or _REF_FALLBACK["drop_columns"]["pattern"]))
_STRIP = dict(_REF_FALLBACK["strip"], **(_REF.get("strip") or {}))
GRADE_PAREN_RE = re.compile(str(_STRIP["grade_parenthesis"]))
STOP_HEADINGS = [str(x).lower() for x in _STRIP["stop_headings"]]
KEEP_FIGURES = [str(x) for x in _STRIP["keep_figures"] or []]
FURNITURE = {k: v for k, v in (_REF.get("furniture") or {}).items() if isinstance(v, dict)}
FM_KEYS = [str(x) for x in _REF.get("frontmatter_keys") or []]

_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
_H_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*(?:\{[^}]*\})?\s*$")
_SEP_RE = re.compile(r"^\s*\|(?:\s*:?-+:?\s*\|)+\s*$")
_ITEM_RE = re.compile(r"^(\s*)(?:[-*+•]|\d{1,3}[.)])\s+")
_IMG_RE = re.compile(r"^\s*!\[[^\]]*\]\(([^)]*)\)")


# --------------------------------------------------------------------------- parsing
def _frontmatter(md: str) -> tuple:
    """(ordered [(key, raw value)], body lines)."""
    lines = str(md or "").splitlines()
    if lines and lines[0].strip() == "---":
        for j in range(1, len(lines)):
            if lines[j].strip() in ("---", "..."):
                fm = []
                for ln in lines[1:j]:
                    k, sep, v = ln.partition(":")
                    if sep and k.strip() and not ln.startswith((" ", "\t")):
                        fm.append((k.strip(), v.strip()))
                return fm, lines[j + 1:]
    return [], lines


def _is_stop(heading: str) -> bool:
    return any(s in heading.lower() for s in STOP_HEADINGS)


def _split_level(lines: list, level: int) -> tuple:
    """(preamble lines, [(heading, lines)]) on headings of exactly `level`; stops at the appendix marker."""
    pre, subs, cur, fence = [], [], None, False
    for ln in lines:
        if _FENCE_RE.match(ln):
            fence = not fence
        if not fence and ln.strip() == "\\appendix":
            break
        m = None if fence else _H_RE.match(ln)
        if m and len(m.group(1)) == level:
            cur = (m.group(2).strip(), [])
            subs.append(cur)
            continue
        (cur[1] if cur else pre).append(ln)
    return pre, subs


def _sections(body: list, needles: list) -> list:
    """[{heading, lines, level}] the brief can draw from, in document order, up to the first stop
    heading (references, appendices, glossary). A '# ' section whose heading matches a block needle is
    taken whole; any other '# ' section (a document title wrapping '## ' sections, say) is opened and
    its '## ' sections are offered instead."""
    out = []
    _pre, tops = _split_level(body, 1)
    for head, lines in tops:
        if _is_stop(head):
            break
        if any(n in head.lower() for n in needles):
            out.append({"heading": head, "lines": lines, "level": 1})
            continue
        _p, subs = _split_level(lines, 2)
        for sub, sl in subs:
            if _is_stop(sub):
                return out
            out.append({"heading": sub, "lines": sl, "level": 2})
    return out


# --------------------------------------------------------------------------- stripping
def strip_apparatus(line: str) -> str:
    """Links -> their text, [n] citations / bare URLs / parenthesised Admiralty grades removed."""
    s = re.sub(r"\s*\[\s*(?:\\?\[)?\d{1,3}(?:\\?\])?\s*\]\([^)]*\)", "", line)   # [\[n\]](url) / [n](url) citations
    s = re.sub(r"!?\[([^\]]*)\]\((?:https?://|mailto:)[^)]*\)", r"\1", s)
    s = re.sub(r"<https?://[^>]*>", "", s)
    s = re.sub(r"https?://[^\s)|>\]]+", "", s)
    s = re.sub(r"\\?\[\d{1,3}\\?\]", "", s)
    s = GRADE_PAREN_RE.sub("", s)
    s = re.sub(r"`\s*`", "", s)
    s = re.sub(r"\(\s*[;,]?\s*\)", "", s)
    s = re.sub(r"[ \t]{2,}", " ", s)
    s = re.sub(r" +([.,;:])(?!\w)", r"\1", s)          # " ," but never " .top"
    return s.rstrip()


def _cells(line: str) -> list:
    s = line.strip()
    s = s[1:] if s.startswith("|") else s
    s = s[:-1] if s.endswith("|") and not s.endswith("\\|") else s
    return [c.strip() for c in re.split(r"(?<!\\)\|", s)]


def _table(lines: list, max_rows: int) -> list:
    header, sep, rows = _cells(lines[0]), _cells(lines[1]), [_cells(x) for x in lines[2:]]
    keep = [i for i, h in enumerate(header) if not DROP_COL_RE.search(h)]
    if not keep:
        return []
    out = ["| " + " | ".join(header[i] for i in keep) + " |",
           "|" + "|".join(sep[i] if i < len(sep) else ":--" for i in keep) + "|"]
    for r in rows[:max_rows]:
        out.append("| " + " | ".join(strip_apparatus(r[i]) if i < len(r) else "" for i in keep) + " |")
    if len(rows) > max_rows:
        out.append("")
        out.append(f"*{len(rows) - max_rows} more row(s) in the full report.*")
    return out


def _chunks(lines: list) -> list:
    """Consecutive non-blank groups: ('table'|'list'|'para', [lines])."""
    out, cur, kind = [], [], None

    def flush():
        if cur:
            out.append((kind, list(cur)))
            cur.clear()

    for ln in lines:
        if not ln.strip():
            flush()
            kind = None
            continue
        k = "table" if ln.lstrip().startswith("|") else (
            "list" if _ITEM_RE.match(ln) or (kind == "list" and ln.startswith((" ", "\t"))) else "para")
        if kind is not None and k != kind:
            flush()
        kind = k
        cur.append(ln)
    flush()
    return out


def _render(lines: list, max_rows: int, max_items: int, first_only: bool = False) -> list:
    out = []
    for kind, ch in _chunks(lines):
        ch = [x for x in ch if not (_IMG_RE.match(x) and not any(f in _IMG_RE.match(x).group(1) for f in KEEP_FIGURES))]
        if not ch:
            continue
        if kind == "table" and len(ch) >= 2 and _SEP_RE.match(ch[1]):
            body = _table(ch, max_rows)
        elif kind == "list":
            body, items = [], 0
            for x in ch:
                m = _ITEM_RE.match(x)
                if m and not m.group(1):
                    items += 1
                if items > max_items:
                    body.append(f"- *{sum(1 for y in ch if (_ITEM_RE.match(y) and not _ITEM_RE.match(y).group(1))) - max_items}"
                                " more item(s) in the full report.*")
                    break
                body.append(strip_apparatus(x))
        else:
            body = [strip_apparatus(x) for x in ch]
            m = _H_RE.match(body[0]) if body else None
            if m:                                   # a deeper heading inside a kept subsection
                body[0] = "### " + m.group(2)
        body = [x for x in body if x.strip() or not x]
        if any(x.strip() for x in body):
            out += body + [""]
            if first_only:
                break
    return out


# --------------------------------------------------------------------------- compose
def _lang_of(sections: list, fm: dict, lang) -> str:
    if lang:
        return str(lang).strip().lower()
    if fm.get("lang"):
        return fm["lang"].strip("'\" ").lower()
    for s in sections:
        h = s["heading"].lower()
        for spec in BLOCKS.values():
            if any(n in h for n in (spec.get("needles") or {}).get("vi") or []):
                return "vi"
    return "en"


def _needles(spec) -> list:
    n = spec.get("needles") or {}
    return [str(x).lower() for v in (n.values() if isinstance(n, dict) else [n]) for x in v]


def _subsection_kept(name: str, spec) -> bool:
    low = name.lower()
    if any(x in low for x in EXCLUDE):
        return False
    keep = [str(x).lower() for x in spec.get("keep_subsections") or []]
    return "*" in keep or any(k in low for k in keep)


def compose_brief(full_md: str, *, full_name: str, lang=None) -> str:
    """The executive brief derived from `full_md`. See the module doc."""
    fm_pairs, body = _frontmatter(full_md)
    fm = {k.lower(): v for k, v in fm_pairs}
    specs = {n: BLOCKS.get(n) or _REF_FALLBACK["blocks"][n] for n in BLOCK_ORDER}
    sections = _sections(body, [x for s in specs.values() for x in _needles(s)])
    lang = _lang_of(sections, fm, lang)
    words = dict(FURNITURE.get("en") or _REF_FALLBACK["furniture"]["en"], **(FURNITURE.get(lang) or {}))
    claimed, blocks = set(), {}
    for name in BLOCK_ORDER:
        spec = specs[name]
        needles = _needles(spec)
        rows, items = int(spec.get("max_rows") or 5), int(spec.get("max_items") or 5)
        out = []
        for i, sec in enumerate(sections):
            if i in claimed or not any(n in sec["heading"].lower() for n in needles):
                continue
            claimed.add(i)
            pre, subs = _split_level(sec["lines"], sec["level"] + 1)
            out += _render(pre, rows, items, first_only=spec.get("preamble") == "first")
            for sub, lines in subs:
                if _subsection_kept(sub, spec):
                    part = _render(lines, rows, items)
                    if part:
                        out += [f"## {strip_apparatus(sub)}", ""] + part
        if out:
            blocks[name] = out
    title = fm.get("title", "").strip().strip("'\"")
    if not title:                   # a hand-written report: its first '# ' heading is the title
        _p, tops = _split_level(body, 1)
        title = (tops[0][0] if tops else "") or os.path.splitext(os.path.basename(str(full_name)))[0]
    L = ["---", 'title: "%s"' % title.replace('"', "'")]
    L += [f"{k}: {fm[k]}" for k in FM_KEYS if fm.get(k)]
    if lang != "en" and "lang" not in fm:
        L.append(f"lang: {lang}")
    L += ["audience: executive", "---", ""]
    for name in BLOCK_ORDER:
        if name in blocks:
            L += [f"# {words[name]}", ""] + blocks[name]
    L += [words["closing"].format(full_name=full_name), ""]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(L))


def brief_lint(brief_md: str, full_md: str, sections=None) -> dict:
    """report_sections.lint_brief (brief vs the full report) + lint_prose over the brief."""
    import report_sections  # noqa: E402 — sibling module; lazy so a broken reader never blocks a brief
    return {"brief": report_sections.lint_brief(brief_md, full_md, sections),
            "prose": report_sections.lint_prose(brief_md)}


def write_brief(full_md: str, brief_path: str, *, full_name: str, lang=None, sections=None,
                lint_path=None) -> dict:
    """Compose, write and lint the brief. See the module doc."""
    md = compose_brief(full_md, full_name=full_name, lang=lang)
    with open(brief_path, "w", encoding="utf-8") as fh:
        fh.write(md)
    stem = re.sub(r"(\.house)?\.md$", "", brief_path)
    lint_path = lint_path or stem + ".lint.json"
    try:
        res = brief_lint(md, full_md, sections)
    except Exception as exc:  # noqa: BLE001 — QA never blocks the brief
        res = {"brief": [], "prose": [], "error": f"brief lint not run: {exc}"}
    with open(lint_path, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, ensure_ascii=False)
    warns = res["brief"] + res["prose"]
    for w in warns:
        sys.stderr.write(f"brief lint: {w}\n")
    print(f"executive brief: {brief_path} ({len(warns)} lint warning(s) -> {lint_path})")
    return {"markdown": brief_path, "lint": lint_path, "warnings": warns}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Derive the executive brief from a full-report markdown.")
    ap.add_argument("full", help="the full report markdown")
    ap.add_argument("brief", help="where to write the brief markdown")
    ap.add_argument("--full-name", help="how the closing line names the full report (default: its file name)")
    ap.add_argument("--lang", help="brief language (default: the full report's frontmatter lang, else its headings)")
    ap.add_argument("--case", help="case id or dir: lint the brief against its below-naming-bar candidates")
    a = ap.parse_args(argv)
    with open(a.full, encoding="utf-8") as fh:
        full = fh.read()
    sections = None
    if a.case:
        import report_sections  # noqa: E402
        sections = report_sections.load(a.case)
    write_brief(full, a.brief, full_name=a.full_name or os.path.basename(a.full), lang=a.lang, sections=sections)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
