#!/usr/bin/env python3
"""docx_polish.py: give the pandoc Word file the look of the house PDF.

pandoc writes a sound document but leaves the layout to Word: US Letter paper, body-size text in
every table, and column widths taken from the markdown dashes, so a narrow ID column breaks "KQ-01"
into single letters. This pass sets A4 paper, sizes each column from its own longest word and text,
keeps table rows whole, marks every page with the classification and the page number, and fills the
contents list so that it is readable before Word updates its fields.

    polish(path, classification="TLP:CLEAR", reference="RPT-2026-0001") -> True when the file was rewritten

Needs python-docx (requirements.txt). Without it the pandoc file stays as it is.
"""
from __future__ import annotations

import re
import sys

PAPER_MM = (210, 297)
MARGIN_MM = 22
TABLE_PT = 8.5
CHAR_PT = 4.75            # average advance of the body font at TABLE_PT
WIDE_PT = 6.6             # capitals, digits, m and w in a word that must not break (bold included)
PAD_PT = 12.0             # left + right cell padding
MAX_WORD = 24             # longer tokens (hashes, links) may break
INK, SLATE, STEEL, MUTED = "1F1D1A", "22333F", "3B5566", "6F6A61"
HEADING = {"Title": SLATE, "Subtitle": STEEL, "TOC Heading": SLATE,
           "Heading 1": SLATE, "Heading 2": STEEL, "Heading 3": STEEL, "Heading 4": STEEL}


def _word_pt(word: str) -> float:
    return sum(WIDE_PT if c.isupper() or c.isdigit() or c in "mw@%" else CHAR_PT * 1.08 for c in word[:MAX_WORD])


def column_widths(rows: list, total: float) -> list:
    """Widths in points for a grid of cell texts: no column narrower than its longest word, short
    tables at their natural width, the rest of the line shared by how much text each column holds."""
    n = max((len(r) for r in rows), default=0)
    if not n:
        return []
    mins, nats, load = [0.0] * n, [0.0] * n, [0.0] * n
    for r in rows:
        for i, t in enumerate(r):
            words = re.split(r"\s+", t.strip()) if t.strip() else [""]
            mins[i] = max(mins[i], max(_word_pt(w) for w in words) + PAD_PT)
            nats[i] = max(nats[i], mins[i], len(t.strip()) * CHAR_PT * 1.06 + PAD_PT)
            load[i] += len(t)
    if sum(nats) <= total:
        return nats
    if sum(mins) >= total:
        return [m * total / sum(mins) for m in mins]
    rest, room = total - sum(mins), [max(0.0, a - b) for a, b in zip(nats, mins)]
    out, open_ = list(mins), [i for i in range(n) if room[i] > 0]
    while rest > 0.5 and open_:                       # share by text volume; a satisfied column stops growing
        weight = {i: (load[i] or 1.0) ** 0.5 for i in open_}
        unit, spent = rest / sum(weight.values()), 0.0
        for i in list(open_):
            add = min(unit * weight[i], room[i])
            out[i] += add
            room[i] -= add
            spent += add
            if room[i] <= 0.01:
                open_.remove(i)
        rest -= spent
        if spent < 0.01:
            break
    return out


def _field(par, code: str, qn, el) -> None:
    for kind in ("begin", None, "separate", "text", "end"):
        run = par.add_run("1" if kind == "text" else "")
        if kind == "text":
            continue
        if kind is None:
            node = el("w:instrText")
            node.set(qn("xml:space"), "preserve")
            node.text = f" {code} "
        else:
            node = el("w:fldChar")
            node.set(qn("w:fldCharType"), kind)
        run._r.append(node)


def _contents(doc, qn, el, depth: int = 2) -> None:
    """Fill the contents field with linked entries. Word replaces them when the reader updates it."""
    body = doc.element.body
    end = next((n for n in body.iter(qn("w:fldChar"))
                if n.get(qn("w:fldCharType")) == "end" and "TOC" in "".join(
                    t.text or "" for t in n.getparent().iter(qn("w:instrText")))), None)
    if end is None:
        return
    run, par = end.getparent(), end.getparent().getparent()
    for n in run.iter(qn("w:fldChar")):
        if n.get(qn("w:dirty")):
            del n.attrib[qn("w:dirty")]                # no "update the fields?" question when the file opens
    entries, mark = [], None
    for node in body.iterchildren():
        if node.tag == qn("w:bookmarkStart"):
            mark = node.get(qn("w:name"))
        elif node.tag == qn("w:p"):
            style = node.find(qn("w:pPr") + "/" + qn("w:pStyle"))
            m = re.fullmatch(r"Heading([1-9])", style.get(qn("w:val")) if style is not None else "")
            numbered = any(s.get(qn("w:val")) == "SectionNumber" for s in node.iter(qn("w:rStyle")))
            if m and int(m.group(1)) <= depth and mark and numbered:
                text = "".join("\t" if t.tag == qn("w:tab") else (t.text or "")
                               for t in node.iter(qn("w:t"), qn("w:tab")) if t.getparent().tag == qn("w:r"))
                entries.append((int(m.group(1)), mark, text))
    if not entries:
        return
    run.remove(end)
    after = par
    for level, anchor, text in entries:
        p = el("w:p")
        ppr = el("w:pPr")
        tabs, tab = el("w:tabs"), el("w:tab")
        tab.set(qn("w:val"), "left")
        tab.set(qn("w:pos"), str(560 if level == 1 else 1160))
        tabs.append(tab)
        sp = el("w:spacing")
        sp.set(qn("w:before"), "50" if level == 1 else "0")
        sp.set(qn("w:after"), "0")
        ind = el("w:ind")
        ind.set(qn("w:left"), "0" if level == 1 else "560")
        for x in (tabs, sp, ind):
            ppr.append(x)
        link = el("w:hyperlink")
        link.set(qn("w:anchor"), anchor)
        r, rpr = el("w:r"), el("w:rPr")
        if level == 1:
            rpr.append(el("w:b"))
        color, size = el("w:color"), el("w:sz")
        color.set(qn("w:val"), INK)
        size.set(qn("w:val"), "18")
        rpr.append(color)
        rpr.append(size)
        r.append(rpr)
        for k, part in enumerate(text.split("\t")):
            if k:
                r.append(el("w:tab"))
            t = el("w:t")
            t.set(qn("xml:space"), "preserve")
            t.text = part
            r.append(t)
        link.append(r)
        p.append(ppr)
        p.append(link)
        after.addnext(p)
        after = p
    last, lr = el("w:p"), el("w:r")
    lr.append(end)
    last.append(lr)
    after.addnext(last)


def polish(path: str, classification: str = "", reference: str = "") -> bool:
    try:
        from docx import Document
        from docx.enum.text import WD_TAB_ALIGNMENT
        from docx.oxml import OxmlElement as el
        from docx.oxml.ns import qn
        from docx.shared import Mm, Pt, RGBColor
    except ImportError:
        sys.stderr.write("WARNING: python-docx is not installed: the Word file keeps pandoc's plain layout.\n")
        return False
    doc = Document(path)
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Mm(PAPER_MM[0]), Mm(PAPER_MM[1])
    sec.left_margin = sec.right_margin = Mm(MARGIN_MM)
    sec.top_margin, sec.bottom_margin = Mm(24), Mm(20)
    width_pt = (PAPER_MM[0] - 2 * MARGIN_MM) / 25.4 * 72

    for style in doc.styles:
        if style.name in HEADING:
            style.font.color.rgb = RGBColor.from_string(HEADING[style.name])

    for tbl in doc.tables:
        grid = [[c.text for c in row.cells] for row in tbl.rows]
        widths = column_widths(grid, width_pt)
        if not widths:
            continue
        pr = tbl._tbl.tblPr
        for tag in ("w:tblW", "w:tblLayout"):
            for old in pr.findall(qn(tag)):
                pr.remove(old)
        w = el("w:tblW")
        w.set(qn("w:type"), "dxa")
        w.set(qn("w:w"), str(round(sum(widths) * 20)))
        lay = el("w:tblLayout")
        lay.set(qn("w:type"), "fixed")
        style = pr.find(qn("w:tblStyle"))
        (style.addnext(w) if style is not None else pr.insert(0, w))
        look = pr.find(qn("w:tblLook"))
        (look.addprevious(lay) if look is not None else pr.append(lay))
        for col, pt in zip(tbl._tbl.tblGrid.findall(qn("w:gridCol")), widths):
            col.set(qn("w:w"), str(round(pt * 20)))
        for row in tbl.rows:
            trpr = row._tr.get_or_add_trPr()
            if trpr.find(qn("w:cantSplit")) is None:
                trpr.insert(0, el("w:cantSplit"))
            for cell, pt in zip(row.cells, widths):
                cell.width = Pt(pt)
        for r in tbl._tbl.iter(qn("w:r")):
            rpr = r.get_or_add_rPr()
            for old in rpr.findall(qn("w:sz")) + rpr.findall(qn("w:szCs")):
                rpr.remove(old)
            size = el("w:sz")
            size.set(qn("w:val"), str(int(TABLE_PT * 2)))
            rpr.append(size)

    right = sec.page_width - sec.left_margin - sec.right_margin
    for part, tail in ((sec.header, reference), (sec.footer, None)):
        part.is_linked_to_previous = False
        par = part.paragraphs[0] if part.paragraphs else part.add_paragraph()
        for old in list(par.runs):
            old._r.getparent().remove(old._r)
        par.paragraph_format.tab_stops.add_tab_stop(right, WD_TAB_ALIGNMENT.RIGHT)
        par.add_run(classification or "")
        par.add_run("\t" + (tail or "") if tail is not None else "\t")
        if tail is None:
            _field(par, "PAGE", qn, el)
        for run in par.runs:
            run.font.size = Pt(8)
            run.font.color.rgb = RGBColor.from_string(MUTED)

    _contents(doc, qn, el)
    # cover, contents and body each start a page, like the PDF
    for p in doc.element.body.iter(qn("w:p")):
        style = p.find(qn("w:pPr") + "/" + qn("w:pStyle"))
        name = style.get(qn("w:val")) if style is not None else ""
        if name in ("TOCHeading", "Heading1"):
            p.get_or_add_pPr().get_or_add_pageBreakBefore()
            if name == "Heading1":
                break
    title = next((p for p in doc.paragraphs if p.style.name == "Title"), None)
    if title is not None:
        title.paragraph_format.space_before = Pt(170)
    doc.save(path)
    return True


def _selftest() -> int:
    w = column_widths([["KQ", "Question", "Status"], ["KQ-01", "Is the first page a copy of a real one, and since when?" * 4, "answered"]], 470)
    assert abs(sum(w) - 470) < 1 and w[0] >= 5 * CHAR_PT and w[2] >= 8 * CHAR_PT, w
    assert column_widths([["Field", "Value"], ["Author", "A"]], 470)[1] < 60
    assert _word_pt("MAP-01") > 6 * CHAR_PT
    assert column_widths([], 470) == []
    print("docx_polish selftest OK")
    return 0


if __name__ == "__main__":
    sys.exit(_selftest() if "--selftest" in sys.argv else (0 if polish(*sys.argv[1:4]) else 1))
