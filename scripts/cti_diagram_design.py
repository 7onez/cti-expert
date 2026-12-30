#!/usr/bin/env python3
"""
cti_diagram_design.py — editorial CTI diagrams as self-contained SVG, following
the Diagram Design editorial system (https://github.com/cathrynlavery/diagram-design).

Diagram Design ships no renderer — it is an editorial *style system* (tokens,
typography, density and accent rules). This module applies that system
deterministically to two CTI figures:

  * build_entity_svg(data)    — entity relationship map (subjects + connections)
  * build_topology_svg(data)  — infrastructure tiers (orgs -> domains -> hosts)

Design rules honored (see vendor/diagram-design/style-guide.md):
  * cool editorial palette (white-smoke paper, jet-black ink, burnt-tangerine accent);
    every text token clears 4.5:1 on its actual background (style-guide contrast contract)
  * accent is FOCAL, 1-2 nodes max (primary subject + top critical)
  * hairline rules, no shadows, radius 6, every coord on a 4px grid
  * serif title / sans names / mono eyebrows & arrow labels
  * width budget per character (wide/full-width 1em, else 0.60em sans / 0.62em mono, plus
    letter-spacing): boxes grow, or text is cut, so no label runs past its box

OFFLINE constraint: the CTI HTML report ships no CDN/web-fonts, so we use generic
serif/sans/mono font stacks instead of Diagram Design's Google-hosted Geist /
Instrument Serif. The editorial *look* (palette, density, hairlines, accent) is
preserved; only the exact typeface differs.

render_svg_to_png() rasterizes SVG for embedding in DOCX (cairosvg); it returns
None when cairosvg / its cairo system lib is unavailable, so callers fall back.

Author: CTI Expert
"""
import math
import unicodedata

# --- editorial tokens (light skin) -------------------------------------------
PAPER = "#f5f5f5"
PAPER2 = "#ececec"
INK = "#2d3142"
MUTED = "#4f5d75"
SOFT = "#5a6580"
RULE = "rgba(45,49,66,0.12)"
RULE_SOLID = "#bfc0c0"
ACCENT = "#bf4520"
ACCENT_TINT = "rgba(191,69,32,0.10)"

SERIF = "'Iowan Old Style','Palatino Linotype',Palatino,Georgia,'Times New Roman',serif"
SANS = "system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
MONO = "ui-monospace,'SF Mono','Cascadia Mono',Consolas,'Liberation Mono',monospace"

# CTI entity type -> editorial treatment (fill, stroke) per style-guide "Node type"
TREATMENTS = {
    "backend": ("#ffffff", INK),
    "store": ("rgba(45,49,66,0.05)", MUTED),
    "external": ("rgba(45,49,66,0.03)", "rgba(45,49,66,0.30)"),
    "focal": (ACCENT_TINT, ACCENT),
}
# entity type -> treatment role
TYPE_ROLE = {
    "person": "external", "individual": "external",
    "organization": "external", "org": "external",
    "email": "external", "username": "external", "handle": "external",
    "phone": "external", "location": "external",
    "domain": "backend", "url": "backend",
    "ip": "store", "network_addr": "store", "device": "store", "asn": "store",
    "document": "store", "asset": "store", "image": "store",
    "wallet": "store", "crypto_address": "store",
}
TYPE_LABEL = {
    "person": "PERSON", "individual": "PERSON", "organization": "ORG", "org": "ORG",
    "domain": "DOMAIN", "url": "URL", "email": "EMAIL", "username": "USERNAME",
    "handle": "USERNAME", "ip": "IP", "network_addr": "IP", "device": "DEVICE",
    "asn": "ASN", "phone": "PHONE", "wallet": "WALLET", "crypto_address": "WALLET",
    "location": "LOCATION", "document": "DOCUMENT", "asset": "ASSET",
    "image": "IMAGE", "event": "EVENT", "shared record": "SHARED RECORD",
}
TYPE_TIER = {
    "person": 0, "individual": 0, "organization": 0, "org": 0,
    "username": 0, "handle": 0, "email": 0,
    "domain": 1, "url": 1,
    "ip": 2, "network_addr": 2, "device": 2, "asn": 2,
}
MISC_TIER = 3
SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

NODE_H = 52
GAP_X = 32
GAP_Y = 64
MARGIN = 40
TOP = 96          # title band
MAX_COLS = 5
GROUPED_FROM = 25  # from this many subjects on, draw one block per shared record instead of a web of lines
STRENGTHS = ("confirmed", "probable", "possible", "linked")  # best first; "linked" = a link nobody graded


def _esc(s):
    return (str("" if s is None else s)
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _lc(v):
    return str(v or "").strip().lower()


def _q4(n):
    """Round up to the 4px grid (style-guide hard rule)."""
    return int(math.ceil(n / 4.0) * 4)


def _text_w(s, px, em=0.60, spacing=0.0):
    """Style-guide width budget: per character, a wide/full-width character costs 1em, a
    nonspacing/enclosing mark nothing, anything else `em`; letter-spacing adds per glyph."""
    adv, glyphs = 0.0, 0
    for ch in str(s):
        if unicodedata.category(ch) in ("Mn", "Me"):
            continue
        glyphs += 1
        adv += 1.0 if unicodedata.east_asian_width(ch) in ("W", "F") else em
    return adv * px + spacing * glyphs


def _truncate(s, maxchars):
    s = str(s)
    return s if len(s) <= maxchars else s[:maxchars - 1] + "\u2026"


def _fit(s, maxchars, px, em, max_w, spacing=0.0):
    """_truncate, then cut further until the text's budgeted width fits `max_w`."""
    s = _truncate(s, maxchars)
    while len(s) > 1 and _text_w(s, px, em, spacing) > max_w:
        s = s[:-2] + "\u2026" if s.endswith("\u2026") else s[:-1] + "\u2026"
    return s


def _top_severity(findings):
    best = {}
    for f in findings or []:
        sid = f.get("subject_id")
        if not sid:
            continue
        w = str(f.get("weight") or "INFO").upper()
        r = SEV_RANK.get(w, 4)
        if sid not in best or r < best[sid][0]:
            best[sid] = (r, w)
    return {sid: w for sid, (_, w) in best.items()}


def _focal_ids(subjects, case, sev):
    """Pick <=2 focal nodes: primary subject + the single most-severe subject."""
    focal = set()
    primary = _lc(case.get("subject"))
    for s in subjects:
        if primary and _lc(s.get("label")) == primary:
            focal.add(s["id"])
            break
    ranked = sorted((s for s in subjects if sev.get(s["id"]) in ("CRITICAL", "HIGH")),
                    key=lambda s: SEV_RANK.get(sev.get(s["id"], "INFO"), 4))
    for s in ranked:
        if len(focal) >= 2:
            break
        focal.add(s["id"])
    return focal


def _edge_point(cx, cy, w, h, tx, ty):
    """Point on the border of a box (centered cx,cy, size w,h) toward (tx,ty)."""
    dx, dy = tx - cx, ty - cy
    if dx == 0 and dy == 0:
        return cx, cy
    hw, hh = w / 2.0, h / 2.0
    sx = hw / abs(dx) if dx else float("inf")
    sy = hh / abs(dy) if dy else float("inf")
    s = min(sx, sy)
    return cx + dx * s, cy + dy * s


# (font px, per-char em, letter-spacing px) of each node text run; must match _node_svg.
EYEBROW_RUN = (7.5, 0.62, 2.0)
NAME_RUN = (12, 0.60, 0.0)
SUB_RUN = (9, 0.62, 0.0)
NODE_PAD_L, NODE_PAD_R = 12, 16
NODE_W_MIN, NODE_W_MAX = 132, 240
TITLE_EYEBROW_RUN = (8, 0.62, 3.0)
TITLE_RUN = (21, 0.60, 0.0)
LEGEND_RUN = (8, 0.62, 1.5)
EDGE_LABEL_RUN = (8, 0.62, 0.5)


def _node_width(texts):
    """Uniform node width holding every (eyebrow, name, sub) within the width budget."""
    need = 0.0
    for eyebrow, name, sub in texts:
        need = max(need, _text_w(eyebrow, *EYEBROW_RUN), _text_w(name, *NAME_RUN),
                   _text_w(sub, *SUB_RUN))
    return int(_clamp(_q4(need + NODE_PAD_L + NODE_PAD_R), NODE_W_MIN, NODE_W_MAX))


def _fit_node_texts(eyebrow, name, sub, w):
    room = w - NODE_PAD_L - NODE_PAD_R
    return (_fit(eyebrow, 40, *EYEBROW_RUN[:2], room, EYEBROW_RUN[2]),
            _fit(name, 26, *NAME_RUN[:2], room, NAME_RUN[2]),
            _fit(sub, 60, *SUB_RUN[:2], room, SUB_RUN[2]) if sub else sub)


def _clamp(n, lo, hi):
    return max(lo, min(hi, n))


def _defs():
    return (
        '<defs>'
        '<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
        'markerHeight="7" orient="auto-start-reverse">'
        '<path d="M0 0 L10 5 L0 10 z" fill="%s"/></marker>'
        '</defs>' % MUTED
    )


def _title_width(eyebrow, title):
    """Canvas width the title block needs: the eyebrow whole, the title up to 480px."""
    return _q4(2 * MARGIN + max(_text_w(eyebrow, *TITLE_EYEBROW_RUN),
                                min(_text_w(title, *TITLE_RUN), 480)))


def _title_block(eyebrow, title, width, x=MARGIN, y=40):
    title = _fit(title, 200, TITLE_RUN[0], TITLE_RUN[1], width - 2 * MARGIN, TITLE_RUN[2])
    return (
        '<text x="%d" y="%d" font-family="%s" font-size="8" letter-spacing="3" '
        'fill="%s">%s</text>'
        '<text x="%d" y="%d" font-family="%s" font-size="21" fill="%s">%s</text>'
        % (x, y - 16, MONO, SOFT, _esc(eyebrow),
           x, y + 8, SERIF, INK, _esc(title))
    )


def _node_svg(x, y, w, h, role, eyebrow, name, sub):
    fill, stroke = TREATMENTS[role]
    dash = ' stroke-dasharray="4,4"' if role == "external" and False else ""
    focal = role == "focal"
    parts = [
        '<rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="%s" stroke="%s" '
        'stroke-width="%s"%s/>' % (x, y, w, h, fill, stroke, "1.2" if focal else "1", dash),
        # accent text on the accent-tint fill reads ~4.1:1, under the 4.5:1 text floor of the
        # style-guide contrast contract; the focal eyebrow takes `muted` (5.3:1 there) and the
        # accent stroke + tint carry the focal signal.
        '<text x="%d" y="%d" font-family="%s" font-size="7.5" letter-spacing="2" '
        'fill="%s">%s</text>' % (x + 12, y + 17, MONO, MUTED if focal else SOFT, _esc(eyebrow)),
        '<text x="%d" y="%d" font-family="%s" font-size="12" font-weight="600" '
        'fill="%s">%s</text>' % (x + 12, y + 34, SANS, INK, _esc(name)),
    ]
    if sub:
        parts.append(
            '<text x="%d" y="%d" font-family="%s" font-size="9" fill="%s">%s</text>'
            % (x + 12, y + 46, MONO, SOFT, _esc(sub)))
    return "".join(parts)


def _build_grouped_svg(subjects, connections, title_text, focal):
    """A large estate: every shared record on the left, the entities that carry it in a grid on the right,
    one bracket per group. An entity that carries two records stands in both groups, so every link is drawn;
    one that is not confirmed is dashed. No line ever crosses a box. None when no record joins two entities."""
    byid = {s["id"]: s for s in subjects}
    near = {}                                  # id -> {linked id: best strength}
    for c in connections:
        a, b = c.get("from_id"), c.get("to_id")
        if a in byid and b in byid and a != b:
            grade = _lc(c.get("strength"))
            best = min(grade if grade in STRENGTHS else "linked", near.get(a, {}).get(b, "linked"), key=STRENGTHS.index)
            near.setdefault(a, {})[b] = near.setdefault(b, {})[a] = best
    order = {s["id"]: i for i, s in enumerate(subjects)}
    drawn, groups = set(), []
    for hub in sorted(near, key=lambda i: (-len(near[i]), order[i])):
        links = {frozenset((hub, m)) for m in near[hub]}
        if links - drawn:                      # else every link of it stands in the groups above
            drawn |= links
            groups.append((hub, sorted(near[hub], key=lambda m: (STRENGTHS.index(near[hub][m]), order[m]))))
    if not groups or len(groups[0][1]) < 2:
        return None
    counts = {hub: ", ".join("%d %s" % (n, g) for g in STRENGTHS for n in [list(near[hub].values()).count(g)] if n)
              for hub, _ in groups}
    cols, gap, row_h, pad = 4, 12, 34, 28
    name = lambda i: _truncate(byid[i].get("label") or i, 30)
    hub_w = int(_clamp(_q4(max(max(_text_w(name(h), *NAME_RUN), _text_w(counts[h], *SUB_RUN)) for h, _ in groups) + 28), 200, 280))
    cell_w = int(_clamp(_q4(max(_text_w(name(m), *NAME_RUN) for _, ms in groups for m in ms) + 24), 140, 240))
    x_grid = MARGIN + hub_w + 48
    width = max(_q4(x_grid + cols * cell_w + (cols - 1) * gap + MARGIN), _title_width("ENTITY RELATIONSHIP MAP", title_text))
    parts, y = [_title_block("ENTITY RELATIONSHIP MAP", title_text, width)], TOP
    for hub, members in groups:
        rows = math.ceil(len(members) / cols)
        block = max(rows * row_h + (rows - 1) * gap, NODE_H)
        mid, x_br = y + block / 2.0, x_grid - 24
        parts.append('<path d="M%d %.1f H%d M%d %d V%d M%d %d h12 M%d %d h12" fill="none" stroke="%s" stroke-width="1"/>'
                     % (MARGIN + hub_w, mid, x_br, x_br, y, y + block, x_br, y, x_br, y + block, MUTED))
        parts.append(_node_svg(MARGIN, int(mid - NODE_H / 2.0), hub_w, NODE_H, "store", TYPE_LABEL.get(
            _lc(byid[hub].get("type")), "ENTITY"), _fit(name(hub), 30, *NAME_RUN[:2], hub_w - 24, NAME_RUN[2]),
            counts[hub]))
        for i, m in enumerate(members):
            fill, stroke = TREATMENTS["focal" if m in focal else "backend"]
            cx, cy = x_grid + (i % cols) * (cell_w + gap), y + (i // cols) * (row_h + gap)
            parts.append('<rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="%s" stroke="%s" stroke-width="1"%s/>'
                         '<text x="%d" y="%d" font-family="%s" font-size="12" font-weight="600" fill="%s">%s</text>'
                         % (cx, cy, cell_w, row_h, fill, stroke if m in focal else RULE_SOLID,
                            "" if near[hub][m] == "confirmed" else ' stroke-dasharray="4,3"', cx + 12, cy + 21, SANS, INK,
                            _esc(_fit(name(m), 30, *NAME_RUN[:2], cell_w - 20, NAME_RUN[2]))))
        y += block + pad
    notes = ["Dashed: a link that is not confirmed"] if any(set(near[h].values()) - {"confirmed"} for h, _ in groups) else []
    if len(subjects) > len(near):
        notes.append("%d more without a link, not drawn" % (len(subjects) - len(near)))
    if notes:
        parts.append('<text x="%d" y="%d" font-family="%s" font-size="11" fill="%s">%s</text>'
                     % (MARGIN, y + 4, SANS, SOFT, ". ".join(notes)))
        y += 20
    return _wrap(width, _q4(y + 12), "".join(parts))


def build_entity_svg(data):
    """Entity relationship map as editorial SVG string (or None if no subjects)."""
    if not isinstance(data, dict):
        return None
    subjects = [s for s in (data.get("subjects") or []) if isinstance(s, dict) and s.get("id")]
    if not subjects:
        return None
    known = {s["id"] for s in subjects}
    linked = {i for c in data.get("connections") or [] for i in (c.get("from_id"), c.get("to_id"))
              if c.get("from_id") != c.get("to_id") and {c.get("from_id"), c.get("to_id")} <= known}
    if len(subjects) > 1 and not linked:          # boxes without a single link say nothing
        return None
    case = data.get("case", {}) or {}
    sev = _top_severity(data.get("findings"))
    focal = _focal_ids(subjects, case, sev)
    if len(subjects) >= GROUPED_FROM:
        grouped = _build_grouped_svg(subjects, data.get("connections") or [],
                                     case.get("label") or case.get("subject") or "CTI Entities", focal)
        if grouped:
            return grouped

    texts = {}
    for s in subjects:
        t = _lc(s.get("type"))
        conf = s.get("confidence")
        sub = ("%d%% confidence" % int(conf)) if isinstance(conf, (int, float)) else ""
        sev_tag = sev.get(s["id"])
        if sev_tag in ("CRITICAL", "HIGH"):
            sub = (sub + ", " + sev_tag) if sub else sev_tag
        texts[s["id"]] = (str(TYPE_LABEL.get(t, (s.get("type") or "ENTITY"))),
                          _truncate(s.get("label") or s["id"], 26), sub)

    tiers = {}
    for s in subjects:
        tiers.setdefault(TYPE_TIER.get(_lc(s.get("type")), MISC_TIER), []).append(s)
    cols = _clamp(max((len(v) for v in tiers.values()), default=1), 1, MAX_COLS)
    nodeW = _node_width(texts.values())
    stepX = nodeW + GAP_X
    stepY = NODE_H + GAP_Y
    grid_w = cols * nodeW + (cols - 1) * GAP_X

    eyebrow = "ENTITY RELATIONSHIP MAP"
    title_text = case.get("label") or case.get("subject") or "CTI Entities"
    items = _legend_items(subjects, focal)
    width = max(_q4(MARGIN * 2 + grid_w), _title_width(eyebrow, title_text),
                _q4(MARGIN * 2 + _legend_extent(items)))
    # a canvas widened for the title or legend keeps the grid centred, on the 4px grid
    x_off = 4 * int((width - MARGIN * 2 - grid_w) // 8)

    pos = {}
    row_cursor = 0
    for tier in sorted(tiers):
        members = tiers[tier]
        n = len(members)
        for i, s in enumerate(members):
            r = row_cursor + (i // cols)
            row_n = min(cols, n - (i // cols) * cols)  # nodes in this wrapped row
            # centre each (possibly short) row within the grid width
            row_w = row_n * nodeW + (row_n - 1) * GAP_X
            x = MARGIN + x_off + (grid_w - row_w) / 2.0 + (i % cols) * stepX
            y = TOP + r * stepY
            pos[s["id"]] = (x + nodeW / 2.0, y + NODE_H / 2.0, x, y)
        row_cursor += math.ceil(n / cols) if n else 0

    rows_total = row_cursor
    height = _q4(TOP + rows_total * stepY - GAP_Y + MARGIN + 24)

    # edges — merge parallel/bidirectional pairs so overlapping relations don't pile
    # up into an unreadable stack of coincident lines + labels (Diagram Design
    # density-4/10 rule). Above ~30 distinct pairs, drop edge labels entirely.
    byid = {s["id"]: s for s in subjects}
    agg = {}
    for c in data.get("connections") or []:
        a, b = c.get("from_id"), c.get("to_id")
        if a not in pos or b not in pos or a == b:
            continue
        e = agg.get(frozenset((a, b)))
        if e is None:
            e = {"a": a, "b": b, "rels": [], "strong": False}
            agg[frozenset((a, b))] = e
        rel = str(c.get("relationship") or c.get("type") or "").replace("_", " ")
        if rel and rel not in e["rels"]:
            e["rels"].append(rel)
        if _lc(c.get("strength")) == "confirmed":
            e["strong"] = True
    show_labels = len(agg) <= 30
    edges = []
    for e in agg.values():
        acx, acy, _, _ = pos[e["a"]]
        bcx, bcy, _, _ = pos[e["b"]]
        p1 = _edge_point(acx, acy, nodeW, NODE_H, bcx, bcy)
        p2 = _edge_point(bcx, bcy, nodeW, NODE_H, acx, acy)
        dash = "" if e["strong"] else ' stroke-dasharray="5,4"'
        edges.append(
            '<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" '
            'stroke-width="1"%s marker-end="url(#ah)"/>'
            % (p1[0], p1[1], p2[0], p2[1], MUTED, dash))
        if show_labels and e["rels"]:
            rel = e["rels"][0] if len(e["rels"]) == 1 else "%s \u00d7%d" % (e["rels"][0], len(e["rels"]))
            mx, my = (p1[0] + p2[0]) / 2.0, (p1[1] + p2[1]) / 2.0
            lw = _text_w(rel, *EDGE_LABEL_RUN) + 8
            edges.append(
                '<rect x="%.1f" y="%.1f" width="%.1f" height="13" fill="%s"/>'
                '<text x="%.1f" y="%.1f" font-family="%s" font-size="8" '
                'letter-spacing="0.5" fill="%s" text-anchor="middle">%s</text>'
                % (mx - lw / 2, my - 9, lw, PAPER, mx, my, MONO, MUTED, _esc(rel)))

    nodes = []
    for s in subjects:
        _, _, x, y = pos[s["id"]]
        role = "focal" if s["id"] in focal else TYPE_ROLE.get(_lc(s.get("type")), "external")
        nodes.append(_node_svg(int(x), int(y), nodeW, NODE_H, role,
                               *_fit_node_texts(*texts[s["id"]], nodeW)))

    legend = _legend(items, height)
    title = _title_block(eyebrow, title_text, width)

    return _wrap(width, height, _defs() + title + "".join(edges) + "".join(nodes) + legend)


def _legend_items(subjects, focal):
    items = []
    if focal:
        items.append((ACCENT, "Focal"))
    roles_present = {TYPE_ROLE.get(_lc(s.get("type")), "external") for s in subjects}
    label = {"backend": "Domain/URL", "store": "Host/asset", "external": "Actor/contact"}
    for role in ("backend", "store", "external"):
        if role in roles_present:
            items.append((TREATMENTS[role][1], label[role]))
    return items


def _legend_step(text):
    return 16 + _text_w(text.upper(), *LEGEND_RUN) + 26


def _legend_extent(items):
    """Width from the first swatch to the end of the last legend label."""
    return sum(_legend_step(t) for _, t in items) - 26 if items else 0


def _legend(items, height):
    y = height - 20
    out = []
    x = MARGIN
    for color, text in items:
        out.append(
            '<rect x="%d" y="%d" width="11" height="11" rx="2" fill="none" '
            'stroke="%s" stroke-width="1.2"/>'
            '<text x="%d" y="%d" font-family="%s" font-size="8" letter-spacing="1.5" '
            'fill="%s">%s</text>' % (x, y, color, x + 16, y + 9, MONO, SOFT, _esc(text.upper())))
        x += _legend_step(text)
    return "".join(out)


def build_topology_svg(data):
    """Infrastructure tiers (orgs -> domains/urls -> hosts) as editorial columns."""
    if not isinstance(data, dict):
        return None
    subjects = [s for s in (data.get("subjects") or []) if isinstance(s, dict) and s.get("id")]
    tiers = [
        ("ORGANIZATIONS", ("organization", "org")),
        ("DOMAINS / URLS", ("domain", "url")),
        ("HOSTS / IPS / DEVICES", ("ip", "network_addr", "device", "asn")),
    ]
    cols = []
    for label, types in tiers:
        cols.append((label, [s for s in subjects if _lc(s.get("type")) in types]))
    if not any(c[1] for c in cols):
        return None

    colW = 220
    gapX = 56
    top = TOP
    cardH = 46
    cardGap = 14
    width = _q4(MARGIN * 2 + 3 * colW + 2 * gapX)
    max_rows = max((len(c[1]) for c in cols), default=1)
    height = _q4(top + max_rows * (cardH + cardGap) + MARGIN)

    parts = [_title_block("INFRASTRUCTURE TOPOLOGY", "Organizations, domains and hosts", width)]
    room = colW - 14 - NODE_PAD_R
    centers = []  # per column: (x_left, x_right, [card_y_centers])
    for ci, (label, members) in enumerate(cols):
        cx = MARGIN + ci * (colW + gapX)
        parts.append(
            '<text x="%d" y="%d" font-family="%s" font-size="8" letter-spacing="2.5" '
            'fill="%s" text-anchor="middle">%s</text>'
            % (cx + colW / 2, top - 14, MONO, SOFT, _esc(label)))
        ys = []
        for i, s in enumerate(members):
            y = top + i * (cardH + cardGap)
            t = _lc(s.get("type"))
            conf = s.get("confidence")
            sub = TYPE_LABEL.get(t, "ENTITY") + (
                ", %d%%" % int(conf) if isinstance(conf, (int, float)) else "")
            parts.append(
                '<rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="#ffffff" '
                'stroke="%s" stroke-width="1"/>'
                '<rect x="%d" y="%d" width="3" height="%d" rx="1.5" fill="%s"/>'
                '<text x="%d" y="%d" font-family="%s" font-size="11.5" font-weight="600" '
                'fill="%s">%s</text>'
                '<text x="%d" y="%d" font-family="%s" font-size="8" letter-spacing="1" '
                'fill="%s">%s</text>'
                % (cx, y, colW, cardH, RULE_SOLID,
                   cx, y, cardH, ACCENT if i == 0 and ci == 0 else MUTED,
                   cx + 14, y + 20, SANS, INK,
                   _esc(_fit(s.get("label") or s["id"], 26, 11.5, 0.60, room)),
                   cx + 14, y + 36, MONO, SOFT, _esc(_fit(sub, 60, 8, 0.62, room, 1.0))))
            ys.append(y + cardH / 2.0)
        if not members:
            parts.append(
                '<text x="%d" y="%d" font-family="%s" font-size="9" fill="%s" '
                'text-anchor="middle">none</text>'
                % (cx + colW / 2, top + 24, MONO, SOFT))
        centers.append((cx, cx + colW, ys))

    # connectors between adjacent columns (first host of a column fans from the col before)
    for ci in range(len(cols) - 1):
        _, xr, ys_a = centers[ci]
        xl, _, ys_b = centers[ci + 1]
        if not ys_a or not ys_b:
            continue
        ay = sum(ys_a) / len(ys_a)
        for by in ys_b:
            parts.append(
                '<path d="M%d %.1f C %d %.1f, %d %.1f, %d %.1f" fill="none" '
                'stroke="%s" stroke-width="1" marker-end="url(#ah)"/>'
                % (xr, ay, xr + gapX / 2, ay, xl - gapX / 2, by, xl, by, MUTED))

    return _wrap(width, height, _defs() + "".join(parts))


def _wrap(width, height, inner):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" '
        'height="%d" font-family="%s">'
        '<rect x="0" y="0" width="%d" height="%d" fill="%s"/>%s</svg>'
        % (width, height, width, height, SANS, width, height, PAPER, inner))


def render_svg_to_png(svg, scale=2.0):
    """Rasterize SVG -> PNG bytes via cairosvg; None if unavailable."""
    if not svg:
        return None
    try:
        import cairosvg
    except Exception:
        return None
    try:
        return cairosvg.svg2png(bytestring=svg.encode("utf-8"), scale=scale, background_color="#f5f5f5")
    except Exception:
        return None


if __name__ == "__main__":
    import json
    import sys
    if len(sys.argv) < 2:
        print("usage: cti_diagram_design.py <case.json> [out.svg]")
        sys.exit(2)
    with open(sys.argv[1], encoding="utf-8") as f:
        d = json.load(f)
    svg = build_entity_svg(d)
    if not svg:
        print("no subjects")
        sys.exit(1)
    out = sys.argv[2] if len(sys.argv) > 2 else "entity.svg"
    with open(out, "w", encoding="utf-8") as f:
        f.write(svg)
    print("wrote %s (%d bytes)" % (out, len(svg)))
