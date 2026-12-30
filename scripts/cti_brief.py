#!/usr/bin/env python3
# cti-expert skill — the executive brief beside every full-report export (stdlib only).
"""cti_brief.py — one export path for the executive brief, shared by the root exporters.

The brief itself is composed by the engine (intel_engine/tools/report_brief.py: copied from the
finished full-report markdown, never rephrased). This module only finds that markdown, writes the
brief next to the full artifact and renders it — the ONE implementation generate-cti-brief.py,
generate-cti-html.py and generate-cti-docx.py all call.

  pop_brief_flags(argv)           -> (argv without them, {"no_brief", "full_md", "lang"})
  resolve_full_md(json_path, data, explicit=None) -> (path or None, [what was tried])
                                     --full-md, then REPORT.json `report_markdown` (relative to the
                                     JSON), then the sibling <REPORT.json stem>.md
  md_to_html(md_path, html_path, subtitle)
                                  -> '' on success, else the reason (pandoc standalone)
  render_brief(md_path, out_stem, formats, lang=None) -> ({format: path}, {format: reason})
                                     pdf / docx through the engine's render_report.py (audience
                                     executive), html through md_to_html
  export_brief(full_md_path, out_stem, formats, lang=None, sections=None, full_name=None)
                                  -> 0, or 2 when the brief or a requested format failed
  brief_for_export(json_path, data, out_path, formats, explicit_md=None, lang=None)
                                  -> export_brief for <out stem>-BRIEF.*; 2 (with the inputs tried
                                     on stderr) when no full-report markdown was found
Exit-code contract of the exporters: 0 = full + brief written; 2 = the full artifact was written
but the brief was not (or a requested brief format failed); --no-brief keeps 0.
"""
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import cti_report_sections as RSX  # noqa: E402

BRIEF_FAILED = 2


def pop_brief_flags(argv):
    """Strip --no-brief, --full-md PATH and --lang CODE (also --x=value) from `argv`."""
    rest, opts, it = [], {"no_brief": False, "full_md": None, "lang": None}, iter(argv)
    for a in it:
        if a == "--no-brief":
            opts["no_brief"] = True
        elif a in ("--full-md", "--lang"):
            opts[a[2:].replace("-", "_")] = next(it, None)
        elif a.startswith(("--full-md=", "--lang=")):
            k, v = a[2:].split("=", 1)
            opts[k.replace("-", "_")] = v
        else:
            rest.append(a)
    if opts["lang"]:
        opts["lang"] = opts["lang"].strip().lower()
    return rest, opts


def resolve_full_md(json_path, data, explicit=None):
    """(the full-report markdown to derive the brief from, or None; [candidates tried])."""
    base = os.path.dirname(os.path.abspath(json_path))
    tried, cands = [], []
    if explicit:
        cands.append(("--full-md", explicit))
    rm = data.get("report_markdown") if isinstance(data, dict) else None
    if isinstance(rm, str) and rm.strip():
        cands.append(("report_markdown", rm if os.path.isabs(rm) else os.path.join(base, rm)))
    cands.append(("sibling", os.path.splitext(os.path.abspath(json_path))[0] + ".md"))
    for how, path in cands:
        tried.append(f"{how} {path}")
        if os.path.isfile(path):
            return path, tried
    return None, tried


def md_to_html(md_path, html_path, subtitle):
    """Standalone HTML from Markdown through pandoc; '' on success, else why not."""
    if not shutil.which("pandoc"):
        return "pandoc not found (install pandoc)"
    r = subprocess.run(["pandoc", md_path, "-s", "-T", subtitle, "-M", f"subtitle={subtitle}", "-o", html_path], capture_output=True, text=True)
    return "" if r.returncode == 0 and os.path.isfile(html_path) else f"pandoc failed: {(r.stderr or '').strip()[-600:]}"


def render_brief(md_path, out_stem, formats, lang=None):
    """pdf/docx through render_report (audience executive), html through pandoc."""
    got, failed = {}, {}
    want = [f for f in ("pdf", "docx") if f in formats]
    if want:
        script = os.path.join(RSX._engine_home(), "IntelReport", "scripts", "render_report.py")
        cmd = [sys.executable, script, md_path, out_stem, "--audience", "executive", "--no-figures"]
        cmd += [f"--{f}" for f in want] + (["--lang", lang] if lang else [])
        r = subprocess.run(cmd, capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        for f in want:
            if os.path.exists(f"{out_stem}.{f}"):
                got[f] = f"{out_stem}.{f}"
            else:
                failed[f] = f"render_report exit {r.returncode}: {(r.stderr or '').strip()[-600:]}"
    if "html" in formats:
        words = RSX.engine_tool("report_brief").FURNITURE
        err = md_to_html(md_path, f"{out_stem}.html", (words.get(lang) or words["en"])["label"])
        if err:
            failed["html"] = err
        else:
            got["html"] = f"{out_stem}.html"
    return got, failed


def export_brief(full_md_path, out_stem, formats, lang=None, sections=None, full_name=None):
    """Write <out_stem>.md (+ .lint.json) from the full markdown and render `formats`; 0 or 2."""
    try:
        with open(full_md_path, encoding="utf-8") as fh:
            full = fh.read()
        os.makedirs(os.path.dirname(os.path.abspath(out_stem)) or ".", exist_ok=True)
        md_path = out_stem + ".md"
        full_name = full_name or re.sub(r"(\.house)?\.md$", "", os.path.basename(full_md_path))
        RSX.engine_tool("report_brief").write_brief(full, md_path, full_name=full_name, lang=lang,
                                                     sections=sections)
    except Exception as exc:  # noqa: BLE001 — the brief never takes the full artifact down
        sys.stderr.write(f"ERROR: executive brief NOT written: {exc}\n")
        return BRIEF_FAILED
    m = re.search(r"(?m)^lang:\s*([A-Za-z-]+)\s*$", open(md_path, encoding="utf-8").read())
    lang = (m.group(1).lower() if m else None) or lang
    got, failed = render_brief(md_path, out_stem, set(formats) - {"md"}, lang)
    if lang == "vi" and not ({"pdf", "docx"} & set(formats)):     # render_report checks it when it renders
        RSX.vi_style_check(md_path)
    for f, p in sorted(got.items()):
        print(f"brief {f}: {p}")
    for f, why in sorted(failed.items()):
        sys.stderr.write(f"ERROR: executive brief {f} NOT written: {why}\n")
    return BRIEF_FAILED if failed else 0


def brief_for_export(json_path, data, out_path, formats, explicit_md=None, lang=None):
    """The brief beside a JSON-built artifact: <out stem>-BRIEF.md + `formats`; 0 or 2."""
    full_md, tried = resolve_full_md(json_path, data, explicit_md)
    if not full_md:
        sys.stderr.write("ERROR: executive brief NOT written — no full-report markdown found (tried: "
                         + "; ".join(tried) + "). Pass --full-md PATH, or --no-brief.\n")
        return BRIEF_FAILED
    stem = os.path.splitext(out_path)[0]
    return export_brief(full_md, stem + "-BRIEF", formats, lang=lang, full_name=os.path.basename(stem))
