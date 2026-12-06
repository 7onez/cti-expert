#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""generate-cti-brief.py — the executive brief beside a full report, in the same formats.

    generate-cti-brief.py REPORT.md OUT_STEM [--format md|pdf|docx|html|all] [--lang en|vi]
                          [--case <id-or-dir>] [--full-name NAME]

The brief is DERIVED from the finished full-report markdown by the engine's one composer
(intel_engine/tools/report_brief.py — copied, never rephrased, so it cannot contradict the full
report): What we found / Limits of the evidence / What we recommend, then a line naming the full
report. Always writes OUT_STEM.md and OUT_STEM.lint.json (report_sections.lint_brief against the
full report — with --case, against the case's below-naming-bar candidates too — and lint_prose).
  pdf / docx  rendered by the engine's IntelReport render_report.py at audience executive
  html        pandoc standalone (warns and skips when pandoc is absent)
  --lang vi   Vietnamese furniture; the Vietnamese report checker runs on the brief (render_report
              does it for pdf/docx; otherwise cti_report_sections.vi_style_check)
No network. Exit 0 when the markdown was written, even if an optional format was skipped.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import cti_report_sections as RSX  # noqa: E402


def render_brief(md_path, out_stem, formats, lang=None):
    """pdf/docx through render_report (audience executive), html through pandoc; {format: path}."""
    out = {}
    want = [f for f in ("pdf", "docx") if f in formats]
    if want:
        script = os.path.join(RSX._engine_home(), "IntelReport", "scripts", "render_report.py")
        cmd = [sys.executable, script, md_path, out_stem, "--audience", "executive", "--no-figures"]
        cmd += [f"--{f}" for f in want] + (["--lang", lang] if lang else [])
        r = subprocess.run(cmd, capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        if r.returncode != 0:
            sys.stderr.write(f"WARNING: brief render failed ({r.returncode}): {(r.stderr or '').strip()[-600:]}\n")
        out.update({f: f"{out_stem}.{f}" for f in want if os.path.exists(f"{out_stem}.{f}")})
    if "html" in formats:
        if not shutil.which("pandoc"):
            sys.stderr.write("WARNING: pandoc not found — the HTML brief was SKIPPED (install pandoc).\n")
        else:
            html = f"{out_stem}.html"
            r = subprocess.run(["pandoc", md_path, "-s", "-o", html], capture_output=True, text=True)
            if r.returncode == 0:
                out["html"] = html
            else:
                sys.stderr.write(f"WARNING: pandoc HTML brief failed: {(r.stderr or '').strip()[-600:]}\n")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Executive brief derived from a full-report markdown.")
    ap.add_argument("report", help="the full report markdown (house .house.md or REPORT.md)")
    ap.add_argument("out_stem", help="output path stem (no extension)")
    ap.add_argument("--format", default="md", choices=["md", "pdf", "docx", "html", "all"],
                    help="md is always written; all = md + pdf + docx + html")
    ap.add_argument("--lang", choices=["en", "vi"], help="brief language (default: the full report's)")
    ap.add_argument("--case", help="case id or dir: lint the brief against its below-naming-bar candidates")
    ap.add_argument("--full-name", help="how the closing line names the full report (default: its file stem)")
    a = ap.parse_args(argv)
    try:
        with open(a.report, encoding="utf-8") as fh:
            full = fh.read()
    except OSError as exc:
        sys.exit(f"cannot read {a.report}: {exc}")
    try:
        rb = RSX.engine_tool("report_brief")
    except Exception as exc:  # noqa: BLE001
        sys.exit(f"the engine's report_brief composer is unavailable ({exc}); set INTEL_HOME")
    sections = RSX.engine_tool("report_sections").load(a.case) if a.case else None
    os.makedirs(os.path.dirname(os.path.abspath(a.out_stem)) or ".", exist_ok=True)
    md_path = a.out_stem + ".md"
    full_name = a.full_name or re.sub(r"(\.house)?\.md$", "", os.path.basename(a.report))
    rb.write_brief(full, md_path, full_name=full_name, lang=a.lang, sections=sections)
    formats = {"pdf", "docx", "html"} if a.format == "all" else ({a.format} - {"md"})
    m = re.search(r"(?m)^lang:\s*([A-Za-z-]+)\s*$", open(md_path, encoding="utf-8").read())
    lang = (m.group(1).lower() if m else None) or a.lang
    got = render_brief(md_path, a.out_stem, formats, lang)
    if lang == "vi" and not ({"pdf", "docx"} & formats):     # render_report checks it when it renders
        RSX.vi_style_check(md_path)
    for f, p in sorted(got.items()):
        print(f"brief {f}: {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
