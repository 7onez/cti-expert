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
No network. Exit 0 when the brief and every requested format were written; 2 when the brief or a
requested format (e.g. html without pandoc) failed — the error names it on stderr; 1 when the full
report cannot be read. The export logic is scripts/cti_brief.py, shared with the JSON exporters.
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import cti_brief  # noqa: E402
import cti_report_sections as RSX  # noqa: E402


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
    if not os.path.isfile(a.report):
        sys.stderr.write(f"cannot read {a.report}\n")
        return 1
    sections = RSX.engine_tool("report_sections").load(a.case) if a.case else None
    formats = {"pdf", "docx", "html"} if a.format == "all" else {a.format}
    return cti_brief.export_brief(a.report, a.out_stem, formats, lang=a.lang, sections=sections,
                                  full_name=a.full_name)


if __name__ == "__main__":
    raise SystemExit(main())
