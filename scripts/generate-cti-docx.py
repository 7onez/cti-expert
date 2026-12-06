#!/usr/bin/env python3
"""
CTI Report DOCX Generator
Generates professional CTI reports with charts, diagrams, and styled formatting.

Usage:
    python3 generate-cti-docx.py <input.json> <output.docx>
    python3 generate-cti-docx.py <input.json>  # outputs CTI-REPORT-<id>-<date>.docx
    python3 generate-cti-docx.py <input.json> [output.docx] --lang vi   # Vietnamese furniture; the saved
        # DOCX then goes through the Vietnamese report checker (<docx stem>.kiem_tra.json; warns if absent)
    Also writes the executive brief, <out stem>-BRIEF.docx (+ -BRIEF.md), derived from the full-report
    markdown (scripts/cti_brief.py): --full-md PATH, else the JSON's `report_markdown`, else the sibling
    <input.json stem>.md. Exit 2 = the full DOCX was written but the brief was not; --no-brief skips it.

Input: JSON file matching the CTI report data schema (see sample-cti-report-data.json)
Output: Professional .docx with cover page, TOC, charts, diagrams, styled sections.

Recommended runner (zero setup, any OS): `uv run generate-cti-docx.py ...`
uv reads the inline dependency metadata below and provisions an ephemeral env.
"""
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "python-docx>=1.0.0",
#     "matplotlib>=3.8.0",
#     "networkx>=3.2.0",
#     "cairosvg>=2.7.0",
# ]
# ///
import sys
import os
import json
import shutil
import subprocess
import datetime

# Force UTF-8 console output so non-ASCII chars don't crash under Windows cp1252.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass


# Auto-install dependencies — prefer uv (fast, cross-platform), fall back to pip.
# Under `uv run` the inline metadata above already provides these, so this is a no-op.
def ensure_deps():
    required = {"python-docx": "docx", "matplotlib": "matplotlib", "networkx": "networkx", "cairosvg": "cairosvg"}
    missing = []
    for pkg, mod in required.items():
        try:
            __import__(mod)
        except ImportError:
            missing.append(pkg)
    if not missing:
        return
    if shutil.which("uv"):
        try:
            subprocess.check_call(["uv", "pip", "install", "--python", sys.executable, *missing],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except (subprocess.CalledProcessError, OSError):
            pass
    # pip fallback: --break-system-packages is needed on Debian/PEP-668 envs but
    # rejected by pip < 23; retry without it so all platforms install.
    base = [sys.executable, "-m", "pip", "install"]
    try:
        subprocess.check_call(base + ["--break-system-packages", *missing],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        subprocess.check_call(base + missing,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

ensure_deps()

# Add scripts dir to path for sibling imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from docx import Document
from cti_docx_styles import (
    setup_styles, setup_header_footer, add_cover_page
)
from cti_docx_toc import begin_toc, finalize_toc
from cti_docx_charts import (
    add_finding_type_pie, add_severity_bar, add_timeline_chart,
    add_traffic_sources_bar, add_geographic_pie
)
from cti_docx_diagrams import add_entity_diagram, add_network_topology, add_cloud_arch
from cti_docx_sections import (
    add_executive_summary, add_subject_profile, add_findings_section,
    add_connections_section, add_source_list, add_intelligence_gaps,
    add_recommendations, add_methodology_notes, add_key_questions, add_counting_rules,
    add_analysis_sections, add_sources_checked, add_generated_footer, add_engagement,
    add_identity_cards, add_client_seeds, add_risk_summary, add_rating_scales,
    add_threat_person_findings, add_house_section, add_actor_profile
)


def load_data(json_path: str) -> dict:
    """Load and validate JSON input data."""
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Ensure required top-level keys exist with defaults
    data.setdefault("case", {})
    data.setdefault("subjects", [])
    data.setdefault("findings", [])
    data.setdefault("connections", [])
    data.setdefault("timeline", [])
    data.setdefault("sources", [])
    data.setdefault("intelligence_gaps", [])
    data.setdefault("recommendations", [])
    data.setdefault("executive_summary", "")

    # Default case fields
    case = data["case"]
    case.setdefault("id", "CTI-001")
    case.setdefault("label", "CTI Report")
    case.setdefault("classification", "OPEN SOURCE")
    case.setdefault("analyst", "AI-Assisted CTI")
    case.setdefault("date", datetime.date.today().isoformat())
    case.setdefault("subject", "N/A")
    case.setdefault("status", "active")

    from cti_text_normalize import normalize_obj
    from cti_report_sections import prepare
    return prepare(normalize_obj(data), "generate-cti-docx")


def generate_output_path(data: dict, output_path: str = None) -> str:
    """Generate output .docx path from data if not specified."""
    if output_path:
        return output_path
    case = data.get("case", {})
    case_id = case.get("id", "CTI-001")
    date = case.get("date", datetime.date.today().isoformat())
    return f"CTI-REPORT-{case_id}-{date}.docx"


def build_report(data: dict, lang: str = "en", base: str = None) -> Document:
    """Assemble the full CTI report document (`lang` selects the generated furniture strings; `base`,
    the report JSON's directory, resolves relative `report_figures` paths)."""
    from cti_refs import docx_strings
    S = docx_strings(lang)
    doc = Document()

    # 1. Setup styles
    setup_styles(doc)

    # 2. Cover page
    add_cover_page(doc, data, lang)

    # 3. Header/footer (after cover to avoid header on cover)
    case = data["case"]
    setup_header_footer(doc, case.get("id", "CTI-001"), case.get("classification", "OPEN SOURCE"), lang)

    # 4. Table of contents (anchor now; entries baked after the body is built)
    toc_anchor = begin_toc(doc, S["contents"])

    # 5. Document control (engagement front matter), executive summary
    add_engagement(doc, data)
    add_executive_summary(doc, data)

    # 6. Key questions (analyst report block) — right after the summary they answer — then the
    #    subject identity card
    add_key_questions(doc, data)
    add_identity_cards(doc, data)
    #    then the subject card map, Overall risk and Key findings (organisation-risk block)
    add_risk_summary(doc, data, base)

    # 7. Subject profiles
    add_subject_profile(doc, data)

    # 8. Key findings
    add_findings_section(doc, data)
    # 8b. Threat card map, affiliate exposure (+ charts), leak claims, e-mail services, threat events
    add_threat_person_findings(doc, data, base)
    # 8c. Actor Profile chapter (actor threat-profile report block), house order
    add_actor_profile(doc, data)

    # 9. Charts section
    findings = data.get("findings", [])
    if findings:
        doc.add_heading(S["statistical_analysis"], level=1)
        add_finding_type_pie(doc, findings)
        doc.add_paragraph()
        add_severity_bar(doc, findings)
        doc.add_paragraph()

    # 9b. Visitor stats charts (if available)
    visitor_stats = data.get("visitor_stats", {})
    if visitor_stats:
        doc.add_heading(S["visitor_intelligence"], level=1)
        traffic_sources = visitor_stats.get("traffic_sources", {})
        if traffic_sources:
            add_traffic_sources_bar(doc, traffic_sources)
            doc.add_paragraph()
        top_countries = visitor_stats.get("top_countries", [])
        if top_countries:
            add_geographic_pie(doc, top_countries)
            doc.add_paragraph()

    # 10. Timeline
    timeline = data.get("timeline", [])
    if timeline:
        doc.add_heading(S["timeline"], level=1)
        add_timeline_chart(doc, timeline)
        doc.add_paragraph()

    # 11. Entity diagram
    subjects = data.get("subjects", [])
    connections = data.get("connections", [])
    if subjects and connections:
        doc.add_heading(S["entity_relationships"], level=1)
        add_entity_diagram(doc, subjects, connections, data)
        doc.add_paragraph()

        doc.add_heading(S["network_topology"], level=1)
        add_network_topology(doc, subjects, connections, data)
        doc.add_paragraph()
        add_cloud_arch(doc, data)
        doc.add_paragraph()

    # 12. Connections table
    add_connections_section(doc, data)

    # 13. Sources
    add_source_list(doc, data)

    # 14. Methodology notes, client-provided details, then what each headline number counts
    add_methodology_notes(doc, data)
    add_client_seeds(doc, data)
    add_counting_rules(doc, data)
    add_rating_scales(doc, data)

    # 15. Roles, incident timeline, ATT&CK mapping, scenarios (analyst report block)
    add_analysis_sections(doc, data, base)

    # 16. Recommendations (P1/P2/P3 when a roadmap exists)
    add_recommendations(doc, data)
    add_house_section(doc, data, "usernames_to_reserve")

    # 17. Open questions (table) / intelligence gaps (bullets)
    add_intelligence_gaps(doc, data)

    # 18. Appendices — QA warnings, sources checked (zero-hit rows kept), checked — nothing found
    add_sources_checked(doc, data)
    add_generated_footer(doc)
    # Bake a real clickable TOC into the field cache (Word still auto-updates it).
    finalize_toc(doc, toc_anchor)
    return doc


def main():
    import cti_brief
    argv, brief = cti_brief.pop_brief_flags(sys.argv[1:])
    lang = brief["lang"] or "en"
    if len(argv) < 1:
        print("Usage: python3 generate-cti-docx.py <input.json> [output.docx] [--lang en|vi] "
              "[--full-md REPORT.md] [--no-brief]")
        print("       Generates a professional CTI report in DOCX format, and its executive brief.")
        sys.exit(1)

    json_path = argv[0]
    output_path = argv[1] if len(argv) > 1 else None

    if not os.path.exists(json_path):
        print(f"Error: Input file not found: {json_path}")
        sys.exit(1)

    data = load_data(json_path)
    output_path = generate_output_path(data, output_path)

    print(f"Generating CTI Report: {output_path}")
    doc = build_report(data, lang, os.path.dirname(os.path.abspath(json_path)))
    doc.save(output_path)
    print(f"CTI Report saved: {output_path}")
    if lang == "vi":       # the rendered Vietnamese DOCX through the shared style check (warn only)
        from cti_report_sections import vi_style_check
        vi_style_check(output_path)
    print(f"  Subjects: {len(data.get('subjects', []))}")
    print(f"  Findings: {len(data.get('findings', []))}")
    print(f"  Connections: {len(data.get('connections', []))}")
    print(f"  Timeline events: {len(data.get('timeline', []))}")
    if not brief["no_brief"]:
        # the executive brief beside it (<out stem>-BRIEF.docx), derived from the full-report markdown;
        # exit 2 = the full DOCX is written but the brief is not
        rc = cti_brief.brief_for_export(json_path, data, output_path, {"docx"}, brief["full_md"],
                                        lang if lang != "en" else None)
        if rc:
            sys.exit(rc)


if __name__ == "__main__":
    main()
