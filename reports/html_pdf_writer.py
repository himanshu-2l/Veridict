"""
reports/html_pdf_writer.py
Renders compliance HTML reports, optional PDF exports (via WeasyPrint with graceful fallback),
and pre-filled DPDP Rules 2025 Rule 7 Breach Intimation drafts.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader

from engine.models import ScanResult, Severity

logger = logging.getLogger("dpdp_proof.reports")


def _get_template_env(template_dir: Optional[str] = None) -> Environment:
    if template_dir is None:
        template_dir = str(Path(__file__).resolve().parent / "templates")
    return Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=True,
    )


def render_html_report(scan_result: ScanResult, template_dir: Optional[str] = None) -> str:
    """Renders the Swiss light-mode HTML compliance report using Jinja2."""
    env = _get_template_env(template_dir)
    template = env.get_template("compliance_report.html")
    return template.render(scan=scan_result)


def write_html_report(scan_result: ScanResult, output_path: str) -> str:
    """Writes rendered HTML report to disk."""
    html_content = render_html_report(scan_result)
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(html_content, encoding="utf-8")
    return str(out_file)


def write_pdf_report(
    scan_result: ScanResult,
    output_path: str,
    html_fallback_path: Optional[str] = None,
) -> Optional[str]:
    """
    Exports ScanResult to PDF using WeasyPrint.
    Gracefully skips PDF generation and logs a clear message if WeasyPrint or
    its system libraries (GTK/Pango) are unavailable.
    """
    html_content = render_html_report(scan_result)
    if html_fallback_path:
        fb = Path(html_fallback_path)
        fb.parent.mkdir(parents=True, exist_ok=True)
        fb.write_text(html_content, encoding="utf-8")

    try:
        from weasyprint import HTML  # type: ignore
    except (ImportError, OSError) as exc:
        logger.info(
            "PDF export skipped (WeasyPrint or system Pango/GTK libraries unavailable: %s). "
            "HTML report saved cleanly and can be printed to PDF from any browser.",
            exc,
        )
        return None

    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        HTML(string=html_content).write_pdf(str(out_file))
        return str(out_file)
    except Exception as exc:
        logger.info(
            "PDF rendering skipped (%s). HTML report remains available without error.",
            exc,
        )
        return None


def generate_breach_draft(scan_result: ScanResult, template_dir: Optional[str] = None) -> str:
    """
    Drafts a pre-filled DPDP Rules 2025 Rule 7 Breach Intimation & 72-Hour
    Detailed Report populated with actual Critical/High findings and PBOM sinks.
    """
    if template_dir is None:
        template_dir = str(Path(__file__).resolve().parent / "templates")

    env = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template("breach_notice_rule7.md")
    critical_high = [
        f for f in scan_result.findings
        if f.severity in (Severity.CRITICAL, Severity.HIGH)
    ]
    return template.render(
        scan=scan_result,
        critical_high_findings=critical_high,
    )


def write_breach_draft(scan_result: ScanResult, output_path: str) -> str:
    """Writes the pre-filled Rule 7 Breach Intimation Markdown draft to disk."""
    content = generate_breach_draft(scan_result)
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(content, encoding="utf-8")
    return str(out_file)
