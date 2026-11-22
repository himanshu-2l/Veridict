"""
reports/html_pdf_writer.py
Renders compliance HTML reports, optional PDF exports (via WeasyPrint with graceful fallback),
and pre-filled DPDP Rules 2025 Rule 7 Breach Intimation drafts.
"""
from __future__ import annotations

import logging
import shutil
import subprocess
import tempfile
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


def _find_chromium_binary() -> Optional[str]:
    """Detects installed Chrome or Edge binary for headless print-to-PDF fallback."""
    for name in ("chrome", "google-chrome", "chromium", "msedge"):
        found = shutil.which(name)
        if found:
            return found

    win_candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for candidate in win_candidates:
        if Path(candidate).is_file():
            return candidate
    return None


def _render_pdf_via_browser(html_content: str, out_file: Path) -> Optional[str]:
    """Renders HTML to PDF using headless Chrome/Edge with a 15s timeout."""
    browser = _find_chromium_binary()
    if not browser:
        return None

    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".html", encoding="utf-8", delete=False
        ) as tmp:
            tmp.write(html_content)
            tmp_path = Path(tmp.name)

        with tempfile.TemporaryDirectory() as user_data_dir:
            cmd = [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--disable-background-networking",
                "--no-first-run",
                "--no-sandbox",
                f"--user-data-dir={user_data_dir}",
                "--no-pdf-header-footer",
                f"--print-to-pdf={out_file.resolve()}",
                tmp_path.resolve().as_uri(),
            ]
            subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        if out_file.is_file() and out_file.stat().st_size > 0:
            return str(out_file)
    except Exception as exc:
        logger.info("Headless browser PDF fallback failed (%s).", exc)
    finally:
        if tmp_path and tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass
    return None


def write_pdf_report(
    scan_result: ScanResult,
    output_path: str,
    html_fallback_path: Optional[str] = None,
) -> Optional[str]:
    """
    Exports ScanResult to PDF using WeasyPrint, falling back deterministically to
    headless Chrome/Edge print-to-PDF when WeasyPrint/GTK libraries are unavailable.
    """
    html_content = render_html_report(scan_result)
    if html_fallback_path:
        fb = Path(html_fallback_path)
        fb.parent.mkdir(parents=True, exist_ok=True)
        fb.write_text(html_content, encoding="utf-8")

    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    try:
        from weasyprint import HTML  # type: ignore

        HTML(string=html_content).write_pdf(str(out_file))
        if out_file.is_file() and out_file.stat().st_size > 0:
            return str(out_file)
    except (ImportError, OSError, Exception) as exc:
        logger.info(
            "WeasyPrint unavailable (%s); attempting headless Chrome/Edge PDF fallback.",
            exc,
        )

    pdf_out = _render_pdf_via_browser(html_content, out_file)
    if pdf_out:
        return pdf_out

    logger.info(
        "PDF export skipped (neither WeasyPrint nor Chrome/Edge succeeded). "
        "HTML report saved cleanly and can be printed to PDF from any browser."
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
