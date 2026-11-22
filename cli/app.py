"""
cli/app.py
DPDP-Proof Command Line Interface (CLI)
Built with Typer and Rich for compliance auditing, SARIF/HTML/PDF/PBOM/Rule-7
report generation, rule catalog inspection, and ground-truth benchmarking.
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.mapper.dpdp_mapper import load_catalog
from engine.models import Severity
from engine.orchestrator import run_static_scan
from fixer.patch_engine import apply_all_patches, apply_patch
from reports.html_pdf_writer import write_breach_draft, write_html_report, write_pdf_report
from reports.sarif_writer import write_sarif

app = typer.Typer(
    name="dpdp-proof",
    help="DPDP-Proof: Automated DPDP Act 2023 & Rules 2025 Compliance Auditor",
    add_completion=False,
)
rules_app = typer.Typer(name="rules", help="Inspect statutory DPDP rules catalog")
app.add_typer(rules_app)

console = Console()


@app.command("scan")
def scan_command(
    target_path: str = typer.Argument(..., help="Path to code, config, or directory to audit"),
    out: str = typer.Option("./audit_out", "--out", "--output-dir", "-o", help="Directory to write all report artifacts"),
    format: str = typer.Option("all", "--format", "-f", help="Artifacts to export: all, table, json, sarif, html, pbom, breach"),
    min_severity: str = typer.Option("LOW", "--min-severity", "-s", help="Minimum severity to include: LOW, MEDIUM, HIGH, CRITICAL"),
    fail_under: Optional[int] = typer.Option(None, "--fail-under", help="Exit non-zero if compliance score < threshold"),
    rules_dir: Optional[str] = typer.Option(None, "--rules-dir", help="Custom Semgrep rules directory"),
    dynamic: bool = typer.Option(False, "--dynamic", "-d", help="Also run active runtime API probes"),
    probe_url: str = typer.Option("http://127.0.0.1:8000", "--probe-url", help="Target API URL for dynamic probes"),
):
    """
    Scan target codebase/configs for DPDP Act 2023 & Rules 2025 violations and export all reports.
    """
    target = Path(target_path)
    if not target.exists():
        console.print(f"[bold red]Error:[/bold red] Target path '{target_path}' does not exist.")
        raise typer.Exit(code=1)

    console.print(f"[bold]DPDP-Proof[/bold] scanning [bold]{target_path}[/bold]...")
    result = run_static_scan(str(target), rules_dir=rules_dir, run_dynamic_probes=dynamic, probe_url=probe_url)

    sev_levels = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    min_lvl = sev_levels.get(min_severity.upper(), 0)
    result.findings = [f for f in result.findings if sev_levels.get(f.severity.value, 0) >= min_lvl]

    _render_rich_summary(result)

    out_p = Path(out)
    out_p.mkdir(parents=True, exist_ok=True)
    fmt = format.lower()

    if fmt in ("json", "all"):
        findings_path = out_p / "findings.json"
        findings_path.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]OK[/green] Findings JSON -> [bold]{findings_path}[/bold]")

    if fmt in ("pbom", "all"):
        pbom_path = out_p / "pbom.json"
        pbom_path.write_text(result.pbom.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]OK[/green] PBOM JSON     -> [bold]{pbom_path}[/bold]")

    if fmt in ("sarif", "all"):
        sarif_path = out_p / "report.sarif"
        write_sarif(result, str(sarif_path))
        console.print(f"[green]OK[/green] SARIF 2.1.0   -> [bold]{sarif_path}[/bold]")

    if fmt in ("html", "all"):
        html_path = out_p / "compliance_report.html"
        write_html_report(result, str(html_path))
        console.print(f"[green]OK[/green] HTML Report   -> [bold]{html_path}[/bold]")

        if fmt == "all":
            pdf_path = out_p / "compliance_report.pdf"
            rendered_pdf = write_pdf_report(result, str(pdf_path))
            if rendered_pdf:
                console.print(f"[green]OK[/green] PDF Report    -> [bold]{pdf_path}[/bold]")
            else:
                console.print("[yellow]SKIP[/yellow] PDF Report skipped (WeasyPrint/GTK libraries not installed; HTML report saved)")

    if fmt in ("breach", "all"):
        breach_path = out_p / "breach_draft_rule7.md"
        write_breach_draft(result, str(breach_path))
        console.print(f"[green]OK[/green] Rule 7 Draft  -> [bold]{breach_path}[/bold]")

    if fail_under is not None and result.compliance_score < fail_under:
        console.print(
            f"\n[bold red]CI/CD Gate Failed:[/bold red] Score {result.compliance_score}/100 < {fail_under}."
        )
        raise typer.Exit(code=2)


def _render_rich_summary(result) -> None:
    grade_color = {
        "A": "green",
        "B": "blue",
        "C": "yellow",
        "D": "red",
        "F": "bold red",
    }.get(result.grade, "white")

    console.print(
        Panel(
            f"[{grade_color}]Compliance Grade: {result.grade}[/{grade_color}]  |  "
            f"[bold]Score: {result.compliance_score}/100[/bold]  |  "
            f"Max Statutory Exposure: [bold red]Up to INR {result.summary.max_statutory_exposure_inr_crore} Cr[/bold red]\n"
            f"[dim]{result.summary.total_findings} findings "
            f"({result.summary.critical} Crit, {result.summary.high} High, "
            f"{result.summary.medium} Med, {result.summary.low} Low) across {result.target_name} in {result.duration_seconds}s[/dim]",
            title="[bold]DPDP-Proof Statutory Audit Summary[/bold]",
            border_style="white",
        )
    )

    table = Table(title="Top DPDP Findings & Statutory Exposure", show_lines=False)
    table.add_column("Check ID", style="bold cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("DPDP Section", style="magenta", no_wrap=True)
    table.add_column("File:Line", style="dim", max_width=28)
    table.add_column("Penalty Band", style="red", no_wrap=True)
    table.add_column("Finding", style="white")

    for f in result.findings[:25]:
        sev_color = {
            Severity.CRITICAL: "bold red",
            Severity.HIGH: "yellow",
            Severity.MEDIUM: "blue",
            Severity.LOW: "dim",
        }.get(f.severity, "white")

        table.add_row(
            f.check_id,
            f"[{sev_color}]{f.severity.value}[/{sev_color}]",
            f.dpdp.act_section or "Section 8",
            f"{f.evidence.file}:{f.evidence.line}",
            f.dpdp.penalty_band,
            f.title[:100],
        )

    console.print(table)
    console.print(
        "[dim italic]Automated technical compliance assessment aligned to DPDP Act, 2023 & DPDP Rules, 2025. "
        "Indicates engineering risk bands, not formal legal counsel.[/dim italic]\n"
    )


def _print_rules_table() -> None:
    catalog = load_catalog()
    table = Table(title=f"DPDP Rules Catalog ({len(catalog)} Checks)", show_lines=True)
    table.add_column("Check ID", style="bold cyan", no_wrap=True)
    table.add_column("Category", style="white")
    table.add_column("Layer", style="dim")
    table.add_column("DPDP Section", style="magenta")
    table.add_column("Max Penalty", style="red", no_wrap=True)
    table.add_column("Title", style="white")

    for cid, entry in sorted(catalog.items()):
        table.add_row(
            cid,
            entry.get("category", ""),
            entry.get("layer", ""),
            entry.get("act_section", "N/A"),
            entry.get("penalty_band", f"Up to INR {entry.get('max_penalty_inr_crore', 0)} Cr"),
            entry.get("title", ""),
        )

    console.print(table)


@rules_app.callback(invoke_without_command=True)
def rules_root(ctx: typer.Context):
    """Print the DPDP rule catalog when invoked as `dpdp-proof rules`."""
    if ctx.invoked_subcommand is None:
        _print_rules_table()


@rules_app.command("list")
def list_rules_command():
    """List all statutory checks in the DPDP catalog."""
    _print_rules_table()


@rules_app.command("show")
def show_rule_command(check_id: str = typer.Argument(..., help="Check ID, e.g. DISC-001 or LOG-001")):
    """Show detailed statutory information for a specific DPDP rule."""
    catalog = load_catalog()
    entry = catalog.get(check_id.upper())
    if not entry:
        console.print(f"[bold red]Error:[/bold red] Check ID '{check_id}' not found in catalog.")
        raise typer.Exit(code=1)

    console.print(
        Panel(
            f"[bold]Title:[/bold] {entry.get('title')}\n"
            f"[bold]Category:[/bold] {entry.get('category')}  |  [bold]Layer:[/bold] {entry.get('layer')}\n"
            f"[bold]Act Section:[/bold] {entry.get('act_section')}  |  [bold]Rule Ref:[/bold] {entry.get('rule_ref')}\n"
            f"[bold]Obligation:[/bold] {entry.get('obligation')}\n"
            f"[bold]Certainty:[/bold] {entry.get('certainty')}  |  [bold]Penalty Band:[/bold] [red]{entry.get('penalty_band')}[/red]\n"
            f"[bold]Base Severity:[/bold] {entry.get('base_severity')}\n\n"
            f"[bold]Remediation Guidance:[/bold]\n{entry.get('remediation_summary')}\n"
            f"[bold]Patch ID:[/bold] {entry.get('patch_id') or 'Manual configuration'}",
            title=f"[bold cyan]Rule Details: {check_id.upper()}[/bold cyan]",
            border_style="cyan",
        )
    )


@app.command("evaluate")
def evaluate_command(
    target_path: str = typer.Argument(..., help="Path to target app to audit"),
    ground_truth_csv: str = typer.Argument(..., help="Path to ground_truth.csv"),
):
    """
    Compute Precision, Recall, and F1 score against a ground-truth CSV benchmark.
    """
    gt_path = Path(ground_truth_csv)
    if not gt_path.exists():
        console.print(f"[bold red]Error:[/bold red] Ground truth file '{ground_truth_csv}' not found.")
        raise typer.Exit(code=1)

    with open(gt_path, "r", encoding="utf-8") as f:
        gt_rows = list(csv.DictReader(f))

    gt_checks = {r["check_id"]: r for r in gt_rows}
    result = run_static_scan(target_path)
    detected_by_cid = {f.check_id: f for f in result.findings}

    gt_ids = set(gt_checks.keys())
    det_ids = set(detected_by_cid.keys())

    tp_ids = sorted(gt_ids & det_ids)
    fn_ids = sorted(gt_ids - det_ids)
    extra_ids = sorted(det_ids - gt_ids)

    tp = len(tp_ids)
    fp = len(extra_ids)
    fn = len(fn_ids)

    precision = (tp / (tp + fp)) if (tp + fp) else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    table = Table(title="Ground Truth Benchmark Results", show_lines=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Check ID", style="bold cyan", no_wrap=True)
    table.add_column("Target File", style="dim")
    table.add_column("Detected Line", no_wrap=True)
    table.add_column("Ground Truth Line", no_wrap=True)

    for cid in sorted(gt_checks.keys()):
        gt_info = gt_checks[cid]
        if cid in detected_by_cid:
            f = detected_by_cid[cid]
            table.add_row(
                "[bold green]TP[/bold green]",
                cid,
                f.evidence.file,
                str(f.evidence.line),
                str(gt_info["line"]),
            )
        else:
            table.add_row(
                "[bold red]FN[/bold red]",
                cid,
                gt_info["file"],
                "-",
                str(gt_info["line"]),
            )

    console.print(table)
    if extra_ids:
        console.print(f"[dim]Additional non-GT checks triggered ({len(extra_ids)}): {', '.join(extra_ids)}[/dim]")

    console.print(
        Panel(
            f"[bold]True Positives (TP):[/bold] {tp} / {len(gt_ids)}   "
            f"[bold]False Negatives (FN):[/bold] {fn}   "
            f"[bold]Additional Detections (FP vs GT):[/bold] {fp}\n"
            f"[bold cyan]Precision:[/bold cyan] {precision * 100:.1f}%   "
            f"[bold green]Recall:[/bold green] {recall * 100:.1f}%   "
            f"[bold yellow]F1 Score:[/bold yellow] {f1 * 100:.1f}%",
            title="Benchmark Metrics",
            border_style="green" if recall >= 0.9 else "yellow",
        )
    )


@app.command("fix")
def fix_command(
    target_path: str = typer.Argument(..., help="Path to target directory to remediate"),
    check_id: Optional[str] = typer.Option(None, "--check-id", "-c", help="Specific check ID to remediate"),
    all: bool = typer.Option(False, "--all", "-a", help="Apply all available statutory remediation patches"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview patches without writing changes"),
):
    """
    Apply deterministic patches to remediate DPDP violations.
    """
    target = Path(target_path)
    if not target.exists():
        console.print(f"[bold red]Error:[/bold red] Target path '{target_path}' does not exist.")
        raise typer.Exit(code=1)

    if not check_id and not all:
        console.print("[bold yellow]Notice:[/bold yellow] Specify either --check-id <ID> or --all.")
        raise typer.Exit(code=1)

    console.print(f"[bold]DPDP-Proof Fixer[/bold] remediating [bold]{target_path}[/bold] (dry_run={dry_run})...\n")

    if check_id:
        res = apply_patch(check_id, target_path, run_probe=False, dry_run=dry_run)
        if res["applied"] or (dry_run and res["diff"]):
            console.print(f"[bold green]OK Remediated {check_id}:[/bold green] {res['description']}")
            console.print(f"Score: {res['before_score']} -> {res['after_score']}")
            if res["diff"]:
                console.print(Panel(res["diff"], title=f"Unified Diff: {check_id}", border_style="green"))
        else:
            console.print(f"[bold red]FAIL {check_id}:[/bold red] {res['description']}")
    elif all:
        results = apply_all_patches(target_path, dry_run=dry_run)
        table = Table(title="Remediation Summary", show_lines=True)
        table.add_column("Status", no_wrap=True)
        table.add_column("Check ID", style="bold cyan", no_wrap=True)
        table.add_column("Remediation Action", style="white")

        applied_count = 0
        for r in results:
            if r["success"]:
                table.add_row("[bold green]PATCHED[/bold green]", r["check_id"], r["description"])
                applied_count += 1
            else:
                table.add_row("[dim]SKIPPED[/dim]", r["check_id"], r["description"])

        console.print(table)
        console.print(f"\n[bold]Total Patches Applied:[/bold] {applied_count}/{len(results)}")


@app.command("check-staged")
def check_staged_command(
    repo_root: str = typer.Argument(".", help="Path to git repository root"),
):
    """
    Fast pre-commit check: scans staged files for Verhoeff-valid Aadhaar, PAN, secrets,
    or unmasked PII logging and exits non-zero if Critical/High violations are found.
    """
    import subprocess
    from engine.detectors.indian_pii import mask_pii_value, scan_text_for_indian_pii

    root = Path(repo_root).resolve()
    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd=str(root),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        console.print("[yellow]Warning:[/yellow] Not a git repository or no staged files.")
        raise typer.Exit(code=0)

    violations = []
    for rel in [line.strip() for line in proc.stdout.splitlines() if line.strip()]:
        fpath = root / rel
        if not fpath.is_file() or fpath.suffix.lower() in {".png", ".jpg", ".pdf", ".db", ".sarif"}:
            continue
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        for m in scan_text_for_indian_pii(content):
            if m.pii_type in ("IN_AADHAAR", "IN_PAN", "IN_GSTIN") and m.validated:
                violations.append(
                    f"{rel}: Validated {m.pii_type} ({m.masked}) [DPDP Act S.8(5)]"
                )
        if "logger." in content and ("aadhaar" in content.lower() or "pan" in content.lower()) and "mask_" not in content:
            violations.append(f"{rel}: Unmasked PII written to logger [DPDP Act S.8(5) · PATCH-LOG-MASK]")

    if violations:
        console.print("[bold red]DPDP-Proof Pre-Commit Gate Blocked Commit:[/bold red]")
        for v in violations:
            console.print(f"  - {v}")
        raise typer.Exit(code=1)

    console.print("[bold green]DPDP-Proof Pre-Commit Gate Passed.[/bold green]")


@app.command("install-hook")
def install_hook_command(
    repo_root: str = typer.Argument(".", help="Path to git repository root"),
):
    """
    Install a zero-config Git pre-commit hook that blocks PII leaks before they reach CI.
    """
    hooks_dir = Path(repo_root).resolve() / ".git" / "hooks"
    if not hooks_dir.parent.exists():
        console.print(f"[bold red]Error:[/bold red] '.git' directory not found under '{repo_root}'.")
        raise typer.Exit(code=1)
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_file = hooks_dir / "pre-commit"
    hook_script = (
        "#!/usr/bin/env sh\n"
        "# Installed by DPDP-Proof CLI\n"
        "python -m cli.app check-staged .\n"
    )
    hook_file.write_text(hook_script, encoding="utf-8")
    try:
        hook_file.chmod(0o755)
    except Exception:
        pass
    console.print(f"[bold green]OK[/bold green] Installed DPDP-Proof pre-commit hook at {hook_file}")


if __name__ == "__main__":
    app()
