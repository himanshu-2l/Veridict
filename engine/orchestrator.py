"""
engine/orchestrator.py
Central orchestrator for DPDP-Proof static scanning.
Coordinates all specialized analyzers, applies statutory mappings,
computes deterministic scores, and constructs PBOM and Data Flow Graph.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import List, Optional

from engine.analyzers.iac_scanner import run_iac_scan
from engine.analyzers.notice_linter import run_notice_scan
from engine.analyzers.schema_parser import run_schema_scan
from engine.analyzers.secret_scanner import run_secret_scan
from engine.analyzers.semgrep_runner import run_static_analysis
from engine.detectors.indian_pii import mask_text, scan_text_for_indian_pii
from engine.mapper.dpdp_mapper import enrich_finding
from engine.mapper.graph_builder import build_graph, build_pbom
from engine.mapper.scorer import compute_scores
from engine.models import Evidence, Finding, ScanResult, Severity, SourceEngine


def _scan_files_for_pii_discovery(root: Path) -> List[Finding]:
    """
    Scans code, seeds, fixtures, and configs for Indian PII using Verhoeff
    checksummed Aadhaar, PAN format check, and UPI VPA patterns.
    Emits DISC-001, DISC-002, DISC-003, DISC-004 findings.
    """
    findings: List[Finding] = []
    target_extensions = {".py", ".json", ".yaml", ".yml", ".sql", ".csv", ".tsv", ".env"}

    seen_pii: set[tuple[str, str, int]] = set()

    for fpath in root.rglob("*"):
        if not fpath.is_file():
            continue
        # Skip git, venv, caches, backups, test fixtures, ground truth
        if any(p in (".clean_backup", ".git", "__pycache__", ".pytest_cache", "venv", ".venv") for p in fpath.parts):
            continue
        if "test_" in fpath.name.lower() or fpath.name.lower().startswith("test") or fpath.name == "ground_truth.csv":
            continue
        if fpath.suffix.lower() not in target_extensions and fpath.name != ".env":
            continue

        try:
            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            continue

        rel = str(fpath.relative_to(root))

        for lineno, line in enumerate(lines, start=1):
            # Skip comments in rule definitions or docs
            clean = line.strip()
            if clean.startswith(("#", "//", "/*", "*")) and "seed" not in rel.lower():
                continue

            matches = scan_text_for_indian_pii(line)
            for m in matches:
                check_id: Optional[str] = None
                title: str = ""
                sev: Severity = Severity.HIGH

                if m.pii_type == "IN_AADHAAR" and m.validated:
                    check_id = "DISC-001"
                    title = f"Verhoeff-valid Aadhaar number detected in code/seed data ({m.masked})"
                    sev = Severity.CRITICAL
                elif m.pii_type == "IN_PAN" and m.validated:
                    check_id = "DISC-002"
                    title = f"Permanent Account Number (PAN) detected in code/seed data ({m.masked})"
                    sev = Severity.HIGH
                elif m.pii_type == "IN_UPI":
                    check_id = "DISC-003"
                    title = f"UPI Virtual Private Address (VPA) detected in code/seed data ({m.masked})"
                    sev = Severity.HIGH

                if check_id:
                    key = (check_id, rel, lineno)
                    if key not in seen_pii:
                        seen_pii.add(key)
                        masked_line = mask_text(clean)
                        findings.append(Finding(
                            check_id=check_id,
                            title=title,
                            category="Data Discovery & Inventory",
                            layer="static/code",
                            source_engine=SourceEngine.STATIC_CODE,
                            severity=sev,
                            evidence=Evidence(
                                file=rel,
                                line=lineno,
                                snippet=masked_line[:200],
                                data_types=[m.pii_type],
                                masked_sample=m.masked,
                            ),
                        ))

    return findings


def _check_governance_and_rights(root: Path) -> List[Finding]:
    """
    Checks for repo-level governance omissions required by DPDP:
      BR-001  — Missing data breach response runbook (DPDP Rules Rule 7)
      RGT-001 — Missing data subject rights endpoint (DPDP Act §11)
    """
    findings: List[Finding] = []

    # BR-001: Check for breach response runbook
    has_breach_doc = False
    for fpath in root.rglob("*"):
        if not fpath.is_file():
            continue
        fname = fpath.name.lower()
        if ("breach" in fname or "incident" in fname) and fname.endswith((".md", ".txt", ".rst", ".pdf")):
            has_breach_doc = True
            break

    if not has_breach_doc:
        findings.append(Finding(
            check_id="BR-001",
            title="Missing Data Breach Incident Response Runbook (Mandatory under DPDP Rules Rule 7)",
            category="Breach Response & Governance",
            layer="docs/policy",
            source_engine=SourceEngine.STATIC_CODE,
            severity=Severity.HIGH,
            evidence=Evidence(
                file="docs/ (missing runbook)",
                line=1,
                snippet="No breach response procedure found. DPDP Rules 2025 Rule 7 requires 6-hour intimation to Data Protection Board.",
            ),
        ))

    # RGT-001 & CON-003: Check for data summary / subject rights and consent withdrawal endpoints
    has_rights_endpoint = False
    has_withdrawal_endpoint = False
    has_py_routes = False
    for fpath in root.rglob("*.py"):
        if not fpath.is_file():
            continue
        if any(p in (".clean_backup", ".git", "__pycache__", ".pytest_cache", "venv", ".venv") for p in fpath.parts):
            continue
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace").lower()
            if "@app." in content or "@router." in content:
                has_py_routes = True
            if any(term in content for term in [
                "/api/users/{user_id}/summary",
                "/api/users/{user_id}/export",
                "/api/rights/summary",
                "/api/rights/access",
                "get_data_summary",
                "export_personal_data",
            ]):
                has_rights_endpoint = True
            if any(term in content for term in [
                "/consent/withdraw",
                "/api/consent/revoke",
                "withdraw_consent",
                "revoke_consent",
            ]):
                has_withdrawal_endpoint = True
        except Exception:
            continue

    if has_py_routes and not has_withdrawal_endpoint:
        findings.append(Finding(
            check_id="CON-003",
            title="Missing Consent Withdrawal Endpoint (Mandatory under DPDP Act §6(4))",
            category="Consent Architecture",
            layer="api/routes",
            source_engine=SourceEngine.STATIC_CODE,
            severity=Severity.HIGH,
            evidence=Evidence(
                file="backend/main.py",
                line=1,
                snippet="No consent withdrawal route (e.g. POST /api/consent/withdraw) implemented.",
            ),
        ))

    if not has_rights_endpoint:
        findings.append(Finding(
            check_id="RGT-001",
            title="Missing Data Principal Rights endpoint for personal data summary / access",
            category="Data Principal Rights",
            layer="api/routes",
            source_engine=SourceEngine.STATIC_CODE,
            severity=Severity.LOW,
            evidence=Evidence(
                file="backend/main.py",
                line=1,
                snippet="No GET /api/users/{id}/summary or data export endpoint implemented (DPDP Act §11 Right to Information).",
            ),
        ))

    return findings


def run_static_scan(
    target_path: str,
    rules_dir: Optional[str] = None,
    run_dynamic_probes: bool = False,
    probe_url: str = "http://127.0.0.1:8000",
) -> ScanResult:
    """
    Main entry point for DPDP compliance analysis.
    Executes static detectors (and optional runtime dynamic probes), deduplicates findings,
    masks sensitive evidence, enriches with statutory metadata, computes scores,
    and produces PBOM & Graph.
    """
    start_time = time.time()
    root = Path(target_path).resolve()

    raw_findings: List[Finding] = []

    # 1. Indian PII Discovery (Verhoeff Aadhaar, PAN, UPI)
    raw_findings.extend(_scan_files_for_pii_discovery(root))

    # 2. Static Code Analysis (Semgrep + AST / Regex)
    raw_findings.extend(run_static_analysis(str(root), rules_dir))

    # 3. Infrastructure-as-Code Analysis (Checkov + Terraform/Docker/Logrotate Regex)
    raw_findings.extend(run_iac_scan(str(root)))

    # 4. Secret & Credential Scanning (Gitleaks + Regex)
    raw_findings.extend(run_secret_scan(str(root)))

    # 5. Schema & ORM Model Parsing (SEC-001, RET-001)
    raw_findings.extend(run_schema_scan(str(root)))

    # 6. Consent & Notice Linting (CON-006, CON-007, TP-001)
    raw_findings.extend(run_notice_scan(str(root)))

    # 7. Governance & Subject Rights Checks (BR-001, RGT-001)
    raw_findings.extend(_check_governance_and_rights(root))

    # 8. Deduplicate overlapping findings on the same (check_id, file, line)
    deduped_map: dict[tuple[str, str, int], Finding] = {}
    for f in raw_findings:
        # Standardize path separators to forward slash
        f.evidence.file = f.evidence.file.replace("\\", "/")
        key = (f.check_id, f.evidence.file, f.evidence.line)
        if key not in deduped_map:
            deduped_map[key] = f

    # 9. Enrich with statutory DPDP catalog and mask snippets
    final_findings: List[Finding] = []
    for f in deduped_map.values():
        enriched = enrich_finding(f)
        # Ensure snippet is masked
        if enriched.evidence.snippet:
            enriched.evidence.snippet = mask_text(enriched.evidence.snippet)
        final_findings.append(enriched)

    # 9b. Optional dynamic runtime verification probes
    if run_dynamic_probes:
        try:
            from prober.runtime_verifier import merge_probes_into_scan, run_live_probes
            probes = run_live_probes(base_url=probe_url)
            # Store temporary scan to attach proofs below
            _dynamic_probes = probes
        except Exception:
            _dynamic_probes = None
    else:
        _dynamic_probes = None

    # Sort findings by severity (CRITICAL first, then HIGH, MEDIUM, LOW)
    sev_order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
    final_findings.sort(key=lambda x: (sev_order.get(x.severity, 4), x.check_id))

    # 10. Compute deterministic compliance score & exposure
    score, grade, summary = compute_scores(final_findings)

    # 11. Build PBOM and Data Flow Graph
    pbom = build_pbom(final_findings)
    graph = build_graph(final_findings)

    duration = round(time.time() - start_time, 2)

    result = ScanResult(
        target_name=root.name,
        target_path=str(root),
        duration_seconds=duration,
        compliance_score=score,
        grade=grade,
        summary=summary,
        pbom=pbom,
        graph=graph,
        findings=final_findings,
    )
    if _dynamic_probes:
        from prober.runtime_verifier import merge_probes_into_scan
        result = merge_probes_into_scan(result, _dynamic_probes)
    return result
