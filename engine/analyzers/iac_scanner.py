"""
engine/analyzers/iac_scanner.py
Infrastructure-as-Code scanner for DPDP violations.

Checks:
  SEC-007 — Dockerfile runs as root
  SEC-009 — DEBUG=True in Dockerfile or ENV
  SEC-008 — S3 bucket public-read ACL or missing server-side encryption (Terraform)
  TP-003  — AWS/GCP/Azure region outside India (ap-south-1/2, asia-south1/2, *india)
  LOG-003 — logrotate rotate < 365 days OR CloudWatch retention_in_days < 365
  SEC-003 — Hardcoded secrets in .env / config

Wraps Checkov (`--quiet -o json --compact`, offline mode) when available;
always runs custom fast parsers as fallback/supplement.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List

from engine.models import Evidence, Finding, Severity, SourceEngine

# Allowed India cloud regions across AWS, GCP, Azure
INDIA_CLOUD_REGIONS = {
    "ap-south-1", "ap-south-2",
    "asia-south1", "asia-south2",
    "centralindia", "southindia", "westindia",
    "central india", "south india", "west india",
}

_REGION_ASSIGN_RE = re.compile(
    r"""^\s*(?:region|location)\s*=\s*["']([a-zA-Z0-9 _-]+)["']""",
    re.IGNORECASE,
)

_CLOUDWATCH_RETENTION_RE = re.compile(
    r"""^\s*retention_in_days\s*=\s*(\d+)""",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Regex patterns specific to IaC files
# ---------------------------------------------------------------------------

_IAC_PATTERNS: list[dict] = [
    {
        "check_id": "SEC-007",
        "file_pattern": re.compile(r"dockerfile$", re.IGNORECASE),
        "pattern": re.compile(r"^USER\s+root\s*$", re.MULTILINE),
        "severity": Severity.HIGH,
        "message": "Dockerfile USER root: container runs as root (SEC-007)",
    },
    {
        "check_id": "SEC-009",
        "file_pattern": re.compile(r"dockerfile$", re.IGNORECASE),
        "pattern": re.compile(r"DEBUG\s*=\s*(True|true|1)", re.IGNORECASE),
        "severity": Severity.HIGH,
        "message": "DEBUG=True in Dockerfile ENV (SEC-009)",
    },
    {
        "check_id": "SEC-008",
        "file_pattern": re.compile(r"\.tf$"),
        "pattern": re.compile(r"""(?:acl\s*=\s*["']public-read(?:-write)?["']|block_public_acls\s*=\s*false)""", re.IGNORECASE),
        "severity": Severity.CRITICAL,
        "message": "S3 bucket public ACL / public access enabled: data exposed (SEC-008: DPDP Act §8)",
    },
    {
        "check_id": "LOG-003",
        "file_pattern": re.compile(r"logrotate.*\.conf$|\.conf$", re.IGNORECASE),
        "pattern": re.compile(r"^\s*rotate\s+(\d+)\s*$", re.MULTILINE),
        "severity": Severity.HIGH,
        "message": "Log rotation < 365 days: logs purged before mandatory retention period (LOG-003)",
        "custom_check": True,
    },
    {
        "check_id": "SEC-003",
        "file_pattern": re.compile(r"\.env$|\.env\..*|secrets.*\..*|credentials.*\..*", re.IGNORECASE),
        "pattern": re.compile(
            r"(DB_PASSWORD|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|SECRET_KEY|API_KEY)\s*=\s*(?!\$\{)(\S+)",
            re.IGNORECASE,
        ),
        "severity": Severity.CRITICAL,
        "message": "Hardcoded secret in environment/config file (SEC-003: DPDP Act §8)",
        "redact_group": 2,
    },
]


# ---------------------------------------------------------------------------
# Checkov wrapper (offline mode, verified CLI flags)
# ---------------------------------------------------------------------------

def _checkov_available() -> bool:
    try:
        result = subprocess.run(
            ["checkov", "--version"], capture_output=True, timeout=5
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _run_checkov(target_path: str) -> List[Finding]:
    """
    Run Checkov offline with `--quiet -o json --compact --skip-download`.
    Handles both list-of-check-type JSON output and single-dict output.
    """
    env = os.environ.copy()
    env["BC_SKIP_MAPPING"] = "TRUE"
    env["CHECKOV_RUN_SCA_PACKAGE_SCAN"] = "false"

    try:
        result = subprocess.run(
            [
                "checkov",
                "-d", target_path,
                "--quiet",
                "-o", "json",
                "--compact",
                "--skip-download",
            ],
            capture_output=True, text=True, timeout=120, env=env,
        )
        raw = json.loads(result.stdout or "{}")
    except Exception:
        return []

    _CHECKOV_TO_DPDP = {
        "CKV_AWS_19": "SEC-008",   # S3 encryption
        "CKV_AWS_20": "SEC-008",   # S3 public ACL
        "CKV_AWS_21": "SEC-008",   # S3 versioning
        "CKV_AWS_53": "SEC-008",   # S3 block public ACLs
        "CKV_AWS_145": "SEC-008",  # S3 KMS encryption
        "CKV_AWS_158": "LOG-003",  # CloudWatch KMS/retention
        "CKV_AWS_338": "LOG-003",  # CloudWatch retention >= 1 year
        "CKV_DOCKER_2": "SEC-007", # Docker healthcheck
        "CKV_DOCKER_3": "SEC-007", # Docker USER non-root
        "CKV_DOCKER_8": "SEC-007", # Docker USER not root
    }

    blocks: List[Dict[str, Any]] = []
    if isinstance(raw, list):
        blocks = [b for b in raw if isinstance(b, dict)]
    elif isinstance(raw, dict):
        blocks = [raw]

    root = Path(target_path).resolve()
    findings: List[Finding] = []
    for block in blocks:
        failed = block.get("results", {}).get("failed_checks", [])
        for check in failed:
            check_id_raw = check.get("check_id", "")
            dpdp_id = _CHECKOV_TO_DPDP.get(check_id_raw)
            if not dpdp_id:
                continue
            fpath = check.get("file_path", "").lstrip("/")
            line_range = check.get("file_line_range") or [1, 1]
            findings.append(Finding(
                check_id=dpdp_id,
                title=f"[Checkov {check_id_raw}] {check.get('check_name', '')}",
                severity=Severity.CRITICAL if dpdp_id == "SEC-008" else Severity.HIGH,
                source_engine=SourceEngine.IaC,
                evidence=Evidence(
                    file=fpath.replace("\\", "/"),
                    line=int(line_range[0]) if line_range else 1,
                    snippet=f"Checkov {check_id_raw} failed on resource {check.get('resource', '')}"[:200],
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Fast Custom IaC Parsers
# ---------------------------------------------------------------------------

def _scan_terraform_custom(fpath: Path, rel: str, content: str, lines: List[str]) -> List[Finding]:
    """Custom fast Terraform checks for India residency, S3 encryption, and CloudWatch retention."""
    findings: List[Finding] = []

    # 1. TP-003: Non-India AWS / GCP / Azure region
    for lineno, line in enumerate(lines, start=1):
        m = _REGION_ASSIGN_RE.match(line)
        if m:
            region_val = m.group(1).strip().lower()
            # Skip variable expressions or already India regions
            if region_val and region_val not in INDIA_CLOUD_REGIONS:
                findings.append(Finding(
                    check_id="TP-003",
                    title=f"Cloud region '{m.group(1)}' is outside India (requires ap-south-1/2, asia-south1/2, or India Azure region)",
                    severity=Severity.MEDIUM,
                    source_engine=SourceEngine.IaC,
                    evidence=Evidence(file=rel, line=lineno, snippet=line.strip()[:200]),
                ))
                break

    # 2. LOG-003: CloudWatch Log Group retention_in_days < 365
    for lineno, line in enumerate(lines, start=1):
        m = _CLOUDWATCH_RETENTION_RE.match(line)
        if m:
            days = int(m.group(1))
            if days < 365:
                findings.append(Finding(
                    check_id="LOG-003",
                    title=f"CloudWatch log retention set to {days} days (< 365 required by DPDP Rules Rule 8)",
                    severity=Severity.HIGH,
                    source_engine=SourceEngine.IaC,
                    evidence=Evidence(file=rel, line=lineno, snippet=line.strip()[:200]),
                ))
                break

    # 3. SEC-008: S3 bucket without encryption configuration (if acl check didn't already fire, still note line)
    if 'resource "aws_s3_bucket"' in content and "server_side_encryption_configuration" not in content and "aws_s3_bucket_server_side_encryption_configuration" not in content:
        if 'acl' not in content:
            bucket_line = next(
                (i + 1 for i, l in enumerate(lines) if 'resource "aws_s3_bucket"' in l),
                1,
            )
            findings.append(Finding(
                check_id="SEC-008",
                title="S3 bucket missing server-side encryption configuration (SEC-008: DPDP Act §8)",
                severity=Severity.CRITICAL,
                source_engine=SourceEngine.IaC,
                evidence=Evidence(file=rel, line=bucket_line, snippet=lines[bucket_line - 1].strip()[:200]),
            ))

    return findings


def _scan_iac_file(fpath: Path, root: Path) -> List[Finding]:
    """Scan a single file against IaC patterns."""
    findings: List[Finding] = []

    try:
        content = fpath.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
    except Exception:
        return findings

    rel = str(fpath.relative_to(root)).replace("\\", "/")

    if fpath.suffix.lower() == ".tf":
        findings.extend(_scan_terraform_custom(fpath, rel, content, lines))

    for pat in _IAC_PATTERNS:
        if not pat["file_pattern"].search(fpath.name):
            continue

        # LOG-003 special: check rotate value < 365
        if pat.get("custom_check") and pat["check_id"] == "LOG-003":
            m = pat["pattern"].search(content)
            if m:
                try:
                    days = int(m.group(1))
                except (ValueError, IndexError):
                    days = 999
                if days < 365:
                    lineno = next(
                        (i + 1 for i, l in enumerate(lines) if re.search(r"^\s*rotate\s+\d+", l)),
                        1,
                    )
                    findings.append(Finding(
                        check_id="LOG-003",
                        title=f"Log rotation set to {days} days (< 365 required by DPDP Rules Rule 8)",
                        severity=Severity.HIGH,
                        source_engine=SourceEngine.IaC,
                        evidence=Evidence(file=rel, line=lineno, snippet=f"rotate {days}"),
                    ))
            continue

        # Standard line-by-line scan
        for lineno, line in enumerate(lines, start=1):
            m = pat["pattern"].search(line)
            if m:
                snippet = line.strip()[:200]
                redact_grp = pat.get("redact_group")
                if redact_grp and m.lastindex and m.lastindex >= redact_grp:
                    secret_val = m.group(redact_grp)
                    if secret_val:
                        snippet = snippet.replace(secret_val, "[REDACTED]")
                findings.append(Finding(
                    check_id=pat["check_id"],
                    title=pat["message"],
                    severity=pat["severity"],
                    source_engine=SourceEngine.IaC,
                    evidence=Evidence(file=rel, line=lineno, snippet=snippet),
                ))
                break

    return findings


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_iac_scan(target_path: str) -> List[Finding]:
    """
    Scan IaC files in target_path for DPDP violations.
    Uses Checkov if available (offline mode), always runs custom IaC parsers.
    """
    findings: List[Finding] = []
    root = Path(target_path)

    if _checkov_available():
        findings.extend(_run_checkov(target_path))

    for fpath in root.rglob("*"):
        if not fpath.is_file():
            continue
        if any(p in (".clean_backup", ".git", "__pycache__", ".pytest_cache", "venv", ".venv") for p in fpath.parts):
            continue
        name_lower = fpath.name.lower()
        if any([
            name_lower == "dockerfile",
            name_lower.endswith(".tf"),
            name_lower.endswith(".conf"),
            name_lower == ".env" or name_lower.startswith(".env."),
        ]):
            findings.extend(_scan_iac_file(fpath, root))

    # Deduplicate by (check_id, file, line)
    seen: set[tuple[str, str, int]] = set()
    deduped: List[Finding] = []
    for f in findings:
        key = (f.check_id, f.evidence.file, f.evidence.line)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return deduped
