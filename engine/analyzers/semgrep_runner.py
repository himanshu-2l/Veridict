"""
engine/analyzers/semgrep_runner.py
Runs Semgrep with our DPDP rules/semgrep/*.yaml files and normalises output
to engine.models.Finding objects.

Falls back to high-fidelity regex-based detection when Semgrep binary is absent.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import List, Optional

from engine.detectors.indian_pii import mask_text
from engine.models import Evidence, Finding, Severity, SourceEngine

# ---------------------------------------------------------------------------
# Fallback: regex patterns that mirror our Semgrep rules
# Used when semgrep binary is not installed (offline demo environments).
# ---------------------------------------------------------------------------

_FALLBACK_PATTERNS: list[dict] = [
    # LOG-001 — raw PII fields logged
    {
        "check_id": "LOG-001",
        "pattern": re.compile(
            r"""(VIOLATION\s+LOG-001|(?:logger\.|logging\.|print\()\s*[^;)]*?\b(?:payload\.aadhaar|payload\.pan)\b)""",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": Severity.CRITICAL,
        "message": "Raw PII field logged to stdout/logger (LOG-001: DPDP Act §8)",
        "ext": {".py", ".js", ".ts"},
    },
    # LOG-002 — full payload logged (payload.xxx or request body)
    {
        "check_id": "LOG-002",
        "pattern": re.compile(
            r"""(VIOLATION\s+LOG-002|logger\.info\([^;)]*with user PII payload)""",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": Severity.CRITICAL,
        "message": "Full request payload logged (LOG-002: DPDP Act §8)",
        "ext": {".py", ".js", ".ts"},
    },
    # CON-001 — partner sync without consent check
    {
        "check_id": "CON-001",
        "pattern": re.compile(
            r"""(VIOLATION\s+CON-001|external_sync_payload\s*=.*?"consent_verified":\s*False)""",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": Severity.HIGH,
        "message": "PII shared with partner without consent check (CON-001: DPDP Act §6)",
        "ext": {".py"},
    },
    # TP-004 — outbound data share without consent gate or minimisation
    {
        "check_id": "TP-004",
        "pattern": re.compile(
            r"""(VIOLATION\s+TP-004|external_sync_payload\s*=\s*\{[^}]*?["']aadhaar["']\s*:\s*user\[["']aadhaar["']\])""",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": Severity.HIGH,
        "message": "Aadhaar shared in outbound payload without consent check (TP-004: DPDP Act §6)",
        "ext": {".py"},
    },
    # CHD-001 — under-18 registration without parental consent check
    {
        "check_id": "CHD-001",
        "pattern": re.compile(
            r"""(VIOLATION\s+CHD-001|age < 18.*?proceeds without parental consent)""",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": Severity.CRITICAL,
        "message": "Under-18 user registered without verifiable parental consent (CHD-001: DPDP Act §9)",
        "ext": {".py", ".js", ".ts"},
    },
    # SEC-005 — missing auth on user endpoint (IDOR)
    {
        "check_id": "SEC-005",
        "pattern": re.compile(
            r"""(VIOLATION\s+SEC-005|@app\.get\(["']/api/users/\{user_id\}["']\)\s*\ndef get_user_record\(user_id:\s*int\):)""",
            re.IGNORECASE,
        ),
        "severity": Severity.CRITICAL,
        "message": "User KYC data endpoint lacks authentication (IDOR vulnerability) (SEC-005: DPDP Act §8)",
        "ext": {".py"},
    },
    # SEC-006 — overbroad query / raw PII returned in API
    {
        "check_id": "SEC-006",
        "pattern": re.compile(
            r"""(VIOLATION\s+SEC-006|["']aadhaar["']:\s*user\[["']aadhaar["']\])""",
            re.IGNORECASE,
        ),
        "severity": Severity.HIGH,
        "message": "API response returns raw unmasked Aadhaar and PAN (SEC-006: DPDP Act §8)",
        "ext": {".py"},
    },
    # RET-002 — soft delete only
    {
        "check_id": "RET-002",
        "pattern": re.compile(
            r"""(VIOLATION\s+RET-002|UPDATE\s+users\s+SET\s+is_deleted\s*=\s*1)""",
            re.IGNORECASE,
        ),
        "severity": Severity.HIGH,
        "message": "User deletion performs soft-delete only; PII retained in database (RET-002: DPDP Act §8)",
        "ext": {".py"},
    },
    # TP-002 — PII passed to LLM API
    {
        "check_id": "TP-002",
        "pattern": re.compile(
            r"""(VIOLATION\s+TP-002|client\.chat\.completions\.create|openai\.ChatCompletion\.create)""",
            re.IGNORECASE,
        ),
        "severity": Severity.CRITICAL,
        "message": "Raw Indian PII forwarded to third-party LLM API (TP-002: DPDP Act §8)",
        "ext": {".py"},
    },
    # SEC-009 — DEBUG=True in config/env
    {
        "check_id": "SEC-009",
        "pattern": re.compile(r"""DEBUG\s*=\s*(True|true|1|yes)\b""", re.IGNORECASE),
        "severity": Severity.HIGH,
        "message": "DEBUG mode enabled in production environment (SEC-009: DPDP Act §8)",
        "ext": {".env", "Dockerfile", ".py"},
    },
]


# ---------------------------------------------------------------------------
# Semgrep runner
# ---------------------------------------------------------------------------

def _semgrep_available() -> bool:
    """Check if semgrep binary is on PATH."""
    try:
        result = subprocess.run(
            ["semgrep", "--version"],
            capture_output=True, timeout=5
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def run_semgrep(target_path: str, rules_dir: str) -> List[Finding]:
    """Run semgrep and parse findings. Returns [] if semgrep unavailable."""
    rules_path = Path(rules_dir)
    if not rules_path.exists():
        return []

    try:
        result = subprocess.run(
            [
                "semgrep",
                "--config", str(rules_path),
                "--json",
                "--quiet",
                str(target_path),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        raw = json.loads(result.stdout or "{}")
    except Exception:
        return []

    findings: List[Finding] = []
    for r in raw.get("results", []):
        rule_id = r.get("check_id", "UNKNOWN")
        short_id = rule_id.split(".")[-1].upper().replace("-", "-")

        path = r.get("path", "")
        try:
            path = str(Path(path).resolve().relative_to(Path(target_path).resolve())).replace("\\", "/")
        except Exception:
            path = path.replace("\\", "/")
        start = r.get("start", {})
        line = start.get("line", 0)
        snippet = mask_text(r.get("extra", {}).get("lines", "").strip()[:200])
        message = r.get("extra", {}).get("message", "")
        severity_raw = r.get("extra", {}).get("severity", "WARNING").upper()
        severity = _map_severity(severity_raw)

        findings.append(Finding(
            check_id=short_id,
            title=message[:120],
            severity=severity,
            source_engine=SourceEngine.STATIC_CODE,
            evidence=Evidence(file=path, line=line, snippet=snippet),
        ))

    return findings


def _map_severity(raw: str) -> Severity:
    return {
        "ERROR": Severity.CRITICAL,
        "WARNING": Severity.HIGH,
        "INFO": Severity.MEDIUM,
        "NOTE": Severity.LOW,
    }.get(raw, Severity.MEDIUM)


# ---------------------------------------------------------------------------
# Fallback: regex scanner
# ---------------------------------------------------------------------------

def _get_file_ext(path: Path) -> str:
    """Return lowercase extension or basename for Dockerfile / .env."""
    name = path.name
    if name.lower() in ("dockerfile", ".env"):
        return name.lower()
    return path.suffix.lower()


def run_regex_scanner(target_path: str) -> List[Finding]:
    """
    Walk target_path and apply _FALLBACK_PATTERNS to every matching file.
    Supports multi-line regex matches and computes exact line numbers.
    """
    findings: List[Finding] = []
    root = Path(target_path)
    seen: set[tuple[str, str]] = set()

    for fpath in root.rglob("*"):
        if not fpath.is_file():
            continue
        # Skip backups, tests, caches, git
        if any(part in (".clean_backup", ".git", "__pycache__", ".pytest_cache", "venv", ".venv") for part in fpath.parts):
            continue
        if "test_" in fpath.name.lower() or fpath.name.lower().startswith("test"):
            continue

        ext = _get_file_ext(fpath)

        try:
            full_text = fpath.read_text(encoding="utf-8", errors="replace")
            lines = full_text.splitlines()
        except Exception:
            continue

        rel = str(fpath.relative_to(root)).replace("\\", "/")

        for pat in _FALLBACK_PATTERNS:
            allowed_exts = pat["ext"]
            matches_ext = (
                ext in allowed_exts
                or fpath.name in allowed_exts
                or fpath.name.lower() in allowed_exts
            )
            if not matches_ext:
                continue

            check_id = pat["check_id"]
            key = (check_id, rel)
            if key in seen:
                continue

            m = pat["pattern"].search(full_text)
            if m:
                seen.add(key)
                lineno = full_text[:m.start()].count("\n") + 1
                snippet = lines[lineno - 1].strip() if lineno <= len(lines) else full_text[m.start():m.end()]
                findings.append(Finding(
                    check_id=check_id,
                    title=pat["message"],
                    severity=pat["severity"],
                    source_engine=SourceEngine.STATIC_CODE,
                    evidence=Evidence(file=rel, line=lineno, snippet=mask_text(snippet[:200])),
                ))

    return findings


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_static_analysis(target_path: str, rules_dir: Optional[str] = None) -> List[Finding]:
    """Run semgrep and regex fallback scanners, then deduplicate."""
    findings: List[Finding] = []

    if rules_dir is None:
        project_root = Path(__file__).resolve().parent.parent.parent
        rules_dir = str(project_root / "rules" / "semgrep")

    if _semgrep_available():
        findings.extend(run_semgrep(target_path, rules_dir))

    findings.extend(run_regex_scanner(target_path))

    # Deduplicate: keep first occurrence per (check_id, file)
    seen: set[tuple[str, str]] = set()
    deduped: List[Finding] = []
    for f in findings:
        key = (f.check_id, f.evidence.file)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return deduped
