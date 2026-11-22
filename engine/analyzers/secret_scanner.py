"""
engine/analyzers/secret_scanner.py
Scans for hardcoded secrets and credentials that violate DPDP Act §8.

Maps to:
  SEC-003 — Hardcoded DB_PASSWORD, AWS keys, API keys in .env / config
  SEC-002 — Weak/hardcoded crypto key (MD5, SHA1 for passwords)

Uses gitleaks binary when available; always runs regex fallback.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import List

from engine.models import Evidence, Finding, Severity, SourceEngine


# ---------------------------------------------------------------------------
# Regex secret patterns
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: list[dict] = [
    {
        "check_id": "SEC-003",
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"""(?xi)
            (
                DB_PASSWORD | DATABASE_PASSWORD | POSTGRES_PASSWORD |
                AWS_SECRET_ACCESS_KEY | AWS_ACCESS_KEY_ID |
                OPENAI_API_KEY | ANTHROPIC_API_KEY | GEMINI_API_KEY |
                SECRET_KEY | DJANGO_SECRET_KEY | FLASK_SECRET |
                STRIPE_SECRET | STRIPE_API_KEY |
                TWILIO_AUTH_TOKEN | SENDGRID_API_KEY |
                GITHUB_TOKEN | GITLAB_TOKEN |
                PRIVATE_KEY | ENCRYPTION_KEY
            )
            \s*[=:]\s*
            (?!<.*>)          # not a template placeholder like <YOUR_KEY>
            (?!\$\{)          # not an env var reference like ${VAR}
            ["']?
            ([A-Za-z0-9+/\-_!@#$%^&*]{8,})  # actual value at least 8 chars
            ["']?
            """,
        ),
        "message": "Hardcoded secret/credential found (SEC-003: DPDP Act §8)",
        "skip_ext": {".md", ".rst", ".txt", ".py.example"},
    },
    {
        "check_id": "SEC-003",
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"""(?i)(AKIA[0-9A-Z]{16})"""  # AWS Access Key ID pattern
        ),
        "message": "AWS Access Key ID found in source (SEC-003: DPDP Act §8)",
        "skip_ext": {".md"},
    },
    {
        "check_id": "SEC-002",
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"""(?xi)
            (hashlib\.(md5|sha1)\s*\(|
             bcrypt\.hashpw\s*\(\s*password\s*,\s*b["']\\$2[ab]\\$0[46]["'])
            """,
        ),
        "message": "Weak cryptographic hash (MD5/SHA1) used for password/PII hashing (SEC-002)",
        "skip_ext": {".md"},
    },
    {
        "check_id": "SEC-002",
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"""(?i)(password\s*=\s*hashlib\.md5|md5\s*\(\s*password|sha1\s*\(\s*password)"""
        ),
        "message": "Password hashed with MD5 or SHA1 (weak crypto) (SEC-002: DPDP Act §8)",
        "skip_ext": {".md"},
    },
]

# File extensions / names to scan for secrets
_TARGET_NAMES = {
    ".env", ".env.local", ".env.production", ".env.development",
    ".cfg", ".ini", ".conf", ".config",
    "settings.py", "config.py", "secrets.py",
}

_TARGET_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".tf", ".json", ".yaml", ".yml", ".env"}


# ---------------------------------------------------------------------------
# Gitleaks wrapper (optional)
# ---------------------------------------------------------------------------

def _gitleaks_available() -> bool:
    try:
        result = subprocess.run(
            ["gitleaks", "version"], capture_output=True, timeout=5
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _run_gitleaks(target_path: str) -> List[Finding]:
    """Run gitleaks detect with --no-git --report-format json via a temp report file."""
    import tempfile

    raw: list = []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_file = Path(tmp.name)

    try:
        subprocess.run(
            [
                "gitleaks", "detect",
                "--source", target_path,
                "--no-git",
                "--report-format", "json",
                "--report-path", str(report_file),
                "--exit-code", "0",
            ],
            capture_output=True, text=True, timeout=60,
        )
        if report_file.exists() and report_file.stat().st_size > 0:
            raw = json.loads(report_file.read_text(encoding="utf-8") or "[]")
    except Exception:
        return []
    finally:
        if report_file.exists():
            report_file.unlink(missing_ok=True)

    root = Path(target_path).resolve()
    findings: List[Finding] = []
    for item in (raw if isinstance(raw, list) else []):
        secret_val = item.get("Secret", "")
        match_str = item.get("Match", "")
        masked_snippet = match_str.replace(secret_val, "[REDACTED]") if secret_val else "[REDACTED]"
        fpath = item.get("File", "")
        try:
            fpath = str(Path(fpath).resolve().relative_to(root)).replace("\\", "/")
        except Exception:
            fpath = fpath.replace("\\", "/")

        findings.append(Finding(
            check_id="SEC-003",
            title=f"[gitleaks] {item.get('Description', 'Secret detected')}",
            severity=Severity.CRITICAL,
            source_engine=SourceEngine.SECRET_SCAN,
            evidence=Evidence(
                file=fpath,
                line=int(item.get("StartLine", 1)),
                snippet=masked_snippet[:200],
            ),
        ))
    return findings


# ---------------------------------------------------------------------------
# Regex fallback scanner
# ---------------------------------------------------------------------------

def _should_scan_file(fpath: Path) -> bool:
    name = fpath.name.lower()
    ext = fpath.suffix.lower()
    return name in _TARGET_NAMES or ext in _TARGET_EXTS


def run_regex_secret_scan(target_path: str) -> List[Finding]:
    """Walk target_path and apply secret regex patterns."""
    findings: List[Finding] = []
    root = Path(target_path)
    seen: set[tuple[str, str]] = set()

    for fpath in root.rglob("*"):
        if not fpath.is_file():
            continue
        if not _should_scan_file(fpath):
            continue
        # Skip files in .git, .clean_backup, caches, tests
        if any(part in (".git", ".clean_backup", "__pycache__", ".pytest_cache", "venv", ".venv") for part in fpath.parts):
            continue
        if "test_" in fpath.name.lower() or fpath.name.lower().startswith("test") or fpath.name == "ground_truth.csv":
            continue

        try:
            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            continue

        rel = str(fpath.relative_to(root))

        for pat in _SECRET_PATTERNS:
            skip = pat.get("skip_ext", set())
            if fpath.suffix.lower() in skip:
                continue

            for lineno, line in enumerate(lines, start=1):
                m = pat["pattern"].search(line)
                if m:
                    key = (pat["check_id"], rel)
                    if key in seen:
                        break
                    seen.add(key)
                    # Always redact the matched secret value from snippet
                    snippet = line.strip()[:200]
                    if m.lastindex and m.lastindex >= 1:
                        secret_part = m.group(m.lastindex)
                        if secret_part:
                            snippet = snippet.replace(secret_part, "[REDACTED]", 1)
                    findings.append(Finding(
                        check_id=pat["check_id"],
                        title=pat["message"],
                        severity=pat["severity"],
                        source_engine=SourceEngine.SECRET_SCAN,
                        evidence=Evidence(file=rel, line=lineno, snippet=snippet),
                    ))
                    break

    return findings


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_secret_scan(target_path: str) -> List[Finding]:
    """
    Scan for hardcoded secrets in target_path.
    Uses gitleaks when available, always runs regex fallback.
    """
    findings: List[Finding] = []

    if _gitleaks_available():
        findings.extend(_run_gitleaks(target_path))

    findings.extend(run_regex_secret_scan(target_path))

    # Deduplicate
    seen: set[tuple[str, str]] = set()
    deduped: List[Finding] = []
    for f in findings:
        key = (f.check_id, f.evidence.file)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return deduped
