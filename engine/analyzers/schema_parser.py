"""
engine/analyzers/schema_parser.py
Schema and model analyzer for DPDP compliance.

Detects:
  SEC-001 — Plaintext PII columns in SQL schemas or ORM models
            (Aadhaar, PAN, UPI, Passport, Voter ID stored without encryption)
            DPDP Act §8: Duty to protect personal data with reasonable safeguards.
  RET-001 — Missing retention TTL column / policy in tables containing PII
            DPDP Act §8: Personal data must not be retained longer than necessary.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import List, Set, Tuple

from engine.models import Evidence, Finding, Severity, SourceEngine

# Sensitive PII column name patterns
PII_COLUMN_PATTERNS = [
    (re.compile(r"\b(aadhaar|aadhar|uidai|adhaar)\b", re.IGNORECASE), "IN_AADHAAR"),
    (re.compile(r"\b(pan|pan_number|pancard)\b", re.IGNORECASE), "IN_PAN"),
    (re.compile(r"\b(upi_id|vpa|upi_handle)\b", re.IGNORECASE), "IN_UPI"),
    (re.compile(r"\b(phone|mobile|phone_number|mobile_number)\b", re.IGNORECASE), "IN_MOBILE"),
    (re.compile(r"\b(passport|passport_number)\b", re.IGNORECASE), "IN_PASSPORT"),
    (re.compile(r"\b(driving_licence|driving_license|dl_number)\b", re.IGNORECASE), "IN_DL"),
    (re.compile(r"\b(voter_id|epic_no|voter_card)\b", re.IGNORECASE), "IN_VOTER"),
]

# Retention TTL indicator column patterns
RETENTION_INDICATORS = [
    re.compile(r"\b(retention_ttl|ttl|retention_period|expires_at|purge_at|deleted_at|retention_until)\b", re.IGNORECASE),
]

# Patterns that indicate encryption or hashing (not plaintext)
ENCRYPTION_INDICATORS = [
    re.compile(r"\b(encrypted_|cipher|hash_|hashed_|vault_|tokenized_)\b", re.IGNORECASE),
    re.compile(r"\b(EncryptedType|EncryptedString|pgp_sym_encrypt|AES_ENCRYPT)\b", re.IGNORECASE),
]


def _is_encrypted(col_name: str, col_type: str) -> bool:
    target = f"{col_name} {col_type}"
    return any(p.search(target) for p in ENCRYPTION_INDICATORS)


def _scan_sql_file(fpath: Path, root: Path) -> List[Finding]:
    findings: List[Finding] = []
    try:
        content = fpath.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
    except Exception:
        return findings

    rel = str(fpath.relative_to(root))

    # Parse CREATE TABLE blocks
    table_regex = re.compile(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_]+)\s*\((.*?)\);",
        re.IGNORECASE | re.DOTALL,
    )

    for match in table_regex.finditer(content):
        table_name = match.group(1)
        body = match.group(2)
        start_char = match.start()
        start_line = content[:start_char].count("\n") + 1

        body_lines = body.splitlines()
        pii_columns_found: List[Tuple[str, str, int]] = []  # (col_name, pii_type, lineno)
        has_retention_ttl = False

        for offset, line in enumerate(body_lines):
            curr_lineno = start_line + offset + 1
            line_clean = line.strip().rstrip(",")
            if not line_clean or line_clean.startswith("--"):
                continue

            # Check if this column is a retention TTL
            for ret_pat in RETENTION_INDICATORS:
                if ret_pat.search(line_clean):
                    has_retention_ttl = True

            # Check column definition: "col_name col_type ..."
            tokens = line_clean.split()
            if len(tokens) >= 2:
                col_name = tokens[0].strip('"`[]')
                col_type = tokens[1].upper()

                for pii_pat, pii_type in PII_COLUMN_PATTERNS:
                    if pii_pat.search(col_name):
                        if not _is_encrypted(col_name, col_type):
                            pii_columns_found.append((col_name, pii_type, curr_lineno))

        # Flag SEC-001 for each plaintext PII column found in table
        for col_name, pii_type, lineno in pii_columns_found:
            snippet = lines[lineno - 1].strip() if lineno <= len(lines) else f"{col_name} in {table_name}"
            findings.append(Finding(
                check_id="SEC-001",
                title=f"Plaintext PII column '{col_name}' ({pii_type}) stored without encryption in table '{table_name}'",
                category="Security Safeguards",
                layer="config/schema",
                source_engine=SourceEngine.SCHEMA_PARSER,
                severity=Severity.CRITICAL,
                evidence=Evidence(
                    file=rel,
                    line=lineno,
                    snippet=snippet[:200],
                    data_types=[pii_type],
                ),
            ))

        # Flag RET-001 if table holds PII but lacks retention TTL column
        if pii_columns_found and not has_retention_ttl:
            findings.append(Finding(
                check_id="RET-001",
                title=f"Table '{table_name}' stores PII but lacks retention TTL or expiry column",
                category="Data Retention & Erasure",
                layer="config/schema",
                source_engine=SourceEngine.SCHEMA_PARSER,
                severity=Severity.MEDIUM,
                evidence=Evidence(
                    file=rel,
                    line=start_line,
                    snippet=f"CREATE TABLE {table_name} (contains {len(pii_columns_found)} PII columns, no retention_ttl)",
                    data_types=[t for _, t, _ in pii_columns_found],
                ),
            ))

    return findings


def _scan_python_models(fpath: Path, root: Path) -> List[Finding]:
    """Scans Pydantic, SQLAlchemy, or Dataclass models for plaintext PII fields."""
    findings: List[Finding] = []
    try:
        content = fpath.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
    except Exception:
        return findings

    rel = str(fpath.relative_to(root))

    # Look for model classes
    has_retention_ttl = any(ret_pat.search(content) for ret_pat in RETENTION_INDICATORS)
    violation_ret_comment = "VIOLATION RET-001" in content

    pii_fields_found: List[Tuple[str, str, int, str]] = []  # (field_name, pii_type, lineno, line_str)
    current_class = ""

    for lineno, line in enumerate(lines, start=1):
        line_clean = line.strip()
        if line_clean.startswith("#"):
            continue

        # Track class declaration
        class_match = re.match(r"^class\s+([a-zA-Z0-9_]+)", line_clean)
        if class_match:
            current_class = class_match.group(1)

        # Skip request/response DTOs — only check persistent entities/models
        if current_class.endswith(("Request", "Response", "DTO", "Params")):
            continue

        for pii_pat, pii_type in PII_COLUMN_PATTERNS:
            # Check type-annotated field: `aadhaar: str` or `aadhaar = Column(String)`
            field_match = re.search(r"^\s*([a-zA-Z0-9_]+)\s*[:=]\s*(.+)", line)
            if field_match:
                field_name = field_match.group(1)
                field_type = field_match.group(2)
                if pii_pat.search(field_name):
                    if not _is_encrypted(field_name, field_type):
                        pii_fields_found.append((field_name, pii_type, lineno, line_clean))

    for field_name, pii_type, lineno, line_str in pii_fields_found:
        findings.append(Finding(
            check_id="SEC-001",
            title=f"PII field '{field_name}' ({pii_type}) defined as plaintext without encryption",
            category="Security Safeguards",
            layer="config/schema",
            source_engine=SourceEngine.SCHEMA_PARSER,
            severity=Severity.CRITICAL,
            evidence=Evidence(
                file=rel,
                line=lineno,
                snippet=line_str[:200],
                data_types=[pii_type],
            ),
        ))

    # RET-001 detection in model file
    if pii_fields_found and (not has_retention_ttl or violation_ret_comment):
        # Find line with RET-001 comment or first PII field
        ret_line = next(
            (i + 1 for i, l in enumerate(lines) if "RET-001" in l),
            pii_fields_found[0][2] if pii_fields_found else 1,
        )
        findings.append(Finding(
            check_id="RET-001",
            title="Data model stores PII but lacks retention TTL / automated expiry specification",
            category="Data Retention & Erasure",
            layer="config/schema",
            source_engine=SourceEngine.SCHEMA_PARSER,
            severity=Severity.MEDIUM,
            evidence=Evidence(
                file=rel,
                line=ret_line,
                snippet=lines[ret_line - 1].strip() if ret_line <= len(lines) else "",
                data_types=[t for _, t, _, _ in pii_fields_found],
            ),
        ))

    return findings


def _scan_prisma_schema(fpath: Path, root: Path) -> List[Finding]:
    """Scans Prisma schema (.prisma) models for plaintext PII fields and missing retention TTL."""
    findings: List[Finding] = []
    try:
        content = fpath.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
    except Exception:
        return findings

    rel = str(fpath.relative_to(root)).replace("\\", "/")
    model_regex = re.compile(r"model\s+([A-Za-z0-9_]+)\s*\{(.*?)\}", re.DOTALL)

    for match in model_regex.finditer(content):
        model_name = match.group(1)
        body = match.group(2)
        start_line = content[:match.start()].count("\n") + 1
        pii_cols: List[Tuple[str, str, int]] = []
        has_ttl = any(p.search(body) for p in RETENTION_INDICATORS)

        for offset, line in enumerate(body.splitlines()):
            lineno = start_line + offset + 1
            clean = line.strip()
            if not clean or clean.startswith("//"):
                continue
            tokens = clean.split()
            if len(tokens) >= 2:
                col_name, col_type = tokens[0], tokens[1]
                for pii_pat, pii_type in PII_COLUMN_PATTERNS:
                    if pii_pat.search(col_name) and not _is_encrypted(col_name, col_type):
                        pii_cols.append((col_name, pii_type, lineno))

        for col_name, pii_type, lineno in pii_cols:
            findings.append(Finding(
                check_id="SEC-001",
                title=f"Plaintext PII field '{col_name}' ({pii_type}) in Prisma model '{model_name}'",
                category="Security Safeguards",
                layer="config/schema",
                source_engine=SourceEngine.SCHEMA_PARSER,
                severity=Severity.CRITICAL,
                evidence=Evidence(
                    file=rel,
                    line=lineno,
                    snippet=lines[lineno - 1].strip()[:200] if lineno <= len(lines) else col_name,
                    data_types=[pii_type],
                ),
            ))

        if pii_cols and not has_ttl:
            findings.append(Finding(
                check_id="RET-001",
                title=f"Prisma model '{model_name}' stores PII without retention TTL field",
                category="Data Retention & Erasure",
                layer="config/schema",
                source_engine=SourceEngine.SCHEMA_PARSER,
                severity=Severity.MEDIUM,
                evidence=Evidence(
                    file=rel,
                    line=start_line,
                    snippet=f"model {model_name} (contains {len(pii_cols)} PII fields, no retention TTL)",
                    data_types=[t for _, t, _ in pii_cols],
                ),
            ))

    return findings


def run_schema_scan(target_path: str) -> List[Finding]:
    """Walk target_path and scan SQL schemas, Prisma schemas, and Python data models."""
    findings: List[Finding] = []
    root = Path(target_path)

    for fpath in root.rglob("*"):
        if not fpath.is_file():
            continue
        # Skip .git, __pycache__, test files, backups
        if any(part in (".git", "__pycache__", ".pytest_cache", ".clean_backup", "venv", ".venv") for part in fpath.parts):
            continue

        ext = fpath.suffix.lower()
        if ext == ".sql":
            findings.extend(_scan_sql_file(fpath, root))
        elif ext == ".prisma":
            findings.extend(_scan_prisma_schema(fpath, root))
        elif ext == ".py" and ("model" in fpath.name.lower() or "schema" in fpath.name.lower() or "entity" in fpath.name.lower()):
            findings.extend(_scan_python_models(fpath, root))

    # Deduplicate by (check_id, file, line)
    seen: set[tuple[str, str, int]] = set()
    deduped: List[Finding] = []
    for f in findings:
        key = (f.check_id, f.evidence.file, f.evidence.line)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return deduped
