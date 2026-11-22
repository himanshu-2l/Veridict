"""
Generate RULES.md from dpdp_catalog.yaml.
CS-01 deliverable: "The list of checks and rules your team wrote".
Run: python rules/generate_rules_md.py
"""
from __future__ import annotations

import sys
from pathlib import Path

# Allow running from project root or rules/ directory
ROOT = Path(__file__).resolve().parent.parent
CATALOG_PATH = ROOT / "rules" / "dpdp_catalog.yaml"
OUTPUT_PATH = ROOT / "rules" / "RULES.md"


def load_yaml(path: Path) -> dict:
    """Load YAML without requiring PyYAML as a hard dep."""
    try:
        import yaml
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f)
    except ImportError:
        # Minimal YAML fallback for string key/value dicts (not needed for structured catalog)
        raise RuntimeError("PyYAML is required to generate RULES.md. Run: pip install pyyaml")


DOMAIN_LABELS: dict[str, str] = {
    "discovery": "A — Personal Data Discovery & Indian Identifiers",
    "consent": "B — Notice & Consent Enforcement",
    "security": "C — Security Safeguards & Infrastructure",
    "logging": "D — Logging & Audit Trail",
    "retention": "D — Retention & Erasure",
    "third_party": "E — Third-Party Sharing, AI/LLM Leaks & Cross-Border",
    "children": "F — Children's Data",
    "rights": "F — Data Principal Rights",
    "breach": "F — Breach Readiness",
}

SEVERITY_BADGE: dict[str, str] = {
    "CRITICAL": "🔴 CRITICAL",
    "HIGH": "🟠 HIGH",
    "MEDIUM": "🟡 MEDIUM",
    "LOW": "🟢 LOW",
}


def generate_rules_md(catalog: dict) -> str:
    checks = catalog.get("checks", [])
    version = catalog.get("catalog_version", "1.0.0")
    generated_at = catalog.get("generated_at", "")

    # Group by category
    domains: dict[str, list] = {}
    for check in checks:
        cat = check.get("category", "other")
        domains.setdefault(cat, []).append(check)

    lines: list[str] = [
        "# DPDP-Proof — DPDP Act 2023 & Rules 2025 Check Catalog",
        "",
        "> **Hackasol 5.0 CS-01 Submission Deliverable**  ",
        f"> Catalog version `{version}` · Generated {generated_at}  ",
        "> Legal basis: DPDP Act, 2023 (enacted 11 August 2023) + DPDP Rules, 2025 (MeitY G.S.R. 846(E), 13 November 2025)  ",
        "> **Disclaimer:** Automated technical compliance assessment aligned to DPDP Act, 2023 & DPDP Rules, 2025. Indicates engineering risk bands, not formal legal counsel.",
        "",
        "---",
        "",
        "## Mode Legend",
        "",
        "| Code | Meaning |",
        "|------|---------|",
        "| `S` | Static code / AST / Semgrep analysis |",
        "| `C` | Config / IaC / Schema inspection |",
        "| `D` | Dynamic API / Log runtime probe |",
        "| `B` | Browser Extension probe |",
        "",
        "---",
        "",
        f"## Summary: {len(checks)} Checks Across 6 Domains",
        "",
    ]

    # Summary table
    lines.append("| Domain | Checks |")
    lines.append("|--------|--------|")
    seen_domains: set = set()
    for cat, label in DOMAIN_LABELS.items():
        if cat in domains and label not in seen_domains:
            seen_domains.add(label)
            lines.append(f"| {label} | {len(domains[cat])} |")
    lines.append("")
    lines.append("---")
    lines.append("")

    # Per-domain detail
    seen_domain_headers: set = set()
    for cat, label in DOMAIN_LABELS.items():
        if cat not in domains:
            continue
        if label in seen_domain_headers:
            continue
        seen_domain_headers.add(label)

        lines.append(f"## Domain {label}")
        lines.append("")

        for check in domains[cat]:
            cid = check["check_id"]
            title = check["title"]
            mode = check.get("mode", "S")
            act = check.get("act_section") or "—"
            rule = check.get("rule_ref") or "—"
            certainty = check.get("certainty", "settled")
            penalty = check.get("penalty_band", "—")
            severity = check.get("base_severity", "MEDIUM")
            badge = SEVERITY_BADGE.get(severity, severity)
            obligation = check.get("obligation", "").strip().replace("\n", " ")
            remediation = check.get("remediation_summary", "").strip().replace("\n", " ")
            patch = check.get("patch_id")
            layer = check.get("layer", "")

            lines.extend([
                f"### `{cid}` — {title}",
                "",
                f"| Field | Value |",
                f"|-------|-------|",
                f"| **Severity** | {badge} |",
                f"| **Mode** | `{mode}` |",
                f"| **Layer** | `{layer}` |",
                f"| **DPDP Act Section** | {act} |",
                f"| **DPDP Rule Ref** | {rule} |",
                f"| **Legal Certainty** | `{certainty}` |",
                f"| **Max Penalty** | {penalty} |",
                f"| **Patch Available** | {'`' + patch + '`' if patch else 'Manual fix required'} |",
                "",
                f"**Obligation:** {obligation}",
                "",
                f"**Remediation:** {remediation}",
                "",
                "---",
                "",
            ])

    lines.extend([
        "",
        "## Automated Patch Templates",
        "",
        "| Patch ID | Covers | Description |",
        "|----------|--------|-------------|",
        "| `PATCH-LOG-MASK` | LOG-001, LOG-002 | Replaces raw PII in logger calls with `mask_pii_value()` helper |",
        "| `PATCH-CONSENT-GATE` | CON-001, CON-004, CON-005, TP-004 | Injects `require_active_consent(user_id, purpose)` FastAPI dependency |",
        "| `PATCH-AGE-GATE` | CHD-001, CHD-002 | Adds age < 18 → HTTP 403 gate requiring verifiable parental consent |",
        "| `PATCH-TF-S3-LOCK` | SEC-008, TP-003 | Sets S3 ACL private, enables encryption, switches region to ap-south-1 |",
        "| `PATCH-LOG-RETENTION` | LOG-003 | Updates logrotate.conf rotate 7 → 365 and Terraform retention_in_days → 365 |",
        "| `PATCH-LLM-REDACT` | TP-002 | Wraps LLM prompt construction with `redact_pii_before_llm()` |",
        "",
        "---",
        "",
        "*Automated technical compliance assessment aligned to DPDP Act, 2023 & DPDP Rules, 2025.*  ",
        "*Indicates engineering risk bands, not formal legal counsel.*",
    ])

    return "\n".join(lines)


def main() -> None:
    if not CATALOG_PATH.exists():
        print(f"ERROR: Catalog not found at {CATALOG_PATH}", file=sys.stderr)
        sys.exit(1)

    catalog = load_yaml(CATALOG_PATH)
    md = generate_rules_md(catalog)
    OUTPUT_PATH.write_text(md, encoding="utf-8")
    total = len(catalog.get("checks", []))
    print(f"Generated RULES.md with {total} checks -> {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
