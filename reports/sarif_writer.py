"""
reports/sarif_writer.py
Exports DPDP compliance findings to standard OASIS SARIF 2.1.0 format
compatible with GitHub Code Scanning / Security tab.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List

from engine.models import ScanResult, Severity


def _map_sarif_level(severity: Severity) -> str:
    """Map DPDP severity to SARIF result level."""
    return {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
    }.get(severity, "warning")


def _map_security_severity(severity: Severity) -> str:
    """Map DPDP severity to CVSS-style score string for GitHub Code Scanning."""
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.8",
        Severity.MEDIUM: "5.0",
        Severity.LOW: "2.5",
    }.get(severity, "5.0")


def _safe_rule_name(check_id: str, title: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", " ", title).title().replace(" ", "")
    return f"{check_id.replace('-', '')}_{cleaned}"[:64]


def generate_sarif(scan_result: ScanResult) -> Dict[str, Any]:
    """Builds a complete OASIS SARIF 2.1.0 JSON structure from ScanResult."""
    rules_list: List[Dict[str, Any]] = []
    rule_index_map: Dict[str, int] = {}
    sarif_results: List[Dict[str, Any]] = []

    for f in scan_result.findings:
        if f.check_id not in rule_index_map:
            rule_index_map[f.check_id] = len(rules_list)
            rules_list.append({
                "id": f.check_id,
                "name": _safe_rule_name(f.check_id, f.title),
                "shortDescription": {
                    "text": f.title[:120],
                },
                "fullDescription": {
                    "text": f.severity_reason or f.title,
                },
                "defaultConfiguration": {
                    "level": _map_sarif_level(f.severity),
                },
                "help": {
                    "text": (
                        f"DPDP Act Section: {f.dpdp.act_section or 'N/A'}\n"
                        f"Rule Reference: {f.dpdp.rule_ref or 'N/A'}\n"
                        f"Statutory Exposure: {f.dpdp.penalty_band}\n"
                        f"Remediation: {f.remediation.summary}"
                    ),
                    "markdown": (
                        f"### {f.check_id}: {f.title}\n\n"
                        f"**DPDP Act**: `{f.dpdp.act_section or 'N/A'}` | "
                        f"**Rule**: `{f.dpdp.rule_ref or 'N/A'}`\n\n"
                        f"**Statutory Exposure**: `{f.dpdp.penalty_band}`\n\n"
                        f"**Remediation Guidance**:\n{f.remediation.summary}"
                    ),
                },
                "properties": {
                    "tags": ["security", "privacy", "dpdp", f.category or "compliance"],
                    "security-severity": _map_security_severity(f.severity),
                    "precision": "high",
                    "act_section": f.dpdp.act_section,
                    "max_penalty_inr_crore": f.dpdp.max_penalty_inr_crore,
                    "certainty": f.dpdp.certainty.value,
                },
            })

        uri = f.evidence.file.replace("\\", "/").lstrip("./")
        start_line = max(1, f.evidence.line)
        fp = hashlib.sha256(f"{f.check_id}:{uri}:{start_line}".encode("utf-8")).hexdigest()[:16]

        sarif_results.append({
            "ruleId": f.check_id,
            "ruleIndex": rule_index_map[f.check_id],
            "level": _map_sarif_level(f.severity),
            "message": {
                "text": f"{f.title} ({f.dpdp.act_section or 'DPDP Act'} | {f.dpdp.penalty_band})",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": start_line,
                            "snippet": {
                                "text": f.evidence.snippet[:200] if f.evidence.snippet else "",
                            },
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fp,
            },
            "properties": {
                "finding_id": f.id,
                "severity": f.severity.value,
                "severity_score": f.severity_score,
                "source_engine": f.source_engine.value,
                "act_section": f.dpdp.act_section,
                "max_penalty_inr_crore": f.dpdp.max_penalty_inr_crore,
            },
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DPDP-Proof",
                        "semanticVersion": "1.0.0",
                        "informationUri": "https://github.com/dpdp-proof/dpdp-proof",
                        "rules": rules_list,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def write_sarif(scan_result: ScanResult, output_path: str) -> str:
    """Serializes scan result to SARIF 2.1.0 file on disk."""
    doc = generate_sarif(scan_result)
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    return str(out_file)
