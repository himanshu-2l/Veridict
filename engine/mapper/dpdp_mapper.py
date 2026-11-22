"""
engine/mapper/dpdp_mapper.py
Enriches raw findings with statutory DPDP Act 2023 & Rules 2025 metadata
loaded deterministically from rules/dpdp_catalog.yaml.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from engine.models import Certainty, DPDPMapping, Finding, Remediation, Severity

_CATALOG_CACHE: Optional[Dict[str, Dict[str, Any]]] = None


def load_catalog(catalog_path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Loads and caches rules/dpdp_catalog.yaml."""
    global _CATALOG_CACHE
    if _CATALOG_CACHE is not None and catalog_path is None:
        return _CATALOG_CACHE

    if catalog_path is None:
        # Resolve rules/dpdp_catalog.yaml relative to project root
        project_root = Path(__file__).resolve().parent.parent.parent
        p = project_root / "rules" / "dpdp_catalog.yaml"
    else:
        p = Path(catalog_path)

    if not p.exists():
        return {}

    with open(p, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    catalog: Dict[str, Dict[str, Any]] = {}
    for entry in data.get("checks", []):
        cid = entry.get("check_id")
        if cid:
            catalog[cid] = entry

    if catalog_path is None:
        _CATALOG_CACHE = catalog
    return catalog


def _map_certainty(raw: str) -> Certainty:
    return Certainty.INTERPRETIVE if str(raw).lower() == "interpretive" else Certainty.SETTLED


def _map_severity(raw: str) -> Severity:
    val = str(raw).upper()
    return {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }.get(val, Severity.MEDIUM)


def enrich_finding(finding: Finding, catalog_path: Optional[str] = None) -> Finding:
    """Enriches a Finding with statutory DPDP catalog information."""
    catalog = load_catalog(catalog_path)
    entry = catalog.get(finding.check_id)

    if not entry:
        return finding

    # Update category, layer if empty
    if not finding.category:
        finding.category = entry.get("category", "")
    if not finding.layer:
        finding.layer = entry.get("layer", "")

    # Base severity from catalog if analyzer didn't specify higher
    catalog_sev = _map_severity(entry.get("base_severity", "MEDIUM"))
    # Keep the higher severity if finding is already CRITICAL
    if finding.severity != Severity.CRITICAL:
        finding.severity = catalog_sev

    # Severity scoring (deterministic scale)
    sev_scores = {
        Severity.CRITICAL: 95,
        Severity.HIGH: 75,
        Severity.MEDIUM: 45,
        Severity.LOW: 20,
    }
    finding.severity_score = sev_scores.get(finding.severity, 50)

    # Statutory mapping
    max_crore = int(entry.get("max_penalty_inr_crore", 0))
    finding.dpdp = DPDPMapping(
        act_section=entry.get("act_section"),
        rule_ref=entry.get("rule_ref"),
        obligation=entry.get("obligation", ""),
        certainty=_map_certainty(entry.get("certainty", "settled")),
        max_penalty_inr_crore=max_crore,
        penalty_band=entry.get("penalty_band", f"Up to ₹{max_crore} crore" if max_crore else ""),
    )

    finding.severity_reason = (
        f"DPDP Act {entry.get('act_section', '')}: {entry.get('obligation', '')}. "
        f"Statutory exposure band: {finding.dpdp.penalty_band}."
    )

    # Remediation info
    patch_id = entry.get("patch_id")
    finding.remediation = Remediation(
        summary=entry.get("remediation_summary", ""),
        patch_available=bool(patch_id),
        patch_id=patch_id,
    )

    return finding
