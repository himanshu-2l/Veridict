"""
engine/mapper/scorer.py
Deterministic scoring and statutory financial exposure calculator.
"""
from __future__ import annotations

from typing import List, Tuple

from engine.models import ExposureBand, Finding, ScanSummary, Severity


def compute_scores(findings: List[Finding]) -> Tuple[int, str, ScanSummary]:
    """
    Computes:
      1. compliance_score: 0-100 monotonic deterministic score over unique violated checks.
      2. grade: A (90-100), B (75-89), C (60-74), D (40-59), F (<40).
      3. ScanSummary: counts, statutory max exposure, exposure bands.
    """
    c = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    h = sum(1 for f in findings if f.severity == Severity.HIGH)
    m = sum(1 for f in findings if f.severity == Severity.MEDIUM)
    lo = sum(1 for f in findings if f.severity == Severity.LOW)

    # Deduplicate check_ids keeping worst severity per check_id for monotonic scoring
    sev_rank = {Severity.CRITICAL: 3, Severity.HIGH: 2, Severity.MEDIUM: 1, Severity.LOW: 0}
    worst_by_check: dict[str, Severity] = {}
    for f in findings:
        prev = worst_by_check.get(f.check_id)
        if prev is None or sev_rank[f.severity] > sev_rank[prev]:
            worst_by_check[f.check_id] = f.severity

    weights = {
        Severity.CRITICAL: 0.15,
        Severity.HIGH: 0.08,
        Severity.MEDIUM: 0.04,
        Severity.LOW: 0.01,
    }
    penalty_index = sum(weights[sev] for sev in worst_by_check.values())
    score = round(100.0 / (1.0 + penalty_index)) if worst_by_check else 100
    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    band_250 = sum(1 for f in findings if f.dpdp.max_penalty_inr_crore >= 250)
    band_200 = sum(1 for f in findings if f.dpdp.max_penalty_inr_crore == 200)
    band_50 = sum(1 for f in findings if 0 < f.dpdp.max_penalty_inr_crore <= 50)

    exposure_bands = []
    if band_250 > 0:
        exposure_bands.append(ExposureBand(
            band="Tier 1: Major Security / Safeguard Breach (Up to ₹250 Cr)",
            max_crore=250,
            findings_count=band_250,
        ))
    if band_200 > 0:
        exposure_bands.append(ExposureBand(
            band="Tier 2: Children Privacy / Breach Reporting (Up to ₹200 Cr)",
            max_crore=200,
            findings_count=band_200,
        ))
    if band_50 > 0:
        exposure_bands.append(ExposureBand(
            band="Tier 3: Notice, Consent & Rights Default (Up to ₹50 Cr)",
            max_crore=50,
            findings_count=band_50,
        ))

    max_exposure = max((f.dpdp.max_penalty_inr_crore for f in findings), default=0)

    summary = ScanSummary(
        total_findings=len(findings),
        critical=c,
        high=h,
        medium=m,
        low=lo,
        max_statutory_exposure_inr_crore=max_exposure,
        exposure_by_band=exposure_bands,
    )

    return score, grade, summary
