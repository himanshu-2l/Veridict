"""
engine/main.py
DPDP-Proof FastAPI Compliance Engine Server (Default Port: 8080).
Exposes REST API endpoints consumed by the React Dashboard, CLI, and Chrome Extension.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.generators.notice_generator import (
    generate_consent_artifact,
    generate_rule3_notice,
)
from engine.models import DynamicProof, ScanResult
from engine.orchestrator import run_static_scan
from fixer.patch_engine import (
    FLAGSHIP_PATCH_IDS,
    apply_patch,
    preview_patch,
    reset_target_app,
)
from prober.runtime_verifier import merge_probes_into_scan, run_live_probes, validate_target_url
from reports.html_pdf_writer import write_breach_draft, write_html_report, write_pdf_report
from reports.sarif_writer import write_sarif

DEFAULT_TARGET_PATH = os.getenv("DPDP_TARGET_PATH", "./target-app")
DEFAULT_PROBE_URL = os.getenv("DPDP_PROBE_URL", "http://localhost:8000")
REPORTS_CACHE_DIR = Path(os.getenv("DPDP_REPORTS_DIR", "./reports-output"))


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    target_path: str = DEFAULT_TARGET_PATH


class ProbeRequest(BaseModel):
    target_url: str = DEFAULT_PROBE_URL


class PatchApplyRequest(BaseModel):
    target_path: str = DEFAULT_TARGET_PATH
    probe_url: str = DEFAULT_PROBE_URL
    run_probe: bool = True
    wait_reload_sec: float = 1.2


class ResetRequest(BaseModel):
    target_path: str = DEFAULT_TARGET_PATH
    probe_url: str = DEFAULT_PROBE_URL
    wait_reload_sec: float = 1.0


class BrowserProbePayload(BaseModel):
    url: str = "http://localhost:8000/"
    pre_consent_cookies: List[str] = Field(default_factory=list)
    pre_consent_trackers: List[str] = Field(default_factory=list)
    accept_only_banner: bool = False
    missing_grievance_link: bool = False
    collected_fields: List[str] = Field(default_factory=list)
    intercepted_count: int = 0
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ---------------------------------------------------------------------------
# Engine State Store
# ---------------------------------------------------------------------------

_STATE: Dict[str, Any] = {
    "target_path": DEFAULT_TARGET_PATH,
    "latest_scan": None,        # ScanResult
    "baseline_score": None,     # int
    "live_probes": [],          # List[Dict]
    "browser_telemetry": None,  # Dict
}


def _ensure_scan_loaded(target_path: Optional[str] = None) -> ScanResult:
    if _STATE["latest_scan"] is None:
        tpath = target_path or _STATE["target_path"]
        scan = run_static_scan(tpath)
        _STATE["latest_scan"] = scan
        if _STATE["baseline_score"] is None:
            _STATE["baseline_score"] = scan.compliance_score
    return _STATE["latest_scan"]


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="DPDP-Proof Compliance Engine API",
    description="Deterministic DPDP Act 2023 & Rules 2025 auditing, probing, patching, and reporting API.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "service": "dpdp-proof-engine", "version": "1.0.0"}


@app.post("/api/scan")
def trigger_scan(req: Optional[ScanRequest] = None) -> Dict[str, Any]:
    target_path = req.target_path if req else DEFAULT_TARGET_PATH
    if not Path(target_path).exists():
        raise HTTPException(status_code=404, detail=f"Target path '{target_path}' not found")

    _STATE["target_path"] = target_path
    scan = run_static_scan(target_path)
    if _STATE["live_probes"]:
        scan = merge_probes_into_scan(scan, _STATE["live_probes"])
    _STATE["latest_scan"] = scan
    if _STATE["baseline_score"] is None:
        _STATE["baseline_score"] = scan.compliance_score
    return scan.model_dump(mode="json")


@app.get("/api/scans/latest")
def get_latest_scan() -> Dict[str, Any]:
    scan = _ensure_scan_loaded()
    baseline = _STATE["baseline_score"] if _STATE["baseline_score"] is not None else scan.compliance_score
    probes = _STATE["live_probes"]
    passing = sum(1 for p in probes if p.get("status") == "PASS")
    return {
        "scan": scan.model_dump(mode="json"),
        "baseline_score": baseline,
        "score_delta": scan.compliance_score - baseline,
        "live_probes": probes,
        "probes_passing": passing,
        "probes_total": len(probes) if probes else 6,
        "browser_telemetry": _STATE["browser_telemetry"],
        "available_patches": FLAGSHIP_PATCH_IDS,
    }


@app.post("/api/probe")
def trigger_probes(req: Optional[ProbeRequest] = None) -> Dict[str, Any]:
    target_url = req.target_url if req else DEFAULT_PROBE_URL
    try:
        validated_url = validate_target_url(target_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    probes = run_live_probes(base_url=validated_url)
    _STATE["live_probes"] = probes
    scan = _ensure_scan_loaded()
    scan = merge_probes_into_scan(scan, probes)
    _STATE["latest_scan"] = scan
    passing = sum(1 for p in probes if p["status"] == "PASS")
    return {
        "target_url": validated_url,
        "probes": probes,
        "passing": passing,
        "total": len(probes),
        "scan": scan.model_dump(mode="json"),
    }


@app.get("/api/patches/{patch_id}/preview")
def get_patch_preview(patch_id: str, target_path: Optional[str] = None) -> Dict[str, Any]:
    tpath = target_path or _STATE["target_path"]
    res = preview_patch(patch_id, tpath)
    if not res["target_file"] and not res["applicable"]:
        raise HTTPException(status_code=404, detail=res["description"])
    return res


@app.post("/api/patches/{patch_id}/apply")
def post_patch_apply(patch_id: str, req: Optional[PatchApplyRequest] = None) -> Dict[str, Any]:
    tpath = req.target_path if req else _STATE["target_path"]
    probe_url = req.probe_url if req else DEFAULT_PROBE_URL
    run_probe = req.run_probe if req else True
    wait_sec = req.wait_reload_sec if req else 1.2

    try:
        validate_target_url(probe_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    try:
        res = apply_patch(
            patch_id,
            tpath,
            probe_url=probe_url,
            run_probe=run_probe,
            wait_reload_sec=wait_sec,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    _STATE["latest_scan"] = res["scan_result"]
    if res["probes"]:
        _STATE["live_probes"] = res["probes"]

    return {
        "patch_id": res["patch_id"],
        "applied": res["applied"],
        "description": res["description"],
        "target_file": res["target_file"],
        "diff": res["diff"],
        "before_score": res["before_score"],
        "after_score": res["after_score"],
        "score_delta": res["score_delta"],
        "before_grade": res["before_grade"],
        "after_grade": res["after_grade"],
        "resolved_findings": res["resolved_findings"],
        "probes": res["probes"],
        "scan_result": res["scan_result"].model_dump(mode="json"),
    }


@app.post("/api/target/reset")
def post_target_reset(req: Optional[ResetRequest] = None) -> Dict[str, Any]:
    tpath = req.target_path if req else _STATE["target_path"]
    wait_sec = req.wait_reload_sec if req else 1.0
    try:
        res = reset_target_app(tpath, wait_reload_sec=wait_sec)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    scan = res["scan_result"]
    _STATE["latest_scan"] = scan
    _STATE["baseline_score"] = scan.compliance_score
    _STATE["live_probes"] = []
    _STATE["browser_telemetry"] = None
    return {
        "reset": True,
        "target_path": res["target_path"],
        "scan": scan.model_dump(mode="json"),
    }


@app.post("/api/browser-probe")
def ingest_browser_probe(payload: BrowserProbePayload) -> Dict[str, Any]:
    """Ingests Chrome extension pre-consent telemetry and correlates with frontend findings."""
    scan = _ensure_scan_loaded()
    correlated = 0

    for f in scan.findings:
        if f.check_id == "TP-001" and (payload.pre_consent_trackers or payload.pre_consent_cookies):
            f.dynamic_proof = DynamicProof(
                test_id="EXT-TP-001",
                status="FAIL",
                detail=(
                    f"Chrome Extension detected pre-consent trackers={payload.pre_consent_trackers}, "
                    f"cookies={payload.pre_consent_cookies} on {payload.url}"
                ),
            )
            correlated += 1
        elif f.check_id == "CON-006" and payload.accept_only_banner:
            f.dynamic_proof = DynamicProof(
                test_id="EXT-CON-006",
                status="FAIL",
                detail=f"Chrome Extension verified 'Accept Only' dark pattern banner on {payload.url}",
            )
            correlated += 1
        elif f.check_id == "CON-007" and payload.missing_grievance_link:
            f.dynamic_proof = DynamicProof(
                test_id="EXT-CON-007",
                status="FAIL",
                detail=f"Chrome Extension verified missing DPO/Grievance contact link on {payload.url}",
            )
            correlated += 1
        elif f.check_id in ("CHD-001", "CHD-002") and "MINOR_DOB_UNDER_18" in payload.collected_fields:
            f.dynamic_proof = DynamicProof(
                test_id="EXT-CHD-002",
                status="FAIL",
                detail=f"Chrome Extension intercepted under-18 minor DOB form field without parental consent gate on {payload.url}",
            )
            correlated += 1
        elif f.check_id == "CON-001" and payload.collected_fields:
            f.dynamic_proof = DynamicProof(
                test_id="EXT-CON-001",
                status="FAIL",
                detail=f"Chrome Extension detected live PII form inputs {payload.collected_fields} without explicit consent checkbox on {payload.url}",
            )
            correlated += 1

    telemetry_record = {
        **payload.model_dump(),
        "correlated_findings": correlated,
    }
    _STATE["browser_telemetry"] = telemetry_record
    _STATE["latest_scan"] = scan
    return telemetry_record


@app.get("/api/reports/notice-rule3")
def get_rule3_multilingual_notice(lang: str = "en"):
    """Generates a localized DPDP Rules 2025 Rule 3(1) Eighth Schedule consent notice from PBOM."""
    scan = _ensure_scan_loaded()
    res = generate_rule3_notice(scan, lang=lang)
    return Response(content=res["html"], media_type="text/html")


@app.get("/api/reports/consent-artifact")
def get_rule4_consent_artifact() -> Dict[str, Any]:
    """Generates a DPDP Rules 2025 Rule 4 SHA-256 tamper-evident consent artifact JSON."""
    scan = _ensure_scan_loaded()
    return generate_consent_artifact(scan)


@app.get("/api/reports/{fmt}")
def download_report(fmt: str):
    """Generates and returns downloadable compliance reports in pdf, html, sarif, pbom, breach, or json."""
    scan = _ensure_scan_loaded()
    REPORTS_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    fmt_lower = fmt.lower().strip()

    if fmt_lower == "html":
        out = REPORTS_CACHE_DIR / "compliance_report.html"
        write_html_report(scan, str(out))
        return FileResponse(path=out, media_type="text/html", filename="dpdp_compliance_report.html")

    if fmt_lower == "pdf":
        out = REPORTS_CACHE_DIR / "compliance_report.pdf"
        rendered = write_pdf_report(scan, str(out))
        if not rendered:
            raise HTTPException(
                status_code=501,
                detail="WeasyPrint PDF libraries are not installed on this host; download /api/reports/html and print to PDF.",
            )
        return FileResponse(path=out, media_type="application/pdf", filename="dpdp_compliance_report.pdf")

    if fmt_lower == "sarif":
        out = REPORTS_CACHE_DIR / "report.sarif"
        write_sarif(scan, str(out))
        return FileResponse(path=out, media_type="application/sarif+json", filename="dpdp_report.sarif")

    if fmt_lower == "pbom":
        out = REPORTS_CACHE_DIR / "pbom.json"
        out.write_text(scan.pbom.model_dump_json(indent=2), encoding="utf-8")
        return FileResponse(path=out, media_type="application/json", filename="dpdp_pbom.json")

    if fmt_lower == "breach":
        out = REPORTS_CACHE_DIR / "breach_draft_rule7.md"
        write_breach_draft(scan, str(out))
        return FileResponse(path=out, media_type="text/markdown", filename="dpdp_breach_draft_rule7.md")

    if fmt_lower == "json":
        return Response(
            content=scan.model_dump_json(indent=2),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=dpdp_findings.json"},
        )

    raise HTTPException(status_code=400, detail=f"Unsupported report format '{fmt}'. Expected: pdf, html, sarif, pbom, breach, json.")


if __name__ == "__main__":
    import uvicorn
    port = 8080
    if len(sys.argv) > 2 and sys.argv[1] == "--port":
        port = int(sys.argv[2])
    uvicorn.run("engine.main:app", host="0.0.0.0", port=port, reload=False)

