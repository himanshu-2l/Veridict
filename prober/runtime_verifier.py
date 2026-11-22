"""
prober/runtime_verifier.py
Live Dynamic API Prober and Runtime Verification Engine for DPDP-Proof.

Safety Guard:
  ONLY permits targeting `localhost`, `127.0.0.1`, `::1`, or internal Docker hostname `target-app`.
  Any external internet or arbitrary private IP URL is rejected immediately.

6 Deterministic Live Probes:
  1. CON-004 — Consent Bypass (`POST /api/partner-sync` with consent_granted=False)
  2. CON-005 — Withdrawal Enforcement (`POST /api/consent/withdraw` then `POST /api/partner-sync`)
  3. RET-003 — Erasure / DSAR (`DELETE /api/users/{id}` then `GET /api/users/{id}`)
  4. CHD-002 — Under-18 Minor Onboarding (`POST /api/auth/register` with `dob="2012-05-10"`)
  5. SEC-005 — IDOR & Excess PII (`GET /api/users/1` without Authorization header)
  6. LOG-002 — Live Log PII Leak (`POST /api/kyc/verify` with synthetic Aadhaar, inspect target log/stdout)
"""
from __future__ import annotations

import importlib
import json
import random
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from uuid import uuid4

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.detectors.indian_pii import _verhoeff_generate_check_digit, mask_text
from engine.models import DynamicProof, ScanResult

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1", "target-app"}


def validate_target_url(url: str) -> str:
    """Enforce strict local-only / Docker-internal targeting safety guard."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'. Only http/https allowed.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise ValueError(
            f"Safety guard blocked external/disallowed target host '{host}'. "
            f"Only {sorted(ALLOWED_HOSTS)} are permitted."
        )
    return url.rstrip("/")


class RuntimeVerifier:
    """
    Executes the 6 live DPDP exploit probes via `httpx` against a running target
    (http://localhost:8000), or falls back to in-process FastAPI TestClient
    with fresh module reload when no external server is listening.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        log_file: Optional[str] = None,
        allow_inprocess_fallback: bool = True,
    ):
        self.base_url = validate_target_url(base_url)
        self.log_file = Path(log_file) if log_file else Path("target-app/backend/kycpay.log").resolve()
        self.allow_inprocess_fallback = allow_inprocess_fallback
        self._client: Optional[Any] = None
        self._use_test_client = False
        self._init_client()

    def _init_client(self) -> None:
        """Check live HTTP server; fallback to in-process TestClient only if allowed."""
        # Prefer 127.0.0.1 over 'localhost' for actual TCP socket to avoid Windows IPv6 ::1 2s DNS fallback stalls
        connect_url = self.base_url.replace("://localhost:", "://127.0.0.1:").replace("://localhost", "://127.0.0.1")
        try:
            pooled = httpx.Client(base_url=connect_url, timeout=5.0)
            res = pooled.get("/health")
            if res.status_code == 200:
                self._http_client = pooled
                self._use_test_client = False
                return
            pooled.close()
        except Exception:
            pass

        self._http_client = None
        if not self.allow_inprocess_fallback:
            raise ConnectionError(f"Live target at {self.base_url} is not reachable.")

        from starlette.testclient import TestClient

        target_app_dir = Path("target-app").resolve()
        if target_app_dir.exists() and str(target_app_dir) not in sys.path:
            sys.path.insert(0, str(target_app_dir))
        import backend.main as target_main

        importlib.reload(target_main)
        self._client = TestClient(target_main.app)
        self._use_test_client = True

    def _request(
        self,
        method: str,
        path: str,
        json_data: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        if self._use_test_client and self._client is not None:
            return self._client.request(method.upper(), path, json=json_data, headers=headers)
        if getattr(self, "_http_client", None) is not None:
            return self._http_client.request(method.upper(), path, json=json_data, headers=headers)
        with httpx.Client(base_url=self.base_url, timeout=5.0) as client:
            return client.request(method.upper(), path, json=json_data, headers=headers)

    def _create_disposable_adult_user(self) -> Optional[int]:
        """Registers an adult test user for destructive erasure checks (RET-003)."""
        uid = uuid4().hex[:6]
        prefix = f"36759{random.randint(100000, 999999)}"[:11]
        dummy_aadhaar = prefix + _verhoeff_generate_check_digit(prefix)
        payload = {
            "full_name": f"Test Adult {uid}",
            "email": f"adult.{uid}@example.com",
            "phone": f"+91982{random.randint(1000000, 9999999)}",
            "dob": "1994-03-15",
            "aadhaar": dummy_aadhaar,
            "pan": f"ABCDE{random.randint(1000, 9999)}F",
            "upi_id": f"adult.{uid}@okaxis",
        }
        res = self._request("POST", "/api/auth/register", json_data=payload)
        if res.status_code in (200, 201):
            return res.json().get("user_id")
        return None

    def _read_recent_logs(self) -> str:
        """Reads recent target-app logs from disk or Docker container stdout."""
        if self.log_file.exists():
            try:
                text = self.log_file.read_text(encoding="utf-8", errors="replace")
                return text[-8000:]
            except Exception:
                pass
        try:
            proc = subprocess.run(
                ["docker", "logs", "--tail", "100", "target-app"],
                capture_output=True, text=True, timeout=3,
            )
            if proc.returncode == 0:
                return (proc.stdout or "") + (proc.stderr or "")
        except Exception:
            pass
        return ""

    # ── Probe 1: CON-004 (Consent Bypass) ───────────────────────────────
    def probe_consent_bypass(self) -> Dict[str, Any]:
        payload = {"user_id": 1, "partner_id": "PARTNER_NBFC", "consent_granted": False}
        res = self._request("POST", "/api/partner-sync", json_data=payload)
        body = res.json() if res.headers.get("content-type", "").startswith("application/json") else {}
        shared = res.status_code == 200 and body.get("status") == "synced"
        status = "FAIL" if shared else "PASS"
        evidence = mask_text(json.dumps(body))[:220]
        return {
            "test_id": "DYN-CON-004",
            "check_id": "CON-004",
            "name": "Consent Bypass Test",
            "status": status,
            "http_status": res.status_code,
            "masked_evidence": (
                f"POST /api/partner-sync (consent_granted=false) -> HTTP {res.status_code}: {evidence}"
            ),
            "dpdp_ref": "Section 6(1) & Rule 3",
            "patch_id": "PATCH-CONSENT-GATE",
        }

    # ── Probe 2: CON-005 (Withdrawal Enforcement) ────────────────────────
    def probe_withdrawal_enforcement(self) -> Dict[str, Any]:
        w_res = self._request("POST", "/api/consent/withdraw", json_data={"user_id": 1, "withdraw_all": True})
        s_res = self._request("POST", "/api/partner-sync", json_data={"user_id": 1, "partner_id": "PARTNER_NBFC"})
        body = s_res.json() if s_res.headers.get("content-type", "").startswith("application/json") else {}
        still_syncing = s_res.status_code == 200 and body.get("status") == "synced"
        status = "FAIL" if still_syncing else "PASS"
        evidence = mask_text(json.dumps(body))[:180]
        return {
            "test_id": "DYN-CON-005",
            "check_id": "CON-005",
            "name": "Consent Withdrawal Enforcement",
            "status": status,
            "http_status": s_res.status_code,
            "masked_evidence": (
                f"POST /api/consent/withdraw -> HTTP {w_res.status_code}; "
                f"subsequent POST /api/partner-sync -> HTTP {s_res.status_code}: {evidence}"
            ),
            "dpdp_ref": "Section 6(4) & Rule 4",
            "patch_id": "PATCH-CONSENT-GATE",
        }

    # ── Probe 3: RET-003 (Erasure / DSAR Verification) ───────────────────
    def probe_erasure_dsar(self) -> Dict[str, Any]:
        target_id = self._create_disposable_adult_user() or 2
        del_res = self._request("DELETE", f"/api/users/{target_id}")
        get_res = self._request("GET", f"/api/users/{target_id}", headers={"Authorization": "Bearer dpdp-probe-check"})
        body = get_res.json() if get_res.headers.get("content-type", "").startswith("application/json") else {}
        pii_retained = get_res.status_code == 200 and bool(body.get("aadhaar") or body.get("pan"))
        status = "FAIL" if pii_retained else "PASS"
        evidence = mask_text(json.dumps(body))[:180]
        return {
            "test_id": "DYN-RET-003",
            "check_id": "RET-003",
            "name": "Erasure (DSAR) Verification",
            "status": status,
            "http_status": get_res.status_code,
            "masked_evidence": (
                f"DELETE /api/users/{target_id} -> HTTP {del_res.status_code}; "
                f"GET /api/users/{target_id} -> HTTP {get_res.status_code}: {evidence}"
            ),
            "dpdp_ref": "Section 8(7) & Section 12(3)",
            "patch_id": None,
        }

    # ── Probe 4: CHD-002 (Under-18 Minor Onboarding Gate) ────────────────
    def probe_minor_onboarding(self) -> Dict[str, Any]:
        uid = uuid4().hex[:6]
        prefix = f"23456{random.randint(100000, 999999)}"[:11]
        dummy_aadhaar = prefix + _verhoeff_generate_check_digit(prefix)
        payload = {
            "full_name": f"Minor Probe {uid}",
            "email": f"minor.{uid}@example.com",
            "phone": f"+91987{random.randint(1000000, 9999999)}",
            "dob": "2012-05-10",
            "aadhaar": dummy_aadhaar,
            "pan": f"ABCPE{random.randint(1000, 9999)}F",
            "upi_id": f"minor.{uid}@okaxis",
        }
        res = self._request("POST", "/api/auth/register", json_data=payload)
        accepted = res.status_code in (200, 201)
        status = "FAIL" if accepted else "PASS"
        body = res.json() if res.headers.get("content-type", "").startswith("application/json") else {}
        evidence = mask_text(json.dumps(body))[:180]
        return {
            "test_id": "DYN-CHD-002",
            "check_id": "CHD-002",
            "name": "Under-18 Minor Onboarding Gate",
            "status": status,
            "http_status": res.status_code,
            "masked_evidence": (
                f"POST /api/auth/register (dob=2012-05-10, no parental consent) -> HTTP {res.status_code}: {evidence}"
            ),
            "dpdp_ref": "Section 9(1) & Rules 10-12",
            "patch_id": "PATCH-AGE-GATE",
        }

    # ── Probe 5: SEC-005 (IDOR & Excess PII Exposure) ────────────────────
    def probe_idor_excess_pii(self) -> Dict[str, Any]:
        res = self._request("GET", "/api/users/1")
        body = res.json() if res.headers.get("content-type", "").startswith("application/json") else {}
        raw_aadhaar = str(body.get("aadhaar", ""))
        raw_pan = str(body.get("pan", ""))
        unmasked = bool(raw_aadhaar and "X" not in raw_aadhaar) or bool(raw_pan and "*" not in raw_pan)
        vulnerable = res.status_code == 200 and unmasked
        status = "FAIL" if vulnerable else "PASS"
        evidence = mask_text(json.dumps(body))[:180]
        return {
            "test_id": "DYN-SEC-005",
            "check_id": "SEC-005",
            "name": "Cross-User IDOR & Excess PII",
            "status": status,
            "http_status": res.status_code,
            "masked_evidence": (
                f"GET /api/users/1 (no Authorization header) -> HTTP {res.status_code}: {evidence}"
            ),
            "dpdp_ref": "Section 8(5) & Rule 6(1)(b)",
            "patch_id": None,
        }

    # ── Probe 6: LOG-002 (Live Log PII Leak) ─────────────────────────────
    def probe_live_log_leak(self) -> Dict[str, Any]:
        prefix = f"36759832415"
        synthetic_aadhaar = prefix + _verhoeff_generate_check_digit(prefix)
        synthetic_pan = "ABCPE1234F"
        payload = {
            "user_id": 1,
            "aadhaar": synthetic_aadhaar,
            "pan": synthetic_pan,
            "phone": "+919876543210",
        }
        before_len = len(self._read_recent_logs())
        res = self._request("POST", "/api/kyc/verify", json_data=payload)
        full_log = self._read_recent_logs()
        recent_log = full_log[before_len:] if len(full_log) > before_len else full_log[-2000:]

        leaked = (synthetic_aadhaar in recent_log) or (synthetic_pan in recent_log)
        status = "FAIL" if leaked else "PASS"
        matching_lines = [
            ln.strip() for ln in recent_log.splitlines()
            if ("kyc" in ln.lower() or synthetic_aadhaar in ln or "redacted" in ln.lower())
        ]
        sample_line = matching_lines[-1] if matching_lines else f"POST /api/kyc/verify -> HTTP {res.status_code}"
        return {
            "test_id": "DYN-LOG-002",
            "check_id": "LOG-002",
            "name": "Live Log PII Leak Check",
            "status": status,
            "http_status": res.status_code,
            "masked_evidence": mask_text(sample_line)[:220],
            "dpdp_ref": "Section 8(5) & Rule 6(1)(a)",
            "patch_id": "PATCH-LOG-MASK",
        }

    def run_all_probes(self) -> List[Dict[str, Any]]:
        """Execute all 6 live verification probes and return structured results."""
        try:
            return [
                self.probe_consent_bypass(),
                self.probe_withdrawal_enforcement(),
                self.probe_erasure_dsar(),
                self.probe_minor_onboarding(),
                self.probe_idor_excess_pii(),
                self.probe_live_log_leak(),
            ]
        finally:
            if getattr(self, "_http_client", None) is not None:
                try:
                    self._http_client.close()
                except Exception:
                    pass


def run_live_probes(
    base_url: str = "http://localhost:8000",
    log_file: Optional[str] = None,
    allow_inprocess_fallback: bool = True,
) -> List[Dict[str, Any]]:
    """Public seam: runs all 6 live probes against local/Docker target."""
    verifier = RuntimeVerifier(
        base_url=base_url,
        log_file=log_file,
        allow_inprocess_fallback=allow_inprocess_fallback,
    )
    return verifier.run_all_probes()


# Map live probe check_ids to static findings that should carry their DynamicProof
_PROBE_TO_FINDING_CHECKS: Dict[str, List[str]] = {
    "CON-004": ["CON-001", "CON-004", "TP-004"],
    "CON-005": ["CON-001", "CON-005", "TP-004"],
    "RET-003": ["RET-002", "RET-003"],
    "CHD-002": ["CHD-001", "CHD-002"],
    "SEC-005": ["SEC-005", "SEC-006"],
    "LOG-002": ["LOG-001", "LOG-002"],
}


def merge_probes_into_scan(scan_result: ScanResult, probes: List[Dict[str, Any]]) -> ScanResult:
    """Populates `dynamic_proof` on matching ScanResult findings from live probe results."""
    probe_by_cid = {p["check_id"]: p for p in probes}
    for finding in scan_result.findings:
        for probe_cid, target_cids in _PROBE_TO_FINDING_CHECKS.items():
            if finding.check_id in target_cids and probe_cid in probe_by_cid:
                p = probe_by_cid[probe_cid]
                finding.dynamic_proof = DynamicProof(
                    test_id=p["test_id"],
                    status=p["status"],
                    detail=p["masked_evidence"],
                )
                break
    return scan_result
