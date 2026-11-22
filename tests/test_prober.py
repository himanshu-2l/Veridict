"""
TDD Tests — Part A: Live Dynamic API Prober (prober/runtime_verifier.py)
Seams under test:
  1. validate_target_url(url) — local-only SSRF safety guard
  2. run_live_probes(base_url, log_file=...) — 6 structured runtime probes
  3. merge_probes_into_scan(scan_result, probes) — populates DynamicProof on findings
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from prober.runtime_verifier import (
    RuntimeVerifier,
    merge_probes_into_scan,
    run_live_probes,
    validate_target_url,
)
from engine.orchestrator import run_static_scan


class TestTargetUrlSafetyGuard:
    def test_allows_localhost_and_internal_hosts(self):
        assert validate_target_url("http://localhost:8000") == "http://localhost:8000"
        assert validate_target_url("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
        assert validate_target_url("http://target-app:8000") == "http://target-app:8000"

    @pytest.mark.parametrize(
        "bad_url",
        [
            "https://example.com",
            "http://google.com:80",
            "http://10.0.0.5:8000",
            "http://169.254.169.254/latest/meta-data",
            "ftp://localhost:8000",
        ],
    )
    def test_rejects_external_and_unsafe_urls(self, bad_url):
        with pytest.raises(ValueError):
            validate_target_url(bad_url)


class TestSixDeterministicLiveProbes:
    def test_all_six_probes_fail_on_vulnerable_target(self):
        probes = run_live_probes("http://127.0.0.1:8000")
        assert len(probes) == 6
        check_ids = {p["check_id"] for p in probes}
        assert check_ids == {"CON-004", "CON-005", "RET-003", "CHD-002", "SEC-005", "LOG-002"}

        required_keys = {
            "test_id", "check_id", "name", "status",
            "http_status", "masked_evidence", "dpdp_ref", "patch_id",
        }
        for p in probes:
            assert required_keys.issubset(p.keys())
            assert p["status"] == "FAIL", f"Expected FAIL on vulnerable target for {p['check_id']}, got {p}"
            assert "367598324152" not in p["masked_evidence"]
            assert "ABCPE1234F" not in p["masked_evidence"]

    def test_merge_probes_into_scan_populates_dynamic_proof(self):
        scan_res = run_static_scan("./target-app")
        probes = run_live_probes("http://127.0.0.1:8000")
        updated = merge_probes_into_scan(scan_res, probes)

        proof_populated = [
            f for f in updated.findings if f.dynamic_proof.status in ("PASS", "FAIL")
        ]
        assert len(proof_populated) >= 4
        # Ensure CON-001 / SEC-005 / CHD-001 / LOG-001/002 got proofs
        by_cid = {f.check_id: f for f in updated.findings}
        assert by_cid["SEC-005"].dynamic_proof.status == "FAIL"
        assert by_cid["CHD-001"].dynamic_proof.status == "FAIL"
        assert by_cid["LOG-002"].dynamic_proof.status == "FAIL"
