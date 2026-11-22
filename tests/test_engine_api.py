"""
TDD Tests — Part C: FastAPI Engine Server (`engine/main.py`)
Tests all REST endpoints via Starlette TestClient before live server testing.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from starlette.testclient import TestClient
from engine.main import app


@pytest.fixture
def client():
    with TestClient(app) as c:
        c.post("/api/target/reset")
        yield c
        c.post("/api/target/reset")


class TestEngineRestEndpoints:
    def test_scan_probe_patch_and_reset_flow(self, client):
        # 1. Scan
        r_scan = client.post("/api/scan", json={"target_path": "./target-app"})
        assert r_scan.status_code == 200
        scan_data = r_scan.json()
        assert scan_data["grade"] == "F"
        initial_score = scan_data["compliance_score"]

        # 2. Latest scan
        r_latest = client.get("/api/scans/latest")
        assert r_latest.status_code == 200
        assert r_latest.json()["scan"]["scan_id"] == scan_data["scan_id"]

        # 3. Live probe (6 probes)
        r_probe = client.post("/api/probe", json={"target_url": "http://localhost:8000"})
        assert r_probe.status_code == 200
        probe_data = r_probe.json()
        assert probe_data["total"] == 6
        assert probe_data["passing"] == 0

        # 4. Preview patch
        r_prev = client.get("/api/patches/PATCH-LOG-MASK/preview")
        assert r_prev.status_code == 200
        assert "--- a/backend/main.py" in r_prev.json()["diff"]

        # 5. Apply PATCH-LOG-MASK & PATCH-CONSENT-GATE
        r_apply1 = client.post("/api/patches/PATCH-LOG-MASK/apply", json={"wait_reload_sec": 0.0})
        assert r_apply1.status_code == 200
        d1 = r_apply1.json()
        assert d1["after_score"] > initial_score

        r_apply2 = client.post("/api/patches/PATCH-CONSENT-GATE/apply", json={"wait_reload_sec": 0.0})
        assert r_apply2.status_code == 200
        d2 = r_apply2.json()
        assert d2["after_score"] > d1["after_score"]
        probes2 = {p["check_id"]: p["status"] for p in d2["probes"]}
        assert probes2["LOG-002"] == "PASS"
        assert probes2["CON-004"] == "PASS"
        assert probes2["CON-005"] == "PASS"

        # 6. Browser probe ingestion
        r_bp = client.post("/api/browser-probe", json={
            "url": "http://localhost:8000/",
            "pre_consent_trackers": ["analytics.track"],
            "accept_only_banner": True,
            "missing_grievance_link": True,
        })
        assert r_bp.status_code == 200
        assert r_bp.json()["correlated_findings"] >= 2

        # 7. Reports download
        for fmt in ("html", "sarif", "pbom", "breach"):
            r_rep = client.get(f"/api/reports/{fmt}")
            assert r_rep.status_code == 200
            assert len(r_rep.content) > 50

        # 8. Reset
        r_reset = client.post("/api/target/reset")
        assert r_reset.status_code == 200
        assert r_reset.json()["scan"]["compliance_score"] == initial_score
