"""
tests/test_ecosystem_addons.py
Unit & integration tests for the Winner Ecosystem additions:
  - mcp_server.py (MCP JSON-RPC 2.0 tool discovery & execution)
  - engine/generators/notice_generator.py (Rule 3 8th Schedule Notices + Rule 4 SHA-256 Receipt)
  - FastAPI endpoints /api/reports/notice-rule3 and /api/reports/consent-artifact
  - Chrome extension manifest.json + VS Code extension package.json validity
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient

import mcp_server
from engine.generators.notice_generator import (
    SUPPORTED_LANGUAGES,
    generate_consent_artifact,
    generate_rule3_notice,
)
from engine.main import app
from engine.orchestrator import run_static_scan


def test_mcp_server_tools_and_pii_validation():
    init_resp = mcp_server.handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp["result"]["serverInfo"]["name"] == "dpdp-proof-mcp"

    list_resp = mcp_server.handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"dpdp_scan_path", "dpdp_validate_indian_pii", "dpdp_get_obligation", "dpdp_preview_patch"} <= tool_names

    pii_resp = mcp_server.handle_rpc_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "dpdp_validate_indian_pii",
            "arguments": {"text": "Customer Aadhaar 999988887777 vs valid 367598324152 and PAN ABCPE1234F"},
        },
    })
    payload = json.loads(pii_resp["result"]["content"][0]["text"])
    assert payload["match_count"] >= 2
    types = {m["entity_type"]: m for m in payload["matches"]}
    assert "IN_AADHAAR" in types
    assert types["IN_AADHAAR"]["masked_value"].startswith("XXXX-XXXX-")
    assert "IN_PAN" in types


def test_rule3_multilingual_notices_and_rule4_sha256_artifact():
    scan = run_static_scan("./target-app")

    for lang in ("en", "hi", "ta", "te", "bn", "mr"):
        assert lang in SUPPORTED_LANGUAGES
        notice = generate_rule3_notice(scan, lang=lang)
        assert notice["language_code"] == lang
        assert "IN_AADHAAR" in notice["html"] or "Aadhaar" in notice["html"]
        assert "dpo@company.in" in notice["html"]

    artifact = generate_consent_artifact(scan, data_principal_id="u_99")
    digest_reported = artifact["integrity"]["digest"]
    core_copy = {k: v for k, v in artifact.items() if k != "integrity"}
    recomputed = hashlib.sha256(
        json.dumps(core_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert digest_reported == recomputed
    assert artifact["integrity"]["tamper_evident"] is True


def test_engine_notice_and_artifact_endpoints():
    client = TestClient(app)
    r_hi = client.get("/api/reports/notice-rule3?lang=hi")
    assert r_hi.status_code == 200
    assert "text/html" in r_hi.headers["content-type"]
    assert "डीपीडीपी" in r_hi.text

    r_art = client.get("/api/reports/consent-artifact")
    assert r_art.status_code == 200
    data = r_art.json()
    assert data["schema_version"] == "dpdp-rule4-consent-artifact/1.0"
    assert len(data["integrity"]["digest"]) == 64


def test_chrome_and_vscode_extension_manifests():
    root = Path(__file__).resolve().parent.parent
    chrome_manifest = json.loads((root / "extension" / "manifest.json").read_text(encoding="utf-8"))
    assert chrome_manifest["manifest_version"] == 3
    assert "sidePanel" in chrome_manifest["permissions"]
    worlds = {cs.get("world") for cs in chrome_manifest["content_scripts"]}
    assert {"MAIN", "ISOLATED"} <= worlds
    assert (root / "extension" / "page_hook.js").is_file()

    client = TestClient(app)
    bp = client.post(
        "/api/browser-probe",
        json={
            "url": "http://localhost:8000/",
            "pre_consent_cookies": ["_ga"],
            "pre_consent_trackers": ["ThirdParty Tracker Beacon"],
            "accept_only_banner": True,
            "missing_grievance_link": True,
            "collected_fields": ["IN_AADHAAR", "IN_PAN", "MINOR_DOB_UNDER_18"],
            "intercepted_count": 4,
        },
    )
    assert bp.status_code == 200
    assert bp.json()["correlated_findings"] >= 5

    vscode_pkg = json.loads((root / "vscode-extension" / "package.json").read_text(encoding="utf-8"))
    assert vscode_pkg["main"] == "./extension.js"
    cmds = {c["command"] for c in vscode_pkg["contributes"]["commands"]}
    assert "dpdpProof.scanWorkspace" in cmds
