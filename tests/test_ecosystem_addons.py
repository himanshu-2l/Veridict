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
    assert vscode_pkg["version"] == "2.0.0"
    cmds = {c["command"] for c in vscode_pkg["contributes"]["commands"]}
    assert {
        "dpdpProof.scanWorkspace",
        "dpdpProof.scanCurrentFile",
        "dpdpProof.applyQuickFix",
        "dpdpProof.previewPatchDiff",
        "dpdpProof.fixAllInFile",
        "dpdpProof.insertRule3Notice",
        "dpdpProof.generateRule4Artifact",
    } <= cmds
    views = {v["id"] for v in vscode_pkg["contributes"]["views"]["dpdp-proof-sidebar"]}
    assert {"dpdpProof.workbenchView", "dpdpProof.findingsTree"} <= views


def test_vscode_extension_v2_analyzer_patcher_flow_and_ledger(tmp_path):
    import subprocess

    root = Path(__file__).resolve().parent.parent
    script = """
const assert = require("assert");
const ext = require("./vscode-extension/extension.js");
const webview = require("./vscode-extension/sidebar_webview.js");

// 1. Checksums (Verhoeff Aadhaar, PAN Holder, GSTIN Mod-36, UPI VPA)
assert.strictEqual(ext.isValidVerhoeffAadhaar("3675 9832 4152"), true);
assert.strictEqual(ext.isValidVerhoeffAadhaar("3675 9832 4159"), false);
assert.strictEqual(ext.isValidPanHolder("ABCPE1234F"), true);
assert.strictEqual(ext.isValidPanHolder("ABCZE1234F"), false);
assert.strictEqual(ext.isValidUpiVpa("citizen@okaxis"), true);
assert.strictEqual(ext.isValidUpiVpa("user@example.com"), false);

// 2. Lexicon & Negative Phrases
assert.strictEqual(ext.classifyFieldName("contract_address"), null);
assert.strictEqual(ext.classifyFieldName("password_hash"), null);
assert.strictEqual(ext.classifyFieldName("aadhaarNo").piiType, "IN_AADHAAR");

// 3. Multi-Violation Python Buffer + Real In-Buffer Remediation to 0 Violations
const samplePy = [
  "from fastapi import FastAPI, HTTPException",
  "from pydantic import BaseModel",
  "",
  "class KycPayload(BaseModel):",
  "    aadhaar: str",
  "    pan: str",
  "    dob: str",
  "",
  "@app.post('/api/kyc')",
  "def submit_kyc(payload: KycPayload):",
  "    test_id = '3675 9832 4152'",
  '    logger.info(f"KYC for {payload.aadhaar} and {payload.pan}")',
  "    return {'dob': payload.dob}",
].join("\\n");

const findings = ext.analyzeDocumentFindings(samplePy, "main.py");
const ids = new Set(findings.map(f => f.check_id));
assert(ids.has("DISC-001"), "Missing DISC-001");
assert(ids.has("LOG-001"), "Missing LOG-001");
assert(ids.has("CON-001"), "Missing CON-001");
assert(ids.has("CHILD-001"), "Missing CHILD-001");

// Apply all 4 deterministic code patches sequentially
let buf = samplePy;
for (const patchId of ["PATCH-LOG-MASK", "PATCH-CONSENT-GATE", "PATCH-AGE-GATE", "PATCH-REDACT-PII"]) {
  const res = ext.computePatchTransform(buf, "main.py", patchId, null);
  assert(res.changed, "Expected patch to change buffer: " + patchId);
  buf = res.patchedText;
}

const postPatchFindings = ext.analyzeDocumentFindings(buf, "main.py");
assert.strictEqual(postPatchFindings.length, 0, "Expected 0 violations after patching, got: " + JSON.stringify(postPatchFindings));

// 4. Terraform, HTML Dark Pattern, SQL Retention & Dockerfile Patches
const tfRes = ext.computePatchTransform('region = "us-east-1"\\nacl = "public-read"', "main.tf", "PATCH-TF-S3-LOCK", null);
assert(tfRes.changed && tfRes.patchedText.includes("ap-south-1") && tfRes.patchedText.includes('"private"'));

const htmlRes = ext.computePatchTransform('<input type="checkbox" name="consent" checked />', "index.html", "PATCH-DARK-PATTERN-FIX", null);
assert(htmlRes.changed && !htmlRes.patchedText.includes("checked"));

const sqlRes = ext.computePatchTransform("CREATE TABLE users (\\n  aadhaar TEXT NOT NULL\\n);", "schema.sql", "PATCH-SQL-RETENTION", null);
assert(sqlRes.changed && sqlRes.patchedText.includes("aadhaar_token") && sqlRes.patchedText.includes("retention_expires_at"));

const dockerRes = ext.computePatchTransform("FROM python:3.11\\nCMD ['python', 'main.py']", "Dockerfile", "PATCH-DOCKER-NONROOT", null);
assert(dockerRes.changed && dockerRes.patchedText.includes("USER dpdpuser"));

// 5. Flow Graph, Sidebar Webview SVG & Application Track SHA-256 Ledger
const fg = ext.buildCodeDataFlowGraph(samplePy, "main.py", findings);
assert.strictEqual(fg.fieldsCount, 3);
const ledger = new ext.ApplicationTrackLedger(process.argv[1]);
const trk = ledger.recordEvent({
  actionType: "INLINE_PATCH",
  patchId: "PATCH-LOG-MASK",
  checkId: "LOG-001",
  file: "main.py",
  line: 12,
  summary: "Masked logged PII",
  scoreBefore: 26,
  scoreAfter: 64,
  penaltyEliminatedCr: 250,
});
assert.strictEqual(trk.receiptHash.length, 64);

const html = webview.generateSidebarHtml({
  score: 64,
  grade: "C",
  engineConnected: true,
  activeFileName: "main.py",
  findings,
  flowGraph: fg,
  trackEntries: ledger.getEntries(),
  trackStats: ledger.getStats(),
});
assert(html.includes('<svg viewBox="0 0 310 222"'));
assert(html.includes("TRK-001"));
console.log("VSCODE_V2_OK");
"""
    proc = subprocess.run(
        ["node", "-e", script, str(tmp_path)],
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, f"Node test failed: {proc.stderr}\n{proc.stdout}"
    assert "VSCODE_V2_OK" in proc.stdout
    assert (tmp_path / ".dpdp-proof-track.json").is_file()

