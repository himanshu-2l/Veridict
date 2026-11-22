"""
mcp_server.py
Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC 2.0 server for DPDP-Proof.
Exposes DPDP Act 2023 & Rules 2025 compliance tools directly to AI coding agents
(Cursor, Claude Code, Windsurf, Antigravity) so violations are caught before commit.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from engine.detectors.indian_pii import mask_pii_value, scan_text_for_indian_pii
from engine.mapper.dpdp_mapper import load_catalog
from engine.orchestrator import run_static_scan
from fixer.patch_engine import preview_patch

SERVER_INFO = {
    "name": "dpdp-proof-mcp",
    "version": "1.0.0",
}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "dpdp_scan_path",
        "description": "Scan a local file or directory against DPDP Act 2023 & Rules 2025 (code, SQL, Terraform, Dockerfile, notices, secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to file or repository root to scan"}
            },
            "required": ["path"],
        },
    },
    {
        "name": "dpdp_validate_indian_pii",
        "description": "Detect and validate Indian PII (Verhoeff-checksum Aadhaar, PAN entity code, GSTIN mod-36, IFSC, UPI VPA, mobile) with masked samples.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Source code snippet, log line, or payload to inspect"}
            },
            "required": ["text"],
        },
    },
    {
        "name": "dpdp_get_obligation",
        "description": "Look up exact DPDP Act 2023 section, Rules 2025 rule reference, statutory INR Crore penalty ceiling, and remediation for a check ID (e.g. LOG-001, CON-004).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "check_id": {"type": "string", "description": "Check identifier such as LOG-001, CON-004, CHD-001"}
            },
            "required": ["check_id"],
        },
    },
    {
        "name": "dpdp_preview_patch",
        "description": "Generate an automated Red-to-Green unified .diff remediation patch for a DPDP violation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "patch_id": {"type": "string", "description": "Patch ID or Check ID (e.g. PATCH-LOG-MASK, LOG-001, CON-004)"},
                "target_path": {"type": "string", "description": "Target codebase directory", "default": "./target-app"},
            },
            "required": ["patch_id"],
        },
    },
]


def _call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "dpdp_scan_path":
        scan = run_static_scan(args["path"])
        return {
            "score": scan.compliance_score,
            "grade": scan.grade,
            "max_penalty_inr_crore": scan.max_penalty_inr_crore,
            "total_findings": len(scan.findings),
            "findings": [
                {
                    "check_id": f.check_id,
                    "severity": f.severity.value,
                    "file": f.evidence.file,
                    "line": f.evidence.line,
                    "dpdp_section": f.dpdp.act_section,
                    "penalty_band": f.dpdp.penalty_band,
                    "title": f.title,
                    "patch_id": f.remediation.patch_id,
                }
                for f in scan.findings[:25]
            ],
        }

    if name == "dpdp_validate_indian_pii":
        matches = scan_text_for_indian_pii(args["text"])
        return {
            "match_count": len(matches),
            "matches": [
                {
                    "entity_type": m.pii_type,
                    "validated": m.validated,
                    "masked_value": m.masked,
                    "confidence": m.confidence,
                }
                for m in matches
            ],
        }

    if name == "dpdp_get_obligation":
        catalog = load_catalog()
        cid = args["check_id"].strip().upper()
        entry = catalog.get(cid)
        if not entry:
            return {"error": f"Unknown check_id '{cid}'", "available_checks": sorted(catalog.keys())}
        return entry

    if name == "dpdp_preview_patch":
        target = args.get("target_path", "./target-app")
        return preview_patch(args["patch_id"], target)

    raise ValueError(f"Unknown MCP tool: {name}")


def handle_rpc_request(req: Dict[str, Any]) -> Dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    try:
        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            payload = _call_tool(tool_name, tool_args)
            result = {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": False,
            }
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32000, "message": str(exc)},
        }


def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
