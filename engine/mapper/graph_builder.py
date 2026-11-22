"""
engine/mapper/graph_builder.py
Constructs the Personal Data Bill of Materials (PBOM) and interactive
Source-to-Sink Data Flow Graph (React Flow compatible).
"""
from __future__ import annotations

from typing import List, Set

from engine.models import (
    AISink,
    DataElement,
    Finding,
    Graph,
    GraphEdge,
    GraphNode,
    PBOM,
    Severity,
    StorageSink,
    ThirdPartySink,
)


def build_pbom(findings: List[Finding]) -> PBOM:
    """Derives a PBOM from detected data elements, storage configurations, and outbound sinks."""
    # Track data elements found across findings
    element_map: dict[str, set[str]] = {
        "Aadhaar Number": set(),
        "Permanent Account Number (PAN)": set(),
        "UPI Virtual Private Address (VPA)": set(),
        "Mobile Number": set(),
        "Date of Birth / Age": set(),
        "Behavioral Analytics / Cookies": set(),
    }

    # Map findings to data elements
    for f in findings:
        cid = f.check_id
        file = f.evidence.file
        if cid in ("DISC-001", "LOG-001", "SEC-001", "TP-004", "TP-002"):
            element_map["Aadhaar Number"].add(file)
        if cid in ("DISC-002", "LOG-001", "SEC-001", "TP-002"):
            element_map["Permanent Account Number (PAN)"].add(file)
        if cid in ("DISC-003", "SEC-001"):
            element_map["UPI Virtual Private Address (VPA)"].add(file)
        if cid in ("DISC-004", "LOG-001", "TP-002"):
            element_map["Mobile Number"].add(file)
        if cid in ("CHD-001", "CHD-002"):
            element_map["Date of Birth / Age"].add(file)
        if cid in ("CON-006", "CON-007", "TP-001"):
            element_map["Behavioral Analytics / Cookies"].add(file)

    data_elements = []
    category_map = {
        "Aadhaar Number": "Official Government Identifier (UIDAI)",
        "Permanent Account Number (PAN)": "Financial & Tax Identifier",
        "UPI Virtual Private Address (VPA)": "Payment & Banking Identifier",
        "Mobile Number": "Direct Contact Identifier",
        "Date of Birth / Age": "Special Category (Age Verification / Child Data)",
        "Behavioral Analytics / Cookies": "Behavioral Telemetry",
    }
    type_code_map = {
        "Aadhaar Number": "IN_AADHAAR",
        "Permanent Account Number (PAN)": "IN_PAN",
        "UPI Virtual Private Address (VPA)": "IN_UPI",
        "Mobile Number": "IN_MOBILE",
        "Date of Birth / Age": "IN_DOB",
        "Behavioral Analytics / Cookies": "BEHAVIORAL_TELEMETRY",
    }

    for name, files in element_map.items():
        if files:
            data_elements.append(DataElement(
                name=name,
                pii_type=type_code_map[name],
                locations=sorted(list(files)),
                dpdp_category=category_map[name],
            ))

    # Storage sinks
    has_db_plaintext = any(f.check_id == "SEC-001" for f in findings)
    has_missing_ttl = any(f.check_id == "RET-001" for f in findings)
    has_public_s3 = any(f.check_id == "SEC-008" for f in findings)
    has_log_retention_viol = any(f.check_id == "LOG-003" for f in findings)

    storage_sinks = [
        StorageSink(
            name="users (Primary Database Table)",
            sink_type="Relational Database (SQLite/PostgreSQL)",
            location="backend/schema.sql, backend/models.py",
            encrypted=not has_db_plaintext,
            has_ttl=not has_missing_ttl,
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_UPI", "IN_MOBILE", "IN_DOB"],
        ),
        StorageSink(
            name="kycpay-user-documents (AWS S3 Bucket)",
            sink_type="Cloud Object Storage (AWS S3)",
            location="infra/main.tf",
            encrypted=not has_public_s3,
            has_ttl=False,
            pii_types=["IDENTITY_DOCUMENTS"],
        ),
        StorageSink(
            name="/var/log/kycpay/app.log",
            sink_type="Application Log File",
            location="infra/logrotate.conf",
            encrypted=False,
            has_ttl=not has_log_retention_viol,
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_MOBILE"],
        ),
    ]

    # Third party sinks
    has_partner_viol = any(f.check_id in ("CON-001", "TP-004") for f in findings)
    has_analytics_viol = any(f.check_id == "TP-001" for f in findings)

    third_party_sinks = [
        ThirdPartySink(
            name="Partner Verification Webhook",
            service_type="External FinTech Partner API",
            endpoint="https://partner.fintech-api.internal/v1/kyc/sync",
            consent_gated=not has_partner_viol,
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_MOBILE"],
        ),
        ThirdPartySink(
            name="External Analytics Provider",
            service_type="Client-Side Behavioral Tracker",
            endpoint="https://analytics.track.provider/collect",
            consent_gated=not has_analytics_viol,
            pii_types=["BEHAVIORAL_TELEMETRY"],
        ),
    ]

    # AI Sinks
    has_ai_viol = any(f.check_id == "TP-002" for f in findings)
    ai_sinks = [
        AISink(
            name="OpenAI Risk Engine (gpt-4o)",
            service_type="Third-Party Generative AI API",
            model="gpt-4o",
            redacted=not has_ai_viol,
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_MOBILE"],
        )
    ]

    return PBOM(
        data_elements=data_elements,
        storage_sinks=storage_sinks,
        third_party_sinks=third_party_sinks,
        ai_sinks=ai_sinks,
    )


def build_graph(findings: List[Finding]) -> Graph:
    """
    Constructs a visual data-flow graph (React Flow compatible)
    with nodes and edges annotated with compliance status.
    """
    # Finding check_ids lookup
    finding_by_check = {f.check_id: f for f in findings}

    nodes: List[GraphNode] = [
        # Sources
        GraphNode(
            id="src_user",
            label="User / Browser Client",
            node_type="source",
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_UPI", "IN_MOBILE", "IN_DOB"],
            finding_ids=[f.id for f in findings if f.check_id in ("CON-006", "CON-007", "TP-001")],
            metadata={"file": "frontend/index.html", "column": 0},
        ),
        GraphNode(
            id="src_seed",
            label="Seed / Code Fixtures",
            node_type="source",
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_UPI"],
            finding_ids=[f.id for f in findings if f.check_id in ("DISC-001", "DISC-002", "DISC-003")],
            metadata={"file": "backend/seed_data.py", "column": 0},
        ),
        # Data Elements (Column 2)
        GraphNode(
            id="elem_aadhaar",
            label="Aadhaar (UIDAI)",
            node_type="data_element",
            pii_types=["IN_AADHAAR"],
            finding_ids=[f.id for f in findings if f.check_id in ("DISC-001", "LOG-001", "SEC-001", "TP-002", "TP-004")],
            metadata={"classification": "Government ID", "column": 1},
        ),
        GraphNode(
            id="elem_pan",
            label="PAN & Tax ID",
            node_type="data_element",
            pii_types=["IN_PAN"],
            finding_ids=[f.id for f in findings if f.check_id in ("DISC-002", "LOG-001", "SEC-001", "TP-002")],
            metadata={"classification": "Financial ID", "column": 1},
        ),
        GraphNode(
            id="elem_upi",
            label="UPI VPA & Mobile",
            node_type="data_element",
            pii_types=["IN_UPI", "IN_MOBILE"],
            finding_ids=[f.id for f in findings if f.check_id in ("DISC-003", "SEC-001")],
            metadata={"classification": "Payment & Contact", "column": 1},
        ),
        GraphNode(
            id="elem_dob",
            label="Date of Birth (Age)",
            node_type="data_element",
            pii_types=["IN_DOB"],
            finding_ids=[f.id for f in findings if f.check_id in ("CHD-001", "CHD-002")],
            metadata={"classification": "Minor Gating Field", "column": 1},
        ),
        # Services
        GraphNode(
            id="srv_auth",
            label="Auth / Registration Service",
            node_type="service",
            pii_types=["IN_DOB", "IN_MOBILE"],
            finding_ids=[f.id for f in findings if f.check_id in ("CHD-001", "CHD-002")],
            metadata={"endpoint": "POST /api/auth/register"},
        ),
        GraphNode(
            id="srv_kyc",
            label="KYC Verification Service",
            node_type="service",
            pii_types=["IN_AADHAAR", "IN_PAN"],
            finding_ids=[f.id for f in findings if f.check_id in ("LOG-001", "LOG-002")],
            metadata={"endpoint": "POST /api/kyc/verify"},
        ),
        GraphNode(
            id="srv_user_api",
            label="User Management API",
            node_type="service",
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_UPI"],
            finding_ids=[f.id for f in findings if f.check_id in ("SEC-005", "SEC-006", "RET-002", "RET-003")],
            metadata={"endpoint": "GET /api/users/{id}"},
        ),
        GraphNode(
            id="srv_ai_risk",
            label="AI Risk Assessment Service",
            node_type="service",
            pii_types=["IN_AADHAAR", "IN_PAN"],
            finding_ids=[f.id for f in findings if f.check_id == "TP-002"],
            metadata={"file": "backend/services/ai_risk.py"},
        ),
        # Storage Sinks
        GraphNode(
            id="sink_db",
            label="Primary Database (SQLite)",
            node_type="sink",
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_UPI"],
            finding_ids=[f.id for f in findings if f.check_id in ("SEC-001", "RET-001")],
            metadata={"file": "backend/schema.sql"},
        ),
        GraphNode(
            id="sink_logs",
            label="Application Logs",
            node_type="sink",
            pii_types=["IN_AADHAAR", "IN_PAN", "IN_MOBILE"],
            finding_ids=[f.id for f in findings if f.check_id in ("LOG-001", "LOG-003")],
            metadata={"file": "infra/logrotate.conf"},
        ),
        GraphNode(
            id="sink_s3",
            label="AWS S3 Document Bucket",
            node_type="sink",
            pii_types=["IDENTITY_DOCUMENTS"],
            finding_ids=[f.id for f in findings if f.check_id in ("SEC-008", "TP-003")],
            metadata={"file": "infra/main.tf"},
        ),
        # External Sinks
        GraphNode(
            id="sink_partner",
            label="Partner FinTech Webhook",
            node_type="sink",
            pii_types=["IN_AADHAAR", "IN_PAN"],
            finding_ids=[f.id for f in findings if f.check_id in ("CON-001", "TP-004")],
            metadata={"endpoint": "POST /api/partner-sync"},
        ),
        GraphNode(
            id="sink_openai",
            label="OpenAI API (Cloud LLM)",
            node_type="sink",
            pii_types=["IN_AADHAAR", "IN_PAN"],
            finding_ids=[f.id for f in findings if f.check_id == "TP-002"],
            metadata={"destination": "api.openai.com"},
        ),
        GraphNode(
            id="sink_analytics",
            label="Third-Party Analytics SDK",
            node_type="sink",
            pii_types=["BEHAVIORAL_TELEMETRY"],
            finding_ids=[f.id for f in findings if f.check_id == "TP-001"],
            metadata={"file": "frontend/index.html"},
        ),
    ]

    def _fid(cid: str) -> Optional[str]:
        return finding_by_check[cid].id if cid in finding_by_check else None

    edges: List[GraphEdge] = [
        # Source -> Data Elements
        GraphEdge(
            id="e_user_dob",
            source="src_user",
            target="elem_dob",
            label="Collect DOB",
            compliant="CON-006" not in finding_by_check,
            finding_id=_fid("CON-006"),
            act_section="Section 6" if "CON-006" in finding_by_check else None,
        ),
        GraphEdge(
            id="e_user_aadhaar",
            source="src_user",
            target="elem_aadhaar",
            label="Collect Aadhaar",
            compliant=True,
        ),
        GraphEdge(
            id="e_user_pan",
            source="src_user",
            target="elem_pan",
            label="Collect PAN",
            compliant=True,
        ),
        GraphEdge(
            id="e_seed_aadhaar",
            source="src_seed",
            target="elem_aadhaar",
            label="Hardcoded Aadhaar Fixture",
            compliant="DISC-001" not in finding_by_check,
            finding_id=_fid("DISC-001"),
            act_section="Section 8(5)" if "DISC-001" in finding_by_check else None,
        ),
        # Data Elements -> Services
        GraphEdge(
            id="e_dob_auth",
            source="elem_dob",
            target="srv_auth",
            label="Register Minor Without Consent",
            compliant="CHD-001" not in finding_by_check,
            finding_id=_fid("CHD-001"),
            act_section="Section 9(1)" if "CHD-001" in finding_by_check else None,
        ),
        GraphEdge(
            id="e_aadhaar_kyc",
            source="elem_aadhaar",
            target="srv_kyc",
            label="KYC Verification",
            compliant=True,
        ),
        GraphEdge(
            id="e_pan_kyc",
            source="elem_pan",
            target="srv_kyc",
            label="PAN Verification",
            compliant=True,
        ),
        GraphEdge(
            id="e_aadhaar_user_api",
            source="elem_aadhaar",
            target="srv_user_api",
            label="Expose via IDOR Lookup",
            compliant="SEC-005" not in finding_by_check and "SEC-006" not in finding_by_check,
            finding_id=_fid("SEC-005") or _fid("SEC-006"),
            act_section="Section 8(5)" if ("SEC-005" in finding_by_check or "SEC-006" in finding_by_check) else None,
        ),
        # User -> Analytics (TP-001)
        GraphEdge(
            id="e_user_analytics",
            source="src_user",
            target="sink_analytics",
            label="Unconditional Beacon",
            compliant="TP-001" not in finding_by_check,
            finding_id=_fid("TP-001"),
            act_section="Section 4" if "TP-001" in finding_by_check else None,
        ),
        # KYC -> Logs (LOG-001: PII Logging)
        GraphEdge(
            id="e_kyc_logs",
            source="srv_kyc",
            target="sink_logs",
            label="Raw PII Logger.info()",
            compliant="LOG-001" not in finding_by_check,
            finding_id=_fid("LOG-001"),
            act_section="Section 8(5)" if "LOG-001" in finding_by_check else None,
        ),
        # KYC -> DB (SEC-001: Plaintext storage)
        GraphEdge(
            id="e_kyc_db",
            source="srv_kyc",
            target="sink_db",
            label="Store Plaintext PII",
            compliant="SEC-001" not in finding_by_check,
            finding_id=_fid("SEC-001"),
            act_section="Section 8(5)" if "SEC-001" in finding_by_check else None,
        ),
        # KYC -> AI Risk (TP-002)
        GraphEdge(
            id="e_kyc_ai",
            source="srv_kyc",
            target="srv_ai_risk",
            label="Forward PII to AI Risk",
            compliant="TP-002" not in finding_by_check,
            finding_id=_fid("TP-002"),
            act_section="Section 8(5)" if "TP-002" in finding_by_check else None,
        ),
        # AI Risk -> OpenAI (TP-002)
        GraphEdge(
            id="e_ai_openai",
            source="srv_ai_risk",
            target="sink_openai",
            label="ChatCompletions (Raw PII)",
            compliant="TP-002" not in finding_by_check,
            finding_id=_fid("TP-002"),
            act_section="Section 8(5)" if "TP-002" in finding_by_check else None,
        ),
        # User API -> Partner (CON-001 / TP-004)
        GraphEdge(
            id="e_user_partner",
            source="srv_user_api",
            target="sink_partner",
            label="Unguarded Sync (No Consent)",
            compliant="CON-001" not in finding_by_check and "TP-004" not in finding_by_check,
            finding_id=_fid("CON-001") or _fid("TP-004"),
            act_section="Section 6" if ("CON-001" in finding_by_check or "TP-004" in finding_by_check) else None,
        ),
        # Service -> S3 Bucket (SEC-008: Public ACL)
        GraphEdge(
            id="e_srv_s3",
            source="srv_kyc",
            target="sink_s3",
            label="Upload Doc (Public Read)",
            compliant="SEC-008" not in finding_by_check,
            finding_id=_fid("SEC-008"),
            act_section="Section 8(5)" if "SEC-008" in finding_by_check else None,
        ),
    ]

    return Graph(nodes=nodes, edges=edges)
