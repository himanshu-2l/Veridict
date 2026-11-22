"""
DPDP-Proof Engine — Pydantic v2 Data Models
Unified data contracts for all analyzer outputs, scan results, PBOM, and graph.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


# ─────────────────────────────────────────────────────────────────
# Enumerations
# ─────────────────────────────────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(str, Enum):
    OPEN = "OPEN"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    SUPPRESSED = "SUPPRESSED"


class SourceEngine(str, Enum):
    STATIC_CODE = "static_code"
    IaC = "iac"
    SECRET_SCAN = "secret_scan"
    SCHEMA_PARSER = "schema_parser"
    DYNAMIC_PROBE = "dynamic_probe"
    BROWSER_PROBE = "browser_probe"
    NOTICE_LINTER = "notice_linter"


class Certainty(str, Enum):
    SETTLED = "settled"
    INTERPRETIVE = "interpretive"


# ─────────────────────────────────────────────────────────────────
# Sub-schemas
# ─────────────────────────────────────────────────────────────────

class Evidence(BaseModel):
    """Code or config location where the violation was detected."""
    file: str
    line: int
    snippet: str = ""
    data_types: List[str] = Field(default_factory=list)
    masked_sample: Optional[str] = None


class DataFlow(BaseModel):
    """Source-to-sink data flow for the finding."""
    source: str = ""
    sink: str = ""


class DynamicProof(BaseModel):
    """Runtime verification result from the live API prober."""
    test_id: str = ""
    status: str = "NOT_RUN"   # PASS | FAIL | NOT_RUN
    detail: str = ""


class DPDPMapping(BaseModel):
    """Statutory DPDP Act 2023 + Rules 2025 mapping."""
    act_section: Optional[str] = None
    rule_ref: Optional[str] = None
    obligation: str = ""
    certainty: Certainty = Certainty.SETTLED
    max_penalty_inr_crore: int = 0
    penalty_band: str = ""


class Remediation(BaseModel):
    """Fix guidance and optional patch reference."""
    summary: str = ""
    patch_available: bool = False
    patch_id: Optional[str] = None
    diff: str = ""


# ─────────────────────────────────────────────────────────────────
# Core Finding Model
# ─────────────────────────────────────────────────────────────────

class Finding(BaseModel):
    """
    Canonical finding model — every static rule, IaC check, secret scan,
    dynamic probe, and browser probe must normalize into this exact shape.
    """
    id: str = Field(default_factory=lambda: f"F-{uuid4().hex[:6].upper()}")
    check_id: str
    title: str
    category: str = ""
    layer: str = ""
    source_engine: SourceEngine = SourceEngine.STATIC_CODE
    severity: Severity = Severity.MEDIUM
    severity_score: int = Field(ge=0, le=100, default=50)
    severity_reason: str = ""
    evidence: Evidence
    data_flow: DataFlow = Field(default_factory=DataFlow)
    dynamic_proof: DynamicProof = Field(default_factory=DynamicProof)
    dpdp: DPDPMapping = Field(default_factory=DPDPMapping)
    remediation: Remediation = Field(default_factory=Remediation)
    status: FindingStatus = FindingStatus.OPEN

    @field_validator("severity_score")
    @classmethod
    def _validate_score(cls, v: int) -> int:
        return max(0, min(100, v))


# ─────────────────────────────────────────────────────────────────
# Personal Data Bill of Materials (PBOM)
# ─────────────────────────────────────────────────────────────────

class DataElement(BaseModel):
    """A single personal data element identified in the target."""
    name: str
    pii_type: str
    locations: List[str] = Field(default_factory=list)
    dpdp_category: str = ""


class StorageSink(BaseModel):
    """A database table, column, or file where personal data is stored."""
    name: str
    sink_type: str
    location: str
    encrypted: bool = False
    has_ttl: bool = False
    pii_types: List[str] = Field(default_factory=list)


class ThirdPartySink(BaseModel):
    """An external service, partner, or analytics SDK receiving personal data."""
    name: str
    service_type: str
    endpoint: str = ""
    consent_gated: bool = False
    pii_types: List[str] = Field(default_factory=list)


class AISink(BaseModel):
    """An LLM or AI/ML service receiving personal data in prompts or training sets."""
    name: str
    service_type: str
    model: str = ""
    redacted: bool = False
    pii_types: List[str] = Field(default_factory=list)


class PBOM(BaseModel):
    """Personal Data Bill of Materials — inventory of all personal data flows."""
    data_elements: List[DataElement] = Field(default_factory=list)
    storage_sinks: List[StorageSink] = Field(default_factory=list)
    third_party_sinks: List[ThirdPartySink] = Field(default_factory=list)
    ai_sinks: List[AISink] = Field(default_factory=list)


# ─────────────────────────────────────────────────────────────────
# Data-Flow Graph (React Flow compatible)
# ─────────────────────────────────────────────────────────────────

class GraphNode(BaseModel):
    """A node in the Source-to-Sink data-flow graph."""
    id: str
    label: str
    node_type: str  # source | data_element | service | sink
    pii_types: List[str] = Field(default_factory=list)
    finding_ids: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """A directed edge connecting two nodes in the data-flow graph."""
    id: str
    source: str
    target: str
    label: str = ""
    compliant: bool = True
    finding_id: Optional[str] = None
    act_section: Optional[str] = None


class Graph(BaseModel):
    """Full interactive data-flow graph (React Flow JSON compatible)."""
    nodes: List[GraphNode] = Field(default_factory=list)
    edges: List[GraphEdge] = Field(default_factory=list)


# ─────────────────────────────────────────────────────────────────
# Penalty Exposure Band
# ─────────────────────────────────────────────────────────────────

class ExposureBand(BaseModel):
    """Statutory penalty exposure aggregated by DPDP schedule tier."""
    band: str
    max_crore: int
    findings_count: int


# ─────────────────────────────────────────────────────────────────
# Scan Summary
# ─────────────────────────────────────────────────────────────────

class ScanSummary(BaseModel):
    """High-level metrics for the scan result."""
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    max_statutory_exposure_inr_crore: int = 0
    exposure_by_band: List[ExposureBand] = Field(default_factory=list)


# ─────────────────────────────────────────────────────────────────
# Root Scan Result Envelope
# ─────────────────────────────────────────────────────────────────

class ScanResult(BaseModel):
    """
    Root output envelope produced by run_static_scan().
    Contains all findings, scores, PBOM, graph, and summary.
    """
    scan_id: str = Field(default_factory=lambda: f"scan_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}")
    target_name: str = ""
    target_path: str = ""
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    duration_seconds: float = 0.0
    compliance_score: int = Field(ge=0, le=100, default=100)
    grade: str = "A"
    summary: ScanSummary = Field(default_factory=ScanSummary)
    pbom: PBOM = Field(default_factory=PBOM)
    graph: Graph = Field(default_factory=Graph)
    findings: List[Finding] = Field(default_factory=list)

    def compute_grade(self) -> None:
        """Recompute compliance score and grade from findings list."""
        c = sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
        h = sum(1 for f in self.findings if f.severity == Severity.HIGH)
        m = sum(1 for f in self.findings if f.severity == Severity.MEDIUM)
        lo = sum(1 for f in self.findings if f.severity == Severity.LOW)
        self.compliance_score = max(0, 100 - (c * 12 + h * 6 + m * 3 + lo * 1))
        if self.compliance_score >= 90:
            self.grade = "A"
        elif self.compliance_score >= 75:
            self.grade = "B"
        elif self.compliance_score >= 60:
            self.grade = "C"
        elif self.compliance_score >= 40:
            self.grade = "D"
        else:
            self.grade = "F"
        self.summary.total_findings = len(self.findings)
        self.summary.critical = c
        self.summary.high = h
        self.summary.medium = m
        self.summary.low = lo
