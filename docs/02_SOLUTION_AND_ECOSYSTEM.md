# 02 — Solution, Ecosystem Strategy & Unified Architecture

## 1. One-Line Pitch
**"Other privacy scanners guess from cookie banners or basic regex. DPDP-Proof traces personal data across your code and cloud config, proves live violations against your running APIs, and applies verified patches that flip findings from Red to Green."**

---

## 2. What Makes This Solution Win (5 High-Impact Differentiators)

Instead of clustering 20 half-baked features, we focus on **5 sharp, connected capabilities** that directly prove engineering depth:

1. **Closed-Loop "Red-to-Green" Verification:** Scan -> Prove live violation -> Generate deterministic `.diff` patch -> Apply patch -> Re-scan & re-probe -> Watch Critical count drop and Compliance Score jump live on stage.
2. **Unified Evidence & Data-Flow Graph:** Connects front-end forms/browser probes, back-end API routes, database columns, application logs, third-party analytics, and **LLM/AI SDK calls** (PII-to-AI leak detection) into one interactive Source-to-Sink graph backed by exact `file:line` evidence.
3. **Personal Data Bill of Materials (PBOM):** One command generates `pbom.json` — a machine-readable inventory of every personal data type collected, where it is stored, which third-party/AI sinks receive it, and which DPDP provisions it triggers.
4. **Statutory Penalty Exposure Ledger:** Groups technical findings into DPDP Act Schedule penalty tiers (e.g., up to ₹250 Cr for Section 8(5) / Rule 6 security safeguards, up to ₹200 Cr for Section 9 children's data or Section 8(6) breach reporting, up to ₹50 Cr for Section 5/6 consent/notice gaps), turning code bugs into executive risk.
5. **Cross-Layer Front-to-Back Correlation:** Our Chrome Extension side-panel detects pre-consent trackers/cookies and missing reject/grievance UI on the live target app and posts runtime telemetry to the dashboard, linking front-end behavior directly to back-end code findings.

---

## 3. Ecosystem Verdict (Strict Scope Control)

**Architecture Rule:** One core brain (`engine/`), thin surfaces. Do NOT build separate backends.

| Surface | Build? | Priority | Role in Ecosystem |
|---|---|---|---|
| **Core Engine + FastAPI (`engine/`)** | YES | Build #1 | Orchestrates static analyzers, Indian PII recognizer, DPDP rule mapper, PBOM builder, prober, and patcher. |
| **CLI (`cli/`)** | YES | Build #2 | Developer terminal interface: `dpdp-proof scan <path>`, `dpdp-proof probe <url>`, `dpdp-proof fix <id>`. Outputs JSON, PBOM, SARIF, HTML/PDF. |
| **Web Compliance Dashboard (`dashboard/`)** | YES | Build #3 | Visual centerpiece for judges and compliance teams: Penalty Exposure Ledger, Findings Triage, React Flow Data-Flow Graph, Live Prober, Red-to-Green Fixer, Report Export. |
| **GitHub Action (`action/`)** | YES | Build #4 | 15-line composite Action running the CLI in CI, failing PRs on Critical DPDP findings, and uploading SARIF 2.1.0 to GitHub Security tab. |
| **Chrome Extension Side-Panel (`extension/`)** | YES | Build #5 | Lightweight Manifest V3 probe inspecting the live target app for pre-consent cookies/trackers, "Accept Only" dark patterns, and missing grievance/withdrawal links, posting telemetry to `localhost:8080/api/browser-probe`. |
| **VS Code Extension** | SKIP | Cut | Costs 4–6 hours; SARIF output already integrates with existing VS Code SARIF viewers. |
| **Standalone Mobile App** | SKIP | Cut | Zero value for code/config auditing; explicitly note this prioritization if asked by judges. |

---

## 4. End-to-End System Architecture

```text
[Target Repo + Configs]                    [Running Target App (Docker :8000)]
         |                                           |               |
         v                                           v               v
+-----------------------------------+      +------------------+  +-------------------+
|      STATIC ANALYSIS PIPELINE     |      | LIVE API PROBER  |  | CHROME EXT PROBE  |
| - Semgrep (custom Python/JS rules)|      | (httpx runtime   |  | (pre-consent      |
| - Presidio (Indian PII + Verhoeff)|      |  consent/erasure |  |  cookies/trackers |
| - Checkov (TF/Docker/K8s IaC)     |      |  /minor/IDOR/log)|  |  & notice lint)   |
| - Gitleaks (.env & secrets)       |      +--------+---------+  +---------+---------+
| - Schema & Retention Parser       |               |                      |
+-----------------+-----------------+               |                      |
                  |                                 |                      |
                  +----------------+----------------+----------------------+
                                   v
                +-------------------------------------+
                |   UNIFIED NORMALIZER & RULE ENGINE  |
                | - Deduplicate & redact PII values   |
                | - Map to rules/*.yaml (DPDP 23/25)  |
                | - Deterministic severity & ₹ band   |
                | - Build Evidence Graph + PBOM JSON  |
                +------------------+------------------+
                                   |
          +------------------------+------------------------+
          v                        v                        v
+-------------------+   +---------------------+   +--------------------+
|  AUTO-FIXER LOOP  |   |  REPORT EXPORTERS   |   |  WEB DASHBOARD UI  |
| - Unified .diff   |   | - HTML / PDF Report |   | - Penalty Ledger   |
| - Apply & Re-Scan |   | - SARIF 2.1.0       |   | - Findings Triage  |
| - Score Delta     |   | - PBOM JSON         |   | - Data-Flow Graph  |
+-------------------+   | - Rule 7 Breach Doc |   | - Live Fix & Probe |
                        +---------------------+   +--------------------+
```

---

## 5. Unified Data Contracts (Use Verbatim Across All Modules)

### 5.1 Finding Schema (`Finding`)
Every static rule, IaC check, secret scan, dynamic probe, and browser probe MUST normalize into this exact JSON shape:

```json
{
  "id": "F-001",
  "check_id": "LOG-001",
  "title": "Unmasked Aadhaar number written to application logs",
  "category": "logging",
  "layer": "backend",
  "source_engine": "static_code",
  "severity": "CRITICAL",
  "severity_score": 95,
  "severity_reason": "Government ID (Aadhaar) written in plaintext to persistent application logs",
  "evidence": {
    "file": "backend/routes/kyc.py",
    "line": 42,
    "snippet": "logger.info(f'KYC request received: {payload.aadhaar}')",
    "data_types": ["IN_AADHAAR"],
    "masked_sample": "XXXX-XXXX-9012"
  },
  "data_flow": {
    "source": "POST /api/kyc/verify",
    "sink": "application_logs"
  },
  "dynamic_proof": {
    "test_id": "DYN-LOG-01",
    "status": "FAIL",
    "detail": "Synthetic Aadhaar pattern detected in container stdout after KYC request"
  },
  "dpdp": {
    "act_section": "Section 8(5)",
    "rule_ref": "Rule 6(1)(a), Rule 6(1)(c)",
    "obligation": "Implement reasonable security safeguards including masking/obfuscation to prevent personal data breach",
    "certainty": "settled",
    "max_penalty_inr_crore": 250,
    "penalty_band": "Up to ₹250 crore"
  },
  "remediation": {
    "summary": "Mask personal identifiers using the redaction helper before logging.",
    "patch_available": true,
    "patch_id": "PATCH-LOG-MASK",
    "diff": ""
  },
  "status": "OPEN"
}
```

### 5.2 Scan Result Envelope (`ScanResult`)
```json
{
  "scan_id": "scan_20261122_001",
  "target_name": "kycpay-fintech",
  "target_path": "./target-app",
  "timestamp": "2026-11-22T18:30:00Z",
  "duration_seconds": 14.2,
  "compliance_score": 28,
  "grade": "F",
  "summary": {
    "total_findings": 20,
    "critical": 6,
    "high": 8,
    "medium": 4,
    "low": 2,
    "max_statutory_exposure_inr_crore": 250,
    "exposure_by_band": [
      {"band": "Security Safeguards (S.8(5) / R.6)", "max_crore": 250, "findings_count": 9},
      {"band": "Children's Data (S.9 / R.10-12)", "max_crore": 200, "findings_count": 2},
      {"band": "Breach Readiness (S.8(6) / R.7)", "max_crore": 200, "findings_count": 2},
      {"band": "Notice, Consent & Rights (S.5, S.6, S.11-13)", "max_crore": 50, "findings_count": 7}
    ]
  },
  "pbom": {
    "data_elements": [],
    "storage_sinks": [],
    "third_party_sinks": [],
    "ai_sinks": []
  },
  "graph": {
    "nodes": [],
    "edges": []
  },
  "findings": []
}
```

### 5.3 Deterministic Severity & Compliance Score Formula
- **Severity Score (0–100):** `base_sensitivity (Aadhaar/PAN/Minor/Creds=40, Financial/UPI/Phone=30, Email/Name/DOB=20) + exposure_weight (Public/3rdParty/AI/Log=35, UnencryptedDB/NoAuth=30, MissingConsent/Retention=20, Notice/Contact=10) + runtime_confirmed_bonus (15 if dynamic FAIL else 0)`.
  - `>= 80` -> `CRITICAL`
  - `60–79` -> `HIGH`
  - `35–59` -> `MEDIUM`
  - `< 35` -> `LOW`
- **Compliance Score (0–100):** `max(0, 100 - (critical * 12 + high * 6 + medium * 3 + low * 1))`
  - `90–100`: Grade `A` | `75–89`: Grade `B` | `60–74`: Grade `C` | `40–59`: Grade `D` | `< 40`: Grade `F`
