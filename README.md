# Veridict (DPDP-Proof)
> **India's First Continuous Static & Dynamic Compliance Guardrail for the Digital Personal Data Protection Act, 2023 & Draft Rules, 2025.**

[![DPDP Rules 2025 Compliant](https://img.shields.io/badge/DPDP%20Rules%202025-Verified-blue)](rules/RULES.md)
[![Static Engine Tests](https://img.shields.io/badge/Tests-65%2F65%20Passing-brightgreen)](tests/)
[![Ground Truth Recall](https://img.shields.io/badge/Vulnerability%20Recall-100%25%20(20%2F20)-success)](target-app/ground_truth.csv)
[![SARIF 2.1.0](https://img.shields.io/badge/OASIS-SARIF%202.1.0-orange)](reports/sarif_writer.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)

---

## 📌 Executive Summary

India's **Digital Personal Data Protection Act (DPDP Act 2023)** and **DPDP Draft Rules 2025** enforce strict statutory accountability on Data Fiduciaries, backed by penalties of up to **₹250 Crore per violation**.

Most engineering teams rely on manual spreadsheets or generic privacy checklists. **Veridict (DPDP-Proof)** bridges the chasm between Indian statutory law and production codebases. It provides:
1. **Multi-Modal Static Analysis**: 35 statutory checks spanning code (Semgrep), cloud infrastructure (Terraform / Checkov), secrets (Gitleaks), schemas (SQL / ORM), and consent notices.
2. **Indian PII Recognition Engine**: Mathematical Verhoeff checksum validation for Aadhaar (preventing arbitrary 12-digit false positives), alongside PAN entity codes, GSTIN mod-36, IFSC, and UPI VPAs.
3. **Personal Data Bill of Materials (PBOM)**: Automatic discovery and inventory of personal data elements, classified by storage type, retention schedules, and 3rd-party destinations.
4. **Interactive Data-Flow DAG**: 4-column source-to-sink visual graph highlighting violating cross-border flows (`S.16`) and unconsented syncs (`S.6`).
5. **Deterministic Runtime Prober & Auto-Fixer**: 6 live API exploit probes with local-only safety boundaries and instant Red-to-Green automated `.diff` patch application.
6. **Statutory Penalty Exposure Ledger**: Dynamic quantification of civil liability across Schedule 1 penalty bands in ₹ Crores.
7. **Official Report Generation**: SARIF 2.1.0 (for GitHub Security tab), Swiss executive HTML/PDF audit certificates, and auto-drafted **Rule 7 Breach Intimations** for the Data Protection Board of India (DPBI).

---

## 🏛️ Architecture Overview

```mermaid
flowchart TD
    subgraph Input["Input Target Codebase & Infrastructure"]
        Src["Application Code (Python/FastAPI/Node)"]
        IaC["Terraform (AWS/GCP/Azure Regions)"]
        Schema["SQL Schemas & ORM Models"]
        UI["Notice & Consent Banners (HTML/JSX)"]
    end

    subgraph Engine["Veridict Core Engine"]
        Semgrep["Semgrep AST Scanner"]
        Checkov["IaC & Cloud Region Scanner"]
        Secrets["Secret & Credential Scanner"]
        Notice["Rule 3 Notice & Dark Pattern Linter"]
        IndianPII["Indian PII Detector (Verhoeff Aadhaar, PAN, GSTIN)"]
    end

    subgraph Mapper["Statutory Mapping & Scorer"]
        Catalog["DPDP Catalog (35 Statutory Checks)"]
        Scorer["Weighted Penalty & Grade Engine (A+ to F)"]
        GraphGen["4-Column Source-to-Sink Data Flow DAG"]
        PBOMGen["Personal Data Bill of Materials (PBOM)"]
    end

    subgraph ProberFixer["Dynamic Prober & Auto-Fixer"]
        Prober["Live Runtime Prober (6 Localhost Probes)"]
        Fixer["Automated Red-to-Green .diff Patch Engine"]
    end

    subgraph Output["Reports & Interfaces"]
        CLI["Rich Typer CLI (`dpdp-proof`)"]
        Dash["Anti-Slop React + Vite Dashboard"]
        SARIF["SARIF 2.1.0 (GitHub Code Scanning)"]
        ExecReport["Swiss Executive Audit Report (HTML/PDF)"]
        Rule7Draft["DPDP Rule 7 Breach Notification Draft"]
    end

    Input --> Engine
    Engine --> IndianPII
    IndianPII --> Mapper
    Catalog --> Mapper
    Mapper --> Output
    ProberFixer <--> Dash
    ProberFixer <--> CLI
```

---

## 🎯 35 Statutory DPDP Checks

| Category | Checks Covered | DPDP Act 2023 | DPDP Rules 2025 | Max Statutory Penalty |
|---|---|---|---|---|
| **Notice & Transparency (NOT)** | Clear notice, 22 languages, standalone itemized consent, DPO contact | Section 5, 8(9) | Rule 3, Rule 3(2) | ₹50 Crore |
| **Consent Lifecycle (CON)** | Explicit affirmative consent, no dark patterns, withdrawal mechanism | Section 6, 6(1), 6(4) | Rule 4 | ₹50 Crore |
| **Security Safeguards (SEC)** | Reasonable safeguards, storage encryption, credential leaks, access controls | Section 8(5) | — | ₹250 Crore |
| **Breach Governance (BR)** | 72-hour board intimation, data principal notification, incident runbook | Section 8(6) | Rule 7, Form 1 | ₹200 Crore |
| **Data Retention (RET)** | Purpose completion erasure, log retention >= 1 year (CERT-In) | Section 8(7), 8(8) | Rule 8 | ₹50 Crore |
| **Rights & DSAR (RGT)** | Right to access, rectification, erasure, grievance redressal | Section 11, 12, 13 | Rule 6 | ₹50 Crore |
| **Children & Minor Data (CHD)** | Age verification, verifiable parental consent, no behavioral tracking | Section 9(1), 9(2), 9(3) | Rule 9 | ₹200 Crore |
| **Cross-Border Transfers (TP)** | Prohibited country restrictions, Indian cloud region confinement | Section 16 | — | ₹250 Crore |
| **Logging & Audit (LOG)** | PII leakage in application logs, CERT-In compliant log retention | Section 8(5) | CERT-In Directions | ₹250 Crore |

*Full technical definitions, certainty classifications, and remediation guidance are in [`rules/RULES.md`](rules/RULES.md).*

---

## 🚀 Quick Start

### 1. Prerequisites
- Python 3.10+
- Node.js 18+ (for dashboard)
- Optional: `semgrep`, `checkov`, `gitleaks` (built-in regex/AST fallbacks included for air-gapped environments)

### 2. Installation
```bash
git clone https://github.com/himanshu-2l/Veridict.git
cd Veridict

# Set up Python virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: .\venv\Scripts\activate
pip install -r target-app/requirements.txt
pip install typer rich fastapi uvicorn httpx pydantic weasyprint
```

### 3. CLI Usage

Run a full static audit on any codebase or infrastructure folder:
```bash
python cli/app.py scan ./target-app --out ./audit_out
```

Inspect the official 35-rule statutory catalog:
```bash
python cli/app.py rules
```

Execute the local runtime prober against your staging API:
```bash
python cli/app.py probe http://localhost:8000
```

Apply automated compliance patches:
```bash
python cli/app.py fix ./target-app --patch CON-004
```

Benchmark accuracy against ground truth:
```bash
python cli/app.py evaluate ./target-app --ground-truth ./target-app/ground_truth.csv
```

---

## 🖥️ Launching the Dashboard

```bash
# Terminal 1: Launch Backend Engine API
python -m engine.main --port 8080

# Terminal 2: Launch Vite Dashboard
cd dashboard
npm install
npm run dev
```

Open **`http://localhost:5173`** to access the technical workbench:
- **Overview**: Real-time compliance grade (A+ to F), statutory penalty exposure ledger, and cross-layer coverage.
- **Findings Triage**: Filter by severity, layer, certainty, and section with slide-over code evidence.
- **Data-Flow Graph**: Interactive React Flow diagram showing personal data source-to-sink pathways and violating edges.
- **Live Probes & Auto-Fix**: One-click Red-to-Green exploit prober and unified `.diff` patch deployment.
- **Reports & PBOM**: Instant download of SARIF, Executive PDF/HTML, and Rule 7 breach notification drafts.

---

## 🧪 Deliberately Vulnerable Target App (`KYCPay`)

The repository includes `target-app/`, a fintech payment service intentionally seeded with **20 real-world DPDP violations**:
- Plaintext Aadhaar and PAN storage in SQLite (`SEC-001`, `DISC-005`)
- Unmasked Aadhaar leaks in application log streams (`LOG-002`)
- Pre-ticked consent checkboxes & missing DPO contact details (`CON-002`, `CON-007`)
- Third-party data sync without valid consent token (`CON-004`)
- Children's account registration without parental verification (`CHD-002`)
- CloudWatch logs set to 14 days retention instead of 365 days (`LOG-003`)
- S3 bucket configured in US-East with public read access (`TP-003`, `SEC-008`)

Reset `target-app/` to pristine vulnerable state at any time:
```bash
python target-app/reset_target.py
```

---

## 🔬 Test Suite & Ground Truth Verification

```bash
# Run all unit and integration test suites (65 passing tests)
pytest tests/ -v

# Verify 100% ground truth recall against target-app
python tests/verify_scan_recall.py
```

---

## 📄 License
Released under the [MIT License](LICENSE).
