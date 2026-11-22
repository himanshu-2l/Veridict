# DPDP-Proof (Veridict)
> **Continuous Static & Dynamic Compliance Guardrail for India's Digital Personal Data Protection Act, 2023 & DPDP Rules, 2025.**

---

## 1. The Problem & May 13, 2027 Statutory Deadline

Under India's **Digital Personal Data Protection Act, 2023 (DPDP Act)** and **DPDP Rules, 2025**, Data Fiduciaries face statutory penalties of up to **₹250 Crore per violation** (Schedule 1), with full enforcement compliance deadlines culminating on **May 13, 2027**.

Engineering teams lack a code-level automated guardrail that maps actual software artifacts (application code, SQL/ORM schemas, Terraform cloud configs, secrets, consent banners, and live API endpoints) directly to Indian statutory sections (`Section 5`, `Section 6`, `Section 8(5)`, `Section 9`, `Section 16`, `Rule 3`, `Rule 7`). **DPDP-Proof** closes this gap with a deterministic, local-first, static-to-dynamic verification and auto-remediation loop.

---

## 2. Closed-Loop Architecture

```mermaid
flowchart LR
    A[Target Codebase & Infra] --> B[Multi-Modal Static Engine]
    B --> C[Indian PII Detector<br/>Verhoeff Aadhaar / PAN / GSTIN]
    C --> D[Statutory Mapper & PBOM<br/>35+ DPDP Checks]
    D --> E[Interactive Dashboard & CLI]
    E --> F[Live Localhost API Prober<br/>6 Deterministic Exploits]
    F --> G[Auto-Fixer .diff Engine]
    G -->|Reload & Re-Scan| F
    D --> H[SARIF / PDF / Rule 7 Breach Draft]
```

---

## 3. Ecosystem Surfaces

| Surface | Location | Capability |
|---|---|---|
| **Static & Statutory Engine** | [`engine/`](engine/) | FastAPI `:8080` orchestrator combining Semgrep/AST, Checkov/Terraform India-region checks, Gitleaks/entropy secrets, SQL/ORM schema parser, and Rule 3 notice/dark-pattern linter. |
| **Indian PII Recognizer** | [`engine/detectors/indian_pii.py`](engine/detectors/indian_pii.py) | Mathematical Verhoeff checksum for Aadhaar (zero random 12-digit false positives), PAN entity code validation, GSTIN mod-36, IFSC, UPI VPA, and Indian mobile numbers. |
| **Live Runtime Prober** | [`prober/runtime_verifier.py`](prober/runtime_verifier.py) | Localhost-guarded (`127.0.0.1` / `localhost` / `target-app`) dynamic verifier running 6 live exploit probes (`CON-004`, `CON-005`, `RET-003`, `CHD-002`, `SEC-005`, `LOG-002`). |
| **Closed-Loop Auto-Fixer** | [`fixer/patch_engine.py`](fixer/patch_engine.py) | Unified `.diff` patch generator & applicator with health-polled reload waiting (`wait_for_target_reload`) for instant Red-to-Green verification. |
| **Executive Workbench UI** | [`dashboard/`](dashboard/) | React 18 + Vite + Tailwind light-mode workbench (`:5173`) featuring Overview, Findings Triage, React Flow Data-Flow DAG, Live Probe & Fix, and Reports/PBOM. |
| **Typer & Rich CLI** | [`cli/app.py`](cli/app.py) | `scan`, `rules`, `probe`, `fix`, and `evaluate` commands for local developers and CI pipelines. |
| **Chrome MV3 Side-Panel** | [`extension/`](extension/) | Pre-consent browser inspector detecting pre-consent cookies/trackers (`TP-001`), Accept-Only banners (`CON-006`), and missing DPO/withdrawal links (`CON-007`), syncing live to `:8080`. |
| **GitHub Composite Action** | [`action/`](action/) | CI/CD gate (`action.yml`) running static scans, failing PRs on Critical violations, and uploading OASIS SARIF 2.1.0 to GitHub Code Scanning. |

---

## 4. Verified Metrics & Test Results

| Benchmark / Suite | Result | Details |
|---|---|---|
| **Ground Truth Recall** | **100.0% (20 / 20)** | Zero false negatives across all 20 planted flaws in `target-app/ground_truth.csv` |
| **Ground Truth Precision** | **80.0% (F1: 88.9%)** | All 5 additional findings (`BR-001`, `LOG-002`, `RGT-001`, `SEC-009`, `TP-003`) are genuine planted flaws in `target-app/` |
| **Automated Test Suite** | **65 / 65 Passing** | `pytest tests/ -v` covering Indian PII checksums, prober, auto-fixer, and FastAPI REST endpoints |
| **Live Red-to-Green Loop** | **Score 29 → 80+** | Applying flagship patches flips live runtime probes from `FAIL` to `PASS` on `:8000` |
| **PDF & Report Export** | **340 KB+ PDF** | Deterministic WeasyPrint / headless Chromium PDF, HTML, SARIF 2.1.0, PBOM JSON, and Rule 7 draft |

---

## 5. One-Command Quick Start

### Option A: Instant Native Stage Demo (Windows, <3 seconds)
```powershell
.\start_demo.ps1
```
- **Dashboard UI:** http://localhost:5173/
- **Engine API Docs:** http://127.0.0.1:8080/docs
- **Vulnerable Target App (`KycPay`):** http://127.0.0.1:8000/docs
- Stop all services: `.\stop_demo.ps1` | Reset target-app: `.\reset_demo.ps1`

### Option B: Offline Docker Compose
```bash
docker compose up --build
```

### CLI Commands
```bash
python -m cli.app scan ./target-app --out ./demo_output
python -m cli.app evaluate ./target-app ./target-app/ground_truth.csv
python -m cli.app rules
python -m pytest tests/ -v
```

---

## 6. Deliverables Index (`submission_deliverables/`)

- [`submission_deliverables/RULES.md`](submission_deliverables/RULES.md) — Complete 45-check DPDP Act 2023 & Rules 2025 statutory ruleset.
- [`submission_deliverables/ground_truth_metrics.txt`](submission_deliverables/ground_truth_metrics.txt) — Verified 20/20 (100% recall) evaluation output.
- [`submission_deliverables/target_app_audit/`](submission_deliverables/target_app_audit/) — Full `findings.json`, `pbom.json`, `report.sarif`, `compliance_report.html`, `compliance_report.pdf`, and `breach_draft_rule7.md`.
- [`submission_deliverables/external_repo_proof/`](submission_deliverables/external_repo_proof/) — Generalization scan proof executed on a codebase outside `target-app/`.

---

## 7. Legal Disclaimer

*DPDP-Proof performs automated static and dynamic technical compliance assessments aligned to the Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025. Outputs indicate engineering risk bands and statutory penalty exposure ceilings for remediation guidance and do not constitute formal legal counsel.*
