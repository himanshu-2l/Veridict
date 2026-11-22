# 03 — Open-Source Clone & Reuse Playbook + Tech Stack

## 1. Fast-Build Strategy: Reuse Engines + Clone Reference Repos
Do **not** write parsers, SAST engines, or IaC scanners from scratch. Install mature permissive open-source engines as dependencies and clone targeted DPDP reference repositories into a local `_ref/` folder so Antigravity can inspect, extract, and adapt proven patterns, rules, and fixtures directly into our unified `DPDP-Proof` codebase.

> **Important Rule:** `_ref/` is gitignored and used strictly as a local reference workshop. All extracted rules, detectors, and templates are adapted cleanly into our own `engine/`, `rules/`, `target-app/`, and `extension/` directories under our unified schema and branding.

---

## 2. Core Scanning Engines (Install Directly via pip / binary)

| Engine | Repo / Package | License | Role in DPDP-Proof |
|---|---|---|---|
| **Semgrep OSS** | `semgrep` (PyPI) | LGPL-2.1 | Primary SAST engine running our custom YAML rules for Python & JS/TS (PII in logs, analytics SDKs, LLM/AI leaks, missing consent/age gates). |
| **Microsoft Presidio** | `presidio-analyzer`, `presidio-anonymizer` (PyPI) | MIT | Context-aware PII detection & redaction engine, extended with our custom Indian recognizers (Aadhaar + Verhoeff, PAN, GSTIN + mod-36, UPI, IFSC, Indian mobile). |
| **Checkov** | `checkov` (PyPI) | Apache-2.0 | IaC & container scanner for Terraform, Dockerfile, docker-compose, Kubernetes, and cloud config JSON/YAML. |
| **Gitleaks** | `gitleaks` (CLI binary) | MIT | Fast regex + entropy secret scanner for `.env`, hardcoded DB URLs, and API keys. |

*Note: Do **NOT** embed `Bearer CLI` in the hosted web backend due to Elastic License 2.0 restrictions on hosted services.*

---

## 3. Reference Repositories to Clone into `_ref/` (Extract & Adapt Fast)

Run these commands in Phase 0 (`Prompt 0`) so Antigravity can read real working patterns immediately:

```bash
mkdir -p _ref
git clone --depth 1 https://github.com/statecheck-security/dpdp-scan.git _ref/dpdp-scan
git clone --depth 1 https://github.com/statecheck-security/dvdpa.git _ref/dvdpa
git clone --depth 1 https://github.com/statecheck-security/dpdpa-engineering-kit.git _ref/dpdpa-kit
git clone --depth 1 https://github.com/Vettam/dpdp-compliance-scanner.git _ref/vettam-scanner
git clone --depth 1 https://github.com/ThePrivacyLabs/Nazar.git _ref/nazar-ext
git clone --depth 1 https://github.com/swayam-crypto/terraform-rbi-compliance-scanner.git _ref/tf-india
```

### Exactly What to Extract from Each Cloned Repo

| Local Path | What to Extract & Adapt | Target Module in Our Project |
|---|---|---|
| `_ref/dpdp-scan` | Indian PII regex patterns (Aadhaar, PAN, GSTIN, UPI, IFSC, mobile), Semgrep rule idioms, SARIF 2.1.0 mapping patterns | `engine/detectors/indian_pii.py`, `rules/semgrep/*.yaml`, `reports/sarif_writer.py` |
| `_ref/dvdpa` | Deliberately vulnerable Indian app flaw ideas, realistic schema/routes, synthetic Indian test fixtures | `target-app/` (our FinTech KYC demo app `KycPay`) |
| `_ref/dpdpa-kit` | Compliant code patterns for consent middleware, encryption helpers, log masking, and retention policies | `fixer/templates/` (target code for our automated `.diff` patches) |
| `_ref/vettam-scanner` | Rule 3 notice-linting checks (itemised data/purpose/withdrawal/grievance) and `settled` vs `interpretive` legal certainty framing | `engine/analyzers/notice_linter.py`, `rules/dpdp_catalog.yaml` |
| `_ref/nazar-ext` | Pre-consent cookie and third-party tracker interception logic for Manifest V3 Chrome extension | `extension/` (side-panel live website probe) |
| `_ref/tf-india` | India data-residency Terraform region checks (flagging non-India cloud regions like `us-east-1` for personal data workloads) | `engine/analyzers/iac_scanner.py` |

*(Fallback rule: If any single `_ref/` repo URL is private, renamed, or unavailable during setup, skip that clone and build directly from `04_DPDP_RULES_CATALOG.md` without blocking.)*

---

## 4. Tech Stack

| Layer | Technology | Why |
|---|---|---|
| **Backend & Core Engine** | Python 3.11 + FastAPI + Uvicorn + Pydantic v2 | Fastest orchestration for Semgrep, Presidio, Checkov, Gitleaks, and `httpx` prober. |
| **CLI** | Typer + Rich | Clean developer UX (`dpdp-proof scan ./target-app`), zero boilerplate. |
| **Graph & PBOM** | Python dict/NetworkX -> React Flow JSON | Deterministic source-to-sink node/edge generation. |
| **Reports** | Jinja2 HTML + WeasyPrint (PDF) + SARIF 2.1.0 | Crisp print-ready PDF compliance report + GitHub Security tab upload. |
| **Dynamic Prober** | `httpx` + `docker` CLI (`docker logs`) | Reliable runtime verification against `http://localhost:8000`. |
| **Auto-Fixer** | Python `difflib` + AST/template patching + `git apply` | Deterministic, verifiable Red-to-Green patches. |
| **Web Dashboard** | React 18 + Vite + TypeScript + Tailwind CSS + Lucide Icons + React Flow + Recharts | Fast build, sharp Swiss/Linear aesthetic, zero bloat. |
| **Browser Extension** | Chrome Manifest V3 (Vanilla JS + Side Panel API) | Lightweight, zero build friction, posts telemetry directly to FastAPI. |
| **Target Demo App** | FastAPI + PostgreSQL + React + Terraform + Dockerfile + `.env` (Docker Compose) | Self-contained, offline-capable, 20 planted flaws + `ground_truth.csv`. |

---

## 5. Monorepo Directory Structure

```text
dpdp-proof/
├── _ref/                        # Gitignored cloned reference repos
├── docs/                        # This 7-file Antigravity blueprint pack
├── rules/
│   ├── dpdp_catalog.yaml        # Master 35-check DPDP Act 2023 + Rules 2025 catalog
│   ├── RULES.md                 # Auto-generated human-readable rules deliverable
│   └── semgrep/
│       ├── pii_logging.yaml
│       ├── third_party_ai.yaml
│       ├── consent_and_children.yaml
│       └── security_safeguards.yaml
├── engine/
│   ├── main.py                  # FastAPI server (:8080)
│   ├── orchestrator.py          # Runs all analyzers -> normalizes -> scores -> builds graph/PBOM
│   ├── models.py                # Pydantic schemas (Finding, ScanResult, PBOM, Graph)
│   ├── detectors/
│   │   └── indian_pii.py        # Presidio + Verhoeff Aadhaar, PAN, GSTIN, UPI, IFSC, Mobile
│   ├── analyzers/
│   │   ├── semgrep_runner.py
│   │   ├── iac_scanner.py       # Checkov + India region + log retention checks
│   │   ├── secret_scanner.py    # Gitleaks wrapper + fallback regex
│   │   ├── schema_parser.py     # SQL / ORM / Prisma personal-data column & TTL detector
│   │   └── notice_linter.py     # Frontend consent UI & Rule 3 notice linter
│   └── mapper/
│       ├── dpdp_mapper.py       # Maps raw hits -> dpdp_catalog.yaml + penalty bands
│       ├── graph_builder.py     # Builds React Flow nodes/edges + PBOM JSON
│       └── scorer.py            # Deterministic severity & compliance score calculator
├── prober/
│   └── runtime_verifier.py      # Live httpx + Docker log prober against localhost target
├── fixer/
│   ├── patch_engine.py          # Generates unified diffs, applies patches, triggers re-scan
│   └── templates/               # Compliant code snippets (masking, consent, age-gate, TF, retention)
├── reports/
│   ├── html_pdf_writer.py       # Jinja2 -> HTML + WeasyPrint PDF + Rule 7 breach draft
│   ├── sarif_writer.py          # SARIF 2.1.0 generator
│   └── templates/
│       ├── compliance_report.html
│       └── breach_notice_rule7.md
├── cli/
│   └── app.py                   # Typer CLI: scan, probe, fix, report
├── dashboard/                   # React + Vite + Tailwind Anti-Slop Workbench (:5173)
├── extension/                   # Chrome Manifest V3 Side-Panel Probe
├── action/                      # GitHub Action (action.yml)
├── target-app/                  # Deliberately leaky Indian FinTech app ("KycPay") (:8000)
│   ├── backend/
│   ├── frontend/
│   ├── infra/                   # main.tf, Dockerfile, logrotate.conf, .env
│   └── ground_truth.csv         # Exact 20 planted violations for precision/recall metrics
└── docker-compose.yml           # One-command offline full-stack demo
```
