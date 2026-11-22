# DPDP-Proof — Project Handoff & Context Summary

> **Purpose:** Complete, verified technical context for continuing **DPDP-Proof** (Hackasol 5.0 · Track 3 Cybersecurity · Problem `CS-01`: Full-Stack DPDP Act 2023 & DPDP Rules 2025 Compliance Auditor) in another AI session.

---

## 1. Project Identity & Hard Constraints

- **Project Name:** `DPDP-Proof` (clean branding only; never reference external `_ref/` repo names in UI/CLI/reports)
- **Workspace Root:** `c:\Users\pintu\Downloads\Veridict`
- **Core Rule:** 100% deterministic detection, scoring, probing, and patching — **NO LLM calls** for compliance decisions.
- **Data Rule:** Synthetic Indian PII only (e.g., Verhoeff-valid dummy Aadhaar `367598324152`, fake PAN `ABCPE1234F`, fake UPI `rahul.sharma@okaxis`). Never leak unmasked PII into findings, logs, or reports.
- **Offline-First:** Must run locally without external API calls or internet dependencies at demo time.
- **Legal Footer Required (Reports & Dashboard):**
  > *"Automated technical compliance assessment aligned to DPDP Act, 2023 & DPDP Rules, 2025. Indicates engineering risk bands, not formal legal counsel."*
- **UI/UX Spec (`docs/05_UI_UX_DESIGN_SPEC.md`):** Crisp Swiss light-mode technical workbench (`#FAFAFA` canvas, `#FFFFFF` cards, `1px solid #E4E4E7` hairlines, `#0F172A` primary buttons/code blocks, `Inter` + `JetBrains Mono`, `tabular-nums`, zero purple/neon gradients, zero decorative emojis).

---

## 2. Environment & Toolchain State

- **OS:** Windows
- **Python:** `3.14.3` (run tools as `python -m pytest`, `python -m uvicorn`, `python -m cli.app` because user Scripts dir is not on `PATH`)
- **Python Packages Installed:** `fastapi`, `uvicorn`, `pydantic` v2, `httpx`, `starlette`, `pytest`, `pyyaml`, `typer`, `rich`, `jinja2`
- **Node / npm:** Node `v24.14.0`, npm `11.2.0` (`dashboard/node_modules/` installed)
- **Optional External Binaries / Libraries (Not Installed Locally — Handled via Built-In Fallbacks):**
  - `semgrep`, `checkov`, `gitleaks` CLI binaries are not on `PATH` → wrappers invoke verified offline CLI flags when present and run built-in Python parsers cleanly when absent.
  - `presidio-analyzer` is not installed (`get_presidio_engine()` returns `None`) → standalone `scan_text_for_indian_pii()` runs all regex + mathematical checksums directly.
  - `weasyprint` is not installed → `write_pdf_report()` logs gracefully and skips PDF without crashing, while HTML report generation works cleanly.
  - `email-validator` is not installed → Pydantic models use `str` instead of `EmailStr`.

---

## 3. Completed Modules & File Inventory

### A. Vulnerable Demo Target App (`target-app/` — "KycPay")
- `target-app/backend/main.py` — FastAPI server (`:8000`) with `/health`, `/`, `/api/auth/register`, `/api/kyc/verify`, `/api/partner-sync`, `/api/consent/withdraw`, `/api/users/{user_id}` (`GET` & `DELETE`). Configured with SQLite `timeout=20.0, check_same_thread=False` and `FileHandler` writing `target-app/backend/kycpay.log`.
- `target-app/backend/models.py`, `target-app/backend/schema.sql`, `target-app/backend/seed_data.py`, `target-app/backend/services/ai_risk.py`
- `target-app/frontend/index.html` — Accept-only dark pattern banner, missing DPO contact, unconditional pre-consent analytics beacon.
- `target-app/infra/` — `main.tf` (`public-read` S3 + `us-east-1`), `Dockerfile` (`USER root`, `DEBUG=True`), `logrotate.conf` (`rotate 7`), `.env` (hardcoded dummy secrets).
- `target-app/ground_truth.csv` — Exact 20 planted violations (`check_id,file,line,layer,severity,description`).
- `target-app/reset_target.py` & `target-app/.clean_backup/` — Restores `target-app/` to pristine vulnerable state and deletes runtime `kycpay.db` / `kycpay.log`.

### B. Rules Catalog & Indian PII Detector (`rules/`, `engine/models.py`, `engine/detectors/`)
- `rules/dpdp_catalog.yaml` — **45 statutory checks** (35 core + 10 extended) with `check_id`, `title`, `category`, `layer`, `mode`, `act_section`, `rule_ref`, `obligation`, `certainty` (`settled`/`interpretive`), `max_penalty_inr_crore`, `penalty_band`, `base_severity`, `remediation_summary`, `patch_id`.
- `rules/generate_rules_md.py` & `rules/RULES.md` — Auto-generated submission-ready rule documentation.
- `rules/semgrep/` — `pii_logging.yaml`, `third_party_ai.yaml`, `consent_and_children.yaml`, `security_safeguards.yaml`.
- `engine/models.py` — Pydantic v2 contracts: `Finding`, `ScanResult`, `ScanSummary`, `ExposureBand`, `PBOM`, `DataElement`, `StorageSink`, `ThirdPartySink`, `AISink`, `Graph`, `GraphNode`, `GraphEdge`, `DynamicProof`, `DPDPMapping`, `Remediation`.
- `engine/detectors/indian_pii.py` — Verhoeff Aadhaar checksum (`_verhoeff_validate`), PAN entity-code check (`_pan_validate`), GSTIN mod-36 (`_gstin_validate_checksum`), IFSC, UPI VPA, Indian mobile, `mask_pii_value()`, `mask_text()`, `scan_text_for_indian_pii()`, plus Presidio `PatternRecognizer` subclasses.

### C. Static Analysis Pipeline (`engine/analyzers/`, `engine/mapper/`, `engine/orchestrator.py`)
- `engine/analyzers/semgrep_runner.py` — Runs Semgrep (`--config rules/semgrep/ --json --quiet`) or multi-line regex fallback, masking snippets.
- `engine/analyzers/iac_scanner.py` — Wraps Checkov offline (`-d <path> --quiet -o json --compact --skip-download`, `BC_SKIP_MAPPING=TRUE`) + custom parsers for Terraform (public/unencrypted S3 `SEC-008`, non-India AWS/GCP/Azure regions `TP-003`, CloudWatch `retention_in_days < 365` `LOG-003`), `Dockerfile` (`SEC-007`, `SEC-009`), `logrotate.conf` (`LOG-003`), and `.env` (`SEC-003`, redacted).
- `engine/analyzers/secret_scanner.py` — Wraps Gitleaks (`detect --source <dir> --no-git --report-format json --report-path <tmp> --exit-code 0`) + `.env`/weak-crypto fallback (`SEC-003`, `SEC-002`), redacting secrets.
- `engine/analyzers/schema_parser.py` — Parses `.sql`, `.prisma`, and persistent Python model classes for plaintext PII (`SEC-001`) and missing TTL (`RET-001`).
- `engine/analyzers/notice_linter.py` — Strips HTML comments and checks HTML/JSX/TSX for Accept-only dark patterns (`CON-006`), missing DPO/grievance contact (`CON-007`), and pre-consent analytics (`TP-001`).
- `engine/mapper/dpdp_mapper.py` — Enriches findings from `rules/dpdp_catalog.yaml`.
- `engine/mapper/scorer.py` — Monotonic deterministic score `round(100 / (1 + sum_unique_weights))` (baseline `target-app` = `29/100`, Grade `F`; single Critical <= 87; clean = `100`, Grade `A`) + statutory penalty exposure bands.
- `engine/mapper/graph_builder.py` — Builds `PBOM` and 4-column React Flow `Graph` (`source`, `data_element`, `service`, `sink`) with compliance-tagged edges.
- `engine/orchestrator.py` — `run_static_scan(target_path, rules_dir=None, run_dynamic_probes=False, probe_url="http://127.0.0.1:8000") -> ScanResult`; deduplicates on `(check_id, file, line)` and checks `BR-001`, `CON-003`, `RGT-001`.

### D. Reports & CLI (`reports/`, `cli/`)
- `reports/sarif_writer.py` — OASIS SARIF 2.1.0 writer (`ruleIndex`, `security-severity`, `partialFingerprints`, `%SRCROOT%` URIs).
- `reports/html_pdf_writer.py` & `reports/templates/compliance_report.html` — Offline Swiss light-mode HTML report (`write_html_report`), WeasyPrint PDF export with graceful fallback (`write_pdf_report`), and live Rule 7 Breach Intimation generator (`generate_breach_draft`, `write_breach_draft`).
- `reports/templates/breach_notice_rule7.md` — Jinja2 template auto-populated with Critical/High findings and PBOM sinks for Rule 7(1) immediate + Rule 7(2) 72-hour DPBI filing.
- `cli/app.py` — Typer + Rich CLI:
  - `python -m cli.app scan <target> --out ./demo_output` (outputs `findings.json`, `pbom.json`, `report.sarif`, `compliance_report.html`, `breach_draft_rule7.md`, and PDF if WeasyPrint available)
  - `python -m cli.app rules` (and `rules show <check_id>`)
  - `python -m cli.app evaluate <target> <ground_truth_csv>` (TP/FP/FN, Precision, Recall, F1)
  - `python -m cli.app fix <target> [--check-id <id> | --all] [--dry-run]`

### E. Live API Prober, Auto-Fixer & Engine REST Server (`prober/`, `fixer/`, `engine/main.py`)
- `prober/runtime_verifier.py`:
  - `validate_target_url()` — Strict local-only guard (`localhost`, `127.0.0.1`, `::1`, `target-app`); blocks external URLs.
  - `run_live_probes()` — Uses pooled `httpx.Client` (resolving `localhost` socket to `127.0.0.1` to prevent Windows IPv6 fallback stalls) with `TestClient` fallback, executing 6 probes (`CON-004`, `CON-005`, `RET-003`, `CHD-002`, `SEC-005`, `LOG-002`) returning `PASS`/`FAIL`, `http_status`, `masked_evidence`, `dpdp_ref`, `patch_id`.
  - `merge_probes_into_scan()` — Attaches `DynamicProof` onto matching `ScanResult` findings.
- `fixer/patch_engine.py` & `fixer/templates/`:
  - 6 flagship patches: `PATCH-LOG-MASK`, `PATCH-CONSENT-GATE`, `PATCH-AGE-GATE`, `PATCH-TF-S3-LOCK`, `PATCH-LOG-RETENTION`, `PATCH-LLM-REDACT` (plus check-ID aliases).
  - `preview_patch()`, `apply_patch()` (writes patch, re-scans, re-probes, returns `before_score`, `after_score`, `resolved_findings`, `probes`, `scan_result`), `reset_target_app()`.
- `engine/main.py` — FastAPI server (`:8080`, CORS enabled):
  - `GET /health`
  - `POST /api/scan`
  - `GET /api/scans/latest`
  - `POST /api/probe`
  - `GET /api/patches/{patch_id}/preview`
  - `POST /api/patches/{patch_id}/apply`
  - `POST /api/target/reset`
  - `POST /api/browser-probe`
  - `GET /api/reports/{format}` (`html`, `pdf`, `sarif`, `pbom`, `breach`, `json`)

### F. React Compliance Dashboard (`dashboard/`)
- React 18 + Vite + TypeScript + Tailwind CSS (`lucide-react`, `reactflow`, `recharts`, `clsx`), `Inter` + `JetBrains Mono` in `dashboard/index.html`.
- `dashboard/src/api.ts` — Typed client pointing to `VITE_API_URL || http://localhost:8080`.
- `dashboard/src/App.tsx` — Fixed `220px` left sidebar (`DPDP-Proof v1.0`, 5 nav items, `May 13, 2027` countdown, `Local-First` badge) + `56px` top bar (`Run Live Probe`, `Run Full Audit`).
- `dashboard/src/components/Badges.tsx` & `dashboard/src/components/FindingDrawer.tsx` — `540px` slide-over drawer with `#0F172A` code snippet, DPDP mapping, `Settled`/`Interpretive` certainty badge, dynamic proof, unified `.diff` preview, and `Apply Patch & Re-Scan`.
- **All 5 Views Built:**
  1. `OverviewView.tsx` — 4 metric cards, 60/40 Exposure Ledger (click-to-filter) + Cross-Layer Coverage + Browser Extension Sync card.
  2. `FindingsView.tsx` — Filter bar + 7-column dense table + `FindingDrawer`.
  3. `DataFlowView.tsx` — 4-column React Flow graph (`source` → `data_element` → `service` → `sink`), dashed red violating edges with DPDP section labels, click edge/node → opens `FindingDrawer`.
  4. `LiveProbeView.tsx` — Local-only safety badge, `Run All 6 Live Probes`, `Reset Target App`, score delta banner, 2×3 probe card grid, inline `.diff` modal + live apply/re-probe.
  5. `ReportsView.tsx` — 4 export cards (`HTML/PDF`, `pbom.json`, `report.sarif`, `breach_draft_rule7.md`), interactive PBOM table + sink posture strip, collapsible live Rule 7 breach draft preview.

---

## 4. Verified Test & Build Evidence

| Check | Command | Last Verified Result |
|---|---|---|
| Full Pytest Suite (`indian_pii`, `prober`, `fixer`, `engine_api`) | `python -m pytest tests/test_indian_pii.py tests/test_prober.py tests/test_fixer.py tests/test_engine_api.py -v` | **65 passed** (`41.23s`) |
| Ground-Truth Recall Benchmark | `python -m cli.app evaluate ./target-app ./target-app/ground_truth.csv` | **TP: 20/20 (Recall 100.0%)**, Precision 80.0%, F1 88.9% |
| CLI Scan & Artifact Export | `python -m cli.app scan ./target-app --out ./demo_output` | **Exit 0** (`0.16s`, 36 findings, Score `29/100`, Grade `F`; all 5 non-PDF artifacts generated) |
| Dashboard TypeScript & Vite Build | `cd dashboard && npm run build` | **Exit 0** (`5.04s`, 1612 modules, 0 TS errors) |

---

## 5. Remaining Work / Known Open Items

1. **Live `:8000` + `:8080` Patch-Reload Integration Check:** In the last multi-process check (`task-840`), `:5173`, `/api/scans/latest` (`score: 29`), and `/api/probe` (`0/6`) succeeded; the follow-up `PATCH-LOG-MASK` / `PATCH-CONSENT-GATE` live reload check against `--reload` uvicorn exited early before printing — re-run and confirm live `:8000` reload flip (`FAIL -> PASS`) before demoing.
2. **Real Browser Console Check:** Chrome DevTools MCP could not attach (`DevToolsActivePort` missing because Chrome remote debugging wasn't open). Open `http://localhost:5173` in Chrome with `:8000` and `:8080` running to confirm 0 runtime console errors visually across all 5 tabs.
3. **Not Yet Built (Remaining Hackathon Prompts):**
   - `extension/` — Chrome Manifest V3 Side-Panel Probe (posts to `http://localhost:8080/api/browser-probe`).
   - `action/` — GitHub Composite Action (`action.yml`) + SARIF upload workflow.
   - `docker-compose.yml` — One-command offline multi-container demo (`target-app`, `engine`, `dashboard`).
   - Final submission README / demo walkthrough checklist.
