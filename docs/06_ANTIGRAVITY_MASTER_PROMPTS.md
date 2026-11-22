# 06 — Antigravity Master Prompt Playbook (Sequential Line-by-Line + Skills)

Run these **11 prompts strictly in order (`Prompt 0` to `Prompt 10`)** inside Antigravity.

Before running Prompt 0, make sure all 7 `.md` files from this pack are inside your project's `docs/` folder.

Each prompt below includes the exact **Antigravity `/command` skill(s)** from your installed skill packs to invoke for that phase, plus a **Situational Skill Quick-Reference** at the bottom for debugging, UI polish, context management, and pitch prep.

After each prompt completes, run its **Verification Check** before pasting the next prompt.

---

## PROMPT 0 — Workspace Init & Clone Reference Repositories

*(Run this first — sets up the monorepo, installs tools, and clones reference repos into `_ref/` so Antigravity can extract patterns fast.)*

- **Invoke Skill First:** `/karpathy-guidelines` *(keeps setup surgical with zero unrequested boilerplate)*
- **Optional Plan Lock:** `/plan-eng-review` *(only if you want a quick architecture sanity check on `docs/02_SOLUTION_AND_ECOSYSTEM.md` before coding)*

```text
/karpathy-guidelines

Read docs/00_README_START_HERE.md, docs/01_PROBLEM_STATEMENT.md, docs/02_SOLUTION_AND_ECOSYSTEM.md, and docs/03_OPENSOURCE_CLONE_AND_TECH_STACK.md completely before doing anything.

Your task for Phase 0:
1. Initialize the monorepo folder structure exactly as specified in docs/03_OPENSOURCE_CLONE_AND_TECH_STACK.md (`rules/`, `engine/`, `prober/`, `fixer/`, `reports/`, `cli/`, `dashboard/`, `extension/`, `action/`, `target-app/`).
2. Add `.gitignore` (make sure `_ref/`, `.venv/`, `node_modules/`, `__pycache__/`, `*.pyc`, and `.env` inside root are ignored, EXCEPT `target-app/infra/.env` which must remain tracked as a deliberate demo flaw).
3. Clone these open-source reference repositories into `_ref/` with `--depth 1` so we can inspect and extract their best patterns, regexes, Semgrep rules, compliant templates, and extension logic directly into our own codebase (if any single repo fails to clone, log it and continue without blocking):
   - https://github.com/statecheck-security/dpdp-scan.git -> _ref/dpdp-scan
   - https://github.com/statecheck-security/dvdpa.git -> _ref/dvdpa
   - https://github.com/statecheck-security/dpdpa-engineering-kit.git -> _ref/dpdpa-kit
   - https://github.com/Vettam/dpdp-compliance-scanner.git -> _ref/vettam-scanner
   - https://github.com/ThePrivacyLabs/Nazar.git -> _ref/nazar-ext
   - https://github.com/swayam-crypto/terraform-rbi-compliance-scanner.git -> _ref/tf-india
4. Create `pyproject.toml` and `requirements.txt` for Python 3.11+ with: fastapi, uvicorn, pydantic, typer, rich, pyyaml, httpx, jinja2, weasyprint, presidio-analyzer, presidio-anonymizer, spacy, semgrep, checkov, pytest, networkx.
5. Create a Python virtual environment `.venv`, install the core dependencies, and verify whether `semgrep`, `checkov`, and `gitleaks` are available in PATH (note any missing binary clearly).
6. IMPORTANT BRANDING RULE: Everything we build from here on is branded purely as `DPDP-Proof`. We extract and adapt patterns from `_ref/` cleanly into our own modules without referencing or displaying external repo names in our UI, CLI, or reports.

Do NOT write application logic yet. Stop after Phase 0 setup is verified.
```

**Verification Check:** Confirm `_ref/` has the cloned repos, folder skeleton exists, and `.venv` is ready.

---

## PROMPT 1 — Build the Deliberately Leaky Indian FinTech Target App (`target-app/`)

*(Build the test subject FIRST so every engine, prober, and patch you build next can be tested against real code immediately.)*

- **Invoke Skill:** `/karpathy-guidelines` *(keeps the 20 planted flaws exact and clean without over-engineering)*
- **If a route or Docker boot fails:** `/systematic-debugging` or `/diagnosing-bugs`

```text
/karpathy-guidelines

Read docs/03_OPENSOURCE_CLONE_AND_TECH_STACK.md and docs/04_DPDP_RULES_CATALOG.md. Also inspect `_ref/dvdpa` (if cloned) for realistic Indian FinTech schema and flaw ideas, then build our own clean, self-contained demo target app inside `target-app/` called "KycPay".

Requirements for `target-app/`:
1. Stack: FastAPI backend (`target-app/backend/`), SQLite or PostgreSQL database (use SQLite inside a local file or Postgres in docker-compose so it boots in <3 seconds), a clean 1-page React/HTML frontend (`target-app/frontend/index.html`) served by FastAPI, and infrastructure files (`target-app/infra/main.tf`, `target-app/infra/Dockerfile`, `target-app/infra/logrotate.conf`, `target-app/infra/.env`).
2. Plant EXACTLY 20 realistic, deterministic DPDP violations mapped to check IDs in `docs/04_DPDP_RULES_CATALOG.md` across every layer:
   - `DISC-001` & `DISC-002` & `DISC-003`: Synthetic Verhoeff-valid dummy Aadhaar, fake PAN, fake UPI VPA in `backend/seed_data.py`.
   - `LOG-001` & `LOG-002`: `POST /api/kyc/verify` logs raw `payload.aadhaar`, `payload.pan`, and `payload.phone` directly to stdout/logger.
   - `CON-001`, `CON-004`, `CON-005`, `TP-004`: `POST /api/partner-sync` shares user PII with an external partner webhook WITHOUT checking `consent_granted` and continues working even after `POST /api/consent/withdraw` is called.
   - `CON-006` & `CON-007` & `TP-001`: `frontend/index.html` has an "Accept Only" cookie banner (no Reject button), fires a simulated third-party analytics beacon (`analytics.track`) before user clicks anything, and omits Grievance/DPO contact and itemized notice.
   - `CHD-001` & `CHD-002`: `POST /api/auth/register` accepts `dob` for an under-18 user (e.g., `2012-05-10`) without verifiable parental consent.
   - `SEC-001` & `RET-001`: `backend/models.py` / `schema.sql` stores `aadhaar`, `pan`, `upi_id` as plaintext columns with no encryption and no retention TTL column.
   - `SEC-003`: `target-app/infra/.env` contains hardcoded `DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`, and `OPENAI_API_KEY` (synthetic dummy strings).
   - `SEC-005` & `SEC-006`: `GET /api/users/{user_id}` has no auth check (IDOR: any caller can read any user's full record including raw Aadhaar/PAN).
   - `RET-002` & `RET-003`: `DELETE /api/users/{user_id}` only sets `is_deleted = True` (soft delete) and `GET /api/users/{user_id}` still returns the PII record.
   - `TP-002`: `backend/services/ai_risk.py` passes raw user `aadhaar`, `pan`, and `phone` into an `openai.ChatCompletion` / `client.chat.completions.create` call (mocked locally so it works offline).
   - `SEC-007`: `infra/Dockerfile` runs as `root` with `DEBUG=True`.
   - `SEC-008` & `TP-003`: `infra/main.tf` defines an AWS S3 bucket with `acl = "public-read"`, no encryption, in `region = "us-east-1"`.
   - `LOG-003`: `infra/logrotate.conf` sets `rotate 7` (7 days, violating 1-year retention rule).
   - `BR-001` & `RGT-001`: Missing breach runbook and missing data summary endpoint.
3. Also create `target-app/ground_truth.csv` with columns: `check_id,file,line,layer,severity,description` listing all 20 planted violations with their exact line numbers.
4. Create a helper script `target-app/reset_target.sh` (or Python script) that resets `target-app/` to its clean vulnerable state (using git checkout on `target-app/` or restoring from `target-app/.clean_backup/`) so we can repeatedly run Red-to-Green demos cleanly.
5. Verify `target-app` starts on `http://localhost:8000` and `/health`, `/`, `/api/auth/register`, `/api/kyc/verify`, `/api/partner-sync`, `/api/users/1`, and `/api/consent/withdraw` all respond cleanly.
```

**Verification Check:** Start `target-app` on port 8000, hit `http://localhost:8000/health` and `http://localhost:8000/`, and verify `target-app/ground_truth.csv` matches actual file/line numbers.

---

## PROMPT 2 — Build Indian PII Detector + DPDP Rules Catalog (`rules/` & `engine/detectors/`)

*(Extract Indian PII patterns & Semgrep rules from `_ref/dpdp-scan` and `_ref/vettam-scanner` and wire them into our clean `rules/` and `engine/`.)*

- **Invoke Skill:** `/tdd` *(from `mattpocock/skills` — or `/test-driven-development` from `superpowers` so Verhoeff Aadhaar, PAN, and GSTIN checksums are test-proven first)*
- **Cybersecurity Skill Note:** Your `Anthropic-Cybersecurity-Skills` pack will also help enforce valid Semgrep YAML rule syntax and real SAST flags.

```text
/tdd

Read docs/02_SOLUTION_AND_ECOSYSTEM.md, docs/03_OPENSOURCE_CLONE_AND_TECH_STACK.md, and docs/04_DPDP_RULES_CATALOG.md.
Inspect `_ref/dpdp-scan` and `_ref/vettam-scanner` to borrow the strongest Indian PII regex patterns, checksums, and Rule 3 notice-linting patterns, then adapt them cleanly into our own modules (zero external branding):

1. Create `rules/dpdp_catalog.yaml` containing all 35 checks from `docs/04_DPDP_RULES_CATALOG.md`. Each entry must include:
   - `check_id`, `title`, `category`, `layer`, `mode`, `act_section`, `rule_ref`, `obligation`, `certainty` (`settled` or `interpretive`), `max_penalty_inr_crore`, `penalty_band`, `base_severity`, `remediation_summary`, `patch_id` (nullable).
2. Create a script `rules/generate_rules_md.py` that reads `rules/dpdp_catalog.yaml` and generates a clean, submission-ready `rules/RULES.md` (this fulfills the CS-01 deliverable "The list of checks and rules your team wrote"). Run it now.
3. Create `engine/models.py` with Pydantic v2 models matching the exact `Finding`, `ScanResult`, `PBOM`, and `Graph` schemas in `docs/02_SOLUTION_AND_ECOSYSTEM.md`.
4. Create `engine/detectors/indian_pii.py`:
   - Implement mathematical Verhoeff checksum validation for 12-digit Indian Aadhaar numbers (never flag random 12-digit numbers).
   - Implement validated PAN (`[A-Z]{5}[0-9]{4}[A-Z]` with valid 4th-letter entity code), GSTIN (mod-36 check), IFSC, UPI VPA, and Indian mobile number recognizers.
   - Register these as custom `PatternRecognizer` subclasses inside Microsoft Presidio (`AnalyzerEngine`) AND provide a fast standalone `scan_text_for_indian_pii(text)` wrapper with automatic masking (`mask_pii_value()` -> e.g., `XXXX-XXXX-9012`, `ABCDE****F`).
5. Create custom Semgrep YAML rule files inside `rules/semgrep/`:
   - `pii_logging.yaml` (`LOG-001` for Python & JS/TS)
   - `third_party_ai.yaml` (`TP-001` analytics SDKs, `TP-002` OpenAI/Gemini/Anthropic LLM calls with PII, `TP-004` unguarded outbound sharing)
   - `consent_and_children.yaml` (`CON-001`, `CHD-001`, `RET-002`)
   - `security_safeguards.yaml` (`SEC-002` weak hash/hardcoded key, `SEC-005` missing auth, `SEC-006` SELECT * / raw model return, `SEC-009` DEBUG=True)
6. Write pytest unit tests in `tests/test_indian_pii.py` verifying Verhoeff Aadhaar pass/fail, PAN pass/fail, GSTIN, UPI, and masking, and run `pytest`.
```

**Verification Check:** `pytest tests/test_indian_pii.py` passes 100%, `rules/RULES.md` is generated, and `semgrep --config rules/semgrep/ target-app/` returns real hits on `target-app/`.

---

## PROMPT 3 — Build Multi-Layer Static Orchestrator, Graph Builder & PBOM (`engine/`)

*(Wire Semgrep + Presidio + Checkov + Gitleaks + Schema/Notice parsers into one fast deterministic engine.)*

- **Invoke Skill:** `/verification-before-completion` *(from `superpowers` — forces real scan output verification against `ground_truth.csv` before finishing)*
- **Follow-up Review (Optional):** Run `/review` *(from `gstack`)* after this phase if any analyzer outputs feel noisy or fragile.

```text
/verification-before-completion

Read docs/02_SOLUTION_AND_ECOSYSTEM.md, docs/03_OPENSOURCE_CLONE_AND_TECH_STACK.md, and docs/04_DPDP_RULES_CATALOG.md.
Also inspect `_ref/tf-india` (for India cloud region Terraform checks) and `_ref/vettam-scanner` (for Rule 3 notice checks).
Use real, verified CLI flags for Semgrep, Checkov, and Gitleaks (no guessed flags).

Build the complete static analysis pipeline in `engine/`:
1. `engine/analyzers/semgrep_runner.py`: Runs Semgrep CLI (`--json --config rules/semgrep/`) on the target path and maps results to raw findings with exact `file`, `line`, and masked `snippet`. Include a clean AST/regex fallback if Semgrep binary isn't found in PATH so scans never crash.
2. `engine/analyzers/iac_scanner.py`: Runs Checkov (with `--quiet -o json --compact` and offline mode — no Prisma Cloud API calls) PLUS custom fast parsers for:
   - Terraform (`main.tf`): public S3 (`SEC-008`), unencrypted storage, non-India AWS/GCP/Azure regions (`TP-003`), CloudWatch retention `< 365` (`LOG-003`).
   - `Dockerfile`: running as `root` or `DEBUG=True` (`SEC-007`, `SEC-009`).
   - `logrotate.conf` / logging configs: retention `< 365` days (`LOG-003`).
   - Missing incident-response/breach runbook (`BR-001`).
3. `engine/analyzers/secret_scanner.py`: Wraps Gitleaks CLI (`gitleaks detect --no-git --report-format json`) with a built-in `.env` & high-entropy secret fallback parser (`SEC-003`). Always mask detected secret values.
4. `engine/analyzers/schema_parser.py`: Parses `.sql`, SQLAlchemy/FastAPI models, and Prisma schemas to detect plaintext personal data columns (`DISC-005`, `SEC-001`) and missing TTL/retention columns (`RET-001`), plus missing Data Principal access/withdrawal routes (`CON-003`, `RGT-001`).
5. `engine/analyzers/notice_linter.py`: Scans frontend HTML/JSX/TSX files for "Accept Only" consent banners lacking an equally prominent Reject button (`CON-006`), missing itemized notice / Grievance Officer contact (`CON-007`), and unconditional analytics/tracker script initialization (`TP-001`).
6. `engine/mapper/dpdp_mapper.py` & `engine/mapper/scorer.py`:
   - Normalizes all analyzer outputs into `Finding` objects using `rules/dpdp_catalog.yaml`.
   - Deduplicates overlapping findings on the same `(check_id, file, line)`.
   - Computes deterministic `severity_score`, `severity`, `severity_reason`, `compliance_score` (0–100), `grade` (A–F), and `exposure_by_band` (statutory ₹ crore ledger).
7. `engine/mapper/graph_builder.py`:
   - Builds the React Flow `graph` (`nodes` across 4 columns: `source`, `data_element`, `service`, `sink`, and `edges` tagged compliant vs. violating with `finding_id` and `act_section`).
   - Builds the `pbom` (Personal Data Bill of Materials: `data_elements`, `storage_sinks`, `third_party_sinks`, `ai_sinks`).
8. `engine/orchestrator.py`: Single entry point `run_static_scan(target_path: str) -> ScanResult`.

Run `python -c "from engine.orchestrator import run_static_scan; r = run_static_scan('./target-app'); print(r.compliance_score, r.summary)"` and compare detected `check_id`s against `target-app/ground_truth.csv`. Fix any missed checks until recall is >= 90% on `target-app/`.
```

**Verification Check:** Running `run_static_scan('./target-app')` completes in under 15 seconds, detects >= 18/20 planted flaws from `ground_truth.csv`, masks all PII, and outputs valid `pbom` and `graph` JSON.

---

## PROMPT 4 — Build CLI, SARIF 2.1.0, HTML/PDF Compliance Report & Rule 7 Breach Draft (`cli/` & `reports/`)

*(Deliver all required compliance export formats right away.)*

- **Invoke Skill:** `/karpathy-guidelines` *(plus `/impeccable polish` afterwards if you want to refine the HTML/PDF compliance report typography)*

```text
/karpathy-guidelines

Read docs/01_PROBLEM_STATEMENT.md, docs/02_SOLUTION_AND_ECOSYSTEM.md, and docs/05_UI_UX_DESIGN_SPEC.md (for clean report styling).

Build the reporting and CLI layer:
1. `reports/sarif_writer.py`: Converts `ScanResult` into valid SARIF 2.1.0 JSON (`report.sarif`) compatible with GitHub Code Scanning / Security tab.
2. `reports/html_pdf_writer.py` & `reports/templates/compliance_report.html`:
   - Clean, executive-grade HTML report styled with the crisp Swiss light-mode aesthetic (no AI slop, tabular numerals, clear severity badges, DPDP Act & Rules table, Statutory Penalty Exposure Ledger, exact `file:line` masked evidence snippets, PBOM summary table, and legal disclaimer footer).
   - Export to both `.html` and `.pdf` (via WeasyPrint; if WeasyPrint system libs are missing, gracefully save HTML and log a clear message without crashing).
3. `reports/templates/breach_notice_rule7.md` + generator function:
   - Automatically drafts a pre-filled **DPDP Rules 2025 — Rule 7 Breach Intimation & 72-Hour Detailed Report** populated with the actual Critical/High exposure findings, affected data types, and implicated systems from `ScanResult`.
4. `cli/app.py`: Build a crisp Typer + Rich CLI (`dpdp-proof`):
   - `dpdp-proof scan <target_path> --out ./audit_out` -> runs static scan, prints a clean Rich summary table (Score, Grade, Penalty Exposure, Top Findings), and writes `findings.json`, `pbom.json`, `report.sarif`, `compliance_report.html`, `compliance_report.pdf`, and `breach_draft_rule7.md`.
   - `dpdp-proof rules` -> prints the 35-check DPDP rule catalog.
   - `dpdp-proof evaluate <target_path> <ground_truth_csv>` -> computes and prints Precision, Recall, and F1 score against `ground_truth.csv`.

Test `python -m cli.app scan ./target-app --out ./demo_output` and `python -m cli.app evaluate ./target-app ./target-app/ground_truth.csv`.
```

**Verification Check:** Confirm `./demo_output/` contains `findings.json`, `pbom.json`, `report.sarif`, `compliance_report.html`, `compliance_report.pdf`, and `breach_draft_rule7.md`, and `evaluate` prints Precision/Recall metrics.

---

## PROMPT 5 — Build Live Dynamic API Prober (`prober/`) & Closed-Loop Auto-Fixer (`fixer/`)

*(This is the winning differentiator: prove live violations, apply deterministic patches, and verify Red-to-Green.)*

- **Invoke Skill:** `/test-driven-development` *(or `/tdd`)* + `/review` *(from `gstack` right after finishing to catch edge cases in patch application and localhost-only safety guards)*
- **If context gets heavy here:** Run `/handoff` *(from `mattpocock/skills`)* or `/context-optimization` *(from `Agent-Skills-for-Context-Engineering`)* before starting the React Dashboard in Prompt 6.

```text
/tdd

Read docs/02_SOLUTION_AND_ECOSYSTEM.md, docs/03_OPENSOURCE_CLONE_AND_TECH_STACK.md, and docs/04_DPDP_RULES_CATALOG.md.
Inspect `_ref/dpdpa-kit` (if cloned) for clean compliant code patterns for consent middleware, log masking, and retention.

Part A — Live Dynamic API Prober (`prober/runtime_verifier.py`):
1. Enforce a strict safety guard: ONLY allow targeting `localhost`, `127.0.0.1`, or internal Docker hostnames (`target-app`). Reject any external internet URL.
2. Using `httpx`, run 6 deterministic live probes against `http://localhost:8000` using synthetic Indian test payloads only:
   - `CON-004` (Consent Bypass): Call `POST /api/partner-sync` for a user with `consent=false` -> FAIL if HTTP 200 and data is shared.
   - `CON-005` (Withdrawal Enforcement): Call `POST /api/consent/withdraw`, then immediately call `POST /api/partner-sync` -> FAIL if processing still succeeds.
   - `RET-003` (Erasure / DSAR): Call `DELETE /api/users/{id}`, then `GET /api/users/{id}` -> FAIL if PII is still returned.
   - `CHD-002` (Under-18 Minor Onboarding): Call `POST /api/auth/register` with `dob="2012-05-10"` and no parental consent -> FAIL if HTTP 200/201.
   - `SEC-005` (IDOR & Excess PII): Fetch another user's profile (`GET /api/users/1`) without auth headers -> FAIL if unmasked Aadhaar/PAN is returned.
   - `LOG-002` (Live Log PII Leak): Trigger `POST /api/kyc/verify` with a synthetic Verhoeff-valid Aadhaar, then inspect `target-app` recent log file / stdout -> FAIL if unmasked Aadhaar appears in logs.
3. Return structured JSON results (`test_id`, `check_id`, `name`, `status` = `PASS`/`FAIL`, `http_status`, `masked_evidence`, `dpdp_ref`, `patch_id`) and merge them into `ScanResult` so matching static findings get `dynamic_proof` populated.

Part B — Closed-Loop Auto-Fixer (`fixer/patch_engine.py` & `fixer/templates/`):
1. Implement deterministic patch generators using Python `difflib.unified_diff` for the 6 flagship patches in `docs/04_DPDP_RULES_CATALOG.md`:
   - `PATCH-LOG-MASK` (`LOG-001`/`LOG-002`)
   - `PATCH-CONSENT-GATE` (`CON-001`/`CON-004`/`CON-005`/`TP-004`)
   - `PATCH-AGE-GATE` (`CHD-001`/`CHD-002`)
   - `PATCH-TF-S3-LOCK` (`SEC-008`/`TP-003`)
   - `PATCH-LOG-RETENTION` (`LOG-003`)
   - `PATCH-LLM-REDACT` (`TP-002`)
2. Expose functions:
   - `preview_patch(patch_id, target_path)` -> returns unified `.diff` string + target file path.
   - `apply_patch(patch_id, target_path)` -> safely writes the patched file, triggers `target-app` reload (uvicorn `--reload` picks it up automatically), re-runs static scan + live probe, and returns `before_score`, `after_score`, `resolved_findings`, and updated `ScanResult`.
   - `reset_target_app(target_path)` -> restores `target-app/` to its original vulnerable state for repeatable demos.

Part C — FastAPI Engine Server (`engine/main.py` on port `8080`):
Expose clean CORS-enabled REST endpoints:
- `POST /api/scan` (runs static scan + stores latest result in memory/SQLite)
- `GET /api/scans/latest` (returns latest `ScanResult` + browser probe telemetry)
- `POST /api/probe` (runs all 6 live probes against `http://localhost:8000` and updates latest scan)
- `GET /api/patches/{patch_id}/preview` (returns unified `.diff`)
- `POST /api/patches/{patch_id}/apply` (applies patch, re-scans, re-probes, returns before/after delta)
- `POST /api/target/reset` (resets `target-app/` to clean vulnerable state and re-scans)
- `POST /api/browser-probe` (ingests Chrome extension pre-consent telemetry and correlates it with findings)
- `GET /api/reports/{format}` (`pdf`, `html`, `sarif`, `pbom`, `breach`) -> downloads the generated file.

Test the full loop end-to-end: start `target-app` (:8000) and `engine` (:8080), run `/api/scan`, run `/api/probe`, apply `PATCH-LOG-MASK` and `PATCH-CONSENT-GATE`, confirm score jumps and probes flip `FAIL -> PASS`, then call `/api/target/reset`.
```

**Verification Check:** Confirm live probes fail before patching, flip to `PASS` after applying `PATCH-LOG-MASK`, `PATCH-CONSENT-GATE`, and `PATCH-AGE-GATE`, and `reset` restores the vulnerable state cleanly.

---

## PROMPT 6 — Build Anti-Slop Web Dashboard: Shell, Overview & Findings Triage (`dashboard/`)

*(Build the dashboard in 2 focused prompts so the UI quality is extraordinary and never rushed.)*

- **Invoke Skills (Anti-AI-Slop Power Combo):**
  1. Start with `/design-taste-frontend` *(from `Leonxlnx/taste-skill`)* so the initial React components have genuine Swiss/Linear design taste.
  2. Optionally run `/impeccable init` once inside `dashboard/` to lock `DESIGN.md` to `docs/05_UI_UX_DESIGN_SPEC.md`.

```text
/design-taste-frontend

Read docs/02_SOLUTION_AND_ECOSYSTEM.md and docs/05_UI_UX_DESIGN_SPEC.md VERY CAREFULLY.

Initialize the React + Vite + TypeScript + Tailwind CSS dashboard inside `dashboard/`:
- Install: `lucide-react`, `reactflow`, `recharts`, `clsx`.
- Load `Inter` and `JetBrains Mono` fonts in `index.html`.
- Strictly obey EVERY Anti-AI-Slop rule in `docs/05_UI_UX_DESIGN_SPEC.md`:
  - Light-mode technical workbench (`#FAFAFA` canvas, `#FFFFFF` cards, `1px solid #E4E4E7` hairlines, `#0F172A` primary buttons/ink).
  - ZERO purple/violet/pink gradients, ZERO neon glows, ZERO glassmorphism, ZERO decorative emojis.
  - Use `tabular-nums` on all scores, counts, and ₹ crore amounts.

Build in this prompt:
1. **App Shell:** Fixed `220px` left sidebar with geometric SVG shield + `DPDP-Proof v1.0`, the 5 navigation items (`Overview`, `Findings`, `Data Flow`, `Live Probe & Fix`, `Reports & PBOM`), and the compact `May 13, 2027` DPDP Countdown + `Local-First` status footer. Top `56px` bar with target selector, scan duration, `Run Live Probe`, and `Run Full Audit` primary button.
2. **API Client (`src/api.ts`):** Connected live to `http://localhost:8080/api/*` (configurable via `VITE_API_URL`) with clean loading states and zero hardcoded fake data.
3. **View 1 — Overview:**
   - 4-card top metric strip (Compliance Score & Grade with before/after delta, Open Findings breakdown, Max Statutory Exposure in ₹ Cr, Runtime Probes passing count).
   - 60/40 main grid: Statutory Penalty Exposure Ledger table (clickable to filter Findings) on the left; Cross-Layer Coverage + Browser Extension Sync status on the right.
   - Quiet legal disclaimer footer.
4. **View 2 — Findings Triage + Slide-Over Evidence Drawer:**
   - Filter bar (search, severity segmented control, layer filter, status toggle).
   - Clean 7-column dense table with mono `check_id` and `file:line`.
   - `540px` right slide-over drawer showing: severity justification, `#0F172A` code snippet block with highlighted line, DPDP Act/Rules card with `Settled`/`Interpretive` certainty badge and penalty band, live dynamic proof block (if present), and inline unified `.diff` preview + `Apply Patch & Re-Scan` button.

Verify `npm run build` succeeds with zero TypeScript errors and connects cleanly to `localhost:8080`.
```

**Verification Check:** Open `http://localhost:5173`, click `Run Full Audit`, verify Overview and Findings render real data from `target-app`, and verify clicking a row opens the crisp Evidence Drawer.

---

## PROMPT 7 — Build Dashboard Views 3, 4 & 5: Data-Flow Graph, Live Prober/Fixer & Reports (`dashboard/`)

- **Invoke Skill During Build:** `/design-taste-frontend`
- **Invoke Skills RIGHT AFTER Build (Anti-Slop Audit Pass):**
  - `/impeccable critique` & `/impeccable polish` *(from `pbakaus/impeccable` — scores usability heuristics, tightens spacing/typography, eliminates any remaining AI slop)*
  - Optional terminal check: `npx impeccable detect http://localhost:5173` *(runs 62 deterministic anti-slop checks on your live rendered dashboard!)*
  - `/qa` *(from `garrytan/gstack` — browser-based live QA clicking through all 5 tabs and testing the Red-to-Green fix flow!)*

```text
/design-taste-frontend

Read docs/02_SOLUTION_AND_ECOSYSTEM.md and docs/05_UI_UX_DESIGN_SPEC.md.

Complete the remaining 3 views inside `dashboard/` matching the exact same Anti-Slop Swiss/Linear design system:
1. **View 3 — Data Flow (`DataFlowView.tsx` using React Flow):**
   - Renders `scan.graph.nodes` and `scan.graph.edges` in 4 clean left-to-right columns (`Data Sources` -> `Personal Data Elements` -> `Processing Services` -> `Sinks`).
   - Custom crisp white bordered node cards with category icons and mono labels.
   - Compliant edges: thin slate `#94A3B8`. Violating edges: animated dashed red `#DC2626` with compact DPDP section pill (`S.8(5)`, `S.6`, `S.9`).
   - Clicking any red edge or node opens the exact Finding Evidence Drawer so judges can trace from graph -> code -> patch in 2 clicks.
2. **View 4 — Live Probe & Fix (`LiveProbeView.tsx` — the Stage Demo Star):**
   - Top bar with localhost safety badge (`http://localhost:8000`), `Run All 6 Live Probes` button, and `Reset Target App` button.
   - Before-vs-After Score Delta banner (appears automatically when patches are applied, showing Score jump, Critical count drop, and Probes flipped to PASS).
   - 2x3 grid of the 6 live runtime probe cards (`CON-004`, `CON-005`, `RET-003`, `CHD-002`, `SEC-005`, `LOG-002`) showing `FAIL`/`PASS`, HTTP status, masked runtime evidence, and a `Preview & Apply Fix` button that opens the unified `.diff` modal/drawer and runs the live Red-to-Green apply + re-scan + re-probe loop.
3. **View 5 — Reports & PBOM (`ReportsView.tsx`):**
   - 4 clean download/preview cards: Executive Compliance Report (PDF & HTML), Personal Data Bill of Materials (`pbom.json`), GitHub Security SARIF (`report.sarif`), and Rule 7 Breach Intimation Draft (`breach_draft_rule7.md`).
   - Below the cards: Interactive **PBOM Table** displaying every discovered personal data element, storage location, third-party/AI sink, and triggered DPDP provision, plus a clean collapsible preview of the auto-generated **Rule 7 Breach Draft**.

Run `npm run build` and verify all 5 tabs work smoothly with zero console errors.
```

**Post-Build Polish Command (paste right after Prompt 7 finishes):**
```text
/impeccable audit
/impeccable polish the Overview metric strip, Findings table, and Live Probe cards so spacing, contrast, and typography strictly match docs/05_UI_UX_DESIGN_SPEC.md with zero visual clutter.
```

**Verification Check:** Click through all 5 tabs (or run `/qa`), inspect the React Flow graph, run `Run All 6 Live Probes`, apply a fix, watch the score jump and card flip Green, and download the PDF + PBOM + SARIF files.

---

## PROMPT 8 — Build Thin Ecosystem Surfaces: Chrome Extension Side-Panel (`extension/`) & GitHub Action (`action/`)

- **Invoke Skill:** `/design-taste-frontend` *(for the Chrome Extension side-panel)* + `/karpathy-guidelines` *(for clean minimal Manifest V3 + 15-line GitHub Action)*

```text
/design-taste-frontend

Read docs/02_SOLUTION_AND_ECOSYSTEM.md, docs/03_OPENSOURCE_CLONE_AND_TECH_STACK.md, and docs/05_UI_UX_DESIGN_SPEC.md.
Inspect `_ref/nazar-ext` (if cloned) for pre-consent cookie and third-party tracker interception patterns, then build our clean Manifest V3 Chrome Extension inside `extension/` (zero external branding):

Part A — Chrome Extension Side-Panel (`extension/`):
1. `manifest.json` (Manifest V3, permissions: `activeTab`, `cookies`, `scripting`, `sidePanel`, host_permissions for `http://localhost:8000/*` and `http://localhost:8080/*`).
2. `content.js` + `background.js`: Automatically inspects the active page (`target-app` on `localhost:8000`) BEFORE the user clicks anything on the consent banner and detects:
   - Cookies set before consent or third-party tracker/analytics scripts loaded unconditionally (`TP-001`).
   - "Accept Only" consent banner dark pattern (Accept button present without an equally prominent Reject button -> `CON-006`).
   - Missing Rule 3 itemized notice / Grievance Officer contact / Withdrawal link (`CON-007`).
3. `sidepanel.html` + `sidepanel.js` + `sidepanel.css`: Styled strictly with our Anti-Slop `#FAFAFA`/`#FFFFFF` light-mode workbench tokens (`Inter` + `JetBrains Mono`). Shows live detected violations and a **`Sync to DPDP-Proof Dashboard`** button that POSTs JSON to `http://localhost:8080/api/browser-probe`.
4. Verify that clicking `Sync to DPDP-Proof Dashboard` immediately updates the Dashboard's Overview and Findings tabs with correlated front-end findings.

Part B — GitHub Action (`action/`):
1. Create `action/action.yml` (composite GitHub Action) that runs `dpdp-proof scan . --out ./dpdp-audit`, fails the CI check if `critical > 0` (configurable `fail-on-critical: true`), and uploads `report.sarif` via `github/codeql-action/upload-sarif@v3`.
2. Create an example workflow file `action/example-dpdp-ci.yml` ready to drop into `.github/workflows/`.
```

**Verification Check:** Load `extension/` unpacked in Chrome (`chrome://extensions`), open `http://localhost:8000`, open the side-panel, verify it catches the pre-consent tracker & missing Reject button, click Sync, and confirm it appears in the Dashboard.

---

## PROMPT 9 — Offline Docker Compose Packaging & Submission Deliverables Verification

- **Invoke Skills:** `/ship` *(from `garrytan/gstack` — release-manager pre-flight gate)* + `/verification-before-completion` *(from `obra/superpowers` — verifies every required CS-01 deliverable actually exists and passes offline)*

```text
/verification-before-completion

Read docs/01_PROBLEM_STATEMENT.md and docs/03_OPENSOURCE_CLONE_AND_TECH_STACK.md.

Prepare the complete offline-capable packaging and required Hackasol 5.0 CS-01 deliverables:
1. Create root `docker-compose.yml` + Dockerfiles for `engine` (:8080), `target-app` (:8000), and `dashboard` (:5173) so the entire stack starts locally with one command (`docker compose up --build`) with zero external internet dependency at runtime.
2. Create a `Makefile` (or `demo.sh`) with 4 crisp commands:
   - `make up` (starts target-app, engine, and dashboard)
   - `make reset` (resets `target-app/` to clean vulnerable state before pitching)
   - `make report` (runs CLI scan + evaluation against `target-app/ground_truth.csv` and saves final deliverables into `submission_deliverables/`)
   - `make test` (runs pytest suite)
3. Run `make report` and verify `submission_deliverables/` contains all 3 required CS-01 deliverables:
   - `RULES.md` (35-check DPDP catalog)
   - `compliance_report.pdf` & `compliance_report.html` + `findings.json` + `pbom.json` + `report.sarif` + `breach_draft_rule7.md`
   - `ground_truth_metrics.txt` (exact Precision / Recall / F1 against `target-app/ground_truth.csv`).
4. Write a crisp, judge-ready root `README.md` covering: Problem & Why Now (DPDP Rules 2025 timeline), Architecture Diagram, Ecosystem Surfaces, Quick Start (`docker compose up`), Precision/Recall Metrics on `target-app`, Deliverables Index, and Legal Disclaimer.
```

**Verification Check:** Disconnect Wi-Fi, run `/ship` or the full Red-to-Green demo loop (`Scan -> Live Probe -> Apply 2 Patches -> Re-Scan -> Export PDF -> Reset`), and confirm total execution is under 3 minutes with zero errors.

---

## PROMPT 10 — Generate 5-Slide Pitch Deck Script & 3-Minute Stage Demo Cue Sheet

- **Invoke Skills:**
  - `/office-hours` *(from `garrytan/gstack` — YC-style sharp product & pitch positioning)*
  - `/grill-me` *(from `mattpocock/skills` — run this AFTER generating the script so Antigravity grills you like tough cybersecurity judges before you walk on stage!)*

```text
/office-hours

Read docs/01_PROBLEM_STATEMENT.md, docs/02_SOLUTION_AND_ECOSYSTEM.md, and the real metrics inside `submission_deliverables/ground_truth_metrics.txt`.

Create `docs/PITCH_AND_DEMO_SCRIPT.md` containing:
1. A tight 5-slide pitch structure (Slide 1: The May 2027 DPDP Cliff & Why Banner Scanners Fail; Slide 2: DPDP-Proof Closed-Loop Architecture; Slide 3: Live Red-to-Green Demo Highlights; Slide 4: Verified Ground-Truth Metrics & Ecosystem Surfaces; Slide 5: Enterprise Path & Local-First Privacy).
2. A second-by-second **3-Minute Live Stage Demo Script**:
   - `0:00–0:30` Chrome Extension Side-Panel catches pre-consent tracker & "Accept Only" banner on KycPay (`localhost:8000`) -> Sync to Dashboard.
   - `0:30–1:15` Dashboard `Run Full Audit` + `Run Live Probe` -> show Penalty Exposure Ledger (₹250 Cr band) and Interactive Source-to-Sink Data Flow Graph (Aadhaar -> Logs + OpenAI LLM).
   - `1:15–2:15` Click Critical `LOG-001` & `CON-004` -> inspect `file:line` & unified `.diff` -> click `Apply Patch & Re-Scan` -> watch Compliance Score jump and Live Probes flip `FAIL -> PASS`.
   - `2:15–3:00` Show PBOM JSON, Rule 7 Breach Draft, PDF Compliance Report, GitHub Action SARIF, and close with real Precision/Recall metrics.
3. Top 7 tough Judge Q&A responses (covering deterministic vs AI, legal certainty vs legal advice, why no mobile app, scaling to large repos, and local-first privacy).
```

**Verification Check:** Run `/grill-me` against `docs/PITCH_AND_DEMO_SCRIPT.md` to practice tough judge questions, rehearse the 3-minute script twice end-to-end with `make reset`, and record a 90-second backup screen recording.

---

## Situational Skill Quick-Reference (Which `/command` to Use & When)

Use this cheat sheet anytime during the 36 hours when a specific situation comes up:

| Situation During Hackathon | `/command` to Run | Skill Pack | What It Solves |
|---|---|---|---|
| Starting a new feature or keeping code minimal | `/karpathy-guidelines` | `andrej-karpathy-skills` | Stops AI from over-engineering, adding bloat, or touching unrelated files |
| Writing Verhoeff Aadhaar/PAN detectors or live probes | `/tdd` or `/test-driven-development` | `mattpocock/skills` / `superpowers` | Forces failing tests first so checksums & probes actually work |
| Something breaks (Docker, Semgrep, CORS, patch diff) | `/systematic-debugging` or `/diagnosing-bugs` | `superpowers` / `mattpocock/skills` | Finds the root cause in 4 phases instead of random trial-and-error edits |
| Building Dashboard or Chrome Extension UI | `/design-taste-frontend` | `taste-skill` | Prevents generic AI-slop layouts from the very first component |
| Auditing & polishing UI so it looks like Linear/Stripe | `/impeccable critique` -> `/impeccable audit` -> `/impeccable polish` | `impeccable` | Fixes spacing, typography, contrast, and catches visual slop |
| Running automated anti-slop detector in terminal | `npx impeccable detect http://localhost:5173` | `impeccable` | 62 deterministic anti-slop checks on your live rendered UI |
| Testing the live web dashboard end-to-end | `/qa` | `gstack` | Automated browser QA clicking through flows and catching UI/API bugs |
| Reviewing backend engine/prober code for bugs | `/review` or `/code-review` | `gstack` / `mattpocock/skills` | Staff-engineer review catching security or logic edge cases |
| Cleaning up messy module boundaries | `/improve-codebase-architecture` | `mattpocock/skills` | Refactors tangled files cleanly (tell it "no grilling, just fix") |
| Chat session gets long / slow between phases | `/handoff` or `/context-optimization` | `mattpocock/skills` / `Context-Engineering` | Summarizes state cleanly so you can open a fresh fast Antigravity chat |
| Writing SAST/IaC/API security rules & scanner flags | Auto-active (or cite Semgrep/Checkov/OWASP skill) | `Anthropic-Cybersecurity-Skills` | Guarantees real scanner CLI flags & security patterns, zero guessed syntax |
| Pre-demo final check before submission | `/verification-before-completion` -> `/ship` | `superpowers` / `gstack` | Verifies tests, deliverables, and offline Docker run cleanly |
| Preparing for tough cybersecurity judges | `/office-hours` -> `/grill-me` | `gstack` / `mattpocock/skills` | Sharpens your 3-minute pitch and stress-tests your Q&A answers |