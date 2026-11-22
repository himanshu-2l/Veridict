# 07 — DPDP-Proof Winner Ecosystem Master Prompt & Architecture Blueprint

Use this prompt as the complete specification and continuation context for building, extending, and demonstrating the **DPDP-Proof (Veridict)** ecosystem at Hackasol 5.0 (Track 3 · `CS-01`).

---

## Prompt Context & Objective

Build an end-to-end, local-first compliance guardrail ecosystem for India's **Digital Personal Data Protection Act, 2023** & **DPDP Rules, 2025** (`May 13, 2027` compliance deadline, up to `₹250 Cr` statutory penalties) across every layer of the software development lifecycle:

1. **IDE Layer (VS Code Extension — `vscode-extension/`):**
   - Real-time diagnostics (`RED` / `YELLOW` squiggles) on open/save mapped to DPDP Act sections & ₹ Crore exposure.
   - Lightbulb (`CodeActionProvider`) one-click Quick Fixes invoking `PATCH-*` diffs right inside the editor.
   - Live Status Bar compliance score badge (`DPDP-Proof: 29/100 Grade F`).
   - Built-in offline Verhoeff Aadhaar / PAN / secret / unmasked-log fallback when `:8080` is stopped.

2. **AI Coding Agent Layer (MCP Server — `mcp_server.py`):**
   - Zero-bloat stdio JSON-RPC Model Context Protocol (MCP) server exposing `dpdp_scan_path`, `dpdp_validate_indian_pii`, `dpdp_get_obligation`, and `dpdp_preview_patch` so Cursor, Claude Code, and Antigravity catch DPDP violations *while generating code*.

3. **Commit & CI/CD Layer (`cli/app.py` + `action/action.yml`):**
   - Git pre-commit guard (`python -m cli.app install-hook`) scanning staged files in `<0.5s` and blocking Aadhaar/PAN/secret/PII-log commits locally.
   - GitHub Composite Action (`action/action.yml`) uploading OASIS SARIF 2.1.0 to GitHub Code Scanning and enforcing critical-finding PR gates.

4. **Browser & Consent Layer (Chrome Manifest V3 Side-Panel — `extension/`):**
   - Works across **any active website** (`<all_urls>` / `activeTab`), not only localhost.
   - Detects pre-consent cookies (`chrome.cookies.getAll` + `document.cookie`), unconditional 3rd-party trackers/pixels (`TP-001`), quantitative dark-pattern button asymmetry (`CON-006`: Accept vs. Reject size/prominence ratio + pre-checked checkboxes), and missing Rule 3 itemized notice / withdrawal / DPO contact (`CON-007`).
   - Highlights dark-pattern elements live on the active DOM and posts correlated telemetry to `http://127.0.0.1:8080/api/browser-probe`.

5. **Statutory Notice & Receipt Generators (`engine/generators/notice_generator.py`):**
   - **Rule 3 Eighth Schedule Vernacular Consent Notices:** Auto-generated from `scan.pbom` in English, Hindi (हिन्दी), Tamil (தமிழ்), Telugu (తెలుగు), Bengali (বাংলা), and Marathi (मराठी).
   - **Rule 4 Tamper-Evident Consent Receipt:** SHA-256 hash-chained Consent Artifact JSON schema adapted from MeitY/DEPA Consent Manager standards.
   - **Rule 7 Breach Intimation Draft:** Pre-filled 72-hour Data Protection Board of India (DPBI) notification (`reports/templates/breach_notice_rule7.md`).

6. **Core Engine, Runtime Prober, & Executive Workbench (`engine/`, `prober/`, `fixer/`, `dashboard/`):**
   - Multi-modal static analyzers (Semgrep/AST, Checkov/Terraform India-region checks, Gitleaks/entropy, SQL/ORM schema parser, Notice linter) + Microsoft Presidio + Verhoeff Aadhaar validator.
   - Closed-loop Red-to-Green verification: `POST /api/probe` (`0/6`) -> apply `.diff` patches with `wait_for_target_reload` health polling -> live `:8000` worker reloads cleanly -> probes flip `FAIL -> PASS` and score jumps `29 -> 80+`.
   - Swiss light-mode dashboard (`:5173`) + 340 KB PDF/HTML/SARIF/PBOM exports.

---

## Reference Repositories (`_ref/`, gitignored)

- `statecheck-security/dvdpa`: External vulnerable DPDP app benchmark (`submission_deliverables/external_repo_proof/`).
- `statecheck-security/dpdp-scan`: Indian PII & SARIF rule idioms.
- `tsi-coop/tsi-dpdp-cms`: DPDP Consent Manager purpose & audit receipt patterns.
- `vins13pattar/dpdpa-compliance`: 52-point statutory audit checklist cross-verification.
- `TheIndicSentinel/dpdpa-pii-scrubber`: Fast pre-commit & middleware PII redaction patterns.

---

## Verification Gate (Run Before Claiming Done)

1. `python -m pytest tests/ -v` -> all unit & integration tests pass (`65+` tests).
2. `python -m cli.app evaluate ./target-app ./target-app/ground_truth.csv` -> `100.0%` recall (`20/20`).
3. `python -m cli.app scan _ref/dvdpa --out ./submission_deliverables/external_repo_proof` -> produces real findings + PDF/HTML/SARIF/PBOM.
4. `cd dashboard && npm run build` -> 0 TypeScript errors.
5. `node -c vscode-extension/extension.js` & manifest/script validation for `extension/`.
6. End-to-end `:8000` + `:8080` + `:5173` live probe -> patch apply -> reload -> score jump -> PDF export -> target reset verification.
