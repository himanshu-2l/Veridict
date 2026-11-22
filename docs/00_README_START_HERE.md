# 00 — Start Here: Hackasol 5.0 (CS-01) Antigravity Build Pack

**Working Product Name:** `DPDP-Proof` (rename freely before submission)  
**Hackathon:** Hackasol 5.0 (36 hours) — Track 3: Cybersecurity (`CS-01`)  
**Core Thesis:** Most privacy tools stop at front-end cookie banners or static regex guesses. `DPDP-Proof` scans your entire stack (code, schemas, infra, secrets), probes your running APIs to **prove** live DPDP violations, maps every finding to India's DPDP Act 2023 & DPDP Rules 2025 with statutory penalty exposure, and generates deterministic **one-click patches** that flip findings from Red to Green on re-scan.

---

## How to Use This Folder in Antigravity

1. Create a folder named `docs/` (or `blueprint/`) inside your new project root and drop all 7 `.md` files from this pack inside it.
2. Open **`06_ANTIGRAVITY_MASTER_PROMPTS.md`**.
3. Run the prompts **strictly in order** from **Prompt 0** to **Prompt 10**. Do not skip ahead or ask the AI to build everything in one prompt.
4. After each prompt finishes, run the **Verification Check** listed at the bottom of that prompt before moving to the next one.

---

## File Index

| File | Purpose | When Antigravity Needs It |
|---|---|---|
| `00_README_START_HERE.md` | Build order, golden rules, and pack overview | Always in context |
| `01_PROBLEM_STATEMENT.md` | Exact Hackasol 5.0 CS-01 requirements & deliverables | Prompts 0, 2, 10 |
| `02_SOLUTION_AND_ECOSYSTEM.md` | Unified architecture, ecosystem build priority, JSON schemas | Prompts 0, 2, 3, 4, 5, 6, 7, 8 |
| `03_OPENSOURCE_CLONE_AND_TECH_STACK.md` | Tech stack, folder tree, and `_ref/` repo clone/reuse map | Prompts 0, 1, 2, 5, 8 |
| `04_DPDP_RULES_CATALOG.md` | 35-check DPDP Act 2023 + Rules 2025 catalog (deliverable) | Prompts 1, 2, 3, 4, 5 |
| `05_UI_UX_DESIGN_SPEC.md` | Strict Anti-AI-Slop design system & 5-screen dashboard spec | Prompts 6, 7, 8 |
| `06_ANTIGRAVITY_MASTER_PROMPTS.md` | Sequential copy-paste prompts (Prompt 0 to Prompt 10) | Your main driver |

---

## Strict Build Sequence (What to Build 1st, 2nd, 3rd)

Build **one vertical core engine first**, then attach thin surfaces. Never build disconnected scripts.

| Order | Phase | Hours | Output | Status Priority |
|---|---|---|---|---|
| 1 | Repo setup + `_ref/` clones | 0–1 | Workspace skeleton + cloned reference repos | MUST |
| 2 | Deliberately leaky Indian FinTech target app (`target-app/`) | 1–4 | Dockerized FastAPI + Postgres + React + Terraform app with 20 planted flaws + `ground_truth.csv` | MUST |
| 3 | Core Static Engine + Indian PII Pack + DPDP Rules (`engine/`, `rules/`) | 4–10 | Semgrep + Presidio (Indian) + Checkov + Gitleaks + Schema/Retention parser -> unified `findings.json` | MUST |
| 4 | CLI + PBOM + SARIF + HTML/PDF Report (`cli/`, `reports/`) | 10–14 | `dpdp-proof scan ./target-app` -> JSON, PBOM, SARIF, PDF report, Rule 7 breach draft | MUST |
| 5 | Live Dynamic API Prober (`prober/`) | 14–19 | Live tests against `localhost:8000` (consent bypass, withdrawal, erasure, minor signup, IDOR, container logs) | MUST |
| 6 | Closed-Loop Auto-Fixer & Re-Verify (`fixer/`) | 19–24 | Deterministic unified `.diff` patches for top 6 violation classes + apply & re-scan loop | MUST |
| 7 | Anti-Slop Web Compliance Dashboard (`dashboard/`) | 24–30 | React + Vite + Tailwind workbench (Overview, Findings, Data-Flow Graph, Live Prober/Fixer, Reports) | MUST |
| 8 | Ecosystem Surfaces (`action/`, `extension/`) | 30–33 | GitHub Action (SARIF upload) + Chrome Extension Side-Panel (pre-consent tracker probe linked to dashboard) | HIGH |
| 9 | Offline Docker Packaging + Stage Rehearsal | 33–36 | Full `docker compose up` offline test, ground-truth precision/recall table, 3-minute Red-to-Green demo | MUST |

---

## Golden Engineering Rules for Antigravity

1. **100% Deterministic Detection:** Never use an LLM to decide if a compliance violation exists. Semgrep, Presidio, Checkov, Gitleaks, AST/regex rules, and live HTTP probes decide everything deterministically.
2. **Clean Unified Product Branding:** Extract and adapt patterns, rules, and fixtures from cloned `_ref/` repos into our own `DPDP-Proof` modules. Never expose third-party repo names or external tool branding in the UI, reports, or CLI banners.
3. **Synthetic Data Only & Masked Outputs:** Only use synthetic Indian test data (valid-checksum dummy Aadhaar, fake PAN, fake UPI). Always mask PII values in findings, logs, and reports (e.g., `XXXX-XXXX-9012`).
4. **Local-First & Offline-Ready:** Everything must run locally inside Docker without requiring external APIs or venue Wi-Fi during the live demo.
5. **No AI Slop UI:** Follow `05_UI_UX_DESIGN_SPEC.md` strictly. Crisp light-mode technical workbench, `Inter` + `JetBrains Mono`, hairline borders, tabular numerals, zero purple/neon gradients, zero decorative emojis.
6. **Legal Framing:** Include a concise footer disclaimer in reports and the dashboard: *"Automated technical compliance assessment aligned to DPDP Act, 2023 & DPDP Rules, 2025. Indicates engineering risk bands, not formal legal counsel."*
