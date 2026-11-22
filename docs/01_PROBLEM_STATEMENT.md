# 01 — Official Problem Statement (Hackasol 5.0 · Track 3 · CS-01)

## Event Context
- **Hackathon:** Hackasol 5.0 (36-hour hackathon)
- **Track:** Track 3 — Cybersecurity
- **Problem ID:** `CS-01`
- **Title:** Full-Stack Data Protection (DPDP) Compliance Auditor
- **Subtitle:** Scan an application's code and configuration to find where personal data is mishandled, and map each finding to India's DPDP framework.

---

## Background
India's **Digital Personal Data Protection (DPDP) Act, 2023** (enacted 11 August 2023) and the **DPDP Rules, 2025** (notified via MeitY Notification G.S.R. 846(E) on 13 November 2025) define how organisations must collect, process, store, share, retain, and delete personal data.

The Rules phase in across three stages:
- **Stage 1 (November 2025):** Data Protection Board governance active immediately.
- **Stage 2 (13 November 2026 — 12 months):** Consent Manager registration and obligations (Rule 4).
- **Stage 3 (13 May 2027 — 18 months):** Full operational Data Fiduciary duties (Rule 3 notice, Rule 6 security safeguards, Rule 7 breach reporting, Rule 8 retention/erasure, Rules 10–12 children's data).

Most existing privacy checks stop at the front end (privacy policy text and cookie banners), while the real compliance failures live inside back-end services, API routes, application logs, databases, third-party/AI integrations, and cloud infrastructure configuration.

---

## Problem Statement
Build an automated compliance assessment tool that analyses an application's **source code and configuration**, identifies potential data protection gaps, privacy risks, and security weaknesses, and maps each finding to the relevant provisions of the **DPDP Act, 2023 and DPDP Rules, 2025**.

**Core requirement:** Verify what the code **actually does** with personal data — not merely whether a privacy policy page exists.

---

## Must-Have Features (Mandatory Scoring Checklist)

| # | Requirement | What Our Solution Delivers |
|---|---|---|
| 1 | **Code and config scanning** | Analyses front end (React/JS/TS), back end (Python/Node), API routes, database schemas (SQL/ORM), and infrastructure files (`.env`, `Dockerfile`, `docker-compose.yml`, Terraform/cloud configs). |
| 2 | **Personal data detection** | Detects where Indian & general personal data (Aadhaar with Verhoeff checksum, PAN, GSTIN, UPI VPA, IFSC, mobile, email, DOB) is collected, stored, logged, transferred, or exposed. |
| 3 | **DPDP mapping** | Maps every technical finding to its exact DPDP Act section, DPDP Rules 2025 rule, legal certainty tag (`settled` vs `interpretive`), and statutory Schedule penalty tier. |
| 4 | **Risk classification** | Deterministic severity rating (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) computed from data sensitivity, exposure surface, and exploitability, paired with a clear one-line justification. |
| 5 | **Compliance report** | Exportable HTML/PDF, JSON, and SARIF 2.1.0 report listing every finding with exact evidence (`file:line` + redacted snippet), DPDP provision, severity, penalty band, and recommended fix. |

---

## Bonus Features (High-Score Differentiators — We Build All Three)

| # | Bonus Requirement | What Our Solution Delivers |
|---|---|---|
| B1 | **Consent flow assessment** | Static + runtime verification that consent is requested via itemised notice, recorded with timestamp/purpose/version, easily withdrawable, and enforced before processing or third-party sharing. |
| B2 | **Code-level fixes as patches or PRs** | Deterministic unified `.diff` patch generator for top violation classes (log masking, consent middleware, age gate, Terraform encryption/public-access lock, retention config, PII stripping) with one-click apply + re-scan verification. |
| B3 | **Live testing of running API endpoints** | Automated runtime API prober against our Dockerized target app (`localhost`) testing consent bypass, withdrawal enforcement, erasure (DSAR), under-18 minor onboarding, IDOR/excess PII response, and live container log leaks. |

---

## Required Submission Deliverables

1. **The scanner and its source code** — Clean, documented repository with local CLI (`dpdp-proof`), FastAPI engine, Web Dashboard, GitHub Action, Chrome Extension probe, and offline Docker Compose setup.
2. **The compliance report generated for our target application** — Exported PDF/HTML + JSON + SARIF report + Personal Data Bill of Materials (PBOM) generated against our deliberately leaky Indian FinTech app (`target-app/`), complete with precision/recall metrics against `ground_truth.csv`.
3. **The list of checks and rules our team wrote** — Human-readable `RULES.md` + versioned `rules/*.yaml` catalog covering 35 checks across all DPDP obligation domains.
