# 04 — DPDP Act 2023 & Rules 2025 Checks Catalog (35 Rules)

This catalog is both the **machine-readable source of truth** (`rules/dpdp_catalog.yaml`) and the **required CS-01 submission deliverable** ("The list of checks and rules your team wrote").

**Legal Verification Note:** Section and Rule mappings reflect the DPDP Act, 2023 (enacted 11 August 2023) and DPDP Rules, 2025 (MeitY Notification G.S.R. 846(E), 13 November 2025). Every rule carries a `certainty` tag (`settled` = explicit statutory obligation; `interpretive` = engineering best-practice signal supporting compliance).

**Mode Legend:** `S` = Static Code/AST/Semgrep | `C` = Config/IaC/Schema | `D` = Dynamic API/Log Probe | `B` = Browser Extension Probe

---

## Domain A — Personal Data Discovery & Indian Identifiers (5 Checks)

| Check ID | Mode | What It Detects | DPDP Mapping | Certainty | Max Penalty | Default Severity |
|---|---|---|---|---|---|---|
| `DISC-001` | S | Verhoeff-validated 12-digit Aadhaar number hardcoded in code, fixtures, or test payloads | Section 8(4), Section 8(5) | settled | ₹250 Cr | CRITICAL |
| `DISC-002` | S | Valid Indian PAN (`[A-Z]{5}[0-9]{4}[A-Z]` + valid 4th-char holder code) in code/fixtures | Section 8(5) | settled | ₹250 Cr | HIGH |
| `DISC-003` | S | GSTIN (mod-36 checksum), IFSC code, or UPI VPA (`@okaxis`, `@ybl`, `@paytm`, etc.) exposed in code | Section 8(5) | settled | ₹250 Cr | HIGH |
| `DISC-004` | S | Indian mobile numbers (`+91` / 10-digit `[6-9]`), email, DOB, passport, or voter ID in source/fixtures | Section 4, Section 5 | interpretive | ₹50 Cr | MEDIUM |
| `DISC-005` | C | Database schema / ORM columns storing personal or sensitive Indian identifiers (`aadhaar`, `pan`, `dob`, `phone`, `upi`) | Section 8(4), Section 8(5) | settled | ₹250 Cr | MEDIUM |

---

## Domain B — Notice & Consent Enforcement (7 Checks)

| Check ID | Mode | What It Detects | DPDP Mapping | Certainty | Max Penalty | Default Severity |
|---|---|---|---|---|---|---|
| `CON-001` | S | API route or form collects personal data without checking or accepting a consent artifact | Section 5, Section 6(1) | settled | ₹50 Cr | HIGH |
| `CON-002` | S/C | Consent table/record missing required metadata (`timestamp`, `purpose`, `notice_version`, `principal_id`) | Section 6, Rule 3 | settled | ₹50 Cr | MEDIUM |
| `CON-003` | S | Application has no consent withdrawal endpoint or UI trigger ("as easy to withdraw as to give") | Section 6(4) | settled | ₹50 Cr | HIGH |
| `CON-004` | D | **Live Proof:** Processing/partner-sync endpoint succeeds when `consent=false` or omitted | Section 6(1) | settled | ₹50 Cr | CRITICAL |
| `CON-005` | D | **Live Proof:** After calling consent withdrawal, subsequent processing/sharing endpoint still executes | Section 6(4) | settled | ₹50 Cr | CRITICAL |
| `CON-006` | S/B | Front-end consent UI uses "Accept Only" dark pattern, pre-ticked checkbox, or lacks equally prominent Reject button | Section 6(1), Rule 3 | settled | ₹50 Cr | HIGH |
| `CON-007` | S/B | Privacy notice lacks itemised personal data list, explicit purpose, withdrawal link, or published grievance/DPO contact | Section 5, Section 8(9), Rule 3, Rule 9 | settled | ₹50 Cr | MEDIUM |

---

## Domain C — Security Safeguards & Infrastructure (9 Checks)

| Check ID | Mode | What It Detects | DPDP Mapping | Certainty | Max Penalty | Default Severity |
|---|---|---|---|---|---|---|
| `SEC-001` | C | Sensitive PII column (`aadhaar`, `pan`, `bank_account`) stored as plaintext `VARCHAR`/`TEXT` with no encryption/masking layer | Section 8(5), Rule 6(1)(a) | settled | ₹250 Cr | CRITICAL |
| `SEC-002` | S | Weak/unsalted hash (`MD5`, `SHA1`) or hardcoded encryption key used on personal data | Section 8(5), Rule 6(1)(a) | settled | ₹250 Cr | HIGH |
| `SEC-003` | C | Hardcoded database credentials, API keys, or committed `.env` secrets in repository | Section 8(5), Rule 6(1)(a) | settled | ₹250 Cr | CRITICAL |
| `SEC-004` | C/D | Plaintext HTTP endpoint, disabled TLS verification (`verify=False`), or missing security headers/HttpOnly cookies | Section 8(5), Rule 6(1)(a) | settled | ₹250 Cr | MEDIUM |
| `SEC-005` | S/D | Missing authentication/authorization on PII route, or **Live IDOR** (User A fetches User B's KYC/PII record) | Section 8(5), Rule 6(1)(b) | settled | ₹250 Cr | CRITICAL |
| `SEC-006` | S/D | Over-broad API response (`SELECT *` or returning raw DB user object leaking Aadhaar/PAN/phone unnecessarily) | Section 8(4), Section 8(5) | interpretive | ₹250 Cr | HIGH |
| `SEC-007` | C | Dockerfile runs as `root` user or exposes database port directly to `0.0.0.0` with default credentials | Section 8(5), Rule 6(1)(b) | interpretive | ₹250 Cr | HIGH |
| `SEC-008` | C | Terraform/Cloud config defines public S3/object storage bucket (`public-read`) or unencrypted RDS/storage volume | Section 8(5), Rule 6(1)(a),(b) | settled | ₹250 Cr | CRITICAL |
| `SEC-009` | S/C | Debug mode enabled (`DEBUG=True`) or verbose error handler leaking stack traces containing personal data | Section 8(5), Rule 6 | settled | ₹250 Cr | HIGH |

---

## Domain D — Logging, Retention & Erasure (6 Checks)

| Check ID | Mode | What It Detects | DPDP Mapping | Certainty | Max Penalty | Default Severity |
|---|---|---|---|---|---|---|
| `LOG-001` | S | Personal data (`aadhaar`, `pan`, `phone`, `req.body`, `payload`) passed directly to `logger.*`, `print()`, or `console.log()` | Section 8(5), Rule 6(1)(a),(c) | settled | ₹250 Cr | CRITICAL |
| `LOG-002` | D | **Live Proof:** Synthetic Aadhaar/PAN/phone appears unmasked in Docker container stdout logs after API calls | Section 8(5), Rule 6(1)(a),(c) | settled | ₹250 Cr | CRITICAL |
| `LOG-003` | C | Log retention configured below 1 year (e.g., `rotate 7` in `logrotate.conf` or `retention_in_days < 365` in Terraform) | Rule 6(1)(e), Rule 8(3) | settled | ₹250 Cr | HIGH |
| `RET-001` | C | Personal data database tables lack retention TTL column, expiry job, or scheduled cleanup policy | Section 8(7), Rule 8 | settled | ₹50 Cr | MEDIUM |
| `RET-002` | S | Application lacks a hard-delete / erasure endpoint or only performs soft-delete (`is_deleted=True`) retaining raw PII | Section 8(7), Section 12(3) | settled | ₹50 Cr | HIGH |
| `RET-003` | D | **Live Proof:** After invoking Data Principal erasure (`DELETE /api/user/{id}`), PII record is still retrievable | Section 12(3), Rule 8 | settled | ₹50 Cr | CRITICAL |

---

## Domain E — Third-Party Sharing, AI/LLM Leaks & Cross-Border (4 Checks)

| Check ID | Mode | What It Detects | DPDP Mapping | Certainty | Max Penalty | Default Severity |
|---|---|---|---|---|---|---|
| `TP-001` | S/B | Personal data sent to third-party analytics/ad SDKs (Google Analytics, Meta Pixel, Mixpanel) or firing before consent | Section 6(1), Section 8(1) | settled | ₹50 Cr | HIGH |
| `TP-002` | S | **AI/LLM Leak:** Personal data fields passed into external LLM SDK calls (`openai`, `anthropic`, `genai`) without redaction | Section 8(1), Section 8(5) | interpretive | ₹250 Cr | CRITICAL |
| `TP-003` | C | Infrastructure IaC deploys personal data storage/compute outside India (e.g., `us-east-1`, `eu-west-1` instead of `ap-south-1` / `ap-south-2`) | Section 16, Rule 15 | interpretive | ₹50 Cr | MEDIUM |
| `TP-004` | S | Outbound webhook/partner-sync API transmits raw PII without verifying active consent or minimizing fields | Section 6, Section 8(2) | settled | ₹50 Cr | HIGH |

---

## Domain F — Children's Data, Rights & Breach Readiness (4 Checks)

| Check ID | Mode | What It Detects | DPDP Mapping | Certainty | Max Penalty | Default Severity |
|---|---|---|---|---|---|---|
| `CHD-001` | S | Onboarding code collects `dob`/`age` without an under-18 age gate or verifiable parental consent check | Section 9(1), Rules 10–12 | settled | ₹200 Cr | CRITICAL |
| `CHD-002` | D | **Live Proof:** Registration API accepts an under-18 date of birth (`2012-05-10`) without parental consent verification | Section 9(1), Rules 10–12 | settled | ₹200 Cr | CRITICAL |
| `RGT-001` | S | Missing Data Principal access/summary endpoint (`GET /api/user/data-summary`) or published Grievance Officer contact | Section 8(9), Section 11, Section 13 | settled | ₹50 Cr | LOW |
| `BR-001` | C | Missing incident-response / breach notification hook or runbook for immediate + 72-hour Data Protection Board reporting | Section 8(6), Rule 7 | settled | ₹200 Cr | HIGH |

---

## Top 6 Automated Deterministic Patch Templates (`fixer/templates/`)

Every patch generates a clean unified `.diff`, applies cleanly to `target-app/`, and flips the corresponding finding from `OPEN` (Red) to `RESOLVED` (Green) on re-scan:

1. **`PATCH-LOG-MASK` (`LOG-001` / `LOG-002`)** — Replaces raw `logger.info(f"...{payload.aadhaar}...")` with `mask_pii()` redaction helper.
2. **`PATCH-CONSENT-GATE` (`CON-001` / `CON-004` / `CON-005` / `TP-004`)** — Injects `require_active_consent(user_id, purpose)` FastAPI dependency on `/api/partner-sync` and `/api/kyc/verify`.
3. **`PATCH-AGE-GATE` (`CHD-001` / `CHD-002`)** — Adds deterministic age check (`age < 18` -> HTTP 403 requiring verifiable parental consent token) to `/api/auth/register`.
4. **`PATCH-TF-S3-LOCK` (`SEC-008` / `TP-003`)** — Sets `acl = "private"`, enables `server_side_encryption_configuration`, blocks public access, and switches AWS region to `ap-south-1` in `infra/main.tf`.
5. **`PATCH-LOG-RETENTION` (`LOG-003`)** — Updates `infra/logrotate.conf` from `rotate 7` to `rotate 365` and sets Terraform CloudWatch log retention to `365` days.
6. **`PATCH-LLM-REDACT` (`TP-002`)** — Wraps outbound LLM prompt payloads in `redact_pii_before_llm()` so Aadhaar/PAN/phone are stripped before leaving the service.
