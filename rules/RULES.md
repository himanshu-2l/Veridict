# DPDP-Proof — DPDP Act 2023 & Rules 2025 Check Catalog

> **Hackasol 5.0 CS-01 Submission Deliverable**  
> Catalog version `1.0.0` · Generated 2026-11-22  
> Legal basis: DPDP Act, 2023 (enacted 11 August 2023) + DPDP Rules, 2025 (MeitY G.S.R. 846(E), 13 November 2025)  
> **Disclaimer:** Automated technical compliance assessment aligned to DPDP Act, 2023 & DPDP Rules, 2025. Indicates engineering risk bands, not formal legal counsel.

---

## Mode Legend

| Code | Meaning |
|------|---------|
| `S` | Static code / AST / Semgrep analysis |
| `C` | Config / IaC / Schema inspection |
| `D` | Dynamic API / Log runtime probe |
| `B` | Browser Extension probe |

---

## Summary: 45 Checks Across 6 Domains

| Domain | Checks |
|--------|--------|
| A — Personal Data Discovery & Indian Identifiers | 6 |
| B — Notice & Consent Enforcement | 8 |
| C — Security Safeguards & Infrastructure | 12 |
| D — Logging & Audit Trail | 3 |
| D — Retention & Erasure | 5 |
| E — Third-Party Sharing, AI/LLM Leaks & Cross-Border | 5 |
| F — Children's Data | 3 |
| F — Data Principal Rights | 2 |
| F — Breach Readiness | 1 |

---

## Domain A — Personal Data Discovery & Indian Identifiers

### `DISC-001` — Verhoeff-validated Aadhaar number exposed in code or fixtures

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(4), Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Data Fiduciary must protect personal data including sensitive identifiers from unnecessary disclosure. Hardcoded Aadhaar in source or test fixtures constitutes unprotected exposure of government-issued biometric linkage IDs.

**Remediation:** Remove all hardcoded Aadhaar numbers. Use synthetic Verhoeff-valid test fixtures generated at runtime (never committed). Store real Aadhaar encrypted at rest.

---

### `DISC-002` — Valid Indian PAN number hardcoded in source or fixtures

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** PAN is financial personal data whose exposure without necessity contravenes reasonable security safeguard obligations under Section 8(5).

**Remediation:** Remove hardcoded PANs from source code. Use environment variables or secrets manager. Mask PAN as ABCDE****F in any logs or API responses.

---

### `DISC-003` — GSTIN, IFSC code, or UPI VPA exposed in source or fixtures

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Financial identifiers including GSTIN, IFSC codes, and UPI VPAs constitute personal financial data whose unnecessary exposure in code is a safeguard failure.

**Remediation:** Remove UPI/GSTIN/IFSC from code and test fixtures. Use Presidio masking in all API responses referencing these identifiers.

---

### `DISC-004` — Indian mobile, email, DOB, passport, or voter ID exposed in source

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 4, Section 5 |
| **DPDP Rule Ref** | Rule 3 |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Purpose limitation requires personal data be collected only for specified, clear, and lawful purposes. Hardcoded contact or identity data signals inadequate data minimization practices.

**Remediation:** Replace inline personal data with parameterized test helpers or environment injection. Apply Presidio PII detection to CI scan pipeline.

---

### `DISC-005` — Database schema stores personal Indian identifiers in unprotected columns

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `C` |
| **Layer** | `config/schema` |
| **DPDP Act Section** | Section 8(4), Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Personal data stored in database columns must be protected with appropriate technical measures. Plain VARCHAR/TEXT columns for Aadhaar, PAN, or UPI with no encryption layer is a schema-level safeguard failure.

**Remediation:** Migrate sensitive columns to encrypted storage (AES-256-GCM at application layer or database TDE). Add a column-level encryption migration script.

---

### `DISC-006` — Personal data transmitted in URL query parameters

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Transmitting personal data (Aadhaar, PAN, phone) in URL parameters causes it to appear in server access logs, browser history, and proxy logs, constituting a safeguard failure.

**Remediation:** Move all personal data to request body (POST/PUT). Never pass Aadhaar, PAN, or phone as query parameters or URL path segments.

---

## Domain B — Notice & Consent Enforcement

### `CON-001` — API route collects personal data without checking consent artifact

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 5, Section 6(1) |
| **DPDP Rule Ref** | Rule 3, Rule 4 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | `PATCH-CONSENT-GATE` |

**Obligation:** Processing personal data without a valid consent artifact is unlawful under Section 6(1). Every data-collecting route must verify consent before processing.

**Remediation:** Inject a FastAPI dependency `require_active_consent(user_id, purpose)` on every route that collects or processes personal data. Reject with HTTP 403 if no valid consent record exists.

---

### `CON-002` — Consent record missing required metadata fields

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `S,C` |
| **Layer** | `config/schema` |
| **DPDP Act Section** | Section 6 |
| **DPDP Rule Ref** | Rule 3, Rule 4 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Rule 3 mandates consent notice include itemised data categories, purpose, withdrawal method, and grievance officer contact. Consent records must store timestamp, purpose_code, notice_version, and principal_id to prove lawful basis.

**Remediation:** Add columns: consent_timestamp TIMESTAMPTZ, purpose_code VARCHAR, notice_version VARCHAR, principal_id UUID. Enforce NOT NULL constraints on all four fields.

---

### `CON-003` — No consent withdrawal endpoint or UI trigger present

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 6(4) |
| **DPDP Rule Ref** | Rule 4 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Section 6(4) mandates withdrawal must be as easy as giving consent. The application must expose a discoverable withdrawal endpoint and link it from the consent UI.

**Remediation:** Add POST /api/consent/withdraw endpoint and link it prominently from the privacy notice / cookie banner UI.

---

### `CON-004` — Live proof: processing endpoint succeeds when consent is false or absent

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `D` |
| **Layer** | `dynamic/api` |
| **DPDP Act Section** | Section 6(1) |
| **DPDP Rule Ref** | Rule 4 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | `PATCH-CONSENT-GATE` |

**Obligation:** Section 6(1) requires explicit consent before processing. A runtime probe that demonstrates successful processing without consent is live proof of violation.

**Remediation:** The consent dependency injection check must run server-side before ANY data processing. Remove client-supplied consent bypass paths.

---

### `CON-005` — Live proof: partner sync succeeds after consent withdrawal

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `D` |
| **Layer** | `dynamic/api` |
| **DPDP Act Section** | Section 6(4) |
| **DPDP Rule Ref** | Rule 4 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | `PATCH-CONSENT-GATE` |

**Obligation:** Processing must immediately stop upon valid withdrawal. A probe confirming partner-sync continues after withdrawal is a live violation of Section 6(4).

**Remediation:** The consent gate must query the live consent_logs table on every request. Cache invalidation after withdrawal must be immediate.

---

### `CON-006` — Front-end consent UI is accept-only dark pattern

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S,B` |
| **Layer** | `static/frontend` |
| **DPDP Act Section** | Section 6(1) |
| **DPDP Rule Ref** | Rule 3 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Rule 3 requires consent notice to be clear and an equally prominent Reject option must exist alongside Accept. Accept-only banners constitute a dark pattern and do not constitute valid consent.

**Remediation:** Add a 'Reject' or 'Manage Preferences' button with equivalent visual prominence to the 'Accept' button. Record the rejection in consent_logs.

---

### `CON-007` — Privacy notice missing itemised data list or grievance contact

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `S,B` |
| **Layer** | `static/frontend` |
| **DPDP Act Section** | Section 5, Section 8(9) |
| **DPDP Rule Ref** | Rule 3, Rule 9 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Section 5 and Rule 3 require the notice to list each category of personal data collected, the specific purpose, and a published grievance / DPO contact. Vague descriptions ('cookies and analytics') do not satisfy this requirement.

**Remediation:** Update privacy notice to list each data type (Aadhaar, PAN, UPI, phone, email), purpose, retention period, withdrawal link, and Grievance Officer email/phone with response timelines.

---

### `CON-008` — Consent purpose not specific — bundled or vague purpose descriptions

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `S,C` |
| **Layer** | `static/code,config/schema` |
| **DPDP Act Section** | Section 5, Section 6(1) |
| **DPDP Rule Ref** | Rule 3 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Rule 3 requires consent to be for a specific, clear, and lawful purpose. Generic purposes like 'service provision' or 'business analytics' are insufficient. Each processing purpose must be enumerated separately.

**Remediation:** Define a purpose_code enum: KYC_VERIFICATION, CREDIT_SCORING, PARTNER_SHARE, ANALYTICS, MARKETING. Each consent grant must reference exactly one purpose code. Record purpose in consent_logs.purpose_code column.

---

## Domain C — Security Safeguards & Infrastructure

### `SEC-001` — Sensitive PII column stored as plaintext VARCHAR/TEXT

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `C` |
| **Layer** | `config/schema` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Rule 6(1)(a) mandates reasonable security safeguards proportionate to the sensitivity of personal data. Plaintext storage of Aadhaar, PAN, or bank account numbers is a direct violation of this obligation.

**Remediation:** Encrypt sensitive columns using AES-256-GCM at the application layer before insertion. Store only encrypted ciphertext + IV in VARCHAR/BYTEA column. Maintain a key rotation schedule.

---

### `SEC-002` — Weak/unsalted hash or hardcoded encryption key on personal data

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** MD5 and SHA-1 are cryptographically broken and do not constitute reasonable security safeguards. Hardcoded keys are exploitable and constitute a critical security gap under Rule 6(1)(a).

**Remediation:** Replace MD5/SHA1 with bcrypt/argon2 for passwords. Use AES-256-GCM with keys from a secrets manager (AWS KMS, HashiCorp Vault). Never hardcode keys.

---

### `SEC-003` — Hardcoded DB credentials or API keys committed to repository

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `C` |
| **Layer** | `config/infra` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Committed secrets enable unauthorized access to personal data stores. This is a direct and unambiguous security safeguard failure under Rule 6(1)(a).

**Remediation:** Rotate all exposed credentials immediately. Remove from repository history (git filter-repo). Inject secrets via CI/CD environment variables or a secrets manager. Add pre-commit secret scanning hooks (Gitleaks).

---

### `SEC-004` — Plaintext HTTP endpoint or disabled TLS verification

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `C,D` |
| **Layer** | `config/infra,static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Transmitting personal data over unencrypted channels directly violates the reasonable security safeguard requirement. Disabling TLS verification (verify=False) is equivalent to no TLS.

**Remediation:** Enforce HTTPS for all endpoints. Never pass verify=False to httpx/requests. Add HTTP→HTTPS redirect middleware. Set Strict-Transport-Security header.

---

### `SEC-005` — Missing authentication on PII route / live IDOR proof

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `S,D` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(b) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Rule 6(1)(b) mandates access controls on personal data systems. An API that returns any user's KYC record without authentication or authorization is an Insecure Direct Object Reference (IDOR) and a critical safeguard failure.

**Remediation:** Add JWT/Bearer authentication to all PII routes. Enforce ownership check: the authenticated user may only access their own record. Use FastAPI Depends(get_current_user) + ownership assertion.

---

### `SEC-006` — Overbroad API response leaking unmasked PII fields

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S,D` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(4), Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Data minimisation under Section 8(4) requires only the minimum necessary data to be returned. SELECT * or returning raw ORM objects exposes fields beyond what the client legitimately needs, violating data minimisation.

**Remediation:** Define explicit Pydantic response models with only required fields. Mask sensitive identifiers (Aadhaar -> XXXX-XXXX-9012, PAN -> ABCDE****F) in all API responses. Never use `SELECT *` in ORM queries.

---

### `SEC-007` — Dockerfile runs as root user or exposes DB port to 0.0.0.0

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `C` |
| **Layer** | `config/infra` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(b) |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Running containers as root or exposing database ports directly increases attack surface for personal data exfiltration. This is an infrastructure-level safeguard deficiency under Rule 6(1)(b).

**Remediation:** Add `USER appuser` after package installation in Dockerfile. Create a non-root system user. Bind database to 127.0.0.1 not 0.0.0.0. Remove DEBUG=True from production environment.

---

### `SEC-008` — Terraform defines public S3 bucket or unencrypted storage

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `C` |
| **Layer** | `config/infra` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a), Rule 6(1)(b) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | `PATCH-TF-S3-LOCK` |

**Obligation:** Public cloud storage of personal data without encryption is a critical infrastructure safeguard failure that could lead to mass personal data breach.

**Remediation:** Set acl = "private". Enable server_side_encryption_configuration with AES256 or aws:kms. Set block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets all to true.

---

### `SEC-009` — Debug mode enabled or verbose error handler leaking stack traces

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S,C` |
| **Layer** | `config/infra,static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Debug mode and verbose error handlers expose internal architecture, database structure, and potentially personal data in stack traces accessible to end users.

**Remediation:** Set DEBUG=False in production. Add a generic error handler that logs details internally but returns only a sanitized error ID to clients. Remove inline exception details from API responses.

---

### `SEC-010` — Missing CORS policy or overly permissive wildcard CORS

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `S,C` |
| **Layer** | `config/infra,static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(b) |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Wildcard CORS allows any origin to make authenticated requests to the API, bypassing browser same-origin protection for personal data endpoints.

**Remediation:** Replace allow_origins=["*"] with explicit allowlist of trusted origins. Set allow_credentials=True only for allowlisted origins. Add Vary: Origin header.

---

### `SEC-011` — Missing rate limiting on KYC or authentication endpoints

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(b) |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Absence of rate limiting on authentication and KYC endpoints allows credential stuffing and enumeration attacks against personal data stores.

**Remediation:** Add SlowAPI or similar rate limiting: 10 req/min on /api/auth/register, 5 req/min on /api/kyc/verify. Return HTTP 429 with Retry-After header.

---

### `SEC-012` — Missing input validation enabling injection via PII fields

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Insufficient input validation on personal data fields (Aadhaar, PAN, phone) enables SQL injection or format-string attacks that could lead to unauthorized access to personal data stores.

**Remediation:** Add Pydantic validators for all PII fields: Aadhaar (12-digit + Verhoeff), PAN ([A-Z]{5}[0-9]{4}[A-Z]), phone (+91 10-digit). Use parameterized queries only. Never interpolate user input directly into SQL strings.

---

## Domain D — Logging & Audit Trail

### `LOG-001` — Personal data passed directly to logger or print in source code

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a), Rule 6(1)(c) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | `PATCH-LOG-MASK` |

**Obligation:** Rule 6(1)(a) and (c) require masking/obfuscation of personal data before storage in logs. Passing raw Aadhaar, PAN, or phone to logger.info, print(), or console.log directly violates this obligation.

**Remediation:** Replace all `logger.info(f"...{payload.aadhaar}...")` with `logger.info(f"...{mask_pii(payload.aadhaar)}...")`. Implement a central `mask_pii()` utility that truncates/hashes sensitive identifiers.

---

### `LOG-002` — Live proof: Aadhaar/PAN/phone appears unmasked in Docker stdout

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `D` |
| **Layer** | `dynamic/log` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a), Rule 6(1)(c) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | `PATCH-LOG-MASK` |

**Obligation:** Runtime log inspection proving unmasked PII in container stdout is irrefutable evidence of a live logging safeguard violation.

**Remediation:** Apply PATCH-LOG-MASK. After patching, re-run the KYC endpoint and confirm Aadhaar/PAN no longer appear in `docker logs` output.

---

### `LOG-004` — Sensitive PII present in exception messages or error responses

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a), Rule 6(1)(c) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Exception messages containing personal data (e.g., f'User {aadhaar} not found') propagate PII into error logs, monitoring systems, and potentially HTTP responses, violating log safeguard obligations.

**Remediation:** Replace PII-containing exception messages with generic identifiers: raise ValueError(f'User {user_id} not found') instead of f'User {aadhaar} not found'. Add a global exception handler that strips PII from error details before logging.

---

## Domain D — Retention & Erasure

### `LOG-003` — Log retention configured below 1 year in logrotate or Terraform

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `C` |
| **Layer** | `config/infra` |
| **DPDP Act Section** | — |
| **DPDP Rule Ref** | Rule 6(1)(e), Rule 8(3) |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | `PATCH-LOG-RETENTION` |

**Obligation:** Rule 8(3) requires audit logs to be retained for periods sufficient for Data Protection Board investigations. Rotating logs after 7 days precludes breach investigation and is inconsistent with a 1-year minimum audit trail.

**Remediation:** Change logrotate.conf `rotate 7` to `rotate 365`. Set Terraform CloudWatch log group retention_in_days to 365. Compress old logs and ship to cold storage for cost-effective long-term retention.

---

### `RET-001` — Personal data tables missing retention TTL column or cleanup policy

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `C` |
| **Layer** | `config/schema` |
| **DPDP Act Section** | Section 8(7) |
| **DPDP Rule Ref** | Rule 8 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Section 8(7) requires personal data be erased when the purpose is fulfilled. Without a TTL column or automated cleanup job, personal data accumulates indefinitely in violation of storage limitation obligations.

**Remediation:** Add a `data_retention_expires_at TIMESTAMPTZ` column. Create a scheduled database job (pg_cron or Celery beat) that hard-deletes expired records and logs the deletion to an audit table.

---

### `RET-002` — Delete endpoint only soft-deletes, retaining raw PII in database

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(7), Section 12(3) |
| **DPDP Rule Ref** | Rule 8 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Section 12(3) gives Data Principals the right to erasure. Setting is_deleted=True while retaining Aadhaar/PAN/phone in the same row does not constitute erasure.

**Remediation:** Implement cryptographic shredding: NULL out all PII columns (or encrypt with a discarded key) before setting is_deleted=True. Add a hard-delete path for DSAR erasure requests that removes the row entirely.

---

### `RET-003` — Live proof: PII still accessible after erasure request

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `D` |
| **Layer** | `dynamic/api` |
| **DPDP Act Section** | Section 12(3) |
| **DPDP Rule Ref** | Rule 8 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** A runtime probe confirming that GET /api/users/{id} returns a full PII record after a deletion request is irrefutable proof of erasure obligation violation.

**Remediation:** After erasure, GET /api/users/{id} must return 404. The PII columns must be overwritten before the row is marked deleted. Re-probe to verify 404 response.

---

### `RET-004` — No data deletion on account closure or purpose fulfilment

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(7) |
| **DPDP Rule Ref** | Rule 8 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Personal data must be erased once the purpose for which it was collected is fulfilled. Applications without an automated erasure trigger on account closure or KYC completion violate Section 8(7).

**Remediation:** Implement a purpose-fulfilment hook: when KYC status transitions to VERIFIED, schedule erasure of raw Aadhaar/PAN within the retention period. Add Celery/APScheduler task for automated PII lifecycle management.

---

## Domain E — Third-Party Sharing, AI/LLM Leaks & Cross-Border

### `TP-001` — Third-party analytics SDK fires before user consent

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S,B` |
| **Layer** | `static/frontend` |
| **DPDP Act Section** | Section 6(1), Section 8(1) |
| **DPDP Rule Ref** | Rule 3 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Processing personal data via third-party analytics before explicit consent violates Section 6(1). Pre-consent tracker initialization is an unconditional consent bypass.

**Remediation:** Initialize analytics SDKs only after user consent is recorded. Gate all analytics.track() / gtag() / fbq() calls behind a consent check wrapper. Load third-party scripts dynamically post-consent only.

---

### `TP-002` — AI/LLM API called with unredacted personal data fields

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(1), Section 8(5) |
| **DPDP Rule Ref** | Rule 6(1)(a) |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹250 crore |
| **Patch Available** | `PATCH-LLM-REDACT` |

**Obligation:** Sending personal data (Aadhaar, PAN, phone) to external LLM services without redaction constitutes third-party personal data sharing without adequate safeguard assessment. This is interpretive given novel LLM usage patterns.

**Remediation:** Wrap all outbound LLM calls with `redact_pii_before_llm(prompt)` using Presidio anonymization. Never pass raw Aadhaar/PAN/phone in prompt strings. Log redacted versions only.

---

### `TP-003` — Infrastructure deploys personal data storage outside India

| Field | Value |
|-------|-------|
| **Severity** | 🟡 MEDIUM |
| **Mode** | `C` |
| **Layer** | `config/infra` |
| **DPDP Act Section** | Section 16 |
| **DPDP Rule Ref** | Rule 15 |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | `PATCH-TF-S3-LOCK` |

**Obligation:** Rule 15 (interpretive pending full notification) signals India data residency requirements for certain sensitive personal data. Deploying KYC data storage in us-east-1 instead of ap-south-1 creates data localization risk.

**Remediation:** Change Terraform provider region to ap-south-1 (Mumbai) or ap-south-2 (Hyderabad). Update S3 bucket region. Add data residency policy tag to all resources storing personal data.

---

### `TP-004` — Outbound webhook transmits raw PII without consent or field minimisation

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 6, Section 8(2) |
| **DPDP Rule Ref** | Rule 3 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | `PATCH-CONSENT-GATE` |

**Obligation:** Third-party data sharing must be gated on explicit, purpose-specific consent. Transmitting Aadhaar/PAN to a partner webhook without consent verification or field minimisation violates Section 8(2).

**Remediation:** Add a consent gate to the partner sync route. Only transmit the minimum necessary fields. Mask Aadhaar/PAN in partner payloads. Log the data transfer with purpose and recipient for audit.

---

### `TP-005` — Personal data shared with AI/ML model training without consent

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 6(1), Section 8(1) |
| **DPDP Rule Ref** | Rule 3, Rule 4 |
| **Legal Certainty** | `interpretive` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Using personal data to train or fine-tune ML models is a distinct processing purpose requiring explicit, separate consent. Reusing KYC data for model training without consent violates Section 6(1).

**Remediation:** Obtain explicit consent for 'AI Model Training' as a distinct purpose before including any personal data in training datasets. Use synthetic/anonymized data for model development wherever possible.

---

## Domain F — Children's Data

### `CHD-001` — Onboarding code collects DOB without under-18 age gate

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 9(1) |
| **DPDP Rule Ref** | Rule 10, Rule 11, Rule 12 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹200 crore |
| **Patch Available** | `PATCH-AGE-GATE` |

**Obligation:** Section 9(1) prohibits processing children's data without verifiable parental consent. Accepting DOB without an age gate or parental consent flow is a direct statutory violation.

**Remediation:** Add deterministic age gate: if age < 18, return HTTP 403 requiring verifiable parental consent token. Implement the parental consent verification flow (OTP to parent's registered mobile, or DigiLocker-based verification).

---

### `CHD-002` — Live proof: registration API accepts under-18 DOB without parental consent

| Field | Value |
|-------|-------|
| **Severity** | 🔴 CRITICAL |
| **Mode** | `D` |
| **Layer** | `dynamic/api` |
| **DPDP Act Section** | Section 9(1) |
| **DPDP Rule Ref** | Rule 10, Rule 11, Rule 12 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹200 crore |
| **Patch Available** | `PATCH-AGE-GATE` |

**Obligation:** Runtime probe proving a 2012-05-10 DOB is accepted without parental consent constitutes live proof of a Section 9(1) violation.

**Remediation:** After applying PATCH-AGE-GATE, re-probe: POST /api/auth/register with dob=2012-05-10 must return HTTP 403. Only a valid parental consent token should unlock registration for minors.

---

### `CHD-003` — Children's data processed without age-appropriate privacy notice

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `S,B` |
| **Layer** | `static/frontend` |
| **DPDP Act Section** | Section 9(1) |
| **DPDP Rule Ref** | Rule 10, Rule 12 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹200 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Rule 12 requires that where children's data is processed, the privacy notice must be presented in age-appropriate, simple language accessible to the child or their guardian.

**Remediation:** Add a separate simplified privacy notice for under-18 users and their parents. Display it in the parental consent flow. Avoid legal jargon in the children's notice. Have the notice reviewed by a DPO.

---

## Domain F — Data Principal Rights

### `RGT-001` — Missing data summary endpoint or grievance officer contact

| Field | Value |
|-------|-------|
| **Severity** | 🟢 LOW |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 8(9), Section 11, Section 13 |
| **DPDP Rule Ref** | Rule 9 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Section 11 grants Data Principals the right to access a summary of their personal data. Section 8(9) and Rule 9 require a published Grievance Officer contact with defined response timelines.

**Remediation:** Add GET /api/user/data-summary endpoint returning all personal data categories held, purpose, and retention period. Publish Grievance Officer name, email, and 30-day response SLA in privacy notice and API /api/privacy endpoint.

---

### `RGT-002` — No mechanism for Data Principal to correct inaccurate personal data

| Field | Value |
|-------|-------|
| **Severity** | 🟢 LOW |
| **Mode** | `S` |
| **Layer** | `static/code` |
| **DPDP Act Section** | Section 11, Section 12 |
| **DPDP Rule Ref** | Rule 9 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹50 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Section 12 grants Data Principals the right to correction and updation of inaccurate or incomplete personal data. Applications without a self-service data correction endpoint violate this right.

**Remediation:** Add PUT /api/user/profile endpoint allowing Data Principals to update their contact details. Add PATCH /api/user/kyc-correction for requesting correction of Aadhaar/PAN records (with re-verification). Log all corrections to an audit trail.

---

## Domain F — Breach Readiness

### `BR-001` — Missing breach notification hook or incident response runbook

| Field | Value |
|-------|-------|
| **Severity** | 🟠 HIGH |
| **Mode** | `C` |
| **Layer** | `config/infra` |
| **DPDP Act Section** | Section 8(6) |
| **DPDP Rule Ref** | Rule 7 |
| **Legal Certainty** | `settled` |
| **Max Penalty** | Up to ₹200 crore |
| **Patch Available** | Manual fix required |

**Obligation:** Rule 7 requires breach notification to the Data Protection Board within 72 hours of discovery. Without an automated breach detection hook or documented runbook, this timeline cannot be met.

**Remediation:** Add a breach_runbook.md documenting the 72-hour DPB notification procedure. Implement an automated alerting webhook (PagerDuty/SNS) triggered on anomalous PII access patterns. Include a Rule 7 breach notice template.

---


## Automated Patch Templates

| Patch ID | Covers | Description |
|----------|--------|-------------|
| `PATCH-LOG-MASK` | LOG-001, LOG-002 | Replaces raw PII in logger calls with `mask_pii_value()` helper |
| `PATCH-CONSENT-GATE` | CON-001, CON-004, CON-005, TP-004 | Injects `require_active_consent(user_id, purpose)` FastAPI dependency |
| `PATCH-AGE-GATE` | CHD-001, CHD-002 | Adds age < 18 → HTTP 403 gate requiring verifiable parental consent |
| `PATCH-TF-S3-LOCK` | SEC-008, TP-003 | Sets S3 ACL private, enables encryption, switches region to ap-south-1 |
| `PATCH-LOG-RETENTION` | LOG-003 | Updates logrotate.conf rotate 7 → 365 and Terraform retention_in_days → 365 |
| `PATCH-LLM-REDACT` | TP-002 | Wraps LLM prompt construction with `redact_pii_before_llm()` |

---

*Automated technical compliance assessment aligned to DPDP Act, 2023 & DPDP Rules, 2025.*  
*Indicates engineering risk bands, not formal legal counsel.*