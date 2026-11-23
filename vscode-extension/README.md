# DPDP-Proof VS Code Extension v2.0 — Enterprise IDE Guardrail

Real-time **DPDP Act 2023 & DPDP Rules 2025** compliance linter, mathematical Indian PII checksum verifier, code-to-sink taint analyzer, side-by-side remediation diff viewer, and tamper-evident **Code Application Track** ledger inside VS Code.

---

## Key Capabilities (v2.0)

1. **Activity Bar Interactive Workbench & Live Code-to-Sink SVG Data Flow Graph (`dpdpProof.workbenchView`)**
   - Click the **DPDP-Proof Shield** icon in the VS Code Activity Bar to open the 3-tab compliance workbench:
     - **Tab 1 (`1. Flow & PBOM`)**: Renders a live **Vertical SVG Code-to-Sink Data Flow Mini-Map** showing **1. Code PII Sources** ➔ **2. Route Handler & Statutory Gates (S.6 Consent / S.9 Age)** ➔ **3A. DB & Log Sinks** and **3B. Cloud & 3rd-Party Analytics Sinks**. Clicking any node jumps directly to that line in the editor. Also displays the declared **Personal Data Inventory (PBOM)** extracted from Python/Pydantic, SQL DDL, Prisma, TypeScript interfaces, and HTML forms.
     - **Tab 2 (`2. Violations`)**: Displays every finding with DPDP statutory citation, maximum financial penalty (`Up to ₹250 Crore`), Source ➔ Sink taint trace, **Jump to Line**, **Preview Diff** (opens VS Code's native Side-by-Side Diff Viewer), and **Apply PATCH-*** buttons.
     - **Tab 3 (`3. App Track`)**: Real-time **Code Application Track Ledger** logging every remediation patch applied, score progression (`Before ➔ After`), statutory penalty exposure eliminated (`-₹250 Cr Risk`), inline Before/After code diff, and a verifiable **64-character SHA-256 Remediation Receipt**.

2. **Native Statutory Pillar TreeView (`dpdpProof.findingsTree`)**
   - Groups all workspace violations by DPDP Act 2023 statutory pillar (`Notice & Consent S.5/6`, `Security Safeguards S.8(5)`, `Children's Data S.9`, `Data Retention S.8(7)`, `Cross-Border & Cloud S.16`) with one-click jump-to-line navigation.

3. **Zero-False-Positive Mathematical Indian PII Checksum Verifiers (`dpdp_analyzer.js`)**
   - **Aadhaar (`DISC-001`)**: Full 12-digit UIDAI **Verhoeff D5 Dihedral Group** checksum verification.
   - **Income Tax PAN (`DISC-002`)**: 10-character pattern + 4th-character holder classification (`A/B/C/F/G/H/J/L/P/T`).
   - **GSTIN (`DISC-003`)**: 15-character state code (`01-38, 97, 99`) + embedded PAN + **Mod-36 check character** verification.
   - **UPI VPA (`DISC-004`)**: Validates `handle` against 68 official NPCI/PSP bank handles (`@okaxis`, `@ybl`, `@oksbi`, `@paytm`, `@icici`, etc.).

4. **In-Editor Ghost Text Decorations, CodeLens & Statutory Hover Cards**
   - **Inline Ghost Annotations**: Shows statutory risk badges at the end of violating lines (`⚡ DPDP [LOG-001] DPDP Act S.8(5) (Up to ₹250 Crore) · Quick Fix: PATCH-LOG-MASK`).
   - **CodeLens Actions**: Clickable `$(shield) DPDP [CHECK_ID]` | `$(wrench) Apply Fix (PATCH-*)` | `$(diff) Preview Diff` directly above violating code blocks.
   - **Rich Markdown Hover Cards**: Full statutory section, Schedule penalty cap, Source ➔ Sink taint path, and one-click Quick Fix command links.

5. **Real In-Buffer Code Transformations (`dpdp_patcher.js`)**
   - Works on **any open file buffer** via `WorkspaceEdit` (even when the `:8080` FastAPI engine is offline) and syncs with `:8080/api/patches/{id}/apply` when online:
     - `PATCH-LOG-MASK`: Wraps logged PII variables in `mask_pii(...)` and auto-injects the `def mask_pii` helper.
     - `PATCH-CONSENT-GATE`: Injects DPDP Act S.6(1) affirmative consent validation into route handlers.
     - `PATCH-AGE-GATE`: Injects DPDP Act S.9(1) & Rule 10 minor (`<18`) age & verifiable parental consent guard.
     - `PATCH-REDACT-PII`: Masks hardcoded Aadhaar, PAN, GSTIN, UPI VPA, and moves hardcoded secrets to `os.environ.get(...)`.
     - `PATCH-TF-S3-LOCK`: Pins Terraform cloud region to `ap-south-1` (Mumbai) and locks public S3 ACLs to `private`.
     - `PATCH-DARK-PATTERN-FIX`: Removes pre-ticked `checked` attributes from HTML/JSX consent inputs.
     - `PATCH-SQL-RETENTION`: Converts plaintext Aadhaar/PAN SQL columns to tokenized storage and adds `retention_expires_at` TTL.
     - `PATCH-DOCKER-NONROOT`: Injects non-root `USER dpdpuser` directive before `CMD`/`ENTRYPOINT`.
     - `PATCH-ANALYTICS-HASH`: Gates third-party analytics calls on explicit consent.
