# 05 — Anti-AI-Slop UI/UX Design Specification

## 1. Visual Philosophy
`DPDP-Proof` must look like a **serious, production-grade security and legal-engineering workbench** (think **Linear**, **Stripe Docs**, and **Datadog Security**), **never** like a generic AI-generated hackathon dashboard.

### Strictly Banned ("Anti-Slop Rules")
- **NO** purple, violet, indigo, or pink gradients anywhere.
- **NO** neon glow shadows, glassmorphism blur blobs, floating gradient orbs, or cyberpunk dark-mode clichés.
- **NO** decorative emojis in headings, sidebar items, KPI cards, or table headers (use crisp `16px` `lucide-react` stroke icons only).
- **NO** fake marketing hero sections, empty filler cards, or hardcoded dummy numbers. Every number on screen must come from live `/api/scans/latest` JSON.
- **NO** cluttered multi-chart walls. Maximum 2–3 focused visual blocks per viewport with generous whitespace.

---

## 2. Design Tokens (Light-First Technical Workbench)

### Color Palette
| Token | Hex | Usage |
|---|---|---|
| `--bg-canvas` | `#FAFAFA` | Main page canvas |
| `--bg-surface` | `#FFFFFF` | Cards, tables, drawers, top bar |
| `--bg-subtle` | `#F4F4F5` | Sidebar hover, table header, subtle pills |
| `--bg-code` | `#0F172A` | Code snippet blocks, unified `.diff` viewer, terminal logs |
| `--border-hairline` | `#E4E4E7` | All 1px borders (`border-zinc-200`) |
| `--text-primary` | `#09090B` | Headings, primary data values (`text-zinc-950`) |
| `--text-secondary` | `#52525B` | Labels, descriptions (`text-zinc-600`) |
| `--text-muted` | `#71717A` | Timestamps, metadata (`text-zinc-500`) |
| `--accent-primary` | `#0F172A` | Primary CTA buttons ("Run Full Audit", "Apply Patch & Re-Scan") — solid dark slate, crisp white text |
| `--accent-hover` | `#1E293B` | Primary button hover |

### Semantic Severity & Status Tokens (Muted & Authoritative)
| Level | Text / Dot | Badge Background | Badge Border |
|---|---|---|---|
| `CRITICAL` | `#B91C1C` | `#FEF2F2` | `#FECACA` |
| `HIGH` | `#B45309` | `#FFFBEB` | `#FDE68A` |
| `MEDIUM` | `#1D4ED8` | `#EFF6FF` | `#BFDBFE` |
| `LOW` | `#475569` | `#F8FAFC` | `#E2E8F0` |
| `PASS / RESOLVED` | `#047857` | `#ECFDF5` | `#A7F3D0` |

### Typography
- **UI Sans:** `Inter` (loaded via Google Fonts or local fallback `system-ui, sans-serif`).
- **Code / Evidence Mono:** `JetBrains Mono` (used for `file:line`, `check_id`, `Section 8(5)`, `₹250 Cr`, diffs, and terminal output).
- **Tabular Numerals:** Apply `tabular-nums` to every score, severity count, latency timer, and ₹ penalty figure.
- **Border Radius:** Tight and technical (`6px` cards, `4px` badges/buttons — never bubbly `24px` pill cards).

---

## 3. Application Shell & Navigation

- **Left Sidebar (`220px` fixed width, `#FFFFFF`, right border `1px solid #E4E4E7`):**
  - Top wordmark: crisp geometric shield mark (`18px` SVG) + **`DPDP-Proof`** + tiny mono version tag `v1.0`.
  - Exactly **5 navigation items**:
    1. `Overview` (Executive Risk & Penalty Exposure Ledger)
    2. `Findings` (Triage Table + Evidence Drawer)
    3. `Data Flow` (Interactive Source-to-Sink Graph)
    4. `Live Probe & Fix` (Runtime API Verifier + Red-to-Green Patcher)
    5. `Reports & PBOM` (PDF/SARIF/PBOM/Rule-7 Exports)
  - Bottom sidebar widget: Compact **DPDP Countdown Pill** (`May 13, 2027` enforcement deadline countdown in mono + `Local-First · Offline` status dot).

- **Top Header Bar (`56px` height, `#FFFFFF`, bottom border `1px solid #E4E4E7`):**
  - Left: Target selector pill (`target-app · KycPay FinTech`) + last scan timestamp & duration (`14.2s`).
  - Right: Two crisp action buttons:
    - Secondary (`border-zinc-300 bg-white`): `Run Live Probe`
    - Primary (`bg-zinc-950 text-white`): `Run Full Audit`

---

## 4. Screen-by-Screen Layout Specification

### View 1: Overview (Executive Risk & Penalty Exposure Ledger)
- **Top Metric Strip (4 equal bordered cards, 1px hairline, no shadows):**
  1. **Compliance Score:** Large tabular number (e.g., `28 / 100`) + Grade badge (`F` -> turns `B` after fix) + delta badge (`+58 after fix`).
  2. **Open Findings:** Total count + inline mono breakdown (`6 Crit · 8 High · 4 Med · 2 Low`).
  3. **Max Statutory Exposure:** `Up to ₹250 Cr` (highlighted in muted crimson, linked to DPDP Schedule).
  4. **Runtime Verification:** `0 / 6 Passing` (flips to `5 / 6 Passing` after fixes).
- **Main Two-Column Grid (60% / 40%):**
  - **Left — Statutory Penalty Exposure Ledger Table:** Clean horizontal bar/table grouping active violations by DPDP Act Schedule band (`Security Safeguards — Up to ₹250 Cr`, `Children's Data — Up to ₹200 Cr`, `Breach Readiness — Up to ₹200 Cr`, `Notice & Consent — Up to ₹50 Cr`) with exact finding count and click-to-filter.
  - **Right — Cross-Layer Coverage & Browser Probe Sync:** Shows findings by layer (`Frontend / Browser`, `Backend API`, `Database Schema`, `Infra / IaC`, `Third-Party / AI`) + live status of Chrome Extension telemetry.
- **Footer Disclaimer:** One quiet line in `12px text-zinc-500` stating this is an automated technical risk assessment, not formal legal counsel.

### View 2: Findings Triage + Slide-Over Evidence Drawer
- **Filter Bar:** Search input + Severity segmented filter (`All`, `Critical`, `High`, `Medium`, `Low`) + Layer dropdown + Status (`Open`, `Resolved`).
- **Dense, Scannable Table (7 columns):** `Severity` | `Check ID` (mono) | `Finding & Layer` | `Evidence (file:line)` (mono) | `DPDP Provision` | `Penalty Band` | `Status / Action`.
- **Right Slide-Over Evidence Drawer (`540px` wide when a row is clicked):**
  - Exact title, severity badge + deterministic `severity_reason`.
  - **Code Evidence Block (`#0F172A` surface):** File path header + highlighted line number + masked snippet.
  - **DPDP Legal Mapping Card:** Act Section, Rules 2025 reference, Obligation summary, Certainty badge (`Settled` / `Interpretive`), and Statutory Penalty Band.
  - **Dynamic Proof Box (if available):** Shows live HTTP probe result (`FAIL` / `PASS`) and masked runtime artifact.
  - **Remediation & Diff Preview:** If `patch_available: true`, renders the syntax-highlighted unified `.diff` (`-` red tint, `+` green tint) with a single **`Apply Patch & Re-Scan`** button.

### View 3: Interactive Source-to-Sink Data Flow Graph (React Flow)
- Full-height bordered canvas with subtle dot-grid background (`#E4E4E7`).
- **4 Left-to-Right Swimlane Columns:**
  1. `Data Sources` (Signup Form, KYC API, Browser Cookies)
  2. `Personal Data Elements` (`IN_AADHAAR`, `IN_PAN`, `IN_UPI`, `PHONE`, `DOB`)
  3. `Processing Services` (`kyc.py`, `auth.py`, `partner_sync.py`)
  4. `Sinks` (`PostgreSQL`, `App Logs`, `OpenAI LLM API`, `S3 Bucket`, `Analytics SDK`)
- **Edge Styling:** Compliant flows = thin slate line (`#94A3B8`). Violating flows = crisp red dashed animated line (`#DC2626`) with DPDP badge (`S.8(5)`).
- Clicking any red edge or node opens the exact Finding Evidence Drawer on the right.

### View 4: Live API Prober & Red-to-Green Fixer (Stage Demo Star)
- **Top Control Strip:** Target URL (`http://localhost:8000` — localhost-locked safety badge) + **`Run All 6 Live Probes`** button + **`Reset Target App`** button (reverts patches cleanly for repeated demos).
- **6 Live Runtime Test Cards (2x3 clean grid):**
  1. `CON-004` Consent Bypass Test (`POST /api/partner-sync` with `consent=false`)
  2. `CON-005` Consent Withdrawal Enforcement
  3. `RET-003` Erasure (DSAR) Verification (`DELETE` then `GET`)
  4. `CHD-002` Under-18 Minor Onboarding Gate (`dob: 2012-05-10`)
  5. `SEC-005` Cross-User IDOR / Excess PII Exposure
  6. `LOG-002` Live Docker Container Log PII Leak Check
  - Each card shows `FAIL` (red) or `PASS` (green), HTTP status, masked proof snippet, and a **`Preview & Apply Fix`** button if a patch exists.
- **Before vs. After Score Banner:** Appears once at least one patch is applied, showing crisp mono delta (`Score: 28 -> 84 · Criticals: 6 -> 1 · Live Probes: 0/6 -> 5/6`).

### View 5: Reports, PBOM & Breach Readiness
- **4 Clean Export Cards:**
  1. **Executive Compliance Report (PDF & HTML)** — One-click download + live preview.
  2. **Personal Data Bill of Materials (`pbom.json`)** — Interactive collapsible table of every data element, storage location, third-party/AI recipient, and triggered DPDP provision + JSON download.
  3. **GitHub Security SARIF (`report.sarif`)** — Downloadable SARIF 2.1.0 file + snippet showing CI integration.
  4. **Rule 7 Breach Intimation Draft (Markdown)** — Pre-filled immediate + 72-hour Data Protection Board incident notice populated automatically from detected Critical leaks.

---

## 5. Chrome Extension Side-Panel UI (`extension/`)
- Same crisp light-mode palette (`#FFFFFF` / `#FAFAFA`, `Inter` + `JetBrains Mono`, `1px solid #E4E4E7`).
- Compact `360px` side-panel showing:
  - Active tab URL + `Pre-Consent Audit` badge.
  - 3 live checks: **Pre-Consent Cookies/Trackers Fired**, **Consent Banner Dark Pattern ("Accept Only" / Missing Reject)**, **Missing Rule 3 Notice / Grievance Link**.
  - One button: **`Sync Findings to DPDP-Proof Dashboard`** (posts to `http://localhost:8080/api/browser-probe` and shows green confirmation).
