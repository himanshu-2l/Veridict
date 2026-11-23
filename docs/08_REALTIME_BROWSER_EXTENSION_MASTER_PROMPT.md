# 08 — Real-Time Chrome Manifest V3 DPDP Inspector & Active Guardrail Prompt

Use this prompt to build, verify, or extend the **DPDP-Proof Chrome Manifest V3 Side-Panel Extension (`extension/`)** so that it solves the full Hackasol 5.0 `CS-01` problem statement in real time on any web application (`http://localhost:8000` and live production sites).

---

## Core Problem Being Solved

Traditional cookie-banner checkers only inspect static HTML after page load. Under India's **DPDP Act, 2023** & **DPDP Rules, 2025**, compliance requires verifying **what the application actually does with personal data in real time**:
1. **What personal data the page collects** (form inputs, typed fields, hidden inputs, autofill, minor `<18` DOB without verifiable parental consent under `Section 9`).
2. **Where that data is sent or stored in real time** (`window.fetch`, `XMLHttpRequest`, `navigator.sendBeacon`, `localStorage`, `sessionStorage`, `document.cookie`, and canvas fingerprinting) — including beacons fired in `<head>` at `document_start` before consent (`TP-001`, `CON-004`).
3. **Whether the consent UI uses dark patterns** (`CON-006`: Accept-Only banners, visual button size/contrast asymmetry, pre-ticked checkboxes) or omits **Rule 3** disclosures (`CON-007`: itemized data & purpose, withdrawal route, Grievance Officer / DPO contact, Eighth Schedule languages).
4. **How every browser event maps to backend/frontend code (`file:line`) and deterministic remediation patches** (`PATCH-AGE-GATE`, `PATCH-LOG-MASK`, `PATCH-CONSENT-GATE`).

---

## Architecture & File Specifications

### 1. `extension/manifest.json` (Manifest V3 Dual-World Setup)
- Declare two content script registrations running at `"run_at": "document_start"`:
  1. **`page_hook.js` (`"world": "MAIN"`)**: Executes directly in the page's main JS context before `<head>` scripts run, monkey-patching `window.fetch`, `XMLHttpRequest.prototype.open/send`, `navigator.sendBeacon`, `Storage.prototype.setItem`, `HTMLCanvasElement.prototype.toDataURL`, and `document.cookie`.
  2. **`content.js` (`"world": "ISOLATED"`)**: Listens to `window.postMessage` events from `page_hook.js`, monitors live DOM form inputs (`input`, `change`, `submit` events + `MutationObserver`), performs quantitative Dark Pattern & Rule 3 audits, renders on-page DOM highlights / live Rule 3 compliant banner injection, and streams events to `background.js` / `sidepanel.js`.

### 2. `extension/page_hook.js` (`world: "MAIN"`, `document_start`)
- **Indian & General PII Recognizer in JS:**
  - Mathematical **Verhoeff checksum** for 12-digit Aadhaar (`IN_AADHAAR`), **PAN** (`[A-Z]{5}[0-9]{4}[A-Z]` with 4th-char entity code check), **GSTIN**, **UPI VPA**, **IFSC**, **Indian Mobile (`+91`)**, **Email**, **Full Name**, and **Minor DOB (`<18` years calculation -> `MINOR_DOB_UNDER_18`)**.
  - Always redact detected values (`XXXX-XXXX-4152`, `ABCPE****F`, `+91******3210`) before emitting telemetry.
- **Real-Time Interceptors:**
  - `window.fetch`: Inspect request URL, method, and body before and after execution. Flag 3rd-party tracker beacons (`analytics.thirdparty-tracker.com`, GA4, Meta Pixel, Mixpanel, Segment, CleverTap) and API endpoints (`/api/auth/register`, `/api/kyc/verify`, `/api/partner-sync`) carrying PII.
  - **Active Pre-Consent Shield Mode (`window.__DPDP_SHIELD_ENABLED__`)**: When toggled ON from the Side Panel, actively block unconsented 3rd-party tracker `fetch`/`XHR`/`sendBeacon` requests and emit a `BLOCKED` event to the Side Panel live feed.
  - `XMLHttpRequest` & `navigator.sendBeacon`: Inspect outbound payloads and URLs.
  - `localStorage.setItem` & `sessionStorage.setItem`: Detect plaintext PII or tokens written to browser storage (`SEC-001`).
  - `HTMLCanvasElement.prototype.toDataURL`: Detect silent canvas fingerprinting prior to consent (`TP-001`).

### 3. `extension/content.js` (`world: "ISOLATED"`, `document_start`)
- **Live Form & Input Personal Data Scanner (`scanFormInputs()`):**
  - Inspects every `<input>`, `<textarea>`, and `<select>` on the page (via `label`, `id`, `name`, `placeholder`, and current `.value`).
  - Attach `input`, `change`, and `submit` listeners (debounced `80ms`) so the moment a user types or edits Aadhaar, PAN, DOB, UPI, Mobile, or Email on the website, the Side Panel's **"Live Data Collected by Page"** matrix updates in real time!
  - Checks if any DOB field evaluates to age `< 18` without a parental consent field (`CHD-001` / `CHD-002` — Section 9(1), up to `₹200 Cr`).
  - Checks if forms collecting PII lack an affirmative un-checked consent checkbox (`CON-001` / `CON-002` — Section 6(1), up to `₹50 Cr`).
- **Live DOM Remediation Preview (`DPDP_INJECT_RULE3_BANNER`):**
  - One click in the Side Panel replaces the target page's non-compliant "Accept All" dark-pattern banner with an interactive, compliant **DPDP Rule 3 Multilingual (English / हिन्दी / தமிழ்) Consent Banner** featuring symmetric Accept/Reject buttons, itemized PBOM data categories, DPO email, and a working Withdraw Consent trigger.

### 4. `extension/sidepanel.html`, `sidepanel.css`, `sidepanel.js`
- **Swiss Light-Mode Technical Workbench (`#FAFAFA` canvas, `#FFFFFF` cards, `1px solid #E4E4E7`, `Inter` + `JetBrains Mono`, zero emojis).**
- **4 Live Interactive Sections:**
  1. **Header & Active Controls:** Pulsing `LIVE` status dot, Page Compliance Score (`0–100`), **Pre-Consent Shield Toggle** (Block Trackers), **Highlight DOM** button, **Fix Banner on Page (Rule 3)** button, and **Sync All to Dashboard (`:8080`)**.
  2. **Tab 1 — Live Data & Stream (`Vertical SVG Flow Mini-Map + Form Inventory + Outbound Feed`):**
     - **Vertical Live Source-to-Sink SVG Data-Flow Mini-Map:** Fits the 340px vertical Side Panel natively (zero external libraries). Renders 3 stacked tiers (`1. DOM Collection Sources` -> `2. Browser JS & Storage Runtime` -> `3A. 1st-Party API Sinks` & `3B. 3rd-Party Tracker Sinks`) connected by animated dashed red SVG paths (`#DC2626`) with DPDP section pills (`S.6(1)`, `S.8(5)`, `S.9(1)`). When `Shield: ON` is toggled, the 3rd-party and minor-PII flow paths dynamically turn green (`#15803D`) with a `BLOCKED` badge. Includes a 1-click **"Open Full 4-Column Graph (:5173)"** button.
     - **Form & Input Inventory:** Real-time table of every personal data field currently present or being typed on the page (`Field`, `PII Type`, `Masked Value`, `Consent Gate Status`, `DPDP Section`). Updates live on every keystroke!
  3. **Tab 2 — Live Outbound Stream (`Fetch / XHR / Storage / Cookie Feed`):** Chronological real-time event stream showing `METHOD + URL`, `INTERCEPTED` vs `BLOCKED`, detected PII badges (`IN_AADHAAR`, `IN_PAN`, `MINOR_DOB`), and destination classification (`First-Party API` vs `3rd-Party Tracker`).
  4. **Tab 3 — DPDP Violations & Code Fixes:** Lists all triggered DPDP checks (`TP-001`, `CON-006`, `CON-007`, `CHD-002`, `LOG-002`, `CON-001`) with statutory penalty bands (`₹250 Cr`, `₹200 Cr`, `₹50 Cr`), mapped source `file:line`, and **One-Click Apply Backend Fix (`PATCH-*`)** buttons calling `http://127.0.0.1:8080/api/patches/{id}/apply`.
