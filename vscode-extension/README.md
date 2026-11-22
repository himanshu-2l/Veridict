# DPDP-Proof VS Code Extension

Real-time IDE compliance guardrails for India's **DPDP Act 2023 & Rules 2025**.

## Features
- **Live Red/Yellow Squiggles:** Maps backend, SQL, Terraform, Dockerfile, `.env`, and HTML violations directly to `file:line` with exact statutory sections and `₹ Crore` penalty bands.
- **One-Click Lightbulb Quick Fixes (`CodeActionProvider`):** Click the VS Code lightbulb on any flagged line (`PATCH-LOG-MASK`, `PATCH-CONSENT-GATE`, `PATCH-AGE-GATE`, `PATCH-TF-S3-LOCK`, etc.) to apply deterministic Red-to-Green `.diff` patches right inside your editor.
- **Offline Verhoeff Aadhaar Fallback:** Mathematically validates 12-digit Aadhaar numbers, PANs, unmasked logs, and US/EU Terraform regions even when `:8080` is offline.

## Quick Launch in VS Code
1. Open `vscode-extension/` in VS Code.
2. Press **`F5`** to open the Extension Development Host window.
3. Open `target-app/backend/main.py` and observe live diagnostics + lightbulb Quick Fixes.
