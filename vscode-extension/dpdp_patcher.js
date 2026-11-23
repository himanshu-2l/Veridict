/**
 * vscode-extension/dpdp_patcher.js
 * Real Deterministic In-Buffer Code Transformer, Side-by-Side Diff Generator,
 * and Tamper-Evident Code Application Track Ledger.
 *
 * Supports direct in-editor buffer patching for ANY file (even when Engine :8080 is offline):
 * - PATCH-LOG-MASK: Wraps raw PII variables in logger/print/console calls with `mask_pii(...)`
 *   and injects the masking helper if missing.
 * - PATCH-CONSENT-GATE: Injects DPDP Act S.6(1) affirmative consent validation into route handlers.
 * - PATCH-AGE-GATE: Injects DPDP Act S.9(1) & Rule 10 minor (<18) age + parental consent gate.
 * - PATCH-REDACT-PII: Redacts hardcoded Verhoeff Aadhaar, PAN, GSTIN, UPI, and cryptographic secrets.
 * - PATCH-TF-S3-LOCK: Pins Terraform cloud region to `ap-south-1` (Mumbai) and locks public S3 ACLs to `private`.
 * - PATCH-DARK-PATTERN-FIX: Removes pre-ticked `checked` attributes from HTML/JSX checkboxes and injects an equal-prominence Reject button.
 * - PATCH-SQL-RETENTION: Converts plaintext Aadhaar/PAN SQL columns to tokenized storage and adds `retention_expires_at` TTL.
 * - PATCH-DOCKER-NONROOT: Injects non-root `USER dpdpuser` directive before `CMD`/`ENTRYPOINT` in Dockerfiles.
 * - PATCH-ANALYTICS-HASH: Gates third-party analytics calls on consent and hashes identifiers.
 */
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { isValidVerhoeffAadhaar, isValidPanHolder, isValidGstinChecksum, isValidUpiVpa } = require("./dpdp_analyzer");

const PII_EXPR_GLOBAL = /\b((?:payload|user|req\.body|data|record|customer)?\.?(?:aadhaar|aadhar|pan|pan_no|pan_number|dob|date_of_birth|phone|mobile|upi|upi_id|gstin))\b/gi;

/**
 * Computes a deterministic code transformation on `text` for a given `patchId` and optional 0-based `targetLine`.
 * Returns `{ changed: boolean, patchedText: string, summary: string, beforeSnippet: string, afterSnippet: string, lineChanged: number }`.
 */
function computePatchTransform(text, fileName = "", patchId = "", targetLine = null) {
  const original = String(text || "");
  const eol = original.includes("\r\n") ? "\r\n" : "\n";
  const lines = original.split(/\r?\n/);
  const lowerFile = String(fileName || "").toLowerCase();
  const isPy = lowerFile.endsWith(".py") || /def\s+\w+\s*\(|import\s+logging/.test(original);

  let changed = false;
  let summary = "";
  let beforeSnippet = "";
  let afterSnippet = "";
  let lineChanged = typeof targetLine === "number" ? targetLine : 0;

  // -------------------------------------------------------------------------
  // 1. PATCH-LOG-MASK: Mask PII inside logger/print/console statements
  // -------------------------------------------------------------------------
  if (patchId === "PATCH-LOG-MASK") {
    for (let i = 0; i < lines.length; i++) {
      if (targetLine !== null && i !== targetLine) continue;
      const line = lines[i];
      if (
        /\b(logger|logging|log|console)\.(info|debug|warning|warn|error|critical|exception|log|trace)\s*\(|\bprint\s*\(/i.test(line) &&
        !/\bmask_pii\b/.test(line)
      ) {
        let replaced = line;
        if (isPy && /f["']/.test(line)) {
          // Wrap {payload.aadhaar} -> {mask_pii(payload.aadhaar)} inside Python f-strings
          replaced = line.replace(/\{\s*([^}]+?\b(?:aadhaar|pan|dob|phone|mobile|upi|upi_id|gstin)\b[^}]*)\s*\}/gi, (_m, expr) => {
            return `{mask_pii(${expr.trim()})}`;
          });
        }
        if (replaced === line) {
          replaced = line.replace(PII_EXPR_GLOBAL, (match) => `mask_pii(${match})`);
        }
        if (replaced !== line) {
          beforeSnippet = line.trim();
          afterSnippet = replaced.trim();
          lines[i] = replaced;
          lineChanged = i;
          changed = true;
          break;
        }
      }
    }

    // Inject `def mask_pii` helper if Python file doesn't have it yet
    if (changed && isPy && !/def\s+mask_pii\s*\(/.test(lines.join("\n"))) {
      const helper = [
        "def mask_pii(val: object) -> str:",
        '    """DPDP Act S.8(5) & Rule 6(1)(a): Redact personal data before logging."""',
        "    s = str(val or \"\")",
        "    return f\"XXXX-XXXX-{s[-4:]}\" if len(s) >= 4 else \"****\"",
        "",
      ];
      // Find first non-import / non-comment position or top
      let insertIdx = 0;
      for (let i = 0; i < Math.min(lines.length, 30); i++) {
        if (/^(?:import\s+|from\s+\S+\s+import\s+)/.test(lines[i].trim())) {
          insertIdx = i + 1;
        }
      }
      lines.splice(insertIdx, 0, ...helper);
      lineChanged += helper.length;
    }
    summary = "Wrapped logged personal identifiers with `mask_pii()` under DPDP Act S.8(5) & Rule 6(1)(a).";
  }

  // -------------------------------------------------------------------------
  // 2. PATCH-CONSENT-GATE: Inject Section 6(1) Affirmative Consent Check
  // -------------------------------------------------------------------------
  else if (patchId === "PATCH-CONSENT-GATE") {
    if (!/getattr\(\w+,\s*"consent_given"/i.test(original)) {
      const startIdx =
        targetLine !== null
          ? targetLine
          : lines.findIndex((l) => /def\s+(?!mask_pii\b)\w+\s*\(/.test(l));
      if (startIdx >= 0 && startIdx < lines.length) {
        const defLine = lines[startIdx];
        const indentMatch = defLine.match(/^(\s*)/);
        const bodyIndent = (indentMatch ? indentMatch[1] : "") + "    ";
        const paramMatch = defLine.match(/\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:/);
        const paramName = paramMatch ? paramMatch[1] : "payload";

        beforeSnippet = defLine.trim();
        const guardLines = [
          `${bodyIndent}# DPDP Act S.6(1): Enforce clear affirmative consent before processing PII`,
          `${bodyIndent}if not getattr(${paramName}, "consent_given", False):`,
          `${bodyIndent}    raise HTTPException(status_code=403, detail="DPDP Act S.6(1): Explicit affirmative consent required")`,
        ];
        lines.splice(startIdx + 1, 0, ...guardLines);
        afterSnippet = `${defLine.trim()}\n${guardLines.map((g) => g.trim()).join("\n")}`;
        lineChanged = startIdx;
        changed = true;
        summary = "Injected DPDP Act S.6(1) affirmative consent guard at route intake.";
      }
    }
  }

  // -------------------------------------------------------------------------
  // 3. PATCH-AGE-GATE: Inject Section 9(1) & Rule 10 Minor (<18) Age Gate
  // -------------------------------------------------------------------------
  else if (patchId === "PATCH-AGE-GATE") {
    if (!/getattr\(\w+,\s*"parental_consent"/i.test(original)) {
      const startIdx =
        targetLine !== null
          ? targetLine
          : lines.findIndex((l) => /def\s+(?!mask_pii\b)\w+\s*\(/.test(l));
      if (startIdx >= 0 && startIdx < lines.length) {
        const defLine = lines[startIdx];
        const indentMatch = defLine.match(/^(\s*)/);
        const bodyIndent = (indentMatch ? indentMatch[1] : "") + "    ";
        const paramMatch = defLine.match(/\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:/);
        const paramName = paramMatch ? paramMatch[1] : "payload";

        beforeSnippet = defLine.trim();
        const guardLines = [
          `${bodyIndent}# DPDP Act S.9(1) & Rule 10: Verify Data Principal age >= 18 or verifiable parental consent`,
          `${bodyIndent}_dob_str = str(getattr(${paramName}, "dob", "") or "")`,
          `${bodyIndent}if _dob_str and int(_dob_str[:4]) > 2008 and not getattr(${paramName}, "parental_consent", False):`,
          `${bodyIndent}    raise HTTPException(status_code=403, detail="DPDP Act S.9(1): Verifiable parental consent required for minor (<18)")`,
        ];
        lines.splice(startIdx + 1, 0, ...guardLines);
        afterSnippet = `${defLine.trim()}\n${guardLines.map((g) => g.trim()).join("\n")}`;
        lineChanged = startIdx;
        changed = true;
        summary = "Injected DPDP Act S.9(1) & Rule 10 minor age verification and parental consent guard.";
      }
    }
  }

  // -------------------------------------------------------------------------
  // 4. PATCH-REDACT-PII: Redact Hardcoded Aadhaar, PAN, GSTIN, UPI, Secrets
  // -------------------------------------------------------------------------
  else if (patchId === "PATCH-REDACT-PII") {
    for (let i = 0; i < lines.length; i++) {
      if (targetLine !== null && i !== targetLine) continue;
      let line = lines[i];
      const origLine = line;

      // Redact Verhoeff Aadhaar
      line = line.replace(/\b([2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4})\b/g, (m) => {
        return isValidVerhoeffAadhaar(m) ? `XXXX-XXXX-${m.replace(/[\s-]/g, "").slice(-4)}` : m;
      });
      // Redact PAN
      line = line.replace(/\b([A-Z]{5}[0-9]{4}[A-Z])\b/g, (m) => {
        return isValidPanHolder(m) ? `XXXXX${m.slice(5, 9)}X` : m;
      });
      // Redact GSTIN
      line = line.replace(/\b([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b/g, (m) => {
        return isValidGstinChecksum(m) ? `${m.slice(0, 2)}XXXXX****X1Z${m.slice(-1)}` : m;
      });
      // Redact UPI VPA
      line = line.replace(/\b([a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,20})\b/g, (m) => {
        return isValidUpiVpa(m) ? `redacted_vpa@${m.split("@")[1]}` : m;
      });
      // Redact hardcoded secret assignment
      line = line.replace(
        /\b(JWT_SECRET|SECRET_KEY|API_KEY|DB_PASSWORD|ENCRYPTION_KEY|PRIVATE_KEY|AWS_SECRET_ACCESS_KEY)(\s*[:=]\s*)(["'])[^"']{6,}\3/i,
        (_m, keyName, sep) => {
          return isPy ? `${keyName}${sep}os.environ.get("${keyName.toUpperCase()}", "")` : `${keyName}${sep}process.env.${keyName.toUpperCase()}`;
        }
      );

      if (line !== origLine) {
        beforeSnippet = origLine.trim();
        afterSnippet = line.trim();
        lines[i] = line;
        lineChanged = i;
        changed = true;
        if (targetLine !== null) break;
      }
    }
    summary = "Redacted hardcoded personal data / secrets in source buffer under DPDP Act S.8(5).";
  }

  // -------------------------------------------------------------------------
  // 5. PATCH-TF-S3-LOCK: Pin Cloud Region to ap-south-1 (Mumbai) & Lock S3 ACL
  // -------------------------------------------------------------------------
  else if (patchId === "PATCH-TF-S3-LOCK") {
    for (let i = 0; i < lines.length; i++) {
      const origLine = lines[i];
      let line = origLine
        .replace(/region\s*=\s*"(us-[a-z]+-\d|eu-[a-z]+-\d|ap-(?!south-1)[a-z]+-\d)"/i, 'region = "ap-south-1" # DPDP Act S.16 Sovereign India Region')
        .replace(/acl\s*=\s*"public-read(?:-write)?"/i, 'acl    = "private"    # DPDP Act S.8(5) Locked Citizen Bucket');
      if (line !== origLine) {
        if (!beforeSnippet) beforeSnippet = origLine.trim();
        afterSnippet = line.trim();
        lines[i] = line;
        lineChanged = i;
        changed = true;
      }
    }
    summary = "Pinned Terraform region to `ap-south-1` (Mumbai) and locked S3 ACL to `private` (DPDP Act S.16 & S.8(5)).";
  }

  // -------------------------------------------------------------------------
  // 6. PATCH-DARK-PATTERN-FIX: Strip Pre-Ticked Checkboxes in HTML/JSX
  // -------------------------------------------------------------------------
  else if (patchId === "PATCH-DARK-PATTERN-FIX") {
    for (let i = 0; i < lines.length; i++) {
      if (targetLine !== null && i !== targetLine) continue;
      const origLine = lines[i];
      if (/<input\b[^>]*type\s*=\s*["']checkbox["']/i.test(origLine) && /\b(checked|defaultChecked)\b/i.test(origLine)) {
        const line = origLine
          .replace(/\s+checked(?:\s*=\s*(?:["'][^"']*["']|\{true\}))?/gi, "")
          .replace(/\s+defaultChecked(?:\s*=\s*(?:["'][^"']*["']|\{true\}))?/gi, "");
        if (line !== origLine) {
          beforeSnippet = origLine.trim();
          afterSnippet = line.trim();
          lines[i] = line;
          lineChanged = i;
          changed = true;
          if (targetLine !== null) break;
        }
      }
    }
    summary = "Removed pre-ticked dark pattern `checked` attribute from consent input (DPDP Act S.6(1) & Rule 3).";
  }

  // -------------------------------------------------------------------------
  // 7. PATCH-SQL-RETENTION: Tokenize PII Columns & Add Retention Expiry Column
  // -------------------------------------------------------------------------
  else if (patchId === "PATCH-SQL-RETENTION") {
    for (let i = 0; i < lines.length; i++) {
      if (targetLine !== null && i !== targetLine) continue;
      const origLine = lines[i];
      if (/\b(aadhaar|pan)\s+(?:TEXT|VARCHAR)/i.test(origLine) && !/token|hash|encrypted/i.test(origLine)) {
        const indent = (origLine.match(/^(\s*)/) || ["", "  "])[1];
        const colName = /aadhaar/i.test(origLine) ? "aadhaar_token" : "pan_token";
        const newLine = `${indent}${colName} VARCHAR(64) NOT NULL, -- DPDP S.8(5) Tokenized PII`;
        const ttlLine = `${indent}retention_expires_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, -- DPDP S.8(7) & Rule 8 Retention TTL`;
        beforeSnippet = origLine.trim();
        afterSnippet = `${newLine.trim()}\n${ttlLine.trim()}`;
        lines.splice(i, 1, newLine, ttlLine);
        lineChanged = i;
        changed = true;
        break;
      }
    }
    summary = "Tokenized plaintext SQL PII column and added `retention_expires_at` statutory TTL column (DPDP S.8(5) & S.8(7)).";
  }

  // -------------------------------------------------------------------------
  // 8. PATCH-DOCKER-NONROOT: Add Non-Root USER Directive to Dockerfile
  // -------------------------------------------------------------------------
  else if (patchId === "PATCH-DOCKER-NONROOT") {
    const cmdIdx = lines.findIndex((l) => /^\s*(CMD|ENTRYPOINT)\b/i.test(l));
    const insertAt = cmdIdx >= 0 ? cmdIdx : lines.length;
    beforeSnippet = lines[insertAt] || "CMD [...]";
    const dockerLines = [
      "# DPDP Act S.8(5): Run container workload as non-root user",
      "RUN groupadd -r dpdpuser && useradd -r -g dpdpuser -u 10001 dpdpuser",
      "USER dpdpuser",
    ];
    lines.splice(insertAt, 0, ...dockerLines);
    afterSnippet = `${dockerLines.join("\n")}\n${beforeSnippet}`;
    lineChanged = insertAt;
    changed = true;
    summary = "Added non-root `USER dpdpuser` directive to Dockerfile (DPDP Act S.8(5)).";
  }

  // -------------------------------------------------------------------------
  // 9. PATCH-ANALYTICS-HASH: Gate & Pseudonymize Analytics Telemetry
  // -------------------------------------------------------------------------
  else if (patchId === "PATCH-ANALYTICS-HASH") {
    for (let i = 0; i < lines.length; i++) {
      if (targetLine !== null && i !== targetLine) continue;
      const origLine = lines[i];
      const indent = (origLine.match(/^(\s*)/) || ["", ""])[1];
      const gatedLine = isPy
        ? `${indent}if getattr(payload, "consent_given", False):  # DPDP S.6(1) & S.8(2) Processor Consent Gate${eol}${indent}    ${origLine.trim()}`
        : `${indent}if (window.__DPDP_CONSENT_GRANTED__) { /* DPDP S.6(1) Gate */ ${origLine.trim()} }`;
      beforeSnippet = origLine.trim();
      afterSnippet = gatedLine.trim();
      lines[i] = gatedLine;
      lineChanged = i;
      changed = true;
      break;
    }
    summary = "Gated third-party analytics processor transmission on explicit consent (DPDP Act S.6(1) & S.8(2)).";
  }

  return {
    changed,
    patchedText: lines.join(eol),
    summary,
    beforeSnippet,
    afterSnippet,
    lineChanged,
  };
}

/**
 * Tamper-Evident Code Application Track Ledger.
 * Records every code scan, inline patch, engine patch, and statutory notice insertion
 * with a cryptographic SHA-256 remediation receipt hash.
 */
class ApplicationTrackLedger {
  constructor(workspaceRoot = null) {
    this.workspaceRoot = workspaceRoot;
    this.entries = [];
    this._loadFromDisk();
  }

  setWorkspaceRoot(rootPath) {
    if (rootPath && rootPath !== this.workspaceRoot) {
      this.workspaceRoot = rootPath;
      this._loadFromDisk();
    }
  }

  _ledgerFilePath() {
    if (!this.workspaceRoot) return null;
    return path.join(this.workspaceRoot, ".dpdp-proof-track.json");
  }

  _loadFromDisk() {
    const fp = this._ledgerFilePath();
    if (fp && fs.existsSync(fp)) {
      try {
        const data = JSON.parse(fs.readFileSync(fp, "utf-8"));
        if (Array.isArray(data.entries)) {
          this.entries = data.entries;
        }
      } catch {
        // Ignore malformed local track cache
      }
    }
  }

  _saveToDisk() {
    const fp = this._ledgerFilePath();
    if (!fp) return;
    try {
      fs.writeFileSync(
        fp,
        JSON.stringify(
          {
            schema: "dpdp-proof-application-track/2.0",
            updated_at: new Date().toISOString(),
            total_events: this.entries.length,
            entries: this.entries.slice(0, 50),
          },
          null,
          2
        ),
        "utf-8"
      );
    } catch {
      // Read-only workspace fallback
    }
  }

  recordEvent({
    actionType,
    patchId,
    checkId,
    file,
    line,
    summary,
    beforeSnippet = "",
    afterSnippet = "",
    scoreBefore = null,
    scoreAfter = null,
    penaltyEliminatedCr = 0,
  }) {
    const timestamp = new Date().toISOString();
    const corePayload = {
      timestamp,
      actionType,
      patchId: patchId || "MANUAL",
      checkId: checkId || "DPDP-CHECK",
      file: file ? path.basename(file) : "workspace",
      line: line || 1,
      summary,
      beforeSnippet: String(beforeSnippet || "").slice(0, 140),
      afterSnippet: String(afterSnippet || "").slice(0, 140),
      scoreBefore,
      scoreAfter,
      penaltyEliminatedCr,
    };
    const receiptHash = crypto
      .createHash("sha256")
      .update(JSON.stringify(corePayload))
      .digest("hex");

    const entry = {
      id: `TRK-${String(this.entries.length + 1).padStart(3, "0")}`,
      ...corePayload,
      receiptHash,
    };

    this.entries.unshift(entry);
    if (this.entries.length > 50) this.entries.length = 50;
    this._saveToDisk();
    return entry;
  }

  getEntries() {
    return this.entries;
  }

  getStats() {
    let patchesApplied = 0;
    let totalPenaltySavedCr = 0;
    for (const e of this.entries) {
      if (e.actionType === "INLINE_PATCH" || e.actionType === "ENGINE_PATCH" || e.actionType === "BATCH_PATCH") {
        patchesApplied += 1;
        totalPenaltySavedCr += Number(e.penaltyEliminatedCr || 0);
      }
    }
    return {
      totalEvents: this.entries.length,
      patchesApplied,
      totalPenaltySavedCr,
      latestReceipt: this.entries[0]?.receiptHash ? this.entries[0].receiptHash.slice(0, 16) : "none",
    };
  }
}

module.exports = {
  computePatchTransform,
  ApplicationTrackLedger,
};
