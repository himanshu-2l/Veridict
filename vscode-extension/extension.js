/**
 * vscode-extension/extension.js
 * DPDP-Proof VS Code Extension:
 * - Real-time Editor Diagnostics mapped to DPDP Act 2023 & Rules 2025 sections + INR Crore bands
 * - Lightbulb CodeActionProvider applying deterministic PATCH-* fixes via :8080 or CLI fallback
 * - StatusBar compliance score indicator + built-in Verhoeff Aadhaar offline detector
 */
let vscode;
try {
  vscode = require("vscode");
} catch {
  vscode = {};
}
const http = require("http");
const path = require("path");
const { execFile } = require("child_process");

const DIAGNOSTIC_SOURCE = "DPDP-Proof";

// Verhoeff tables for offline mathematical Aadhaar validation
const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

function isValidVerhoeffAadhaar(digits) {
  if (!/^[2-9][0-9]{11}$/.test(digits)) return false;
  if (new Set(digits).size === 1) return false;
  let c = 0;
  const rev = digits.split("").reverse();
  for (let i = 0; i < rev.length; i++) {
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][Number(rev[i])]];
  }
  return c === 0;
}

function requestJson(method, urlStr, payload = null) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const body = payload ? JSON.stringify(payload) : null;
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 80,
        path: parsed.pathname + parsed.search,
        method,
        timeout: 8000,
        headers: body
          ? {
              "Content-Type": "application/json",
              "Content-Length": Buffer.byteLength(body),
            }
          : {},
      },
      (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            try {
              resolve(JSON.parse(data));
            } catch (e) {
              reject(e);
            }
          } else {
            reject(new Error(`HTTP ${res.statusCode}: ${data}`));
          }
        });
      }
    );
    req.on("error", reject);
    req.on("timeout", () => {
      req.destroy();
      reject(new Error("Request timeout"));
    });
    if (body) req.write(body);
    req.end();
  });
}

function resolveTargetPath(workspaceRoot) {
  const fs = require("fs");
  const candidate = path.join(workspaceRoot, "target-app");
  if (fs.existsSync(candidate)) return candidate;
  return workspaceRoot;
}

/**
 * Fallback lightweight scanner directly on an open TextDocument when Engine :8080 is offline.
 */
function scanDocumentOffline(document) {
  const text = document.getText();
  const lines = text.split(/\r?\n/);
  const diags = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const range = new vscode.Range(i, 0, i, Math.max(1, line.length));

    // Verhoeff Aadhaar check
    const aadhaarMatches = line.match(/\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b/g) || [];
    for (const m of aadhaarMatches) {
      const clean = m.replace(/[\s-]/g, "");
      if (isValidVerhoeffAadhaar(clean)) {
        const d = new vscode.Diagnostic(
          range,
          "[DISC-001] Hardcoded/Sample Aadhaar detected (Verhoeff verified) — DPDP Act S.8(5) (Up to ₹250 Cr)",
          vscode.DiagnosticSeverity.Error
        );
        d.source = DIAGNOSTIC_SOURCE;
        d.code = "DISC-001";
        diags.push(d);
      }
    }

    // PAN check
    if (/\b[A-Z]{5}[0-9]{4}[A-Z]\b/.test(line)) {
      const d = new vscode.Diagnostic(
        range,
        "[DISC-002] Indian PAN identifier detected in source — DPDP Act S.8(5) (Up to ₹250 Cr)",
        vscode.DiagnosticSeverity.Warning
      );
      d.source = DIAGNOSTIC_SOURCE;
      d.code = "DISC-002";
      diags.push(d);
    }

    // Unmasked PII Logging
    if (/(logger\.\w+|print)\(.*\b(aadhaar|pan|dob|passport)\b/i.test(line) && !/mask_/i.test(line)) {
      const d = new vscode.Diagnostic(
        range,
        "[LOG-001] Unmasked PII written to application logs — DPDP Act S.8(5) · Patch: PATCH-LOG-MASK",
        vscode.DiagnosticSeverity.Error
      );
      d.source = DIAGNOSTIC_SOURCE;
      d.code = "LOG-001::PATCH-LOG-MASK";
      diags.push(d);
    }

    // Non-India cloud region in Terraform
    if (/region\s*=\s*"(us-east-1|us-west-2|eu-central-1)"/.test(line)) {
      const d = new vscode.Diagnostic(
        range,
        "[TP-003] Non-India cloud region configured — DPDP Act S.16 · Patch: PATCH-TF-S3-LOCK",
        vscode.DiagnosticSeverity.Warning
      );
      d.source = DIAGNOSTIC_SOURCE;
      d.code = "TP-003::PATCH-TF-S3-LOCK";
      diags.push(d);
    }
  }
  return diags;
}

function activate(context) {
  const diagnosticCollection = vscode.languages.createDiagnosticCollection("dpdp-proof");
  context.subscriptions.push(diagnosticCollection);

  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = "dpdpProof.scanWorkspace";
  statusBar.text = "$(shield) DPDP-Proof: Ready";
  statusBar.tooltip = "Click to run full DPDP Act 2023 & Rules 2025 workspace audit";
  statusBar.show();
  context.subscriptions.push(statusBar);

  // Map URI string -> map of line -> patch_id
  const patchIndex = new Map();

  async function runWorkspaceAudit() {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) return;

    const rootPath = folders[0].uri.fsPath;
    const targetPath = resolveTargetPath(rootPath);
    const cfg = vscode.workspace.getConfiguration("dpdpProof");
    const engineUrl = cfg.get("engineUrl", "http://127.0.0.1:8080");

    statusBar.text = "$(sync~spin) DPDP-Proof: Scanning...";
    try {
      const scanRes = await requestJson("POST", `${engineUrl}/api/scan`, {
        target_path: targetPath,
      });

      diagnosticCollection.clear();
      patchIndex.clear();

      const byFile = new Map();
      for (const finding of scanRes.findings || []) {
        const relFile = finding.evidence?.file;
        if (!relFile) continue;

        const absFile = path.isAbsolute(relFile) ? relFile : path.join(targetPath, relFile);
        const lineNum = Math.max(0, (finding.evidence?.line || 1) - 1);
        const range = new vscode.Range(lineNum, 0, lineNum, 120);

        const sev =
          finding.severity === "CRITICAL" || finding.severity === "HIGH"
            ? vscode.DiagnosticSeverity.Error
            : vscode.DiagnosticSeverity.Warning;

        const penalty = finding.dpdp?.penalty_band || "Statutory Risk";
        const sec = finding.dpdp?.act_section || "DPDP Act";
        const msg = `[${finding.check_id}] ${finding.title} — ${sec} (${penalty})`;

        const diag = new vscode.Diagnostic(range, msg, sev);
        diag.source = DIAGNOSTIC_SOURCE;
        const patchId = finding.remediation?.patch_id || "";
        diag.code = patchId ? `${finding.check_id}::${patchId}` : finding.check_id;

        if (!byFile.has(absFile)) byFile.set(absFile, []);
        byFile.get(absFile).push(diag);

        if (patchId) {
          const uriKey = vscode.Uri.file(absFile).toString();
          if (!patchIndex.has(uriKey)) patchIndex.set(uriKey, new Map());
          patchIndex.get(uriKey).set(lineNum, {
            patchId,
            checkId: finding.check_id,
            title: finding.title,
          });
        }
      }

      for (const [absFile, diags] of byFile.entries()) {
        diagnosticCollection.set(vscode.Uri.file(absFile), diags);
      }

      const count = (scanRes.findings || []).length;
      statusBar.text = `$(shield) DPDP-Proof: ${scanRes.compliance_score}/100 (${scanRes.grade}) · ${count} issues`;
    } catch {
      // Fallback: audit active text editor locally if Engine :8080 is offline
      const activeDoc = vscode.window.activeTextEditor?.document;
      if (activeDoc) {
        const localDiags = scanDocumentOffline(activeDoc);
        diagnosticCollection.set(activeDoc.uri, localDiags);
        statusBar.text = `$(shield) DPDP-Proof (Offline): ${localDiags.length} file hits`;
      } else {
        statusBar.text = "$(shield) DPDP-Proof: Engine Offline (:8080)";
      }
    }
  }

  // Lightbulb Quick Fix Provider
  const quickFixProvider = {
    provideCodeActions(document, _range, context) {
      const actions = [];
      for (const diag of context.diagnostics) {
        if (diag.source !== DIAGNOSTIC_SOURCE) continue;
        const codeStr = String(diag.code || "");
        const parts = codeStr.split("::");
        const patchId = parts.length > 1 ? parts[1] : null;
        if (!patchId) continue;

        const action = new vscode.CodeAction(
          `Apply DPDP-Proof Auto-Fix (${patchId})`,
          vscode.CodeActionKind.QuickFix
        );
        action.diagnostics = [diag];
        action.isPreferred = true;
        action.command = {
          command: "dpdpProof.applyQuickFix",
          title: `Apply ${patchId}`,
          arguments: [patchId],
        };
        actions.push(action);
      }
      return actions;
    },
  };

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      [
        { language: "python" },
        { language: "html" },
        { language: "javascript" },
        { language: "typescript" },
        { language: "terraform" },
        { language: "sql" },
        { language: "dockerfile" },
        { scheme: "file" },
      ],
      quickFixProvider,
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
    )
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("dpdpProof.scanWorkspace", runWorkspaceAudit),
    vscode.commands.registerCommand("dpdpProof.scanCurrentFile", () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (doc) {
        diagnosticCollection.set(doc.uri, scanDocumentOffline(doc));
        vscode.window.showInformationMessage("DPDP-Proof scanned current file.");
      }
    }),
    vscode.commands.registerCommand("dpdpProof.openDashboard", () => {
      const cfg = vscode.workspace.getConfiguration("dpdpProof");
      const dashUrl = cfg.get("dashboardUrl", "http://localhost:5173");
      vscode.env.openExternal(vscode.Uri.parse(dashUrl));
    }),
    vscode.commands.registerCommand("dpdpProof.applyQuickFix", async (patchId) => {
      const cfg = vscode.workspace.getConfiguration("dpdpProof");
      const engineUrl = cfg.get("engineUrl", "http://127.0.0.1:8080");
      try {
        const res = await requestJson("POST", `${engineUrl}/api/patches/${patchId}/apply`);
        vscode.window.showInformationMessage(
          `DPDP-Proof applied ${patchId}: Score ${res.before_score} -> ${res.after_score} (${res.after_grade})`
        );
        await runWorkspaceAudit();
      } catch (err) {
        // Fallback: run CLI fix locally if Engine :8080 isn't up
        const folders = vscode.workspace.workspaceFolders;
        if (!folders || folders.length === 0) return;
        const targetPath = resolveTargetPath(folders[0].uri.fsPath);
        execFile("python", ["-m", "cli.app", "fix", targetPath, "--patch", patchId], { cwd: folders[0].uri.fsPath }, (execErr) => {
          if (execErr) {
            vscode.window.showErrorMessage(`DPDP-Proof Quick Fix failed: ${err.message}`);
          } else {
            vscode.window.showInformationMessage(`DPDP-Proof applied ${patchId} via CLI.`);
            runWorkspaceAudit();
          }
        });
      }
    })
  );

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(() => {
      const cfg = vscode.workspace.getConfiguration("dpdpProof");
      if (cfg.get("scanOnSave", true)) {
        runWorkspaceAudit();
      }
    })
  );

  // Run initial workspace scan on startup
  runWorkspaceAudit();
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  isValidVerhoeffAadhaar,
  scanDocumentOffline,
};
