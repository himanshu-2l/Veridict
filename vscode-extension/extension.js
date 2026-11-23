/**
 * vscode-extension/extension.js
 * DPDP-Proof VS Code Extension v2.0 — Enterprise IDE Guardrail:
 * - Real-time Keystroke & Workspace AST/Lexicon/Taint Scanner (25+ offline checks + 45 Engine rules)
 * - Activity Bar Interactive Workbench with Live Vertical SVG Code-to-Sink Data Flow Mini-Map
 * - Statutory Pillar TreeView Explorer (`dpdpProof.findingsTree`)
 * - Inline Ghost Text Decorations (`TextEditorDecorationType`), CodeLens, and Rich Statutory Hover Cards
 * - Native VS Code Side-by-Side Patch Diff Preview (`dpdp-preview://` TextDocumentContentProvider)
 * - Direct In-Buffer `WorkspaceEdit` Code Transformations + Tamper-Evident SHA-256 Application Track Ledger
 */
let vscode;
try {
  vscode = require("vscode");
} catch {
  vscode = {};
}
const http = require("http");
const fs = require("fs");
const path = require("path");
const { execFile } = require("child_process");

const {
  isValidVerhoeffAadhaar,
  isValidPanHolder,
  isValidGstinChecksum,
  isValidUpiVpa,
  classifyFieldName,
  extractPersonalDataFields,
  analyzeDocumentFindings,
  buildCodeDataFlowGraph,
} = require("./dpdp_analyzer");

const {
  computePatchTransform,
  ApplicationTrackLedger,
} = require("./dpdp_patcher");

const {
  buildFlowSvgHtml,
  generateSidebarHtml,
} = require("./sidebar_webview");

const DIAGNOSTIC_SOURCE = "DPDP-Proof";
const PREVIEW_SCHEME = "dpdp-preview";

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
        timeout: 6500,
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
  if (!workspaceRoot) return "";
  const candidate = path.join(workspaceRoot, "target-app");
  if (fs.existsSync(candidate)) return candidate;
  return workspaceRoot;
}

function computeLocalScore(findingsCount) {
  const score = Math.max(10, 100 - findingsCount * 12);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { score, grade };
}

/**
 * Converts structured analyzer findings into VS Code Diagnostic instances (or plain objects when running in bare Node tests).
 */
function scanDocumentOffline(document) {
  const text = typeof document.getText === "function" ? document.getText() : String(document.text || "");
  const fileName = document.fileName || document.uri?.fsPath || "untitled.py";
  const structured = analyzeDocumentFindings(text, fileName);
  const diags = [];

  for (const f of structured) {
    const range = vscode.Range
      ? new vscode.Range(f.line, f.startCol || 0, f.line, Math.max((f.startCol || 0) + 1, f.endCol || 80))
      : { start: { line: f.line, character: f.startCol || 0 }, end: { line: f.line, character: f.endCol || 80 } };

    const sev =
      vscode.DiagnosticSeverity
        ? f.severity === "CRITICAL" || f.severity === "HIGH"
          ? vscode.DiagnosticSeverity.Error
          : vscode.DiagnosticSeverity.Warning
        : f.severity;

    const msg = `[${f.check_id}] ${f.title} — ${f.act_section} (${f.penalty_band})${f.patch_id ? ` · Patch: ${f.patch_id}` : ""}`;
    const d = vscode.Diagnostic ? new vscode.Diagnostic(range, msg, sev) : { range, message: msg, severity: sev };
    d.source = DIAGNOSTIC_SOURCE;
    d.code = f.patch_id ? `${f.check_id}::${f.patch_id}` : f.check_id;
    d.dpdpFinding = f;
    diags.push(d);
  }
  return diags;
}

function activate(context) {
  const diagnosticCollection = vscode.languages.createDiagnosticCollection("dpdp-proof");
  context.subscriptions.push(diagnosticCollection);

  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = "dpdpProof.scanWorkspace";
  statusBar.text = "$(shield) DPDP-Proof: Initializing...";
  statusBar.tooltip = "Click to run full DPDP Act 2023 & Rules 2025 workspace audit";
  statusBar.show();
  context.subscriptions.push(statusBar);

  // Inline Ghost Text Decoration for violating lines
  const ghostDecorationType = vscode.window.createTextEditorDecorationType({
    after: {
      margin: "0 0 0 18px",
      color: "#DC2626",
      backgroundColor: "rgba(254, 242, 242, 0.85)",
      border: "1px solid rgba(254, 202, 202, 0.9)",
      fontWeight: "600",
    },
    isWholeLine: true,
  });
  context.subscriptions.push(ghostDecorationType);

  // State Stores
  const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri?.fsPath || null;
  const trackLedger = new ApplicationTrackLedger(workspaceRoot);
  const findingsByUri = new Map(); // uri.toString() -> Array<Finding>
  const previewContentStore = new Map(); // previewUri.toString() -> string

  let currentScore = 100;
  let currentGrade = "A";
  let engineOnline = false;
  let webviewViewRef = null;

  // CodeLens & TreeView Event Emitters
  const codeLensEmitter = new vscode.EventEmitter();
  const treeEmitter = new vscode.EventEmitter();

  // -------------------------------------------------------------------------
  // 1. Virtual Document Provider for Side-by-Side Patch Diff Preview
  // -------------------------------------------------------------------------
  const previewProvider = {
    provideTextDocumentContent(uri) {
      return previewContentStore.get(uri.toString()) || "";
    },
  };
  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider(PREVIEW_SCHEME, previewProvider)
  );

  // -------------------------------------------------------------------------
  // 2. Statutory Pillar TreeDataProvider (`dpdpProof.findingsTree`)
  // -------------------------------------------------------------------------
  const findingsTreeProvider = {
    onDidChangeTreeData: treeEmitter.event,
    getTreeItem(element) {
      return element;
    },
    getChildren(element) {
      const allFindings = [];
      for (const list of findingsByUri.values()) {
        for (const f of list) allFindings.push(f);
      }

      if (!element) {
        // Root level: Group by DPDP Statutory Pillar
        const byPillar = new Map();
        for (const f of allFindings) {
          const pillar = f.pillar || "Security Safeguards (S.8(5))";
          if (!byPillar.has(pillar)) byPillar.set(pillar, []);
          byPillar.get(pillar).push(f);
        }
        const items = [];
        for (const [pillar, group] of byPillar.entries()) {
          const item = new vscode.TreeItem(
            `${pillar} (${group.length})`,
            vscode.TreeItemCollapsibleState.Expanded
          );
          item.contextValue = "dpdpPillar";
          item.children = group;
          items.push(item);
        }
        return items;
      }

      if (element.children) {
        return element.children.map((f) => {
          const label = `[${f.check_id}] ${f.fileBase || "file"}:L${(f.line || 0) + 1} — ${f.title}`;
          const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
          item.description = f.penalty_band || "Up to ₹250 Cr";
          item.tooltip = `${f.title}\nStatute: ${f.act_section} (${f.penalty_band})\nClick to jump to line ${(f.line || 0) + 1}`;
          item.command = {
            command: "dpdpProof.jumpToFinding",
            title: "Jump to Violation",
            arguments: [f.absFile, (f.line || 0) + 1],
          };
          return item;
        });
      }
      return [];
    },
  };
  context.subscriptions.push(
    vscode.window.registerTreeDataProvider("dpdpProof.findingsTree", findingsTreeProvider)
  );

  // -------------------------------------------------------------------------
  // 3. Activity Bar Webview Workbench Provider (`dpdpProof.workbenchView`)
  // -------------------------------------------------------------------------
  function refreshWebviewAndDecorations() {
    const activeEditor = vscode.window.activeTextEditor;
    const activeDoc = activeEditor?.document;
    const activeFile = activeDoc ? activeDoc.fileName : "";
    const activeBase = activeFile ? path.basename(activeFile) : "workspace";

    const allFindings = [];
    for (const list of findingsByUri.values()) {
      for (const f of list) allFindings.push(f);
    }

    const activeFindings = activeDoc
      ? findingsByUri.get(activeDoc.uri.toString()) || allFindings
      : allFindings;

    const flowGraph = activeDoc
      ? buildCodeDataFlowGraph(activeDoc.getText(), activeBase, activeFindings)
      : buildCodeDataFlowGraph("", "workspace", allFindings);

    // Update Inline Ghost Decorations in Active Editor
    if (activeEditor && activeDoc) {
      const cfg = vscode.workspace.getConfiguration("dpdpProof");
      const showInline = cfg.get("inlineAnnotations", true);
      const docFindings = findingsByUri.get(activeDoc.uri.toString()) || [];
      if (showInline && docFindings.length > 0) {
        const seenLines = new Set();
        const decorations = [];
        for (const f of docFindings) {
          if (seenLines.has(f.line) || f.line >= activeDoc.lineCount) continue;
          seenLines.add(f.line);
          const lineEnd = activeDoc.lineAt(f.line).range.end;
          decorations.push({
            range: new vscode.Range(lineEnd, lineEnd),
            renderOptions: {
              after: {
                contentText: `  ⚡ DPDP [${f.check_id}] ${f.act_section} (${f.penalty_band})${f.patch_id ? ` · Quick Fix: ${f.patch_id}` : ""}`,
              },
            },
          });
        }
        activeEditor.setDecorations(ghostDecorationType, decorations);
      } else {
        activeEditor.setDecorations(ghostDecorationType, []);
      }
    }

    // Update Webview HTML
    if (webviewViewRef) {
      webviewViewRef.webview.html = generateSidebarHtml({
        score: currentScore,
        grade: currentGrade,
        engineConnected: engineOnline,
        activeFileName: activeBase,
        findings: activeFindings.length > 0 ? activeFindings : allFindings,
        flowGraph,
        trackEntries: trackLedger.getEntries(),
        trackStats: trackLedger.getStats(),
      });
    }

    codeLensEmitter.fire();
    treeEmitter.fire();
  }

  const workbenchViewProvider = {
    resolveWebviewView(webviewView) {
      webviewViewRef = webviewView;
      webviewView.webview.options = {
        enableScripts: true,
      };
      webviewView.webview.onDidReceiveMessage(async (msg) => {
        if (msg.type === "scanWorkspace") {
          await runWorkspaceAudit();
        } else if (msg.type === "fixAllInFile") {
          await vscode.commands.executeCommand("dpdpProof.fixAllInFile");
        } else if (msg.type === "insertRule3Notice") {
          await vscode.commands.executeCommand("dpdpProof.insertRule3Notice");
        } else if (msg.type === "generateRule4Artifact") {
          await vscode.commands.executeCommand("dpdpProof.generateRule4Artifact");
        } else if (msg.type === "jumpToLine") {
          await vscode.commands.executeCommand("dpdpProof.jumpToFinding", msg.file, msg.line);
        } else if (msg.type === "previewDiff") {
          await vscode.commands.executeCommand("dpdpProof.previewPatchDiff", msg.patchId, msg.line, msg.file);
        } else if (msg.type === "applyFix") {
          await vscode.commands.executeCommand("dpdpProof.applyQuickFix", msg.patchId, msg.line, msg.file, msg.checkId);
        }
      });
      refreshWebviewAndDecorations();
    },
  };
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider("dpdpProof.workbenchView", workbenchViewProvider),
    vscode.window.registerWebviewViewProvider("dpdpProof.workbenchViewExplorer", workbenchViewProvider)
  );

  // -------------------------------------------------------------------------
  // 4. Live Active Document & Workspace Scanners
  // -------------------------------------------------------------------------
  function auditDocumentLive(document) {
    if (!document || document.uri.scheme !== "file") return;
    const diags = scanDocumentOffline(document);
    diagnosticCollection.set(document.uri, diags);

    const fileBase = path.basename(document.fileName);
    const structured = diags.map((d) => ({
      ...d.dpdpFinding,
      absFile: document.fileName,
      fileBase,
    }));
    findingsByUri.set(document.uri.toString(), structured);

    let totalFindings = 0;
    for (const list of findingsByUri.values()) totalFindings += list.length;
    if (!engineOnline) {
      const local = computeLocalScore(totalFindings);
      currentScore = local.score;
      currentGrade = local.grade;
      statusBar.text = `$(shield) DPDP-Proof: ${currentScore}/100 (${currentGrade}) · ${totalFindings} issues`;
    }
    refreshWebviewAndDecorations();
  }

  async function runWorkspaceAudit() {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
      if (vscode.window.activeTextEditor) {
        auditDocumentLive(vscode.window.activeTextEditor.document);
      }
      return;
    }

    const rootPath = folders[0].uri.fsPath;
    trackLedger.setWorkspaceRoot(rootPath);
    const targetPath = resolveTargetPath(rootPath);
    const cfg = vscode.workspace.getConfiguration("dpdpProof");
    const engineUrl = cfg.get("engineUrl", "http://127.0.0.1:8080");

    statusBar.text = "$(sync~spin) DPDP-Proof: Auditing...";
    try {
      const scanRes = await requestJson("POST", `${engineUrl}/api/scan`, {
        target_path: targetPath,
      });

      engineOnline = true;
      diagnosticCollection.clear();
      findingsByUri.clear();

      const diagsByFile = new Map();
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

        const penalty = finding.dpdp?.penalty_band || "Up to ₹250 Crore";
        const sec = finding.dpdp?.act_section || "DPDP Act 2023";
        const patchId = finding.remediation?.patch_id || "";
        const msg = `[${finding.check_id}] ${finding.title} — ${sec} (${penalty})`;

        const structuredFinding = {
          check_id: finding.check_id,
          title: finding.title,
          severity: finding.severity || "HIGH",
          line: lineNum,
          startCol: 0,
          endCol: 120,
          act_section: sec,
          penalty_band: penalty,
          penalty_crore: penalty.includes("250") ? 250 : penalty.includes("200") ? 200 : 50,
          patch_id: patchId,
          pillar: finding.category || "Security Safeguards (S.8(5))",
          source_var: finding.evidence?.snippet ? String(finding.evidence.snippet).slice(0, 42) : "PII Source",
          sink_target: path.basename(absFile),
          remediation: finding.remediation?.description || "Apply DPDP-Proof statutory remediation patch.",
          absFile,
          fileBase: path.basename(absFile),
        };

        const diag = new vscode.Diagnostic(range, msg, sev);
        diag.source = DIAGNOSTIC_SOURCE;
        diag.code = patchId ? `${finding.check_id}::${patchId}` : finding.check_id;
        diag.dpdpFinding = structuredFinding;

        if (!diagsByFile.has(absFile)) diagsByFile.set(absFile, []);
        diagsByFile.get(absFile).push(diag);

        const uriKey = vscode.Uri.file(absFile).toString();
        if (!findingsByUri.has(uriKey)) findingsByUri.set(uriKey, []);
        findingsByUri.get(uriKey).push(structuredFinding);
      }

      for (const [absFile, diags] of diagsByFile.entries()) {
        diagnosticCollection.set(vscode.Uri.file(absFile), diags);
      }

      // Also merge real-time active editor buffer checks
      if (vscode.window.activeTextEditor?.document) {
        const activeDoc = vscode.window.activeTextEditor.document;
        if (!findingsByUri.has(activeDoc.uri.toString())) {
          auditDocumentLive(activeDoc);
        }
      }

      const count = (scanRes.findings || []).length;
      currentScore = scanRes.compliance_score ?? 100;
      currentGrade = scanRes.grade ?? "A";
      statusBar.text = `$(shield) DPDP-Proof: ${currentScore}/100 (${currentGrade}) · ${count} issues`;
      refreshWebviewAndDecorations();
    } catch {
      engineOnline = false;
      if (vscode.window.activeTextEditor?.document) {
        auditDocumentLive(vscode.window.activeTextEditor.document);
      } else {
        statusBar.text = "$(shield) DPDP-Proof: Local AST Ready";
        refreshWebviewAndDecorations();
      }
    }
  }

  // -------------------------------------------------------------------------
  // 5. Lightbulb CodeActionProvider, CodeLensProvider & HoverProvider
  // -------------------------------------------------------------------------
  const SUPPORTED_SELECTORS = [
    { language: "python" },
    { language: "html" },
    { language: "javascript" },
    { language: "typescript" },
    { language: "javascriptreact" },
    { language: "typescriptreact" },
    { language: "terraform" },
    { language: "sql" },
    { language: "dockerfile" },
    { scheme: "file" },
  ];

  // Lightbulb Quick Fix + Diff Preview Actions
  const quickFixProvider = {
    provideCodeActions(document, _range, context) {
      const actions = [];
      for (const diag of context.diagnostics) {
        if (diag.source !== DIAGNOSTIC_SOURCE) continue;
        const codeStr = String(diag.code || "");
        const [checkId, patchId] = codeStr.split("::");
        if (!patchId) continue;

        const fixAction = new vscode.CodeAction(
          `DPDP-Proof: Apply Statutory Fix (${patchId})`,
          vscode.CodeActionKind.QuickFix
        );
        fixAction.diagnostics = [diag];
        fixAction.isPreferred = true;
        fixAction.command = {
          command: "dpdpProof.applyQuickFix",
          title: `Apply ${patchId}`,
          arguments: [patchId, diag.range.start.line, document.fileName, checkId],
        };
        actions.push(fixAction);

        const diffAction = new vscode.CodeAction(
          `DPDP-Proof: Preview Side-by-Side Diff (${patchId})`,
          vscode.CodeActionKind.QuickFix
        );
        diffAction.diagnostics = [diag];
        diffAction.command = {
          command: "dpdpProof.previewPatchDiff",
          title: `Preview ${patchId} Diff`,
          arguments: [patchId, diag.range.start.line, document.fileName],
        };
        actions.push(diffAction);
      }
      return actions;
    },
  };
  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(SUPPORTED_SELECTORS, quickFixProvider, {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    })
  );

  // CodeLens Provider above violating lines
  const codeLensProvider = {
    onDidChangeCodeLenses: codeLensEmitter.event,
    provideCodeLenses(document) {
      const findings = findingsByUri.get(document.uri.toString()) || [];
      const lenses = [];
      const seenLines = new Set();

      for (const f of findings) {
        if (seenLines.has(f.line) || f.line >= document.lineCount) continue;
        seenLines.add(f.line);
        const range = new vscode.Range(f.line, 0, f.line, 0);

        lenses.push(
          new vscode.CodeLens(range, {
            title: `$(shield) DPDP [${f.check_id}] ${f.act_section} (${f.penalty_band})`,
            command: "dpdpProof.jumpToFinding",
            arguments: [document.fileName, f.line + 1],
          })
        );

        if (f.patch_id) {
          lenses.push(
            new vscode.CodeLens(range, {
              title: `$(wrench) Apply Fix (${f.patch_id})`,
              command: "dpdpProof.applyQuickFix",
              arguments: [f.patch_id, f.line, document.fileName, f.check_id],
            }),
            new vscode.CodeLens(range, {
              title: `$(diff) Preview Diff`,
              command: "dpdpProof.previewPatchDiff",
              arguments: [f.patch_id, f.line, document.fileName],
            })
          );
        }
      }
      return lenses;
    },
  };
  context.subscriptions.push(
    vscode.languages.registerCodeLensProvider(SUPPORTED_SELECTORS, codeLensProvider)
  );

  // Rich Statutory Markdown Hover Provider
  const hoverProvider = {
    provideHover(document, position) {
      const findings = findingsByUri.get(document.uri.toString()) || [];
      const lineFindings = findings.filter((f) => f.line === position.line);
      if (lineFindings.length === 0) return null;

      const md = new vscode.MarkdownString("", true);
      md.isTrusted = true;

      for (const f of lineFindings) {
        md.appendMarkdown(`### $(shield) DPDP-Proof Statutory Violation · \`${f.check_id}\` (${f.severity})\n\n`);
        md.appendMarkdown(`**${f.title}**\n\n`);
        md.appendMarkdown(`- **Statutory Citation:** \`${f.act_section}\`\n`);
        md.appendMarkdown(`- **Maximum Financial Penalty:** **${f.penalty_band}** (DPDP Act Schedule)\n`);
        if (f.source_var) {
          md.appendMarkdown(`- **Data Flow Path:** \`${f.source_var}\` ➔ \`${f.sink_target || "Sink"}\`\n`);
        }
        md.appendMarkdown(`- **Remediation Guidance:** ${f.remediation}\n\n`);

        if (f.patch_id) {
          const applyArgs = encodeURIComponent(JSON.stringify([f.patch_id, f.line, document.fileName, f.check_id]));
          const diffArgs = encodeURIComponent(JSON.stringify([f.patch_id, f.line, document.fileName]));
          md.appendMarkdown(
            `[$(wrench) **Apply ${f.patch_id}**](command:dpdpProof.applyQuickFix?${applyArgs}) &nbsp;|&nbsp; ` +
              `[$(diff) **Preview Side-by-Side Diff**](command:dpdpProof.previewPatchDiff?${diffArgs})\n\n---\n\n`
          );
        }
      }
      return new vscode.Hover(md);
    },
  };
  context.subscriptions.push(
    vscode.languages.registerHoverProvider(SUPPORTED_SELECTORS, hoverProvider)
  );

  // -------------------------------------------------------------------------
  // 6. Commands: In-Buffer Patching, Diff Preview, Batch Fix, Rule 3/4
  // -------------------------------------------------------------------------
  async function resolveDocument(filePath) {
    if (filePath && fs.existsSync(filePath)) {
      return await vscode.workspace.openTextDocument(vscode.Uri.file(filePath));
    }
    return vscode.window.activeTextEditor?.document || null;
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("dpdpProof.scanWorkspace", runWorkspaceAudit),

    vscode.commands.registerCommand("dpdpProof.scanCurrentFile", () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (doc) {
        auditDocumentLive(doc);
        vscode.window.showInformationMessage(`DPDP-Proof scanned ${path.basename(doc.fileName)}.`);
      }
    }),

    vscode.commands.registerCommand("dpdpProof.jumpToFinding", async (filePath, lineOneBased) => {
      const doc = await resolveDocument(filePath);
      if (!doc) return;
      const editor = await vscode.window.showTextDocument(doc, { preview: false });
      const targetLine = Math.max(0, (Number(lineOneBased) || 1) - 1);
      const pos = new vscode.Position(targetLine, 0);
      editor.selection = new vscode.Selection(pos, pos);
      editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
    }),

    vscode.commands.registerCommand("dpdpProof.previewPatchDiff", async (patchId, lineZeroBased = null, filePath = null) => {
      const doc = await resolveDocument(filePath);
      if (!doc) return;

      const result = computePatchTransform(doc.getText(), doc.fileName, patchId, typeof lineZeroBased === "number" ? lineZeroBased : null);
      const patchedText = result.changed ? result.patchedText : doc.getText();

      const previewUri = vscode.Uri.parse(`${PREVIEW_SCHEME}://${path.basename(doc.fileName)}?patch=${patchId}&t=${Date.now()}`);
      previewContentStore.set(previewUri.toString(), patchedText);

      await vscode.commands.executeCommand(
        "vscode.diff",
        doc.uri,
        previewUri,
        `DPDP-Proof Remediation Preview: ${path.basename(doc.fileName)} (${patchId})`
      );
    }),

    vscode.commands.registerCommand(
      "dpdpProof.applyQuickFix",
      async (patchId, lineZeroBased = null, filePath = null, checkId = "DPDP-FIX") => {
        const doc = await resolveDocument(filePath);
        const scoreBefore = currentScore;

        // 1. Try direct in-buffer deterministic transformation first so ANY open code file is patched live
        if (doc) {
          const transform = computePatchTransform(
            doc.getText(),
            doc.fileName,
            patchId,
            typeof lineZeroBased === "number" ? lineZeroBased : null
          );
          if (transform.changed) {
            const fullRange = new vscode.Range(
              new vscode.Position(0, 0),
              doc.lineAt(Math.max(0, doc.lineCount - 1)).range.end
            );
            const edit = new vscode.WorkspaceEdit();
            edit.replace(doc.uri, fullRange, transform.patchedText);
            await vscode.workspace.applyEdit(edit);
            await doc.save();

            auditDocumentLive(doc);

            const entry = trackLedger.recordEvent({
              actionType: "INLINE_PATCH",
              patchId,
              checkId,
              file: doc.fileName,
              line: (transform.lineChanged || 0) + 1,
              summary: transform.summary,
              beforeSnippet: transform.beforeSnippet,
              afterSnippet: transform.afterSnippet,
              scoreBefore,
              scoreAfter: currentScore,
              penaltyEliminatedCr: patchId === "PATCH-CONSENT-GATE" ? 50 : patchId === "PATCH-AGE-GATE" ? 200 : 250,
            });

            vscode.window.showInformationMessage(
              `DPDP-Proof applied ${patchId} (${entry.id}) · Receipt: ${entry.receiptHash.slice(0, 12)}`
            );
            refreshWebviewAndDecorations();
          }
        }

        // 2. Also sync with Engine :8080 if online (for project-level patches)
        const cfg = vscode.workspace.getConfiguration("dpdpProof");
        const engineUrl = cfg.get("engineUrl", "http://127.0.0.1:8080");
        try {
          const res = await requestJson("POST", `${engineUrl}/api/patches/${patchId}/apply`);
          trackLedger.recordEvent({
            actionType: "ENGINE_PATCH",
            patchId,
            checkId,
            file: doc ? doc.fileName : "target-app",
            line: (lineZeroBased || 0) + 1,
            summary: `Engine applied ${patchId} across project workspace.`,
            scoreBefore: res.before_score,
            scoreAfter: res.after_score,
            penaltyEliminatedCr: 200,
          });
          await runWorkspaceAudit();
        } catch {
          // Local buffer patch already succeeded
        }
      }
    ),

    vscode.commands.registerCommand("dpdpProof.fixAllInFile", async () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (!doc) return;

      const findings = analyzeDocumentFindings(doc.getText(), doc.fileName).filter((f) => f.patch_id);
      if (findings.length === 0) {
        vscode.window.showInformationMessage("DPDP-Proof: 0 patchable violations in current file.");
        return;
      }

      const scoreBefore = currentScore;
      let workingText = doc.getText();
      let appliedCount = 0;
      const appliedPatches = [];

      // Apply unique patch types sequentially
      const uniquePatches = Array.from(new Set(findings.map((f) => f.patch_id)));
      for (const patchId of uniquePatches) {
        let loopGuard = 0;
        while (loopGuard < 10) {
          loopGuard++;
          const res = computePatchTransform(workingText, doc.fileName, patchId, null);
          if (!res.changed || res.patchedText === workingText) break;
          workingText = res.patchedText;
          appliedCount++;
          appliedPatches.push(patchId);
        }
      }

      if (appliedCount > 0) {
        const fullRange = new vscode.Range(
          new vscode.Position(0, 0),
          doc.lineAt(Math.max(0, doc.lineCount - 1)).range.end
        );
        const edit = new vscode.WorkspaceEdit();
        edit.replace(doc.uri, fullRange, workingText);
        await vscode.workspace.applyEdit(edit);
        await doc.save();

        auditDocumentLive(doc);
        const entry = trackLedger.recordEvent({
          actionType: "BATCH_PATCH",
          patchId: uniquePatches.join("+"),
          checkId: "BATCH-REMEDIATE",
          file: doc.fileName,
          line: 1,
          summary: `Batch remediated ${appliedCount} DPDP violations in ${path.basename(doc.fileName)}.`,
          scoreBefore,
          scoreAfter: currentScore,
          penaltyEliminatedCr: appliedCount * 150,
        });
        vscode.window.showInformationMessage(
          `DPDP-Proof fixed ${appliedCount} violations (${entry.id}) · Score ${scoreBefore} -> ${currentScore}`
        );
        refreshWebviewAndDecorations();
      }
    }),

    vscode.commands.registerCommand("dpdpProof.insertRule3Notice", async () => {
      const noticeHtml = [
        "<!-- DPDP Act 2023 S.5 & Rule 3 Eighth Schedule Multilingual Notice -->",
        '<section id="dpdp-rule3-notice" aria-label="DPDP Act Section 5 Multilingual Privacy Notice" style="border:1px solid #CBD5E1;border-radius:6px;padding:12px;background:#F8FAFC;">',
        "  <header><strong>DPDP Act 2023 (Section 5 &amp; Rule 3) — Itemized Personal Data Notice</strong></header>",
        "  <p>Languages (Eighth Schedule): English | हिन्दी | தமிழ் | తెలుగు | বাংলা | मराठी</p>",
        "  <p><strong>Data Protection Officer &amp; Grievance Redressal (S.13):</strong> dpo@veridict.in | Data Protection Board Appeal Portal</p>",
        '  <div style="display:flex;gap:8px;margin-top:8px;">',
        '    <button type="button" id="dpdp-accept-consent">Grant Explicit Consent (S.6)</button>',
        '    <button type="button" id="dpdp-reject-consent">Reject Non-Essential (Equal Prominence)</button>',
        "  </div>",
        "</section>",
      ].join("\n");

      const doc = await vscode.workspace.openTextDocument({
        language: "html",
        content: noticeHtml,
      });
      await vscode.window.showTextDocument(doc);
      trackLedger.recordEvent({
        actionType: "RULE3_NOTICE",
        patchId: "GEN-RULE3-NOTICE",
        checkId: "CON-007",
        file: "rule3_notice.html",
        line: 1,
        summary: "Generated DPDP Rule 3 Eighth Schedule multilingual privacy notice template.",
        penaltyEliminatedCr: 50,
      });
      refreshWebviewAndDecorations();
    }),

    vscode.commands.registerCommand("dpdpProof.generateRule4Artifact", async () => {
      const crypto = require("crypto");
      const artifactCore = {
        schema_version: "dpdp-rule4-consent-artifact/1.0",
        artifact_id: `CNS-IDE-${Date.now()}`,
        issued_at: new Date().toISOString(),
        data_fiduciary: "Veridict Compliance Guardrail",
        statutory_basis: "DPDP Act 2023 S.6 & Rule 4",
        notice_version: "2025.11-8th-Schedule",
        languages_offered: ["en", "hi", "ta", "te", "bn", "mr"],
        revocation_endpoint: "/api/consent/withdraw",
      };
      const digest = crypto.createHash("sha256").update(JSON.stringify(artifactCore)).digest("hex");
      const fullArtifact = {
        ...artifactCore,
        integrity: {
          algorithm: "SHA-256",
          digest,
          tamper_evident: true,
        },
      };
      const doc = await vscode.workspace.openTextDocument({
        language: "json",
        content: JSON.stringify(fullArtifact, null, 2),
      });
      await vscode.window.showTextDocument(doc);
      trackLedger.recordEvent({
        actionType: "RULE4_RECEIPT",
        patchId: "GEN-RULE4-SHA256",
        checkId: "CON-004",
        file: "consent_artifact.json",
        line: 1,
        summary: `Generated Rule 4 SHA-256 tamper-evident consent artifact (${digest.slice(0, 12)}...).`,
        penaltyEliminatedCr: 50,
      });
      refreshWebviewAndDecorations();
    }),

    vscode.commands.registerCommand("dpdpProof.openDashboard", () => {
      const cfg = vscode.workspace.getConfiguration("dpdpProof");
      const dashUrl = cfg.get("dashboardUrl", "http://localhost:5173");
      vscode.env.openExternal(vscode.Uri.parse(dashUrl));
    })
  );

  // -------------------------------------------------------------------------
  // 7. Real-Time Document Listeners (Debounced Keystroke + Open + Save)
  // -------------------------------------------------------------------------
  let debounceTimer = null;
  context.subscriptions.push(
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (event.document.uri.scheme !== "file") return;
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        auditDocumentLive(event.document);
      }, 120);
    }),
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (doc.uri.scheme === "file") auditDocumentLive(doc);
    }),
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor?.document) {
        auditDocumentLive(editor.document);
      } else {
        refreshWebviewAndDecorations();
      }
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const cfg = vscode.workspace.getConfiguration("dpdpProof");
      if (cfg.get("scanOnSave", true)) {
        auditDocumentLive(doc);
        runWorkspaceAudit();
      }
    })
  );

  // Run initial scan on activation
  runWorkspaceAudit();
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  isValidVerhoeffAadhaar,
  isValidPanHolder,
  isValidGstinChecksum,
  isValidUpiVpa,
  classifyFieldName,
  extractPersonalDataFields,
  analyzeDocumentFindings,
  buildCodeDataFlowGraph,
  computePatchTransform,
  ApplicationTrackLedger,
  scanDocumentOffline,
};
