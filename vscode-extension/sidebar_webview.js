/**
 * vscode-extension/sidebar_webview.js
 * Provides:
 * 1. DPDPWorkbenchViewProvider (WebviewViewProvider for `dpdpProof.workbenchView`):
 *    - Live Compliance Score, Grade & Statutory Penalty Exposure Banner
 *    - Interactive Vertical SVG Code-to-Sink Data Flow Mini-Map (clickable nodes jump to editor lines)
 *    - Tab 1: Code Flow & Personal Data Inventory (PBOM)
 *    - Tab 2: Violations & 1-Click Fixes (Jump to Line, Preview Side-by-Side Diff, Apply Fix)
 *    - Tab 3: Code Application Track Ledger (Chronological patch history, Before/After diff, SHA-256 receipts)
 * 2. DPDPFindingsTreeProvider (TreeDataProvider for `dpdpProof.findingsTree`):
 *    - Groups findings by DPDP Act 2023 Statutory Pillar with click-to-jump navigation.
 */

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildFlowSvgHtml(flowGraph) {
  const fg = flowGraph || {
    fieldsCount: 0,
    piiSummary: "PII Schema & Inputs",
    hasConsentViolation: false,
    hasChildViolation: false,
    hasLogOrDbViolation: false,
    hasEgressViolation: false,
    jumpLines: { source: 1, processor: 1, storageSink: 1, egressSink: 1 },
  };

  const hasGateIssue = fg.hasConsentViolation || fg.hasChildViolation;
  const hasStorageIssue = fg.hasLogOrDbViolation;
  const hasEgressIssue = fg.hasEgressViolation;

  const topEdgeColor = hasGateIssue ? "#DC2626" : "#15803D";
  const leftEdgeColor = hasStorageIssue ? "#DC2626" : "#15803D";
  const rightEdgeColor = hasEgressIssue ? "#DC2626" : "#15803D";

  const gateBadgeText = fg.hasChildViolation
    ? "S.9(1) MINOR UNGATED"
    : fg.hasConsentViolation
    ? "S.6(1) NO CONSENT GATE"
    : "S.6/S.9 GATED PASS";

  const leftBadgeText = hasStorageIssue ? "S.8(5) UNMASKED" : "S.8(5) MASKED";
  const rightBadgeText = hasEgressIssue ? "S.16 EGRESS RISK" : "ap-south-1 LOCKED";

  return `
    <svg viewBox="0 0 310 222" width="100%" height="222" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Code to Sink Data Flow Graph">
      <defs>
        <marker id="vsc-arr-red" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
          <path d="M0,0 L6,3 L0,6 Z" fill="#DC2626" />
        </marker>
        <marker id="vsc-arr-green" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
          <path d="M0,0 L6,3 L0,6 Z" fill="#15803D" />
        </marker>
      </defs>

      <!-- Tier 1: Code PII Sources -->
      <g class="svg-node" data-line="${fg.jumpLines?.source || 1}" style="cursor:pointer">
        <rect x="20" y="6" width="270" height="44" rx="5" fill="#FFFFFF" stroke="${hasGateIssue ? "#FCA5A5" : "#86EFAC"}" stroke-width="1.5"/>
        <text x="30" y="21" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#64748B" font-weight="600">1. CODE PII SOURCES (${fg.fieldsCount} FIELDS) · CLICK TO JUMP</text>
        <text x="30" y="37" font-family="Inter, sans-serif" font-size="10.5" fill="#0F172A" font-weight="700">${escapeHtml(String(fg.piiSummary || "PII Models & Forms").slice(0, 36))}</text>
        <rect x="234" y="13" width="48" height="15" rx="3" fill="${hasGateIssue ? "#FEF2F2" : "#F0FDF4"}" stroke="${hasGateIssue ? "#FECACA" : "#BBF7D0"}"/>
        <text x="258" y="23.5" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="8" fill="${hasGateIssue ? "#DC2626" : "#15803D"}" font-weight="700">${fg.hasChildViolation ? "S.9(1)" : "S.6(1)"}</text>
      </g>

      <!-- Edge 1: Source -> Route & Gate Processor -->
      <line x1="155" y1="50" x2="155" y2="82" stroke="${topEdgeColor}" stroke-width="1.75" ${hasGateIssue ? 'stroke-dasharray="4 3" class="flow-anim"' : ""} marker-end="url(#${hasGateIssue ? "vsc-arr-red" : "vsc-arr-green"})"/>
      <rect x="95" y="57" width="120" height="14" rx="3" fill="${hasGateIssue ? "#FEF2F2" : "#F0FDF4"}" stroke="${hasGateIssue ? "#FECACA" : "#BBF7D0"}"/>
      <text x="155" y="67" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="7.5" fill="${hasGateIssue ? "#B91C1C" : "#15803D"}" font-weight="700">${gateBadgeText}</text>

      <!-- Tier 2: Application Handler & Statutory Gates -->
      <g class="svg-node" data-line="${fg.jumpLines?.processor || 1}" style="cursor:pointer">
        <rect x="30" y="84" width="250" height="42" rx="5" fill="#F8FAFC" stroke="#CBD5E1" stroke-width="1.3"/>
        <text x="155" y="100" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#475569" font-weight="600">2. ROUTE HANDLER &amp; STATUTORY GATES</text>
        <text x="155" y="115" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="9" fill="#0F172A" font-weight="600">ConsentCheck · AgeGate(&lt;18) · Masking</text>
      </g>

      <!-- Edge 2A: Handler -> DB & Log Sinks -->
      <path d="M 110 126 L 75 160" fill="none" stroke="${leftEdgeColor}" stroke-width="1.75" ${hasStorageIssue ? 'stroke-dasharray="4 3" class="flow-anim"' : ""} marker-end="url(#${hasStorageIssue ? "vsc-arr-red" : "vsc-arr-green"})"/>
      <rect x="28" y="135" width="76" height="13" rx="3" fill="${hasStorageIssue ? "#FEF2F2" : "#F0FDF4"}" stroke="${hasStorageIssue ? "#FECACA" : "#BBF7D0"}"/>
      <text x="66" y="144" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="7.2" fill="${hasStorageIssue ? "#B91C1C" : "#15803D"}" font-weight="700">${leftBadgeText}</text>

      <!-- Edge 2B: Handler -> Cloud & 3rd-Party Sinks -->
      <path d="M 200 126 L 235 160" fill="none" stroke="${rightEdgeColor}" stroke-width="1.75" ${hasEgressIssue ? 'stroke-dasharray="4 3" class="flow-anim"' : ""} marker-end="url(#${hasEgressIssue ? "vsc-arr-red" : "vsc-arr-green"})"/>
      <rect x="198" y="135" width="84" height="13" rx="3" fill="${hasEgressIssue ? "#FEF2F2" : "#F0FDF4"}" stroke="${hasEgressIssue ? "#FECACA" : "#BBF7D0"}"/>
      <text x="240" y="144" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="7.2" fill="${hasEgressIssue ? "#B91C1C" : "#15803D"}" font-weight="700">${rightBadgeText}</text>

      <!-- Tier 3A: DB & Logger Sink -->
      <g class="svg-node" data-line="${fg.jumpLines?.storageSink || 1}" style="cursor:pointer">
        <rect x="6" y="162" width="142" height="52" rx="5" fill="#FFFFFF" stroke="${hasStorageIssue ? "#FCA5A5" : "#86EFAC"}" stroke-width="1.5"/>
        <text x="14" y="177" font-family="JetBrains Mono, monospace" font-size="8" fill="${hasStorageIssue ? "#DC2626" : "#15803D"}" font-weight="700">3A. DB &amp; LOG SINKS</text>
        <text x="14" y="191" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#0F172A" font-weight="600">SQLite/SQL · logger.info</text>
        <text x="14" y="204" font-family="Inter, sans-serif" font-size="8" fill="#64748B">${hasStorageIssue ? "Raw PII in Logs/DB (₹250Cr)" : "Tokenized + Redacted"}</text>
      </g>

      <!-- Tier 3B: Cloud & External Processor Sink -->
      <g class="svg-node" data-line="${fg.jumpLines?.egressSink || 1}" style="cursor:pointer">
        <rect x="162" y="162" width="142" height="52" rx="5" fill="#FFFFFF" stroke="${hasEgressIssue ? "#FCA5A5" : "#86EFAC"}" stroke-width="1.5"/>
        <text x="170" y="177" font-family="JetBrains Mono, monospace" font-size="8" fill="${hasEgressIssue ? "#DC2626" : "#15803D"}" font-weight="700">3B. CLOUD &amp; 3RD-PARTY</text>
        <text x="170" y="191" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#0F172A" font-weight="600">AWS S3 · Analytics SDK</text>
        <text x="170" y="204" font-family="Inter, sans-serif" font-size="8" fill="#64748B">${hasEgressIssue ? "Unapproved Region/Tracker" : "Sovereign India Lock"}</text>
      </g>
    </svg>
  `;
}

function generateSidebarHtml(state) {
  const {
    score = 100,
    grade = "A",
    engineConnected = false,
    activeFileName = "workspace",
    findings = [],
    flowGraph = null,
    trackEntries = [],
    trackStats = { patchesApplied: 0, totalPenaltySavedCr: 0, latestReceipt: "none" },
  } = state || {};

  const scoreClass = score >= 80 ? "badge-green" : score >= 50 ? "badge-amber" : "badge-red";
  const maxPenalty = findings.reduce((acc, f) => Math.max(acc, f.penalty_crore || 50), 0);
  const fields = flowGraph?.fields || [];

  const fieldsHtml =
    fields.length === 0
      ? `<div class="empty-box">No schema/form PII fields declared in active buffer. Open a Python, SQL, Prisma, or HTML file to inspect its PBOM.</div>`
      : fields
          .map(
            (f) => `
        <div class="field-row" data-action="jump" data-line="${f.line}" data-file="${escapeHtml(f.file || "")}">
          <div class="field-top">
            <span class="mono-tag tag-pii">${escapeHtml(f.piiType)}</span>
            <span class="mono-tag">${escapeHtml(f.category)}</span>
            <span class="line-link">L${f.line} ↗</span>
          </div>
          <div class="field-name">${escapeHtml(f.fieldName)} <span class="muted">(${escapeHtml(f.sourceKind)})</span></div>
          <div class="field-sec">${escapeHtml(f.section)} · ${escapeHtml(f.label)}</div>
        </div>`
          )
          .join("");

  const findingsHtml =
    findings.length === 0
      ? `<div class="empty-box pass-box">0 DPDP Act 2023 violations in current view. All statutory safeguards satisfied.</div>`
      : findings
          .map(
            (f, idx) => `
        <div class="finding-card sev-${(f.severity || "HIGH").toLowerCase()}">
          <div class="finding-hdr">
            <span class="mono-tag tag-check">${escapeHtml(f.check_id)}</span>
            <span class="mono-tag tag-sev">${escapeHtml(f.severity || "HIGH")}</span>
            <span class="mono-tag tag-pen">${escapeHtml(f.penalty_band || "Up to ₹250 Cr")}</span>
          </div>
          <div class="finding-title">${escapeHtml(f.title)}</div>
          <div class="finding-meta">
            <span><strong>Statute:</strong> ${escapeHtml(f.act_section)}</span>
            <span><strong>Location:</strong> ${escapeHtml(f.fileBase || activeFileName)}:${(f.line || 0) + 1}</span>
          </div>
          ${
            f.source_var
              ? `<div class="taint-trace"><code>${escapeHtml(f.source_var)}</code> ➔ <code>${escapeHtml(f.sink_target || "Sink")}</code></div>`
              : ""
          }
          <div class="finding-actions">
            <button class="btn-sm" data-action="jump" data-line="${(f.line || 0) + 1}" data-file="${escapeHtml(f.absFile || "")}">Jump L${(f.line || 0) + 1}</button>
            ${
              f.patch_id
                ? `<button class="btn-sm btn-outline" data-action="previewDiff" data-patch="${escapeHtml(f.patch_id)}" data-line="${f.line || 0}" data-file="${escapeHtml(f.absFile || "")}">Preview Diff</button>
                   <button class="btn-sm btn-primary" data-action="applyFix" data-patch="${escapeHtml(f.patch_id)}" data-check="${escapeHtml(f.check_id)}" data-line="${f.line || 0}" data-file="${escapeHtml(f.absFile || "")}" data-idx="${idx}">Apply ${escapeHtml(f.patch_id)}</button>`
                : ""
            }
          </div>
        </div>`
          )
          .join("");

  const trackHtml =
    trackEntries.length === 0
      ? `<div class="empty-box">No patches applied yet in this session. Click <strong>Apply PATCH-*</strong> on any violation to record a SHA-256 remediation receipt.</div>`
      : trackEntries
          .map(
            (t) => `
        <div class="track-card">
          <div class="track-hdr">
            <span class="mono-tag tag-trk">${escapeHtml(t.id)}</span>
            <span class="mono-tag tag-patch">${escapeHtml(t.patchId)}</span>
            <span class="track-time">${escapeHtml(String(t.timestamp || "").slice(11, 19))} UTC</span>
          </div>
          <div class="track-title">${escapeHtml(t.summary)}</div>
          <div class="track-meta">
            <span>${escapeHtml(t.file)}:L${t.line}</span>
            ${t.scoreBefore !== null && t.scoreAfter !== null ? `<span>Score: <strong>${t.scoreBefore} ➔ ${t.scoreAfter}</strong></span>` : ""}
            ${t.penaltyEliminatedCr ? `<span class="saved-badge">-₹${t.penaltyEliminatedCr} Cr Risk</span>` : ""}
          </div>
          ${
            t.beforeSnippet || t.afterSnippet
              ? `<div class="diff-box">
                   ${t.beforeSnippet ? `<div class="diff-del">- ${escapeHtml(t.beforeSnippet)}</div>` : ""}
                   ${t.afterSnippet ? `<div class="diff-add">+ ${escapeHtml(t.afterSnippet)}</div>` : ""}
                 </div>`
              : ""
          }
          <div class="receipt-line">SHA-256 Receipt: <code>${escapeHtml(String(t.receiptHash || "").slice(0, 24))}...</code></div>
        </div>`
          )
          .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>DPDP-Proof Workbench</title>
  <style>
    :root {
      --bg: #F8FAFC;
      --card: #FFFFFF;
      --border: #E2E8F0;
      --text: #0F172A;
      --muted: #475569;
      --red: #DC2626;
      --red-bg: #FEF2F2;
      --red-bd: #FECACA;
      --green: #15803D;
      --green-bg: #F0FDF4;
      --green-bd: #BBF7D0;
      --amber: #B45309;
      --amber-bg: #FFFBEB;
      --blue: #1D4ED8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 10px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      font-size: 12px;
      line-height: 1.4;
    }
    .hdr-card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px;
      margin-bottom: 8px;
    }
    .hdr-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 6px;
    }
    .brand {
      font-weight: 800;
      font-size: 12.5px;
      letter-spacing: -0.02em;
      color: var(--text);
    }
    .mode-pill {
      font-family: "JetBrains Mono", Consolas, monospace;
      font-size: 9.5px;
      padding: 2px 6px;
      border-radius: 4px;
      background: #F1F5F9;
      color: var(--muted);
      border: 1px solid var(--border);
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 6px;
      margin-top: 6px;
    }
    .kpi-box {
      background: #F8FAFC;
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 6px;
      text-align: center;
    }
    .kpi-lbl {
      font-size: 9.5px;
      color: var(--muted);
      text-transform: uppercase;
      font-weight: 600;
    }
    .kpi-val {
      font-family: "JetBrains Mono", Consolas, monospace;
      font-size: 13px;
      font-weight: 800;
      margin-top: 2px;
    }
    .badge-red { color: var(--red); }
    .badge-green { color: var(--green); }
    .badge-amber { color: var(--amber); }

    .toolbar {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 5px;
      margin-bottom: 8px;
    }
    button {
      cursor: pointer;
      font-family: inherit;
      font-size: 11px;
      font-weight: 600;
      border-radius: 4px;
      border: 1px solid var(--border);
      background: var(--card);
      color: var(--text);
      padding: 5px 8px;
      transition: all 0.12s ease;
    }
    button:hover {
      background: #F1F5F9;
    }
    .btn-primary {
      background: #0F172A;
      color: #FFFFFF;
      border-color: #0F172A;
    }
    .btn-primary:hover {
      background: #1E293B;
    }
    .btn-accent {
      background: var(--red);
      color: #FFFFFF;
      border-color: var(--red);
    }
    .btn-accent:hover {
      background: #B91C1C;
    }

    .tabs {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 4px;
      background: #E2E8F0;
      padding: 3px;
      border-radius: 6px;
      margin-bottom: 8px;
    }
    .tab-btn {
      border: none;
      background: transparent;
      padding: 5px 4px;
      font-size: 10.5px;
      font-weight: 700;
      color: var(--muted);
      border-radius: 4px;
    }
    .tab-btn.active {
      background: var(--card);
      color: var(--text);
      box-shadow: 0 1px 2px rgba(0,0,0,0.06);
    }
    .tab-pane { display: none; }
    .tab-pane.active { display: block; }

    .section-card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px;
      margin-bottom: 8px;
    }
    .section-hdr {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 10.5px;
      font-weight: 700;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 6px;
    }

    @keyframes dashFlow {
      to { stroke-dashoffset: -14; }
    }
    .flow-anim {
      animation: dashFlow 0.9s linear infinite;
    }

    .field-row, .finding-card, .track-card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 8px;
      margin-bottom: 6px;
    }
    .field-row { cursor: pointer; }
    .field-row:hover { border-color: #94A3B8; background: #F8FAFC; }
    .field-top, .finding-hdr, .track-hdr {
      display: flex;
      align-items: center;
      gap: 4px;
      flex-wrap: wrap;
      margin-bottom: 4px;
    }
    .mono-tag {
      font-family: "JetBrains Mono", Consolas, monospace;
      font-size: 9.5px;
      font-weight: 700;
      padding: 1.5px 5px;
      border-radius: 3px;
      background: #F1F5F9;
      color: #334155;
      border: 1px solid #CBD5E1;
    }
    .tag-pii, .tag-check { background: var(--red-bg); color: var(--red); border-color: var(--red-bd); }
    .tag-pen { background: var(--amber-bg); color: var(--amber); border-color: #FDE68A; }
    .tag-trk, .tag-patch { background: var(--green-bg); color: var(--green); border-color: var(--green-bd); }
    .line-link {
      margin-left: auto;
      font-family: "JetBrains Mono", Consolas, monospace;
      font-size: 10px;
      font-weight: 700;
      color: var(--blue);
    }
    .field-name, .finding-title, .track-title {
      font-weight: 700;
      font-size: 11.5px;
      color: var(--text);
      margin-bottom: 3px;
    }
    .field-sec, .finding-meta, .track-meta {
      font-size: 10.5px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 4px;
    }
    .taint-trace {
      margin-top: 5px;
      padding: 4px 6px;
      background: #F8FAFC;
      border-left: 2px solid var(--red);
      font-family: "JetBrains Mono", Consolas, monospace;
      font-size: 10px;
      color: #334155;
    }
    .finding-actions {
      display: flex;
      gap: 5px;
      margin-top: 7px;
      flex-wrap: wrap;
    }
    .btn-sm {
      font-size: 10px;
      padding: 3px 7px;
    }
    .diff-box {
      margin-top: 5px;
      padding: 5px;
      border-radius: 4px;
      background: #0F172A;
      font-family: "JetBrains Mono", Consolas, monospace;
      font-size: 9.5px;
      overflow-x: auto;
    }
    .diff-del { color: #FCA5A5; }
    .diff-add { color: #86EFAC; }
    .receipt-line {
      margin-top: 5px;
      font-size: 9.5px;
      color: var(--muted);
      font-family: "JetBrains Mono", Consolas, monospace;
    }
    .saved-badge {
      color: var(--green);
      font-weight: 700;
    }
    .empty-box {
      padding: 12px;
      text-align: center;
      color: var(--muted);
      background: var(--card);
      border: 1px dashed var(--border);
      border-radius: 5px;
      font-size: 11px;
    }
    .pass-box {
      background: var(--green-bg);
      color: var(--green);
      border-color: var(--green-bd);
      font-weight: 600;
    }
  </style>
</head>
<body>
  <div class="hdr-card">
    <div class="hdr-top">
      <span class="brand">DPDP-PROOF IDE GUARDRAIL</span>
      <span class="mode-pill">${engineConnected ? "● Engine :8080 Live" : "● Local AST Engine"}</span>
    </div>
    <div class="kpi-grid">
      <div class="kpi-box">
        <div class="kpi-lbl">Score</div>
        <div class="kpi-val ${scoreClass}">${score}/100 (${escapeHtml(grade)})</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-lbl">Violations</div>
        <div class="kpi-val ${findings.length > 0 ? "badge-red" : "badge-green"}">${findings.length}</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-lbl">Max Exposure</div>
        <div class="kpi-val ${maxPenalty > 0 ? "badge-amber" : "badge-green"}">₹${maxPenalty} Cr</div>
      </div>
    </div>
  </div>

  <div class="toolbar">
    <button class="btn-primary" id="btn-scan-ws">Scan Workspace</button>
    <button class="btn-accent" id="btn-fix-all">Fix All in File (${findings.filter((f) => f.patch_id).length})</button>
    <button id="btn-rule3">Rule 3 Notice (8th Sched)</button>
    <button id="btn-rule4">Rule 4 SHA-256 Receipt</button>
  </div>

  <div class="tabs">
    <button class="tab-btn active" data-tab="tab-flow">1. Flow &amp; PBOM (${fields.length})</button>
    <button class="tab-btn" data-tab="tab-findings">2. Violations (${findings.length})</button>
    <button class="tab-btn" data-tab="tab-track">3. App Track (${trackEntries.length})</button>
  </div>

  <!-- TAB 1: Live Code-to-Sink SVG Data Flow Graph + PBOM Field Inventory -->
  <div id="tab-flow" class="tab-pane active">
    <div class="section-card">
      <div class="section-hdr">
        <span>Live Code-to-Sink Data Flow Graph</span>
        <span>${escapeHtml(activeFileName)}</span>
      </div>
      ${buildFlowSvgHtml(flowGraph)}
    </div>

    <div class="section-card">
      <div class="section-hdr">
        <span>Declared Personal Data Inventory (PBOM)</span>
        <span>${fields.length} Fields</span>
      </div>
      ${fieldsHtml}
    </div>
  </div>

  <!-- TAB 2: Violations & 1-Click Auto-Fixes -->
  <div id="tab-findings" class="tab-pane">
    ${findingsHtml}
  </div>

  <!-- TAB 3: Tamper-Evident Code Application Track -->
  <div id="tab-track" class="tab-pane">
    <div class="section-card">
      <div class="section-hdr">
        <span>Remediation Ledger Summary</span>
        <span>${trackStats.patchesApplied} Patches Applied</span>
      </div>
      <div class="field-sec">
        <span>Statutory Risk Eliminated: <strong class="saved-badge">₹${trackStats.totalPenaltySavedCr} Crore</strong></span>
        <span>Receipt: <code>${escapeHtml(trackStats.latestReceipt)}</code></span>
      </div>
    </div>
    ${trackHtml}
  </div>

  <script>
    const vscode = acquireVsCodeApi();

    // Tab switching
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        const tabId = btn.getAttribute("data-tab");
        document.getElementById(tabId)?.classList.add("active");
      });
    });

    // Top toolbar buttons
    document.getElementById("btn-scan-ws")?.addEventListener("click", () => {
      vscode.postMessage({ type: "scanWorkspace" });
    });
    document.getElementById("btn-fix-all")?.addEventListener("click", () => {
      vscode.postMessage({ type: "fixAllInFile" });
    });
    document.getElementById("btn-rule3")?.addEventListener("click", () => {
      vscode.postMessage({ type: "insertRule3Notice" });
    });
    document.getElementById("btn-rule4")?.addEventListener("click", () => {
      vscode.postMessage({ type: "generateRule4Artifact" });
    });

    // Clickable SVG Flow Graph nodes
    document.querySelectorAll(".svg-node").forEach((node) => {
      node.addEventListener("click", () => {
        const line = parseInt(node.getAttribute("data-line") || "1", 10);
        vscode.postMessage({ type: "jumpToLine", line });
      });
    });

    // Delegated actions on cards
    document.body.addEventListener("click", (e) => {
      const target = e.target.closest("[data-action]");
      if (!target) return;
      const action = target.getAttribute("data-action");
      const line = parseInt(target.getAttribute("data-line") || "1", 10);
      const file = target.getAttribute("data-file") || "";
      const patchId = target.getAttribute("data-patch") || "";
      const checkId = target.getAttribute("data-check") || "";

      if (action === "jump") {
        vscode.postMessage({ type: "jumpToLine", line, file });
      } else if (action === "previewDiff") {
        vscode.postMessage({ type: "previewDiff", patchId, line, file });
      } else if (action === "applyFix") {
        vscode.postMessage({ type: "applyFix", patchId, checkId, line, file });
      }
    });
  </script>
</body>
</html>`;
}

module.exports = {
  buildFlowSvgHtml,
  generateSidebarHtml,
};
