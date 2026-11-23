/**
 * extension/sidepanel.js
 * Real-time DPDP-Proof Side Panel Workbench:
 * - Live personal data form collection inventory (updates on every keystroke)
 * - Real-time outbound network & storage stream (Fetch / XHR / Beacon / Storage / Form Input)
 * - Active Pre-Consent Shield toggle + Live Rule 3 Multilingual Banner injection
 * - Direct one-click backend patch execution (`PATCH-AGE-GATE`, `PATCH-CONSENT-GATE`, `PATCH-LOG-MASK`)
 *   and telemetry sync to http://127.0.0.1:8080/api/browser-probe
 */
const ENGINE_BASE_URL = "http://127.0.0.1:8080";

let latestTelemetry = null;
let highlightActive = false;
let shieldActive = false;

const urlEl = document.getElementById("active-url");
const scorePill = document.getElementById("page-score-pill");
const statViolations = document.getElementById("stat-violations");
const statFields = document.getElementById("stat-fields");
const statEvents = document.getElementById("stat-events");
const statTrackers = document.getElementById("stat-trackers");
const fieldsBadge = document.getElementById("fields-badge");
const streamBadge = document.getElementById("stream-badge");
const flowMinimapBox = document.getElementById("flow-minimap-box");
const collectedFieldsList = document.getElementById("collected-fields-list");
const liveEventsList = document.getElementById("live-events-list");
const violationsList = document.getElementById("violations-list");
const telemetryDetails = document.getElementById("telemetry-details");
const syncStatusEl = document.getElementById("sync-status");

const btnRescan = document.getElementById("btn-rescan");
const btnSync = document.getElementById("btn-sync");
const btnHighlight = document.getElementById("btn-highlight");
const btnShield = document.getElementById("btn-shield");
const btnFixBanner = document.getElementById("btn-fix-banner");

// Tab Switching
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
    btn.classList.add("active");
    const targetId = btn.getAttribute("data-tab");
    document.getElementById(targetId)?.classList.remove("hidden");
  });
});

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderFlowMinimap(telemetry) {
  if (!flowMinimapBox) return;
  const fields = telemetry.collected_fields || [];
  const trackers = telemetry.pre_consent_trackers || [];
  const cookies = telemetry.pre_consent_cookies || [];
  const events = telemetry.intercepted_events || [];
  const isShieldOn = Boolean(telemetry.shield_enabled);

  const uniquePii = Array.from(new Set(fields.map((f) => f.piiType)));
  const piiSummary = uniquePii.slice(0, 3).join(", ") || "DOM Inputs";
  const hasMinor = uniquePii.includes("MINOR_DOB_UNDER_18");
  const hasUnconsentedDom = fields.some((f) => !f.consentGated) || hasMinor;

  const firstPartyEvt = events.find((e) => e.destinationKind === "FIRST_PARTY_API");
  const firstPartyLabel = firstPartyEvt ? `${firstPartyEvt.method} ${firstPartyEvt.path}` : "POST /api/kyc/verify";
  const trackerHost = trackers[0] || "thirdparty-tracker.com";
  const hasTrackerLeak = (trackers.length > 0 || cookies.length > 0) && !isShieldOn;

  const topStroke = hasUnconsentedDom ? "#DC2626" : "#94A3B8";
  const leftStroke = fields.length > 0 ? "#DC2626" : "#94A3B8";
  const rightStroke = isShieldOn ? "#15803D" : hasTrackerLeak ? "#DC2626" : "#94A3B8";

  flowMinimapBox.innerHTML = `
    <svg viewBox="0 0 310 218" width="100%" height="218" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Live Personal Data Flow Graph">
      <defs>
        <marker id="arr-red" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
          <path d="M0,0 L6,3 L0,6 Z" fill="#DC2626" />
        </marker>
        <marker id="arr-green" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
          <path d="M0,0 L6,3 L0,6 Z" fill="#15803D" />
        </marker>
        <marker id="arr-slate" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
          <path d="M0,0 L6,3 L0,6 Z" fill="#94A3B8" />
        </marker>
      </defs>

      <!-- Tier 1: DOM Form Source Node -->
      <rect x="25" y="6" width="260" height="44" rx="5" fill="#FFFFFF" stroke="${hasUnconsentedDom ? "#FECACA" : "#E4E4E7"}" stroke-width="1.5"/>
      <text x="35" y="21" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#64748B" font-weight="600">1. DATA SOURCE · DOM FORMS (${fields.length} FIELDS)</text>
      <text x="35" y="37" font-family="Inter, sans-serif" font-size="10.5" fill="#0F172A" font-weight="700">${escapeHtml(piiSummary.slice(0, 36))}</text>
      <rect x="228" y="13" width="48" height="15" rx="3" fill="${hasMinor ? "#FEF2F2" : "#F1F5F9"}" stroke="${hasMinor ? "#FECACA" : "#E4E4E7"}"/>
      <text x="252" y="23.5" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="8" fill="${hasMinor ? "#DC2626" : "#475569"}" font-weight="700">${hasMinor ? "S.9(1)" : "S.6(1)"}</text>

      <!-- Edge 1: Source -> Browser Runtime -->
      <line x1="155" y1="50" x2="155" y2="82" stroke="${topStroke}" stroke-width="1.75" ${hasUnconsentedDom ? 'stroke-dasharray="4 3" class="flow-edge-anim"' : ""} marker-end="url(#${hasUnconsentedDom ? "arr-red" : "arr-slate"})"/>
      <rect x="112" y="57" width="86" height="14" rx="3" fill="#FEF2F2" stroke="#FECACA"/>
      <text x="155" y="67" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="8" fill="#B91C1C" font-weight="600">${hasMinor ? "MINOR <18 PII" : "UNGATED PII"}</text>

      <!-- Tier 2: Browser JS & Cookie/Storage Runtime -->
      <rect x="35" y="84" width="240" height="40" rx="5" fill="#F8FAFC" stroke="#CBD5E1" stroke-width="1.2"/>
      <text x="155" y="100" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#475569" font-weight="600">2. BROWSER RUNTIME HOOK (MAIN WORLD)</text>
      <text x="155" y="114" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="9.5" fill="#0F172A" font-weight="600">fetch() · XHR · cookies(${cookies.length}) · events(${events.length})</text>

      <!-- Edge 2A: Runtime -> 1st-Party API Sink -->
      <path d="M 110 124 L 75 158" fill="none" stroke="${leftStroke}" stroke-width="1.75" ${fields.length > 0 ? 'stroke-dasharray="4 3" class="flow-edge-anim"' : ""} marker-end="url(#${fields.length > 0 ? "arr-red" : "arr-slate"})"/>
      <rect x="38" y="133" width="58" height="13" rx="3" fill="#FEF2F2" stroke="#FECACA"/>
      <text x="67" y="142" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="7.5" fill="#B91C1C" font-weight="700">S.8(5) RAW</text>

      <!-- Edge 2B: Runtime -> 3rd-Party Tracker Sink -->
      <path d="M 200 124 L 235 158" fill="none" stroke="${rightStroke}" stroke-width="1.75" ${hasTrackerLeak ? 'stroke-dasharray="4 3" class="flow-edge-anim"' : ""} marker-end="url(#${isShieldOn ? "arr-green" : hasTrackerLeak ? "arr-red" : "arr-slate"})"/>
      <rect x="204" y="133" width="72" height="13" rx="3" fill="${isShieldOn ? "#F0FDF4" : "#FEF2F2"}" stroke="${isShieldOn ? "#BBF7D0" : "#FECACA"}"/>
      <text x="240" y="142" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="7.5" fill="${isShieldOn ? "#15803D" : "#B91C1C"}" font-weight="700">${isShieldOn ? "SHIELD BLOCK" : "TP-001 LEAK"}</text>

      <!-- Tier 3A: 1st-Party API Sink -->
      <rect x="6" y="160" width="142" height="50" rx="5" fill="#FFFFFF" stroke="#FECACA" stroke-width="1.5"/>
      <text x="14" y="175" font-family="JetBrains Mono, monospace" font-size="8" fill="#64748B" font-weight="600">3A. 1ST-PARTY API SINK</text>
      <text x="14" y="190" font-family="JetBrains Mono, monospace" font-size="9" fill="#0F172A" font-weight="700">${escapeHtml(firstPartyLabel.slice(0, 21))}</text>
      <text x="14" y="202" font-family="JetBrains Mono, monospace" font-size="8" fill="#DC2626" font-weight="600">LOG-002 · ₹250 Cr</text>

      <!-- Tier 3B: 3rd-Party Tracker Sink -->
      <rect x="162" y="160" width="142" height="50" rx="5" fill="#FFFFFF" stroke="${isShieldOn ? "#BBF7D0" : "#FECACA"}" stroke-width="1.5"/>
      <text x="170" y="175" font-family="JetBrains Mono, monospace" font-size="8" fill="#64748B" font-weight="600">3B. 3RD-PARTY SINK</text>
      <text x="170" y="190" font-family="JetBrains Mono, monospace" font-size="9" fill="#0F172A" font-weight="700">${escapeHtml(trackerHost.slice(0, 21))}</text>
      <text x="170" y="202" font-family="JetBrains Mono, monospace" font-size="8" fill="${isShieldOn ? "#15803D" : "#DC2626"}" font-weight="700">${isShieldOn ? "BLOCKED (HTTP 403)" : "PRE-CONSENT · ₹50 Cr"}</text>
    </svg>
  `;
}

function renderCollectedFields(fields) {
  fieldsBadge.textContent = `${fields.length} field${fields.length === 1 ? "" : "s"}`;
  if (!fields || fields.length === 0) {
    collectedFieldsList.innerHTML = `<div class="empty-state">No personal data inputs detected on current page.</div>`;
    return;
  }

  collectedFieldsList.innerHTML = fields
    .map((f) => {
      const isCrit = f.severity === "CRITICAL" || f.piiType === "MINOR_DOB_UNDER_18" || !f.consentGated;
      const gateTag =
        f.piiType === "MINOR_DOB_UNDER_18"
          ? `<span class="status-badge fail">MINOR &lt;18 UNGATED</span>`
          : f.consentGated
          ? `<span class="status-badge pass">CONSENT GATED</span>`
          : `<span class="status-badge fail">NO CONSENT CHECK</span>`;

      return `
        <div class="field-row ${isCrit ? "critical" : ""}">
          <div class="field-top">
            <span class="field-name">${escapeHtml(f.fieldLabel)} <span class="mono" style="color:#64748B;font-weight:400;">(#${escapeHtml(f.fieldId)})</span></span>
            <div class="pill-group">
              <span class="section-badge">${escapeHtml(f.piiType)}</span>
              ${gateTag}
            </div>
          </div>
          <div class="field-meta mono">
            <span>Value: <strong>${escapeHtml(f.maskedValue)}</strong></span>
            <span>${escapeHtml(f.dpdpSection)}</span>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderLiveStream(events) {
  streamBadge.textContent = `${events.length} event${events.length === 1 ? "" : "s"}`;
  if (!events || events.length === 0) {
    liveEventsList.innerHTML = `<div class="empty-state">Type into any form field or click a button on the webpage to watch live intercepted PII payloads.</div>`;
    return;
  }

  liveEventsList.innerHTML = events
    .slice(0, 20)
    .map((ev) => {
      const isBlocked = ev.action === "BLOCKED";
      const timeStr = (ev.timestamp || "").split("T")[1]?.slice(0, 8) || "";
      const piiChips = (ev.pii || [])
        .map((p) => `<span class="pii-chip mono">${escapeHtml(p.piiType)}: ${escapeHtml(p.masked)}</span>`)
        .join("");

      return `
        <div class="event-card mono ${isBlocked ? "blocked" : ""}">
          <div class="event-top">
            <span class="event-channel">${escapeHtml(ev.channel)} · ${escapeHtml(ev.destinationKind)}</span>
            <div>
              <span style="color:#94A3B8;margin-right:6px;">${escapeHtml(timeStr)}</span>
              <span class="event-action ${isBlocked ? "blocked" : ""}">${escapeHtml(ev.action)}</span>
            </div>
          </div>
          <div class="event-summary">${escapeHtml(ev.summary)}</div>
          ${piiChips ? `<div class="event-pii-row">${piiChips}</div>` : ""}
          <div style="font-size:9.5px;color:#94A3B8;margin-top:2px;">DPDP: ${escapeHtml(ev.dpdpRef || "Section 6 & 8(5)")}</div>
        </div>
      `;
    })
    .join("");
}

function renderViolations(telemetry) {
  const trackers = telemetry.pre_consent_trackers || [];
  const cookies = telemetry.pre_consent_cookies || [];
  const fields = telemetry.collected_fields || [];
  const details = telemetry.details || {};
  const acceptOnly = Boolean(telemetry.accept_only_banner);
  const missingGrievance = Boolean(telemetry.missing_grievance_link);
  const hasMinorUngated = Boolean(details.has_minor_data_without_gate);
  const hasAadhaarOrPan = fields.some((f) => f.piiType === "IN_AADHAAR" || f.piiType === "IN_PAN");

  const cards = [];
  let violationCount = 0;

  // 1. TP-001 Pre-Consent Trackers & Cookies
  if (trackers.length > 0 || cookies.length > 0) {
    violationCount += 1;
    cards.push({
      checkId: "TP-001",
      section: "Section 6(1) · ₹50 Cr",
      status: "FAIL",
      title: "Pre-Consent Third-Party Trackers & Beacons",
      detail: `Fired before affirmative consent: Trackers [${trackers.join(", ") || "none"}], Cookies [${cookies.join(", ") || "none"}].`,
      codeRef: "frontend/index.html:13",
      patchId: "PATCH-CONSENT-GATE",
    });
  } else {
    cards.push({
      checkId: "TP-001",
      section: "Section 6(1)",
      status: "PASS",
      title: "Pre-Consent Third-Party Trackers & Beacons",
      detail: "No unconditional third-party trackers fired prior to consent.",
      codeRef: "frontend/index.html",
      patchId: null,
    });
  }

  // 2. CON-006 Dark Pattern Banner
  if (acceptOnly) {
    violationCount += 1;
    const extra = [];
    if (details.pre_checked_boxes > 0) extra.push(`${details.pre_checked_boxes} pre-checked box(es)`);
    if (!details.has_reject_button) extra.push("Accept-Only (no Reject option)");
    if (details.button_area_ratio >= 2.2) extra.push(`button asymmetry ${details.button_area_ratio}x`);
    cards.push({
      checkId: "CON-006",
      section: "Section 6(1) · ₹50 Cr",
      status: "FAIL",
      title: "Dark Pattern / Asymmetric Consent Banner",
      detail: `Detected: ${extra.join("; ") || "Deceptive consent interface"}. Click 'Fix Banner (Rule 3)' above to inject a compliant notice.`,
      codeRef: "frontend/index.html:124",
      patchId: null,
    });
  } else {
    cards.push({
      checkId: "CON-006",
      section: "Section 6(1)",
      status: "PASS",
      title: "Dark Pattern / Asymmetric Consent Banner",
      detail: "Consent banner offers symmetric Accept & Reject choices (1:1 ratio).",
      codeRef: "frontend/index.html:124",
      patchId: null,
    });
  }

  // 3. CON-007 Missing Rule 3 Notice / DPO / Withdrawal
  if (missingGrievance) {
    violationCount += 1;
    const missingParts = [];
    if (!details.has_dpo_or_grievance) missingParts.push("DPO / Grievance Officer contact");
    if (!details.has_withdrawal_route) missingParts.push("consent withdrawal route");
    cards.push({
      checkId: "CON-007",
      section: "Section 5 & Rule 3 · ₹50 Cr",
      status: "FAIL",
      title: "Missing Rule 3 Notice, Withdrawal Route, or DPO Contact",
      detail: `Page omits: ${missingParts.join(" and ")}.`,
      codeRef: "frontend/index.html:120",
      patchId: null,
    });
  } else {
    cards.push({
      checkId: "CON-007",
      section: "Section 5 & Rule 3",
      status: "PASS",
      title: "Missing Rule 3 Notice, Withdrawal Route, or DPO Contact",
      detail: "Itemized Rule 3 notice, DPO contact, and withdrawal link present.",
      codeRef: "frontend/index.html:120",
      patchId: null,
    });
  }

  // 4. CHD-002 Under-18 Minor Data Collection Without Parental Verification
  if (hasMinorUngated) {
    violationCount += 1;
    const minorField = fields.find((f) => f.piiType === "MINOR_DOB_UNDER_18");
    cards.push({
      checkId: "CHD-002",
      section: "Section 9(1) & Rule 10 · ₹200 Cr",
      status: "FAIL",
      title: "Under-18 Minor Onboarding Without Verifiable Parental Consent",
      detail: `Form collects minor DOB (${minorField?.maskedValue || "<18"}) with zero parental verification gate.`,
      codeRef: "backend/main.py:127",
      patchId: "PATCH-AGE-GATE",
    });
  }

  // 5. LOG-002 / DISC-001 Raw Aadhaar & PAN Collection
  if (hasAadhaarOrPan) {
    violationCount += 1;
    cards.push({
      checkId: "LOG-002",
      section: "Section 8(5) & Rule 6 · ₹250 Cr",
      status: "FAIL",
      title: "Plaintext Aadhaar & PAN Transmitted to KYC Endpoint",
      detail: `Page collects Verhoeff-valid Aadhaar & PAN and posts to /api/kyc/verify without masking.`,
      codeRef: "backend/main.py:172",
      patchId: "PATCH-LOG-MASK",
    });
  }

  statViolations.textContent = String(violationCount);

  violationsList.innerHTML = cards
    .map(
      (c) => `
      <div class="violation-card ${c.status === "PASS" ? "pass" : ""}">
        <div class="card-top">
          <span class="check-id mono">${escapeHtml(c.checkId)}</span>
          <div class="pill-group">
            <span class="section-badge">${escapeHtml(c.section)}</span>
            <span class="status-badge ${c.status === "PASS" ? "pass" : "fail"}">${escapeHtml(c.status)}</span>
          </div>
        </div>
        <div class="card-title">${escapeHtml(c.title)}</div>
        <div class="card-detail">${escapeHtml(c.detail)}</div>
        <div class="card-footer-row">
          <span class="code-ref mono">Source: ${escapeHtml(c.codeRef)}</span>
          ${
            c.patchId && c.status === "FAIL"
              ? `<button type="button" class="btn-patch" data-patch="${escapeHtml(c.patchId)}">Apply ${escapeHtml(c.patchId)}</button>`
              : ""
          }
        </div>
      </div>
    `
    )
    .join("");

  violationsList.querySelectorAll(".btn-patch").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const patchId = btn.getAttribute("data-patch");
      if (!patchId) return;
      btn.disabled = true;
      btn.textContent = "Applying...";
      try {
        const res = await fetch(`${ENGINE_BASE_URL}/api/patches/${encodeURIComponent(patchId)}/apply`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ run_probe: true }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        syncStatusEl.textContent = `Applied ${patchId}: Engine Score ${data.before_score} -> ${data.after_score} (${data.after_grade})`;
        syncStatusEl.className = "sync-status success";
        btn.textContent = "Patched";
      } catch (err) {
        syncStatusEl.textContent = `Patch failed (${err.message}). Ensure Engine :8080 is running.`;
        syncStatusEl.className = "sync-status error";
        btn.disabled = false;
        btn.textContent = `Apply ${patchId}`;
      }
    });
  });
}

function renderCookiesAndStorage(telemetry) {
  const details = telemetry.details || {};
  const netEv = details.network_evidence || [];
  const cookieMeta = details.cookie_metadata || [];
  const storageItems = telemetry.storage_items || [];

  const lines = [];
  if (netEv.length > 0) {
    lines.push("PRE-CONSENT NETWORK & SCRIPT TRACKERS:");
    netEv.forEach((n) => lines.push(`  - ${n}`));
    lines.push("");
  }
  if (cookieMeta.length > 0) {
    lines.push(`BROWSER COOKIE JAR (${cookieMeta.length}):`);
    cookieMeta.forEach((ck) => {
      lines.push(`  - ${ck.name} (${ck.domain}) httpOnly=${ck.httpOnly} sameSite=${ck.sameSite}`);
    });
    lines.push("");
  } else if ((telemetry.pre_consent_cookies || []).length > 0) {
    lines.push(`DOCUMENT.COOKIE (${telemetry.pre_consent_cookies.length}):`);
    telemetry.pre_consent_cookies.forEach((c) => lines.push(`  - ${c}`));
    lines.push("");
  }
  if (storageItems.length > 0) {
    lines.push(`LOCAL / SESSION STORAGE (${storageItems.length}):`);
    storageItems.forEach((s) => lines.push(`  - [${s.store}] ${s.key} = ${s.preview}`));
  }

  telemetryDetails.textContent = lines.length > 0 ? lines.join("\n") : "No pre-consent cookies or localStorage items detected on this origin.";
}

function updateUI(telemetry) {
  latestTelemetry = telemetry;
  urlEl.textContent = telemetry.url || "Unknown URL";

  const trackers = telemetry.pre_consent_trackers || [];
  const cookies = telemetry.pre_consent_cookies || [];
  const fields = telemetry.collected_fields || [];
  const events = telemetry.intercepted_events || [];
  const details = telemetry.details || {};

  const pageScore = details.page_score ?? 100;
  scorePill.textContent = `${pageScore}/100`;
  scorePill.className = `badge-score mono ${pageScore < 60 ? "low" : pageScore >= 85 ? "high" : ""}`;

  statFields.textContent = String(fields.length);
  statEvents.textContent = String(events.length);
  statTrackers.textContent = String(trackers.length + cookies.length);

  shieldActive = Boolean(telemetry.shield_enabled);
  btnShield.textContent = shieldActive ? "Shield: ON" : "Shield: OFF";
  btnShield.classList.toggle("shield-on", shieldActive);

  renderFlowMinimap(telemetry);
  renderCollectedFields(fields);
  renderLiveStream(events);
  renderViolations(telemetry);
  renderCookiesAndStorage(telemetry);
}

function inspectActiveTab() {
  chrome.runtime.sendMessage({ type: "GET_ACTIVE_TAB_TELEMETRY" }, (response) => {
    if (chrome.runtime.lastError || !response || !response.ok) {
      const errMsg = chrome.runtime.lastError?.message || response?.error || "Open http://localhost:8000/ to inspect.";
      urlEl.textContent = "Target tab not reachable";
      collectedFieldsList.innerHTML = `<div class="empty-state">${escapeHtml(errMsg)}</div>`;
      return;
    }
    updateUI(response.telemetry);
  });
}

// Listen for real-time stream updates pushed from content.js -> background.js
chrome.runtime.onMessage.addListener((message) => {
  if (message?.type === "DPDP_SIDEPANEL_STREAM" && message.telemetry) {
    updateUI(message.telemetry);
  }
});

btnHighlight.addEventListener("click", () => {
  highlightActive = !highlightActive;
  btnHighlight.classList.toggle("active", highlightActive);
  btnHighlight.textContent = highlightActive ? "Clear Highlights" : "Highlight DOM";
  chrome.runtime.sendMessage({ type: "TOGGLE_PAGE_HIGHLIGHT", enabled: highlightActive });
});

btnShield.addEventListener("click", () => {
  shieldActive = !shieldActive;
  btnShield.textContent = shieldActive ? "Shield: ON" : "Shield: OFF";
  btnShield.classList.toggle("shield-on", shieldActive);
  chrome.runtime.sendMessage({ type: "DPDP_SET_SHIELD", enabled: shieldActive }, () => {
    syncStatusEl.textContent = shieldActive
      ? "Pre-Consent Shield ACTIVE: 3rd-party trackers & minor PII leaks will be blocked in real time."
      : "Pre-Consent Shield disabled.";
    syncStatusEl.className = "sync-status success";
  });
});

btnFixBanner.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "DPDP_INJECT_RULE3_BANNER" }, (res) => {
    if (res?.telemetry) {
      updateUI(res.telemetry);
    } else {
      inspectActiveTab();
    }
    syncStatusEl.textContent = "Injected compliant DPDP Rule 3 Multilingual (8th Schedule) consent notice on page.";
    syncStatusEl.className = "sync-status success";
  });
});

async function syncToDashboard() {
  if (!latestTelemetry) {
    syncStatusEl.textContent = "Inspect an active tab first.";
    syncStatusEl.className = "sync-status error";
    return;
  }

  btnSync.disabled = true;
  btnSync.textContent = "Syncing...";

  const payload = {
    url: latestTelemetry.url,
    pre_consent_cookies: latestTelemetry.pre_consent_cookies || [],
    pre_consent_trackers: latestTelemetry.pre_consent_trackers || [],
    accept_only_banner: Boolean(latestTelemetry.accept_only_banner),
    missing_grievance_link: Boolean(latestTelemetry.missing_grievance_link),
    collected_fields: (latestTelemetry.collected_fields || []).map((f) => f.piiType),
    intercepted_count: (latestTelemetry.intercepted_events || []).length,
    timestamp: latestTelemetry.timestamp || new Date().toISOString(),
  };

  try {
    const res = await fetch(`${ENGINE_BASE_URL}/api/browser-probe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    syncStatusEl.textContent = `Synced to Dashboard (${data.correlated_findings ?? 0} findings correlated).`;
    syncStatusEl.className = "sync-status success";
  } catch (err) {
    syncStatusEl.textContent = `Sync failed (${err.message}). Ensure Engine API is running on :8080.`;
    syncStatusEl.className = "sync-status error";
  } finally {
    btnSync.disabled = false;
    btnSync.textContent = "Sync Telemetry to Dashboard (:8080)";
  }
}

btnRescan.addEventListener("click", inspectActiveTab);
btnSync.addEventListener("click", syncToDashboard);
document.addEventListener("DOMContentLoaded", inspectActiveTab);
