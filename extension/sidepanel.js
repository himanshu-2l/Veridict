/**
 * extension/sidepanel.js
 * Renders live pre-consent violations, resource evidence, DOM highlighting,
 * and syncs telemetry directly to http://127.0.0.1:8080/api/browser-probe.
 */
const ENGINE_API_URL = "http://127.0.0.1:8080/api/browser-probe";

let latestTelemetry = null;
let highlightActive = false;

const urlEl = document.getElementById("active-url");
const scorePill = document.getElementById("page-score-pill");
const statViolations = document.getElementById("stat-violations");
const statTrackers = document.getElementById("stat-trackers");
const statCookies = document.getElementById("stat-cookies");
const violationsList = document.getElementById("violations-list");
const netSection = document.getElementById("network-evidence-section");
const telemetryDetails = document.getElementById("telemetry-details");
const syncStatusEl = document.getElementById("sync-status");
const btnRescan = document.getElementById("btn-rescan");
const btnSync = document.getElementById("btn-sync");
const btnHighlight = document.getElementById("btn-highlight");

function renderViolations(telemetry) {
  urlEl.textContent = telemetry.url || "Unknown URL";

  const trackers = telemetry.pre_consent_trackers || [];
  const cookies = telemetry.pre_consent_cookies || [];
  const details = telemetry.details || {};
  const acceptOnly = Boolean(telemetry.accept_only_banner);
  const missingGrievance = Boolean(telemetry.missing_grievance_link);

  const pageScore = details.page_score ?? 100;
  scorePill.textContent = `${pageScore}/100`;
  scorePill.className = `badge-score mono ${pageScore < 60 ? "low" : pageScore >= 85 ? "high" : ""}`;

  const cards = [];
  let violationCount = 0;

  if (trackers.length > 0 || cookies.length > 0) {
    violationCount += 1;
    cards.push({
      checkId: "TP-001",
      section: "S.6",
      status: "FAIL",
      title: "Pre-Consent Third-Party Trackers & Cookies",
      detail: `Fired before consent: Trackers [${trackers.join(", ") || "none"}], Cookies [${cookies.join(", ") || "none"}].`,
    });
  } else {
    cards.push({
      checkId: "TP-001",
      section: "S.6",
      status: "PASS",
      title: "Pre-Consent Third-Party Trackers & Cookies",
      detail: "No unconditional third-party trackers or cookies detected prior to consent.",
    });
  }

  if (acceptOnly) {
    violationCount += 1;
    const extra = [];
    if (details.pre_checked_boxes > 0) extra.push(`${details.pre_checked_boxes} pre-checked consent box(es)`);
    if (!details.has_reject_button) extra.push("missing Reject/Decline button");
    if (details.button_area_ratio >= 2.2) extra.push(`button size asymmetry ${details.button_area_ratio}x`);
    cards.push({
      checkId: "CON-006",
      section: "S.6",
      status: "FAIL",
      title: "Dark Pattern / Accept-Only Consent Banner",
      detail: extra.length ? `Detected: ${extra.join("; ")}.` : "Asymmetric consent UI lacks an equally prominent Reject option.",
    });
  } else {
    cards.push({
      checkId: "CON-006",
      section: "S.6",
      status: "PASS",
      title: "Dark Pattern / Accept-Only Consent Banner",
      detail: "Consent banner offers symmetric choice without pre-checked boxes.",
    });
  }

  if (missingGrievance) {
    violationCount += 1;
    const missingParts = [];
    if (!details.has_dpo_or_grievance) missingParts.push("DPO / Grievance Officer contact");
    if (!details.has_withdrawal_route) missingParts.push("consent withdrawal route");
    cards.push({
      checkId: "CON-007",
      section: "S.5 / Rule 3",
      status: "FAIL",
      title: "Missing Rule 3 Notice, Withdrawal Route, or DPO Contact",
      detail: `Missing on page: ${missingParts.join(" and ") || "Rule 3 transparency disclosures"}.`,
    });
  } else {
    cards.push({
      checkId: "CON-007",
      section: "S.5 / Rule 3",
      status: "PASS",
      title: "Missing Rule 3 Notice, Withdrawal Route, or DPO Contact",
      detail: "Rule 3 notice, DPO contact, and withdrawal route detected.",
    });
  }

  statViolations.textContent = String(violationCount);
  statTrackers.textContent = String(trackers.length);
  statCookies.textContent = String(cookies.length);

  violationsList.innerHTML = cards
    .map(
      (c) => `
      <div class="violation-card ${c.status === "PASS" ? "pass" : ""}">
        <div class="card-top">
          <span class="check-id mono">${c.checkId}</span>
          <div class="pill-group">
            <span class="section-badge">${c.section}</span>
            <span class="status-badge ${c.status === "PASS" ? "pass" : "fail"}">${c.status}</span>
          </div>
        </div>
        <div class="card-title">${c.title}</div>
        <div class="card-detail">${c.detail}</div>
      </div>
    `
    )
    .join("");

  const netEv = details.network_evidence || [];
  const cookieMeta = details.cookie_metadata || [];
  if (netEv.length > 0 || cookieMeta.length > 0) {
    netSection.classList.remove("hidden");
    const lines = [];
    if (netEv.length > 0) {
      lines.push("NETWORK REQUESTS BEFORE CONSENT:");
      netEv.forEach((n) => lines.push(`  - ${n}`));
    }
    if (cookieMeta.length > 0) {
      lines.push("BROWSER COOKIE JAR:");
      cookieMeta.slice(0, 8).forEach((ck) => {
        lines.push(`  - ${ck.name} (${ck.domain}) httpOnly=${ck.httpOnly} sameSite=${ck.sameSite}`);
      });
    }
    telemetryDetails.textContent = lines.join("\n");
  } else {
    netSection.classList.add("hidden");
  }
}

function inspectActiveTab() {
  syncStatusEl.className = "sync-status hidden";
  chrome.runtime.sendMessage({ type: "GET_ACTIVE_TAB_TELEMETRY" }, (response) => {
    if (chrome.runtime.lastError || !response || !response.ok) {
      const errMsg = chrome.runtime.lastError?.message || response?.error || "Open http://localhost:8000/ to inspect.";
      urlEl.textContent = "Target tab not reachable";
      violationsList.innerHTML = `<div class="empty-state">${errMsg}</div>`;
      return;
    }
    latestTelemetry = response.telemetry;
    renderViolations(latestTelemetry);
  });
}

function toggleHighlight() {
  highlightActive = !highlightActive;
  btnHighlight.classList.toggle("active", highlightActive);
  btnHighlight.textContent = highlightActive ? "Clear Highlights" : "Highlight DOM";
  chrome.runtime.sendMessage({ type: "TOGGLE_PAGE_HIGHLIGHT", enabled: highlightActive });
}

async function syncToDashboard() {
  if (!latestTelemetry) {
    syncStatusEl.textContent = "Run Re-Inspect on an active target tab first.";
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
    timestamp: latestTelemetry.timestamp || new Date().toISOString(),
  };

  try {
    const res = await fetch(ENGINE_API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = await res.json();
    syncStatusEl.textContent = `Synced to Dashboard (${data.correlated_findings ?? 0} findings correlated).`;
    syncStatusEl.className = "sync-status success";
  } catch (err) {
    syncStatusEl.textContent = `Sync failed (${err.message}). Ensure Engine API is running on :8080.`;
    syncStatusEl.className = "sync-status error";
  } finally {
    btnSync.disabled = false;
    btnSync.textContent = "Sync Findings to Dashboard";
  }
}

btnRescan.addEventListener("click", inspectActiveTab);
btnSync.addEventListener("click", syncToDashboard);
btnHighlight.addEventListener("click", toggleHighlight);
document.addEventListener("DOMContentLoaded", inspectActiveTab);
