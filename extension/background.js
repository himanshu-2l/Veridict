/**
 * extension/background.js
 * Manifest V3 service worker:
 * - Auto-inspects active tab on switch / navigation
 * - Relays real-time `DPDP_LIVE_TELEMETRY_PUSH` streams from `content.js` to `sidepanel.js`
 * - Enriches telemetry with browser cookie jar metadata (including HttpOnly cookies)
 */
chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch((err) => console.error("Failed to set sidePanel behavior:", err));

async function enrichWithBrowserCookies(tabUrl, telemetry) {
  try {
    const cookies = await chrome.cookies.getAll({ url: tabUrl });
    const cookieDetails = cookies.map((c) => ({
      name: c.name,
      domain: c.domain,
      httpOnly: Boolean(c.httpOnly),
      secure: Boolean(c.secure),
      sameSite: c.sameSite || "unspecified",
    }));
    const mergedNames = new Set([
      ...(telemetry.pre_consent_cookies || []),
      ...cookies.map((c) => c.name),
    ]);
    telemetry.pre_consent_cookies = Array.from(mergedNames);
    telemetry.details = telemetry.details || {};
    telemetry.details.cookie_metadata = cookieDetails;
  } catch {
    // Fallback to document.cookie list
  }
  return telemetry;
}

async function updateToolbarBadge(tabId, telemetry) {
  let count = 0;
  if ((telemetry.pre_consent_trackers || []).length > 0 || (telemetry.pre_consent_cookies || []).length > 0) count += 1;
  if (telemetry.accept_only_banner) count += 1;
  if (telemetry.missing_grievance_link) count += 1;
  if (telemetry.details?.has_minor_data_without_gate) count += 1;

  try {
    await chrome.action.setBadgeText({ tabId, text: count > 0 ? String(count) : "OK" });
    await chrome.action.setBadgeBackgroundColor({
      tabId,
      color: count > 0 ? "#DC2626" : "#047857",
    });
  } catch {}
}

async function queryActiveTabTelemetry() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id || !tab.url) {
    throw new Error("No active inspectable tab found.");
  }
  if (!/^https?:\/\//i.test(tab.url)) {
    throw new Error("Open an HTTP/HTTPS web page (e.g., http://localhost:8000/) to inspect.");
  }

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ["page_hook.js"],
      world: "MAIN",
    });
  } catch {}

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ["content.js"],
    });
  } catch {}

  const domRes = await chrome.tabs.sendMessage(tab.id, { type: "DPDP_INSPECT_PAGE" });
  let telemetry = domRes?.telemetry || {
    url: tab.url,
    pre_consent_cookies: [],
    pre_consent_trackers: [],
    accept_only_banner: false,
    missing_grievance_link: false,
    collected_fields: [],
    intercepted_events: [],
    details: {},
    timestamp: new Date().toISOString(),
  };

  telemetry = await enrichWithBrowserCookies(tab.url, telemetry);
  await updateToolbarBadge(tab.id, telemetry);
  return { telemetry, tabId: tab.id };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "GET_ACTIVE_TAB_TELEMETRY") {
    queryActiveTabTelemetry()
      .then((res) => sendResponse({ ok: true, telemetry: res.telemetry, tabId: res.tabId }))
      .catch((err) => sendResponse({ ok: false, error: err.message || String(err) }));
    return true;
  }

  if (message?.type === "DPDP_LIVE_TELEMETRY_PUSH" && message.telemetry) {
    (async () => {
      const tabUrl = sender?.tab?.url || message.telemetry.url;
      const tabId = sender?.tab?.id;
      const enriched = await enrichWithBrowserCookies(tabUrl, message.telemetry);
      if (tabId) await updateToolbarBadge(tabId, enriched);
      try {
        chrome.runtime.sendMessage({
          type: "DPDP_SIDEPANEL_STREAM",
          telemetry: enriched,
        });
      } catch {}
    })();
    return false;
  }

  if (message?.type === "TOGGLE_PAGE_HIGHLIGHT" || message?.type === "DPDP_SET_SHIELD" || message?.type === "DPDP_INJECT_RULE3_BANNER") {
    (async () => {
      try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id) throw new Error("No active tab");
        const forwardType =
          message.type === "TOGGLE_PAGE_HIGHLIGHT" ? "DPDP_HIGHLIGHT_DOM" : message.type;
        const res = await chrome.tabs.sendMessage(tab.id, {
          ...message,
          type: forwardType,
        });
        sendResponse({ ok: true, ...res });
      } catch (err) {
        sendResponse({ ok: false, error: String(err) });
      }
    })();
    return true;
  }
  return false;
});
