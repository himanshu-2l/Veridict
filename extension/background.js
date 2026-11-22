/**
 * extension/background.js
 * Manifest V3 service worker: manages Side Panel, active-tab injection on any HTTP/HTTPS site,
 * cookie inspection (including HttpOnly cookies), and live page badge counts.
 */
chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch((err) => console.error("Failed to set sidePanel behavior:", err));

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
      files: ["content.js"],
    });
  } catch {
    // Already injected or restricted
  }

  const domRes = await chrome.tabs.sendMessage(tab.id, { type: "DPDP_INSPECT_PAGE" });
  const telemetry = domRes?.telemetry || {
    url: tab.url,
    pre_consent_cookies: [],
    pre_consent_trackers: [],
    accept_only_banner: false,
    missing_grievance_link: false,
    details: {},
    timestamp: new Date().toISOString(),
  };

  // Merge browser-level HttpOnly & cross-subdomain cookies for the URL
  try {
    const cookies = await chrome.cookies.getAll({ url: tab.url });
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
    // Fallback cleanly to document.cookie list
  }

  // Update extension toolbar badge count
  let count = 0;
  if (telemetry.pre_consent_trackers.length > 0 || telemetry.pre_consent_cookies.length > 0) count += 1;
  if (telemetry.accept_only_banner) count += 1;
  if (telemetry.missing_grievance_link) count += 1;

  try {
    await chrome.action.setBadgeText({ tabId: tab.id, text: count > 0 ? String(count) : "OK" });
    await chrome.action.setBadgeBackgroundColor({
      tabId: tab.id,
      color: count > 0 ? "#DC2626" : "#047857",
    });
  } catch {
    // Ignore badge failure on closing tab
  }

  return { telemetry, tabId: tab.id };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "GET_ACTIVE_TAB_TELEMETRY") {
    queryActiveTabTelemetry()
      .then((res) => sendResponse({ ok: true, telemetry: res.telemetry, tabId: res.tabId }))
      .catch((err) => sendResponse({ ok: false, error: err.message || String(err) }));
    return true;
  }

  if (message?.type === "TOGGLE_PAGE_HIGHLIGHT") {
    (async () => {
      try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id) throw new Error("No active tab");
        const res = await chrome.tabs.sendMessage(tab.id, {
          type: "DPDP_HIGHLIGHT_DOM",
          enabled: Boolean(message.enabled),
        });
        sendResponse({ ok: true, highlighted: res?.highlighted ?? 0 });
      } catch (err) {
        sendResponse({ ok: false, error: String(err) });
      }
    })();
    return true;
  }
  return false;
});
