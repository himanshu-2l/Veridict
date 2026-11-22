/**
 * extension/content.js
 * Real-time DOM + PerformanceResourceTiming pre-consent auditor for DPDP Act 2023 & Rules 2025.
 * Prevents double-registration when re-injected across SPA navigations or re-inspections.
 */
(() => {
  if (window.__DPDP_PROOF_CONTENT_INITIALIZED__) {
    return;
  }
  window.__DPDP_PROOF_CONTENT_INITIALIZED__ = true;

  const TRACKER_SIGNATURES = [
    { name: "Google Analytics (GA4/gtag)", re: /googletagmanager\.com|google-analytics\.com|gtag|\/g\/collect/i },
    { name: "Meta Pixel (fbevents)", re: /connect\.facebook\.net|fbevents\.js|facebook\.com\/tr/i },
    { name: "Mixpanel", re: /cdn\.mxpnl\.com|api-js\.mixpanel\.com|mixpanel/i },
    { name: "Segment", re: /cdn\.segment\.com|api\.segment\.io|analytics\.js/i },
    { name: "Hotjar", re: /static\.hotjar\.com|script\.hotjar\.com/i },
    { name: "DoubleClick / Google Ads", re: /doubleclick\.net|googlesyndication\.com|googleadservices/i },
    { name: "Amplitude", re: /cdn\.amplitude\.com|api2\.amplitude\.com/i },
    { name: "CleverTap", re: /clevertap|wzrkt\.com/i },
    { name: "MoEngage", re: /moengage\.com/i },
    { name: "WebEngage", re: /webengage\.com/i },
    { name: "Microsoft Clarity", re: /clarity\.ms/i },
    { name: "FullStory", re: /fullstory\.com/i },
    { name: "Sentry Telemetry", re: /sentry\.io|browser\.sentry-cdn/i },
  ];

  const HIGHLIGHT_ATTR = "data-dpdp-highlighted";

  function clearHighlights() {
    document.querySelectorAll(`[${HIGHLIGHT_ATTR}]`).forEach((el) => {
      el.style.outline = "";
      el.style.outlineOffset = "";
      el.removeAttribute(HIGHLIGHT_ATTR);
    });
    document.querySelectorAll(".dpdp-proof-inline-tag").forEach((tag) => tag.remove());
  }

  function highlightElement(el, badgeText) {
    if (!el || el.getAttribute(HIGHLIGHT_ATTR) === "1") return;
    el.setAttribute(HIGHLIGHT_ATTR, "1");
    el.style.outline = "2px dashed #DC2626";
    el.style.outlineOffset = "2px";

    const tag = document.createElement("span");
    tag.className = "dpdp-proof-inline-tag";
    tag.textContent = badgeText;
    Object.assign(tag.style, {
      position: "absolute",
      zIndex: "2147483647",
      background: "#DC2626",
      color: "#FFFFFF",
      fontFamily: "monospace",
      fontSize: "10px",
      fontWeight: "700",
      padding: "2px 6px",
      borderRadius: "3px",
      pointerEvents: "none",
      boxShadow: "0 1px 3px rgba(0,0,0,0.2)",
    });

    const rect = el.getBoundingClientRect();
    tag.style.top = `${Math.max(0, window.scrollY + rect.top - 18)}px`;
    tag.style.left = `${Math.max(0, window.scrollX + rect.left)}px`;
    document.body.appendChild(tag);
  }

  function collectTrackers() {
    const detected = new Set();
    const networkEvidence = [];

    const urlsToCheck = [];
    document.querySelectorAll("script[src], iframe[src], img[src]").forEach((el) => {
      const src = el.getAttribute("src");
      if (src) urlsToCheck.push({ url: src, initiator: el.tagName.toLowerCase() });
    });

    if (typeof performance !== "undefined" && performance.getEntriesByType) {
      performance.getEntriesByType("resource").forEach((entry) => {
        if (entry.name) {
          urlsToCheck.push({ url: entry.name, initiator: entry.initiatorType || "fetch" });
        }
      });
    }

    for (const item of urlsToCheck) {
      const rawUrl = item.url;
      for (const sig of TRACKER_SIGNATURES) {
        if (sig.re.test(rawUrl)) {
          detected.add(sig.name);
          networkEvidence.push(`${sig.name} [${item.initiator}]`);
        }
      }
      if (/^https?:\/\//i.test(rawUrl) && !rawUrl.startsWith(window.location.origin)) {
        try {
          const parsed = new URL(rawUrl);
          if (/analytics|pixel|tracker|telemetry|collect|adsystem|doubleclick/i.test(rawUrl)) {
            detected.add(parsed.hostname);
            networkEvidence.push(`${parsed.hostname} [${item.initiator}]`);
          }
        } catch {
          // ignore invalid URL
        }
      }
    }

    return {
      trackers: Array.from(detected),
      networkEvidence: Array.from(new Set(networkEvidence)).slice(0, 12),
    };
  }

  function auditDarkPatterns() {
    const interactive = Array.from(
      document.querySelectorAll("button, a[role='button'], input[type='button'], input[type='submit']")
    );
    const acceptBtns = interactive.filter((el) =>
      /\b(accept|i agree|allow all|got it|consent|continue)\b/i.test((el.innerText || el.value || "").trim())
    );
    const rejectBtns = interactive.filter((el) =>
      /\b(reject|decline|deny|refuse|necessary only|manage|opt out)\b/i.test((el.innerText || el.value || "").trim())
    );
    const preChecked = Array.from(document.querySelectorAll("input[type='checkbox']:checked"));

    let maxAreaRatio = 1.0;
    if (acceptBtns.length > 0 && rejectBtns.length > 0) {
      const aRect = acceptBtns[0].getBoundingClientRect();
      const rRect = rejectBtns[0].getBoundingClientRect();
      const aArea = Math.max(1, aRect.width * aRect.height);
      const rArea = Math.max(1, rRect.width * rRect.height);
      maxAreaRatio = Number((aArea / rArea).toFixed(2));
    }

    const asymmetricButtons = acceptBtns.length > 0 && rejectBtns.length === 0;
    const visualNudgeAsymmetry = maxAreaRatio >= 2.2;
    const acceptOnlyBanner = asymmetricButtons || visualNudgeAsymmetry || preChecked.length > 0;

    return {
      acceptOnlyBanner,
      acceptBtns,
      rejectBtns,
      preChecked,
      maxAreaRatio,
    };
  }

  function inspectPage() {
    const url = window.location.href;
    const rawCookies = document.cookie
      ? document.cookie
          .split(";")
          .map((c) => c.trim().split("=")[0])
          .filter(Boolean)
      : [];

    const { trackers, networkEvidence } = collectTrackers();
    const dark = auditDarkPatterns();

    const bodyText = (document.body ? document.body.innerText : "").toLowerCase();
    const hasDpoOrGrievance =
      /grievance\s*officer|data\s*protection\s*officer|\bdpo\b|privacy@|grievance@/i.test(bodyText);
    const hasWithdrawalRoute =
      /withdraw\s*consent|revoke\s*consent|opt[\s-]*out|manage\s*consent|delete\s*my\s*data/i.test(bodyText);
    const hasVernacularNotice = /[\u0900-\u097F\u0B80-\u0BFF\u0C00-\u0C7F\u0980-\u09FF]/.test(
      document.body ? document.body.innerText : ""
    );

    const missingGrievanceLink = !hasDpoOrGrievance || !hasWithdrawalRoute;

    // Live page compliance score estimate
    let score = 100;
    if (trackers.length > 0 || rawCookies.length > 0) score -= 30;
    if (dark.acceptOnlyBanner) score -= 30;
    if (missingGrievanceLink) score -= 25;
    if (!hasVernacularNotice) score -= 5;
    score = Math.max(0, score);

    return {
      url,
      pre_consent_cookies: rawCookies,
      pre_consent_trackers: trackers,
      accept_only_banner: dark.acceptOnlyBanner,
      missing_grievance_link: missingGrievanceLink,
      details: {
        page_score: score,
        network_evidence: networkEvidence,
        pre_checked_boxes: dark.preChecked.length,
        has_accept_button: dark.acceptBtns.length > 0,
        has_reject_button: dark.rejectBtns.length > 0,
        button_area_ratio: dark.maxAreaRatio,
        has_dpo_or_grievance: hasDpoOrGrievance,
        has_withdrawal_route: hasWithdrawalRoute,
        has_vernacular_notice: hasVernacularNotice,
      },
      timestamp: new Date().toISOString(),
    };
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === "DPDP_INSPECT_PAGE") {
      try {
        sendResponse({ ok: true, telemetry: inspectPage() });
      } catch (err) {
        sendResponse({ ok: false, error: String(err) });
      }
      return true;
    }

    if (message?.type === "DPDP_HIGHLIGHT_DOM") {
      clearHighlights();
      let highlighted = 0;
      if (message.enabled) {
        const dark = auditDarkPatterns();
        if (dark.acceptBtns.length > 0 && dark.rejectBtns.length === 0) {
          highlightElement(dark.acceptBtns[0], "DPDP CON-006: Accept-Only Dark Pattern");
          highlighted += 1;
        }
        dark.preChecked.forEach((cb) => {
          highlightElement(cb.parentElement || cb, "DPDP CON-002: Pre-Checked Consent");
          highlighted += 1;
        });
      }
      sendResponse({ ok: true, highlighted });
      return true;
    }
    return false;
  });
})();
