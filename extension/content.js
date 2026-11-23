/**
 * extension/content.js
 * Runs in ISOLATED world at document_start.
 * - Bridges MAIN-world `page_hook.js` events (Fetch, XHR, Beacon, localStorage, Fingerprinting)
 * - Scans every <input>, <textarea>, <select> form field on the page in real time
 *   (updating live on every keystroke / input / submit event!)
 * - Audits Dark Patterns (CON-006), Rule 3 Notices (CON-007), Pre-Consent Trackers (TP-001),
 *   and Under-18 Minor Data Collection (CHD-001 / CHD-002)
 * - Supports live DOM Highlighting AND one-click Rule 3 Multilingual Compliant Banner Injection
 */
(() => {
  if (window.__DPDP_PROOF_CONTENT_V2__) {
    return;
  }
  window.__DPDP_PROOF_CONTENT_V2__ = true;

  let interceptedEvents = [];
  let shieldEnabled = false;
  let rule3BannerInjected = false;

  // Ensure page_hook.js is present in MAIN world even on strict pages
  function ensureMainHook() {
    try {
      const s = document.createElement("script");
      s.src = chrome.runtime.getURL("page_hook.js");
      s.onload = () => s.remove();
      (document.head || document.documentElement).appendChild(s);
    } catch {
      // Already registered via manifest world: MAIN
    }
  }
  ensureMainHook();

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

  function isValidVerhoeff(digits) {
    if (!/^[2-9][0-9]{11}$/.test(digits)) return false;
    if (new Set(digits).size === 1) return false;
    let c = 0;
    const rev = digits.split("").reverse();
    for (let i = 0; i < rev.length; i++) {
      c = VERHOEFF_D[c][VERHOEFF_P[i % 8][Number(rev[i])]];
    }
    return c === 0;
  }

  function calculateAge(dobStr) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dobStr || "").trim());
    if (!m) return null;
    const year = Number(m[1]);
    const month = Number(m[2]) - 1;
    const day = Number(m[3]);
    if (year < 1900 || year > 2100) return null;
    const now = new Date();
    let age = now.getFullYear() - year;
    const mDiff = now.getMonth() - month;
    if (mDiff < 0 || (mDiff === 0 && now.getDate() < day)) age -= 1;
    return age;
  }

  const TRACKER_SIGNATURES = [
    { name: "ThirdParty Tracker Beacon", re: /thirdparty-tracker\.com/i },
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
  ];

  function getFieldLabel(inputEl) {
    if (inputEl.id) {
      const explicit = document.querySelector(`label[for="${CSS.escape(inputEl.id)}"]`);
      if (explicit && explicit.innerText.trim()) return explicit.innerText.trim();
    }
    const parentLabel = inputEl.closest("label");
    if (parentLabel && parentLabel.innerText.trim()) {
      return parentLabel.innerText.trim().split("\n")[0];
    }
    const prev = inputEl.previousElementSibling;
    if (prev && prev.tagName === "LABEL" && prev.innerText.trim()) {
      return prev.innerText.trim();
    }
    return inputEl.placeholder || inputEl.name || inputEl.id || "Unnamed Field";
  }

  function classifyFormInput(inputEl) {
    const label = getFieldLabel(inputEl);
    const hint = `${label} ${inputEl.name || ""} ${inputEl.id || ""} ${inputEl.placeholder || ""}`.toLowerCase();
    const val = String(inputEl.value || "").trim();
    const cleanDigits = val.replace(/[\s-]/g, "");

    const formEl = inputEl.closest("form");
    const hasConsentCheckbox = formEl
      ? Boolean(formEl.querySelector("input[type='checkbox']"))
      : false;

    // 1. Aadhaar check
    if (/^[2-9][0-9]{11}$/.test(cleanDigits) && isValidVerhoeff(cleanDigits)) {
      return {
        fieldLabel: label,
        fieldId: inputEl.id || inputEl.name || "aadhaar",
        piiType: "IN_AADHAAR",
        maskedValue: `XXXX-XXXX-${cleanDigits.slice(-4)} (Verhoeff Valid)`,
        hasValue: true,
        consentGated: hasConsentCheckbox,
        dpdpSection: "Section 8(5) & Section 6(1)",
        checkId: "DISC-001 / LOG-002",
        severity: "CRITICAL",
      };
    }
    if (/aadhaar|uidai/i.test(hint)) {
      return {
        fieldLabel: label,
        fieldId: inputEl.id || inputEl.name || "aadhaar",
        piiType: "IN_AADHAAR",
        maskedValue: val ? `XXXX-XXXX-${cleanDigits.slice(-4)}` : "[Awaiting Input]",
        hasValue: Boolean(val),
        consentGated: hasConsentCheckbox,
        dpdpSection: "Section 8(5) & Section 6(1)",
        checkId: "DISC-001",
        severity: "CRITICAL",
      };
    }

    // 2. PAN check
    if (/^[A-Z]{3}[PCHABGJLFT][A-Z][0-9]{4}[A-Z]$/i.test(val) || /\bpan\b/i.test(hint)) {
      const u = val.toUpperCase();
      return {
        fieldLabel: label,
        fieldId: inputEl.id || inputEl.name || "pan",
        piiType: "IN_PAN",
        maskedValue: u.length === 10 ? `${u.slice(0, 5)}****${u.slice(-1)}` : val || "[Awaiting Input]",
        hasValue: Boolean(val),
        consentGated: hasConsentCheckbox,
        dpdpSection: "Section 8(5)",
        checkId: "DISC-002",
        severity: "CRITICAL",
      };
    }

    // 3. DOB & Under-18 Minor check (Section 9)
    if (/dob|birth|age/i.test(hint) || /^\d{4}-\d{2}-\d{2}$/.test(val)) {
      const age = calculateAge(val);
      const isMinor = age !== null && age >= 0 && age < 18;
      return {
        fieldLabel: label,
        fieldId: inputEl.id || inputEl.name || "dob",
        piiType: isMinor ? "MINOR_DOB_UNDER_18" : "DATE_OF_BIRTH",
        maskedValue: isMinor
          ? `${val} (Age ${age} < 18 · No Parental Gate!)`
          : val
          ? `${val.slice(0, 4)}-XX-XX`
          : "[Awaiting Input]",
        hasValue: Boolean(val),
        consentGated: isMinor ? false : hasConsentCheckbox,
        dpdpSection: isMinor ? "Section 9(1) & Rule 10" : "Section 6(1)",
        checkId: isMinor ? "CHD-001 / CHD-002" : "CON-001",
        severity: isMinor ? "CRITICAL" : "MEDIUM",
      };
    }

    // 4. UPI VPA check
    if (/upi|vpa/i.test(hint) || /@(okaxis|okhdfcbank|okicici|oksbi|ybl|paytm|ibl|upi)\b/i.test(val)) {
      const parts = val.split("@");
      return {
        fieldLabel: label,
        fieldId: inputEl.id || inputEl.name || "upi",
        piiType: "IN_UPI",
        maskedValue: parts.length === 2 ? `${parts[0].slice(0, 2)}***@${parts[1]}` : val || "[Awaiting Input]",
        hasValue: Boolean(val),
        consentGated: hasConsentCheckbox,
        dpdpSection: "Section 8(5)",
        checkId: "DISC-003",
        severity: "HIGH",
      };
    }

    // 5. Indian Mobile check
    if (/phone|mobile|contact|whatsapp/i.test(hint) || /^(?:\+91[\s-]?)?[6-9][0-9]{9}$/.test(val)) {
      const d = val.replace(/\D/g, "");
      return {
        fieldLabel: label,
        fieldId: inputEl.id || inputEl.name || "phone",
        piiType: "IN_MOBILE",
        maskedValue: d.length >= 10 ? `+91-XXXXXX${d.slice(-4)}` : val || "[Awaiting Input]",
        hasValue: Boolean(val),
        consentGated: hasConsentCheckbox,
        dpdpSection: "Section 6(1) & 8(5)",
        checkId: "CON-001",
        severity: "HIGH",
      };
    }

    // 6. Email check
    if (inputEl.type === "email" || /email/i.test(hint) || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) {
      const parts = val.split("@");
      return {
        fieldLabel: label,
        fieldId: inputEl.id || inputEl.name || "email",
        piiType: "EMAIL",
        maskedValue: parts.length === 2 ? `${parts[0].slice(0, 2)}***@${parts[1]}` : val || "[Awaiting Input]",
        hasValue: Boolean(val),
        consentGated: hasConsentCheckbox,
        dpdpSection: "Section 5 & 6",
        checkId: "CON-001",
        severity: "MEDIUM",
      };
    }

    // 7. Full Name check
    if (/name|full_name|customer/i.test(hint)) {
      return {
        fieldLabel: label,
        fieldId: inputEl.id || inputEl.name || "name",
        piiType: "PERSON_NAME",
        maskedValue: val ? `${val.slice(0, 2)}*** ${val.split(" ").pop()?.slice(0, 1) || ""}***` : "[Awaiting Input]",
        hasValue: Boolean(val),
        consentGated: hasConsentCheckbox,
        dpdpSection: "Section 5 & 6",
        checkId: "CON-001",
        severity: "LOW",
      };
    }

    return null;
  }

  function scanFormInputs() {
    if (!document.body) return [];
    const inputs = Array.from(
      document.querySelectorAll("input:not([type='hidden']):not([type='button']):not([type='submit']), textarea, select")
    );
    const collected = [];
    for (const el of inputs) {
      const item = classifyFormInput(el);
      if (item) {
        collected.push(item);
      }
    }
    return collected;
  }

  function scanBrowserStorage() {
    const items = [];
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (!k) continue;
        const v = String(localStorage.getItem(k) || "");
        items.push({ store: "localStorage", key: k, preview: v.slice(0, 60) });
      }
    } catch {}
    try {
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (!k) continue;
        const v = String(sessionStorage.getItem(k) || "");
        items.push({ store: "sessionStorage", key: k, preview: v.slice(0, 60) });
      }
    } catch {}
    return items;
  }

  function collectTrackers() {
    const detected = new Set();
    const networkEvidence = [];

    const urlsToCheck = [];
    document.querySelectorAll("script[src], iframe[src], img[src]").forEach((el) => {
      const src = el.getAttribute("src");
      if (src) urlsToCheck.push({ url: src, initiator: el.tagName.toLowerCase() });
    });

    // Also inspect inline <script> tags for unconditional fetch/beacon tracker calls (like KycPay's analytics.track)
    document.querySelectorAll("script:not([src])").forEach((el) => {
      const code = el.textContent || "";
      for (const sig of TRACKER_SIGNATURES) {
        if (sig.re.test(code)) {
          detected.add(sig.name);
          networkEvidence.push(`${sig.name} [inline-script]`);
        }
      }
    });

    if (typeof performance !== "undefined" && performance.getEntriesByType) {
      performance.getEntriesByType("resource").forEach((entry) => {
        if (entry.name) {
          urlsToCheck.push({ url: entry.name, initiator: entry.initiatorType || "fetch" });
        }
      });
    }

    // Also include trackers caught by MAIN-world page_hook.js
    for (const evt of interceptedEvents) {
      if (evt.destinationKind === "3RD_PARTY_TRACKER") {
        detected.add(evt.host || evt.url);
        networkEvidence.push(`${evt.host} [${evt.channel} ${evt.action}]`);
      }
    }

    for (const item of urlsToCheck) {
      const rawUrl = item.url;
      for (const sig of TRACKER_SIGNATURES) {
        if (sig.re.test(rawUrl)) {
          detected.add(sig.name);
          networkEvidence.push(`${sig.name} [${item.initiator}]`);
        }
      }
    }

    return {
      trackers: Array.from(detected),
      networkEvidence: Array.from(new Set(networkEvidence)).slice(0, 15),
    };
  }

  function auditDarkPatterns() {
    if (!document.body) {
      return { acceptOnlyBanner: false, acceptBtns: [], rejectBtns: [], preChecked: [], maxAreaRatio: 1.0 };
    }
    const interactive = Array.from(
      document.querySelectorAll("button, a[role='button'], input[type='button'], input[type='submit']")
    );
    const acceptBtns = interactive.filter((el) =>
      /\b(accept all|accept itemized|accept|i agree|allow all|got it|consent)\b/i.test(
        (el.innerText || el.value || "").trim()
      )
    );
    const rejectBtns = interactive.filter((el) =>
      /\b(reject|decline|deny|refuse|necessary only|opt out)\b/i.test((el.innerText || el.value || "").trim())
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
    const acceptOnlyBanner = !rule3BannerInjected && (asymmetricButtons || visualNudgeAsymmetry || preChecked.length > 0);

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
    const collectedFields = scanFormInputs();
    const storageItems = scanBrowserStorage();

    const bodyText = (document.body ? document.body.innerText : "").toLowerCase();
    const hasDpoOrGrievance =
      rule3BannerInjected ||
      /grievance\s*officer|data\s*protection\s*officer|\bdpo\b|privacy@|dpo@/i.test(bodyText);
    const hasWithdrawalRoute =
      rule3BannerInjected ||
      /withdraw\s*consent|revoke\s*consent|opt[\s-]*out|manage\s*consent/i.test(bodyText);
    const hasVernacularNotice =
      rule3BannerInjected ||
      /[\u0900-\u097F\u0B80-\u0BFF\u0C00-\u0C7F\u0980-\u09FF]/.test(document.body ? document.body.innerText : "");

    const missingGrievanceLink = !hasDpoOrGrievance || !hasWithdrawalRoute;
    const hasMinorDataWithoutGate = collectedFields.some((f) => f.piiType === "MINOR_DOB_UNDER_18");
    const unconsentedPiiForms = collectedFields.filter((f) => !f.consentGated).length;

    let score = 100;
    if (trackers.length > 0 || rawCookies.length > 0) score -= 25;
    if (dark.acceptOnlyBanner) score -= 25;
    if (missingGrievanceLink) score -= 20;
    if (hasMinorDataWithoutGate) score -= 20;
    if (unconsentedPiiForms > 0) score -= 10;
    score = Math.max(0, score);

    return {
      url,
      pre_consent_cookies: rawCookies,
      pre_consent_trackers: trackers,
      accept_only_banner: dark.acceptOnlyBanner,
      missing_grievance_link: missingGrievanceLink,
      collected_fields: collectedFields,
      intercepted_events: interceptedEvents.slice(0, 40),
      storage_items: storageItems,
      shield_enabled: shieldEnabled,
      rule3_banner_injected: rule3BannerInjected,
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
        has_minor_data_without_gate: hasMinorDataWithoutGate,
        unconsented_pii_fields: unconsentedPiiForms,
      },
      timestamp: new Date().toISOString(),
    };
  }

  let pushTimer = null;
  function scheduleLivePush() {
    if (pushTimer) clearTimeout(pushTimer);
    pushTimer = setTimeout(() => {
      try {
        chrome.runtime.sendMessage({
          type: "DPDP_LIVE_TELEMETRY_PUSH",
          telemetry: inspectPage(),
        });
      } catch {
        // Side panel may be closed
      }
    }, 60);
  }

  // Receive real-time events from MAIN-world page_hook.js
  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.source !== "DPDP_PAGE_HOOK") return;
    if (event.data.type === "DPDP_REALTIME_EVENT" && event.data.event) {
      interceptedEvents.unshift(event.data.event);
      if (interceptedEvents.length > 60) interceptedEvents.length = 60;
      scheduleLivePush();
    } else if (event.data.type === "DPDP_BUFFER_SNAPSHOT" && Array.isArray(event.data.events)) {
      const existingIds = new Set(interceptedEvents.map((e) => e.id));
      for (const ev of event.data.events) {
        if (!existingIds.has(ev.id)) {
          interceptedEvents.push(ev);
        }
      }
      shieldEnabled = Boolean(event.data.shieldEnabled);
      scheduleLivePush();
    }
  });

  // Request any buffered document_start events from page_hook.js
  setTimeout(() => {
    window.postMessage({ source: "DPDP_CONTENT_BRIDGE", type: "REQUEST_BUFFER_REPLAY" }, "*");
  }, 50);

  // Live Form Input / Typing / Submit Listeners (real-time updates as user types!)
  document.addEventListener(
    "input",
    (e) => {
      const target = e.target;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT")) {
        const classified = classifyFormInput(target);
        if (classified && classified.hasValue) {
          interceptedEvents.unshift({
            id: `FORM-${Date.now()}`,
            timestamp: new Date().toISOString(),
            channel: "FORM_INPUT",
            method: "INPUT",
            url: window.location.href,
            host: window.location.host,
            path: `#${classified.fieldId}`,
            destinationKind: "DOM_COLLECTION",
            action: classified.piiType === "MINOR_DOB_UNDER_18" || !classified.consentGated ? "FLAGGED" : "OBSERVED",
            pii: [
              {
                piiType: classified.piiType,
                masked: classified.maskedValue,
                dpdpSection: classified.dpdpSection,
                severity: classified.severity,
              },
            ],
            dpdpRef: `${classified.dpdpSection} (${classified.checkId})`,
            summary: `Live input in "${classified.fieldLabel}": ${classified.piiType} = ${classified.maskedValue}`,
          });
          if (interceptedEvents.length > 60) interceptedEvents.length = 60;
        }
        scheduleLivePush();
      }
    },
    true
  );

  document.addEventListener("change", () => scheduleLivePush(), true);
  document.addEventListener("submit", () => scheduleLivePush(), true);
  document.addEventListener("DOMContentLoaded", () => {
    window.postMessage({ source: "DPDP_CONTENT_BRIDGE", type: "REQUEST_BUFFER_REPLAY" }, "*");
    scheduleLivePush();
  });

  // Highlight DOM violations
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

  // Live Rule 3 Compliant Multilingual Banner Injection
  function injectCompliantRule3Banner() {
    const existingBanner = document.getElementById("consentBanner");
    if (existingBanner) {
      existingBanner.remove();
    }
    const oldInjected = document.getElementById("dpdp-proof-rule3-banner");
    if (oldInjected) oldInjected.remove();

    const fields = scanFormInputs();
    const piiList = Array.from(new Set(fields.map((f) => f.piiType))).join(", ") || "IN_AADHAAR, IN_PAN, IN_UPI, IN_MOBILE, EMAIL";

    const banner = document.createElement("div");
    banner.id = "dpdp-proof-rule3-banner";
    Object.assign(banner.style, {
      position: "fixed",
      bottom: "0",
      left: "0",
      right: "0",
      zIndex: "2147483646",
      background: "#FFFFFF",
      color: "#0F172A",
      borderTop: "2px solid #0F172A",
      padding: "14px 20px",
      fontFamily: "Inter, system-ui, sans-serif",
      boxShadow: "0 -4px 16px rgba(15,23,42,0.08)",
    });

    banner.innerHTML = `
      <div style="max-width:1024px;margin:0 auto;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;">
        <div style="flex:1;min-width:280px;">
          <div style="display:flex;align-items:center;gap:8px;font-size:11px;font-family:monospace;color:#047857;font-weight:700;">
            <span>DPDP ACT 2023 · RULE 3 ITEMIZED NOTICE (8TH SCHEDULE)</span>
            <span>·</span>
            <span>EN | हिन्दी | தமிழ் | తెలుగు</span>
          </div>
          <div style="font-size:12.5px;font-weight:600;margin-top:3px;color:#0F172A;">
            Itemized Personal Data Collected: <code style="background:#F1F5F9;padding:1px 5px;border-radius:3px;">${piiList}</code>
          </div>
          <div style="font-size:11.5px;color:#475569;margin-top:2px;">
            Purpose: Statutory KYC &amp; UPI Payment Onboarding · Grievance Officer / DPO: <strong>dpo@kycpay.in</strong> ·
            <a href="#withdraw" id="dpdp-withdraw-link" style="color:#0F172A;text-decoration:underline;font-weight:600;">Withdraw Consent (/api/consent/withdraw)</a>
          </div>
        </div>
        <div style="display:flex;align-items:center;gap:10px;">
          <button type="button" id="dpdp-btn-reject" style="padding:8px 16px;border-radius:5px;border:1px solid #0F172A;background:#FFFFFF;color:#0F172A;font-size:12px;font-weight:600;cursor:pointer;">
            Reject Non-Essential
          </button>
          <button type="button" id="dpdp-btn-accept" style="padding:8px 16px;border-radius:5px;border:1px solid #0F172A;background:#0F172A;color:#FFFFFF;font-size:12px;font-weight:600;cursor:pointer;">
            Accept Itemized Consent
          </button>
        </div>
      </div>
    `;
    document.body.appendChild(banner);
    rule3BannerInjected = true;
    clearHighlights();

    banner.querySelector("#dpdp-btn-reject")?.addEventListener("click", () => {
      shieldEnabled = true;
      window.postMessage({ source: "DPDP_CONTENT_BRIDGE", type: "SET_SHIELD_MODE", enabled: true }, "*");
      banner.style.display = "none";
      scheduleLivePush();
    });
    banner.querySelector("#dpdp-btn-accept")?.addEventListener("click", () => {
      banner.style.display = "none";
      scheduleLivePush();
    });
    scheduleLivePush();
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === "DPDP_INSPECT_PAGE") {
      try {
        window.postMessage({ source: "DPDP_CONTENT_BRIDGE", type: "REQUEST_BUFFER_REPLAY" }, "*");
        sendResponse({ ok: true, telemetry: inspectPage() });
      } catch (err) {
        sendResponse({ ok: false, error: String(err) });
      }
      return true;
    }

    if (message?.type === "DPDP_SET_SHIELD") {
      shieldEnabled = Boolean(message.enabled);
      window.postMessage({ source: "DPDP_CONTENT_BRIDGE", type: "SET_SHIELD_MODE", enabled: shieldEnabled }, "*");
      sendResponse({ ok: true, shieldEnabled });
      scheduleLivePush();
      return true;
    }

    if (message?.type === "DPDP_INJECT_RULE3_BANNER") {
      injectCompliantRule3Banner();
      sendResponse({ ok: true, telemetry: inspectPage() });
      return true;
    }

    if (message?.type === "DPDP_HIGHLIGHT_DOM") {
      clearHighlights();
      let highlighted = 0;
      if (message.enabled && document.body) {
        const dark = auditDarkPatterns();
        if (dark.acceptBtns.length > 0 && dark.rejectBtns.length === 0) {
          highlightElement(dark.acceptBtns[0], "DPDP CON-006: Accept-Only Dark Pattern");
          highlighted += 1;
        }
        dark.preChecked.forEach((cb) => {
          highlightElement(cb.parentElement || cb, "DPDP CON-002: Pre-Checked Consent");
          highlighted += 1;
        });
        // Highlight minor DOB or Aadhaar inputs
        document.querySelectorAll("input").forEach((inp) => {
          const c = classifyFormInput(inp);
          if (c && c.piiType === "MINOR_DOB_UNDER_18") {
            highlightElement(inp, "DPDP CHD-002: Minor <18 DOB Without Parental Gate");
            highlighted += 1;
          } else if (c && (c.piiType === "IN_AADHAAR" || c.piiType === "IN_PAN") && !c.consentGated) {
            highlightElement(inp, `DPDP ${c.piiType}: Unconsented Collection`);
            highlighted += 1;
          }
        });
      }
      sendResponse({ ok: true, highlighted });
      return true;
    }
    return false;
  });
})();
