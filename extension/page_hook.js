/**
 * extension/page_hook.js
 * Runs in the page's MAIN JavaScript world at `document_start` (before <head> scripts run).
 * Intercepts window.fetch, XMLHttpRequest, navigator.sendBeacon, localStorage/sessionStorage,
 * and canvas fingerprinting in real time, scanning payloads for Indian & general PII
 * (Verhoeff Aadhaar, PAN, GSTIN, UPI VPA, Mobile, Email, Minor <18 DOB).
 */
(() => {
  if (window.__DPDP_PROOF_MAIN_HOOK_INSTALLED__) {
    return;
  }
  window.__DPDP_PROOF_MAIN_HOOK_INSTALLED__ = true;
  window.__DPDP_SHIELD_ENABLED__ = false;
  window.__DPDP_EVENT_BUFFER__ = [];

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
    if (mDiff < 0 || (mDiff === 0 && now.getDate() < day)) {
      age -= 1;
    }
    return age;
  }

  function scanPayloadForPII(rawInput) {
    let str = "";
    if (typeof rawInput === "string") {
      str = rawInput;
    } else if (rawInput && typeof rawInput === "object") {
      try {
        str = JSON.stringify(rawInput);
      } catch {
        str = String(rawInput);
      }
    } else {
      return [];
    }
    if (!str || str.length > 100000) return [];

    const detections = [];
    const seen = new Set();

    function addHit(piiType, masked, dpdpSection, severity) {
      const key = `${piiType}:${masked}`;
      if (seen.has(key)) return;
      seen.add(key);
      detections.push({ piiType, masked, dpdpSection, severity });
    }

    // 1. Verhoeff Aadhaar (12 digits)
    const aadhaarMatches = str.match(/\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b/g) || [];
    for (const m of aadhaarMatches) {
      const clean = m.replace(/[\s-]/g, "");
      if (isValidVerhoeff(clean)) {
        addHit("IN_AADHAAR", `XXXX-XXXX-${clean.slice(-4)}`, "Section 8(5)", "CRITICAL");
      }
    }

    // 2. Indian PAN ([A-Z]{3}[PCHABGJLFT][A-Z][0-9]{4}[A-Z])
    const panMatches = str.match(/\b[A-Z]{3}[PCHABGJLFT][A-Z][0-9]{4}[A-Z]\b/g) || [];
    for (const p of panMatches) {
      addHit("IN_PAN", `${p.slice(0, 5)}****${p.slice(-1)}`, "Section 8(5)", "CRITICAL");
    }

    // 3. Minor DOB (<18 years old -> Section 9(1) Children's Data)
    const dobMatches = str.match(/\b(19\d\d|20[0-2]\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b/g) || [];
    for (const d of dobMatches) {
      const age = calculateAge(d);
      if (age !== null && age >= 0 && age < 18) {
        addHit("MINOR_DOB_UNDER_18", `${d} (Age ${age} < 18)`, "Section 9(1)", "CRITICAL");
      } else if (age !== null) {
        addHit("DATE_OF_BIRTH", `${d.slice(0, 4)}-XX-XX`, "Section 5 & 6", "MEDIUM");
      }
    }

    // 4. UPI VPA
    const upiMatches = str.match(/\b[a-zA-Z0-9.\-_]{2,40}@(okaxis|okhdfcbank|okicici|oksbi|ybl|paytm|ibl|upi|apl)\b/gi) || [];
    for (const u of upiMatches) {
      const [user, handle] = u.split("@");
      addHit("IN_UPI", `${user.slice(0, 2)}***@${handle}`, "Section 8(5)", "HIGH");
    }

    // 5. Indian Mobile (+91 or 10 digits starting with 6-9)
    const phoneMatches = str.match(/(?:\+91[\s-]?)?[6-9][0-9]{9}\b/g) || [];
    for (const ph of phoneMatches) {
      const digits = ph.replace(/\D/g, "");
      if (digits.length === 10 || (digits.length === 12 && digits.startsWith("91"))) {
        addHit("IN_MOBILE", `+91-XXXXXX${digits.slice(-4)}`, "Section 6 & 8(5)", "HIGH");
      }
    }

    // 6. Email Address
    const emailMatches = str.match(/\b[a-zA-Z0-9._%+-]{2,40}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,10}\b/g) || [];
    for (const em of emailMatches) {
      if (!/@(okaxis|okhdfcbank|okicici|oksbi|ybl|paytm|ibl|upi|apl)\b/i.test(em)) {
        const [u, dom] = em.split("@");
        addHit("EMAIL", `${u.slice(0, 2)}***@${dom}`, "Section 5 & 6", "MEDIUM");
      }
    }

    return detections;
  }

  const THIRD_PARTY_TRACKER_RE =
    /thirdparty-tracker\.com|google-analytics\.com|googletagmanager\.com|connect\.facebook\.net|facebook\.com\/tr|mixpanel\.com|segment\.io|segment\.com|hotjar\.com|amplitude\.com|clevertap\.com|wzrkt\.com|moengage\.com|webengage\.com|clarity\.ms|doubleclick\.net/i;

  function classifyDestination(targetUrl) {
    try {
      const resolved = new URL(targetUrl, window.location.href);
      const isThirdParty = resolved.origin !== window.location.origin;
      const isTracker = THIRD_PARTY_TRACKER_RE.test(resolved.href);
      return {
        fullUrl: resolved.href,
        host: resolved.host,
        path: resolved.pathname,
        isThirdParty,
        isTracker,
        kind: isTracker
          ? "3RD_PARTY_TRACKER"
          : isThirdParty
          ? "EXTERNAL_SINK"
          : "FIRST_PARTY_API",
      };
    } catch {
      return {
        fullUrl: String(targetUrl || ""),
        host: window.location.host,
        path: String(targetUrl || ""),
        isThirdParty: false,
        isTracker: THIRD_PARTY_TRACKER_RE.test(String(targetUrl || "")),
        kind: "FIRST_PARTY_API",
      };
    }
  }

  function emitInterceptEvent(evt) {
    const enriched = {
      id: `EVT-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
      ...evt,
    };
    window.__DPDP_EVENT_BUFFER__.unshift(enriched);
    if (window.__DPDP_EVENT_BUFFER__.length > 80) {
      window.__DPDP_EVENT_BUFFER__.length = 80;
    }
    window.postMessage(
      {
        source: "DPDP_PAGE_HOOK",
        type: "DPDP_REALTIME_EVENT",
        event: enriched,
      },
      "*"
    );
  }

  // Listen for control messages from isolated content.js
  window.addEventListener("message", (e) => {
    if (e.source !== window || !e.data || e.data.source !== "DPDP_CONTENT_BRIDGE") return;
    if (e.data.type === "SET_SHIELD_MODE") {
      window.__DPDP_SHIELD_ENABLED__ = Boolean(e.data.enabled);
    } else if (e.data.type === "REQUEST_BUFFER_REPLAY") {
      window.postMessage(
        {
          source: "DPDP_PAGE_HOOK",
          type: "DPDP_BUFFER_SNAPSHOT",
          events: window.__DPDP_EVENT_BUFFER__,
          shieldEnabled: Boolean(window.__DPDP_SHIELD_ENABLED__),
        },
        "*"
      );
    }
  });

  // 1. Intercept window.fetch
  const origFetch = window.fetch;
  if (typeof origFetch === "function") {
    window.fetch = async function (...args) {
      const [resource, init] = args;
      const rawUrl = typeof resource === "string" ? resource : resource?.url || "";
      const method = (init?.method || (typeof resource === "object" && resource?.method) || "GET").toUpperCase();
      const body = init?.body || "";

      const dest = classifyDestination(rawUrl);
      const piiFromUrl = scanPayloadForPII(rawUrl);
      const piiFromBody = scanPayloadForPII(body);
      const allPii = [...piiFromUrl, ...piiFromBody];

      const hasMinorPii = allPii.some((p) => p.piiType === "MINOR_DOB_UNDER_18");
      const shouldBlock =
        window.__DPDP_SHIELD_ENABLED__ && (dest.isTracker || (dest.isThirdParty && allPii.length > 0) || hasMinorPii);

      if (shouldBlock) {
        emitInterceptEvent({
          channel: "FETCH",
          method,
          url: dest.fullUrl,
          host: dest.host,
          path: dest.path,
          destinationKind: dest.kind,
          action: "BLOCKED",
          pii: allPii,
          dpdpRef: hasMinorPii ? "Section 9(1) Minor Gate" : "Section 6(1) Pre-Consent Shield",
          summary: hasMinorPii
            ? `Blocked unconsented Minor (<18) data submission to ${dest.path}`
            : `Blocked pre-consent tracker beacon to ${dest.host}`,
        });
        return new Response(
          JSON.stringify({
            blocked_by: "DPDP-Proof Active Pre-Consent Shield",
            dpdp_section: hasMinorPii ? "Section 9(1)" : "Section 6(1)",
          }),
          { status: 403, headers: { "Content-Type": "application/json" } }
        );
      }

      if (dest.isTracker || allPii.length > 0 || method !== "GET") {
        emitInterceptEvent({
          channel: "FETCH",
          method,
          url: dest.fullUrl,
          host: dest.host,
          path: dest.path,
          destinationKind: dest.kind,
          action: dest.isTracker || allPii.length > 0 ? "FLAGGED" : "OBSERVED",
          pii: allPii,
          dpdpRef: dest.isTracker
            ? "Section 6(1) (TP-001)"
            : hasMinorPii
            ? "Section 9(1) (CHD-002)"
            : allPii.length > 0
            ? "Section 6 & 8(5)"
            : "Rule 3",
          summary: dest.isTracker
            ? `Pre-consent tracker beacon fired to ${dest.host}${dest.path}`
            : allPii.length > 0
            ? `${method} ${dest.path} transmitted ${allPii.map((p) => p.piiType).join(", ")}`
            : `${method} ${dest.path}`,
        });
      }

      return origFetch.apply(this, args);
    };
  }

  // 2. Intercept XMLHttpRequest
  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method, url, ...rest) {
    this.__dpdpMethod = String(method || "GET").toUpperCase();
    this.__dpdpUrl = String(url || "");
    return origOpen.call(this, method, url, ...rest);
  };
  XMLHttpRequest.prototype.send = function (body) {
    const dest = classifyDestination(this.__dpdpUrl || "");
    const allPii = [...scanPayloadForPII(this.__dpdpUrl), ...scanPayloadForPII(body)];
    if (window.__DPDP_SHIELD_ENABLED__ && dest.isTracker) {
      emitInterceptEvent({
        channel: "XHR",
        method: this.__dpdpMethod || "POST",
        url: dest.fullUrl,
        host: dest.host,
        path: dest.path,
        destinationKind: dest.kind,
        action: "BLOCKED",
        pii: allPii,
        dpdpRef: "Section 6(1) Pre-Consent Shield",
        summary: `Blocked XHR tracker call to ${dest.host}`,
      });
      return;
    }
    if (dest.isTracker || allPii.length > 0) {
      emitInterceptEvent({
        channel: "XHR",
        method: this.__dpdpMethod || "POST",
        url: dest.fullUrl,
        host: dest.host,
        path: dest.path,
        destinationKind: dest.kind,
        action: "FLAGGED",
        pii: allPii,
        dpdpRef: dest.isTracker ? "Section 6(1) (TP-001)" : "Section 8(5)",
        summary: `${this.__dpdpMethod} ${dest.path} (${allPii.map((p) => p.piiType).join(", ") || "Tracker"})`,
      });
    }
    return origSend.call(this, body);
  };

  // 3. Intercept navigator.sendBeacon
  if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
    const origBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url, data) {
      const dest = classifyDestination(url);
      const allPii = scanPayloadForPII(data);
      if (window.__DPDP_SHIELD_ENABLED__ && dest.isTracker) {
        emitInterceptEvent({
          channel: "BEACON",
          method: "BEACON",
          url: dest.fullUrl,
          host: dest.host,
          path: dest.path,
          destinationKind: dest.kind,
          action: "BLOCKED",
          pii: allPii,
          dpdpRef: "Section 6(1)",
          summary: `Blocked sendBeacon to ${dest.host}`,
        });
        return false;
      }
      emitInterceptEvent({
        channel: "BEACON",
        method: "BEACON",
        url: dest.fullUrl,
        host: dest.host,
        path: dest.path,
        destinationKind: dest.kind,
        action: "FLAGGED",
        pii: allPii,
        dpdpRef: "Section 6(1) (TP-001)",
        summary: `Telemetry beacon sent to ${dest.host}${dest.path}`,
      });
      return origBeacon(url, data);
    };
  }

  // 4. Intercept localStorage & sessionStorage PII writes
  const origSetItem = Storage.prototype.setItem;
  Storage.prototype.setItem = function (key, value) {
    const combined = `${key}=${value}`;
    const pii = scanPayloadForPII(combined);
    if (pii.length > 0 || /token|aadhaar|pan|kyc|user|session/i.test(key)) {
      const storageType = this === window.localStorage ? "LOCAL_STORAGE" : "SESSION_STORAGE";
      emitInterceptEvent({
        channel: storageType,
        method: "SET",
        url: window.location.href,
        host: window.location.host,
        path: `key="${key}"`,
        destinationKind: "BROWSER_STORAGE",
        action: pii.length > 0 ? "FLAGGED" : "OBSERVED",
        pii,
        dpdpRef: "Section 8(5) (SEC-001)",
        summary:
          pii.length > 0
            ? `Plaintext ${pii.map((p) => p.piiType).join(", ")} written to ${storageType}[${key}]`
            : `Sensitive key "${key}" written to ${storageType}`,
      });
    }
    return origSetItem.call(this, key, value);
  };

  // 5. Intercept Canvas Fingerprinting (Blacklight pattern)
  const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function (...args) {
    if (this.width >= 16 && this.height >= 16) {
      emitInterceptEvent({
        channel: "FINGERPRINT",
        method: "CANVAS",
        url: window.location.href,
        host: window.location.host,
        path: "HTMLCanvasElement.toDataURL()",
        destinationKind: "DEVICE_FINGERPRINT",
        action: "FLAGGED",
        pii: [{ piiType: "DEVICE_FINGERPRINT", masked: "Canvas Hash", dpdpSection: "Section 6(1)", severity: "HIGH" }],
        dpdpRef: "Section 6(1) (TP-001)",
        summary: "Silent Canvas fingerprinting executed before user consent",
      });
    }
    return origToDataURL.apply(this, args);
  };
})();
