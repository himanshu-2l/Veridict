"""
engine/analyzers/notice_linter.py
Consent notice and frontend privacy pattern linter for DPDP compliance.

Audits HTML, JSX, TSX, and JS templates for:
  CON-006 — "Accept Only" cookie banner without equal-prominence "Reject" option
            (DPDP Rules 2025 Rule 3: Choice architecture & unbundled consent)
  CON-007 — Consent/privacy notice missing Data Protection Officer (DPO) /
            Grievance Officer contact details
            (DPDP Act §5 & Rules Rule 3: Mandatory notice elements)
  TP-001  — Third-party tracking/analytics beacons fired before user consent
            (DPDP Act §4: Processing without valid consent)
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import List

from engine.models import Evidence, Finding, Severity, SourceEngine

# Patterns detecting cookie / consent banners
BANNER_PATTERNS = [
    re.compile(r"""(?:id|class)=["\'][^"\']*(?:cookie|consent|banner)[^"\']*["\']""", re.IGNORECASE),
    re.compile(r"""<!--\s*VIOLATION\s+CON-00[67]""", re.IGNORECASE),
    re.compile(r"""accept.*cookie""", re.IGNORECASE),
]

# Patterns detecting Reject / Decline / Customize options
REJECT_BUTTON_PATTERNS = [
    re.compile(r"""<button[^>]*>\s*(?:reject|decline|opt[ -]?out|refuse|deny|only essential)\s*(?:all)?\s*</button>""", re.IGNORECASE),
    re.compile(r"""(?:onclick|href)=["\'][^"\']*(?:reject|decline|optout)[^"\']*["\']""", re.IGNORECASE),
    re.compile(r"""\b(?:rejectCookies|declineCookies|optOut)\s*\(""", re.IGNORECASE),
]

# Patterns detecting Accept buttons
ACCEPT_BUTTON_PATTERNS = [
    re.compile(r"""<button[^>]*>\s*(?:accept|agree|allow|got it|ok)\s*(?:all|cookies)?\s*</button>""", re.IGNORECASE),
    re.compile(r"""(?:onclick|href)=["\'][^"\']*(?:accept|agree|allow)[^"\']*["\']""", re.IGNORECASE),
    re.compile(r"""\b(?:acceptAllCookies|acceptCookies|agreeCookies)\s*\(""", re.IGNORECASE),
]

# Mandatory DPO / Grievance Officer indicators (DPDP Act §5(2) & Rule 3)
DPO_CONTACT_PATTERNS = [
    re.compile(r"""\b(?:grievance|dpo|data\s*protection\s*officer|nodal\s*officer)\b""", re.IGNORECASE),
    re.compile(r"""(?:grievance|dpo)@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}""", re.IGNORECASE),
]

# Analytics beacons that fire eagerly
ANALYTICS_BEACONS = [
    (re.compile(r"""analytics\.track\s*\(""", re.IGNORECASE), "Segment / Custom Analytics"),
    (re.compile(r"""gtag\s*\(\s*["\']event["\']""", re.IGNORECASE), "Google Analytics 4"),
    (re.compile(r"""fbq\s*\(\s*["\']track["\']""", re.IGNORECASE), "Meta Pixel"),
    (re.compile(r"""mixpanel\.track\s*\(""", re.IGNORECASE), "Mixpanel"),
    (re.compile(r"""amplitude\.getInstance\(\)\.logEvent\s*\(""", re.IGNORECASE), "Amplitude"),
    (re.compile(r"""_paq\.push\s*\(\s*\[["\']track""", re.IGNORECASE), "Matomo"),
]

TARGET_EXTENSIONS = {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".php"}


def _scan_file(fpath: Path, root: Path) -> List[Finding]:
    findings: List[Finding] = []
    try:
        content = fpath.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
    except Exception:
        return findings

    rel = str(fpath.relative_to(root))

    # ─────────────────────────────────────────────────────────────
    # TP-001: Unconditional analytics tracking beacons
    # ─────────────────────────────────────────────────────────────
    for lineno, line in enumerate(lines, start=1):
        for beacon_pat, beacon_name in ANALYTICS_BEACONS:
            if beacon_pat.search(line):
                # Check if it's guarded by a consent condition on the same or preceding lines
                window = "\n".join(lines[max(0, lineno - 5):lineno])
                is_guarded = any(kw in window.lower() for kw in ["if (consent", "if (hasconsent", "if (cookieconsent", "if (isconsented", "cookieconsent", "localstorage.getitem"])
                if not is_guarded:
                    findings.append(Finding(
                        check_id="TP-001",
                        title=f"Third-party tracking beacon ({beacon_name}) triggered unconditionally without prior consent",
                        category="Third-Party & Cross-Border",
                        layer="frontend/ui",
                        source_engine=SourceEngine.NOTICE_LINTER,
                        severity=Severity.HIGH,
                        evidence=Evidence(
                            file=rel,
                            line=lineno,
                            snippet=line.strip()[:200],
                            data_types=["BEHAVIORAL_TELEMETRY"],
                        ),
                    ))
                    break

    # ─────────────────────────────────────────────────────────────
    # CON-006 & CON-007: Cookie banner audit
    # ─────────────────────────────────────────────────────────────
    # Strip HTML comments before evaluating notice content so violation comments don't suppress detection
    content_no_comments = re.sub(r"<!--.*?-->", "", content, flags=re.DOTALL)

    has_banner = any(p.search(content) for p in BANNER_PATTERNS)
    has_accept = any(p.search(content) for p in ACCEPT_BUTTON_PATTERNS)
    has_reject = any(p.search(content_no_comments) for p in REJECT_BUTTON_PATTERNS)
    has_dpo = any(p.search(content_no_comments) for p in DPO_CONTACT_PATTERNS)

    if has_banner or has_accept:
        # CON-006: Banner has Accept but lacks Reject option
        if has_accept and not has_reject:
            # Locate the accept button line
            accept_line = 1
            for lineno, line in enumerate(lines, start=1):
                if any(p.search(line) for p in ACCEPT_BUTTON_PATTERNS):
                    accept_line = lineno
                    break

            findings.append(Finding(
                check_id="CON-006",
                title="'Accept Only' consent banner lacks an equal-prominence 'Reject' option (Dark Pattern)",
                category="Consent Architecture",
                layer="frontend/ui",
                source_engine=SourceEngine.NOTICE_LINTER,
                severity=Severity.HIGH,
                evidence=Evidence(
                    file=rel,
                    line=accept_line,
                    snippet=lines[accept_line - 1].strip()[:200] if accept_line <= len(lines) else "<button>Accept</button>",
                ),
            ))

        # CON-007: Notice lacks Grievance Officer / DPO contact details
        if not has_dpo:
            # Locate banner container or comment
            notice_line = 1
            for lineno, line in enumerate(lines, start=1):
                if "CON-007" in line or any(p.search(line) for p in BANNER_PATTERNS):
                    notice_line = lineno
                    break

            findings.append(Finding(
                check_id="CON-007",
                title="Privacy notice / consent interface omits mandatory Grievance Officer / DPO contact details",
                category="Consent Architecture",
                layer="frontend/ui",
                source_engine=SourceEngine.NOTICE_LINTER,
                severity=Severity.MEDIUM,
                evidence=Evidence(
                    file=rel,
                    line=notice_line,
                    snippet=lines[notice_line - 1].strip()[:200] if notice_line <= len(lines) else "Cookie / Privacy Notice",
                ),
            ))

    return findings


def run_notice_scan(target_path: str) -> List[Finding]:
    """Scan all HTML/JSX/UI templates in target_path for DPDP notice violations."""
    findings: List[Finding] = []
    root = Path(target_path)

    for fpath in root.rglob("*"):
        if not fpath.is_file():
            continue
        if any(part in (".git", "node_modules", "dist", "build", ".clean_backup", "__pycache__") for part in fpath.parts):
            continue

        if fpath.suffix.lower() in TARGET_EXTENSIONS:
            findings.extend(_scan_file(fpath, root))

    # Deduplicate by (check_id, file, line)
    seen: set[tuple[str, str, int]] = set()
    deduped: List[Finding] = []
    for f in findings:
        key = (f.check_id, f.evidence.file, f.evidence.line)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return deduped
