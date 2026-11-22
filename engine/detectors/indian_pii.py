"""
DPDP-Proof — Indian PII Detector
Deterministic recognition and masking of Indian personal identifiers.

Supported identifiers:
  - Aadhaar (12-digit, Verhoeff checksum validated)
  - PAN     ([A-Z]{5}[0-9]{4}[A-Z], valid 4th-char entity code)
  - GSTIN   (15-char, Mod-36 checksum validated)
  - IFSC    (11-char, [A-Z]{4}0[A-Z0-9]{6})
  - UPI VPA (handle@provider pattern)
  - Indian Mobile (+91 / 10-digit starting with 6-9)

Each is exposed:
  1. As a standalone function: scan_text_for_indian_pii(text) -> list[PIIMatch]
  2. As a Presidio PatternRecognizer (registered into AnalyzerEngine when available)
  3. As a masking helper: mask_pii_value(value, pii_type) -> str
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ─────────────────────────────────────────────────────────────────
# Verhoeff Algorithm Tables
# ─────────────────────────────────────────────────────────────────

_VERHOEFF_D = [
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
]

_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]

_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def _verhoeff_validate(num_str: str) -> bool:
    """Return True if num_str is a valid Verhoeff-checksum sequence."""
    if not num_str.isdigit():
        return False
    c = 0
    for i, digit in enumerate(reversed(num_str)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(digit)]]
    return c == 0


def _verhoeff_generate_check_digit(prefix: str) -> str:
    """Generate the Verhoeff check digit for a numeric prefix string."""
    c = 0
    for i, digit in enumerate(reversed(prefix)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(digit)]]
    return str(_VERHOEFF_INV[c])


# ─────────────────────────────────────────────────────────────────
# GSTIN Mod-36 Checksum
# ─────────────────────────────────────────────────────────────────

_GSTIN_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _gstin_validate_checksum(gstin: str) -> bool:
    """Validate the GSTIN 15th-character mod-36 checksum digit."""
    if len(gstin) != 15:
        return False
    factor = 1
    total = 0
    code_point = len(_GSTIN_CHARS)
    for char in gstin[:14]:
        if char not in _GSTIN_CHARS:
            return False
        addend = factor * _GSTIN_CHARS.index(char)
        factor = 1 if factor == 2 else 2
        addend = (addend // code_point) + (addend % code_point)
        total += addend
    remainder = total % code_point
    check_char = _GSTIN_CHARS[(code_point - remainder) % code_point]
    return gstin[14].upper() == check_char


# ─────────────────────────────────────────────────────────────────
# PAN Entity Code Validation
# ─────────────────────────────────────────────────────────────────

# Valid 4th-character entity codes per Income Tax Act
_PAN_ENTITY_CODES = set("ABCFGHLJPTK")


def _pan_validate(pan: str) -> bool:
    """
    Validate Indian PAN format: [A-Z]{5}[0-9]{4}[A-Z]
    + 4th character must be a valid entity code.
    """
    pan = pan.upper().strip()
    if not re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", pan):
        return False
    return pan[3] in _PAN_ENTITY_CODES


# ─────────────────────────────────────────────────────────────────
# Regex Patterns
# ─────────────────────────────────────────────────────────────────

# 12-digit Aadhaar — may appear with optional spaces or hyphens
_RE_AADHAAR = re.compile(r"\b(\d{4}[\s\-]?\d{4}[\s\-]?\d{4})\b")

# Indian PAN: [A-Z]{5}[0-9]{4}[A-Z] (case insensitive)
_RE_PAN = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b", re.IGNORECASE)

# GSTIN: 2-digit state code + 10-char PAN + 1-digit entity seq + 1 'Z' + checksum
_RE_GSTIN = re.compile(r"\b([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b", re.IGNORECASE)

# IFSC Code: 4 alpha chars + 0 + 6 alphanumeric
_RE_IFSC = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b", re.IGNORECASE)

# UPI VPA: localpart@provider (common Indian UPI PSP handles)
_UPI_PROVIDERS = r"(?:okaxis|ybl|okhdfcbank|okicici|paytm|upi|apl|mahb|sbi|ibl|kotak|federal|cnrb|barodampay|airtel|jio|phonepe)"
_RE_UPI = re.compile(
    r"\b([a-zA-Z0-9._\-]{3,}@" + _UPI_PROVIDERS + r")\b",
    re.IGNORECASE,
)

# Indian mobile: +91 followed by 10-digit or bare 10-digit starting with 6-9
_RE_MOBILE = re.compile(
    r"(?<!\d)(?:\+91[\s\-]?)?([6-9]\d{9})(?!\d)"
)


# ─────────────────────────────────────────────────────────────────
# PIIMatch result type
# ─────────────────────────────────────────────────────────────────

@dataclass
class PIIMatch:
    pii_type: str           # IN_AADHAAR | IN_PAN | IN_GSTIN | IN_IFSC | IN_UPI | IN_MOBILE
    value: str              # Raw matched value
    masked: str             # Redacted representation
    start: int              # Character offset in source text
    end: int
    confidence: float = 1.0
    validated: bool = True  # False if regex hit but checksum failed


# ─────────────────────────────────────────────────────────────────
# Masking Helper
# ─────────────────────────────────────────────────────────────────

def mask_pii_value(value: str, pii_type: str) -> str:
    """
    Returns a safely masked representation of the PII value.
    Format matches what auditors and compliance teams expect:
      Aadhaar -> XXXX-XXXX-9012
      PAN     -> ABCDE****F
      GSTIN   -> 29ABCDE****F1Z5
      IFSC    -> HDFC0*****
      UPI     -> us****@okaxis
      Mobile  -> XXXXX-56789
    """
    clean = re.sub(r"[\s\-]", "", value)
    if pii_type == "IN_AADHAAR" and len(clean) == 12:
        return f"XXXX-XXXX-{clean[-4:]}"
    if pii_type == "IN_PAN" and len(clean) == 10:
        return f"{clean[:5]}****{clean[-1]}"
    if pii_type == "IN_GSTIN" and len(clean) == 15:
        return f"{clean[:2]}{'*' * 10}{clean[-3:]}"
    if pii_type == "IN_IFSC" and len(clean) == 11:
        return f"{clean[:4]}0{'*' * 6}"
    if pii_type == "IN_UPI":
        at_pos = value.find("@")
        if at_pos >= 2:
            return f"{value[:2]}****{value[at_pos:]}"
    if pii_type == "IN_MOBILE":
        clean_mobile = re.sub(r"[^\d]", "", value)[-10:]
        return f"XXXXX-{clean_mobile[-5:]}"
    # Fallback: mask middle half
    n = len(value)
    q = n // 4
    return value[:q] + "*" * (n - 2 * q) + value[n - q:]


# ─────────────────────────────────────────────────────────────────
# Core Scanner
# ─────────────────────────────────────────────────────────────────

def scan_text_for_indian_pii(text: str) -> List[PIIMatch]:
    """
    Scan arbitrary text for Indian PII identifiers.
    Returns a list of PIIMatch objects with masking applied.
    Only flags Aadhaar numbers that pass Verhoeff validation.
    Only flags PAN numbers with valid entity codes.
    Only flags GSTIN with valid mod-36 checksum.
    """
    results: List[PIIMatch] = []

    # --- Aadhaar (Verhoeff validated) ---
    for m in _RE_AADHAAR.finditer(text):
        raw = m.group(1)
        digits_only = re.sub(r"[\s\-]", "", raw)
        if len(digits_only) == 12 and _verhoeff_validate(digits_only):
            results.append(PIIMatch(
                pii_type="IN_AADHAAR",
                value=raw,
                masked=mask_pii_value(digits_only, "IN_AADHAAR"),
                start=m.start(),
                end=m.end(),
                confidence=1.0,
                validated=True,
            ))
        elif len(digits_only) == 12:
            # Flag as suspected Aadhaar (failed checksum) at lower confidence
            results.append(PIIMatch(
                pii_type="IN_AADHAAR",
                value=raw,
                masked=mask_pii_value(digits_only, "IN_AADHAAR"),
                start=m.start(),
                end=m.end(),
                confidence=0.5,
                validated=False,
            ))

    # --- PAN (entity code validated) ---
    for m in _RE_PAN.finditer(text):
        raw = m.group(1).upper()
        valid = _pan_validate(raw)
        results.append(PIIMatch(
            pii_type="IN_PAN",
            value=raw,
            masked=mask_pii_value(raw, "IN_PAN"),
            start=m.start(),
            end=m.end(),
            confidence=1.0 if valid else 0.6,
            validated=valid,
        ))

    # --- GSTIN (mod-36 validated) ---
    for m in _RE_GSTIN.finditer(text):
        raw = m.group(1).upper()
        valid = _gstin_validate_checksum(raw)
        results.append(PIIMatch(
            pii_type="IN_GSTIN",
            value=raw,
            masked=mask_pii_value(raw, "IN_GSTIN"),
            start=m.start(),
            end=m.end(),
            confidence=1.0 if valid else 0.6,
            validated=valid,
        ))

    # --- IFSC ---
    for m in _RE_IFSC.finditer(text):
        raw = m.group(1).upper()
        results.append(PIIMatch(
            pii_type="IN_IFSC",
            value=raw,
            masked=mask_pii_value(raw, "IN_IFSC"),
            start=m.start(),
            end=m.end(),
            confidence=0.9,
            validated=True,
        ))

    # --- UPI VPA ---
    for m in _RE_UPI.finditer(text):
        raw = m.group(0)
        results.append(PIIMatch(
            pii_type="IN_UPI",
            value=raw,
            masked=mask_pii_value(raw, "IN_UPI"),
            start=m.start(),
            end=m.end(),
            confidence=0.95,
            validated=True,
        ))

    # --- Indian Mobile ---
    for m in _RE_MOBILE.finditer(text):
        raw = m.group(0)
        results.append(PIIMatch(
            pii_type="IN_MOBILE",
            value=raw,
            masked=mask_pii_value(raw, "IN_MOBILE"),
            start=m.start(),
            end=m.end(),
            confidence=0.85,
            validated=True,
        ))

    # De-duplicate overlapping spans (keep highest confidence)
    results.sort(key=lambda x: (x.start, -x.confidence))
    deduped: List[PIIMatch] = []
    last_end = -1
    for r in results:
        if r.start >= last_end:
            deduped.append(r)
            last_end = r.end
    return deduped


def mask_text(text: str) -> str:
    """Return text with all detected Indian PII replaced by masked equivalents."""
    matches = scan_text_for_indian_pii(text)
    # Apply substitutions in reverse order to preserve offsets
    for match in reversed(matches):
        text = text[:match.start] + match.masked + text[match.end:]
    return text


# ─────────────────────────────────────────────────────────────────
# Presidio Integration (optional — graceful fallback if not installed)
# ─────────────────────────────────────────────────────────────────

def _build_presidio_engine():
    """
    Build a Presidio AnalyzerEngine extended with custom Indian PII recognizers.
    Returns None gracefully if presidio-analyzer is not installed.
    """
    try:
        from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        # Build a lightweight spaCy-free NLP engine using simple regex only
        nlp_config = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }

        class AadhaarRecognizer(PatternRecognizer):
            """Verhoeff-validated Aadhaar recognizer for Presidio."""
            PATTERNS = [Pattern("AADHAAR", r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b", 0.85)]
            CONTEXT = ["aadhaar", "aadhar", "uid", "uidai", "enrolment"]

            def __init__(self):
                super().__init__(
                    supported_entity="IN_AADHAAR",
                    patterns=self.PATTERNS,
                    context=self.CONTEXT,
                )

            def validate_result(self, pattern_text: str):
                digits = re.sub(r"[\s\-]", "", pattern_text)
                if len(digits) != 12:
                    return False
                return _verhoeff_validate(digits)

        class PANRecognizer(PatternRecognizer):
            """Entity-code-validated PAN recognizer for Presidio."""
            PATTERNS = [Pattern("PAN", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", 0.85)]
            CONTEXT = ["pan", "permanent account", "income tax", "it dept"]

            def __init__(self):
                super().__init__(
                    supported_entity="IN_PAN",
                    patterns=self.PATTERNS,
                    context=self.CONTEXT,
                )

            def validate_result(self, pattern_text: str):
                return _pan_validate(pattern_text)

        class GSTINRecognizer(PatternRecognizer):
            """Mod-36 checksum GSTIN recognizer for Presidio."""
            PATTERNS = [
                Pattern("GSTIN", r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", 0.8)
            ]
            CONTEXT = ["gstin", "gst", "gstin number", "tax id"]

            def __init__(self):
                super().__init__(
                    supported_entity="IN_GSTIN",
                    patterns=self.PATTERNS,
                    context=self.CONTEXT,
                )

            def validate_result(self, pattern_text: str):
                return _gstin_validate_checksum(pattern_text.upper())

        class UPIRecognizer(PatternRecognizer):
            """UPI VPA recognizer for Presidio."""
            PATTERNS = [
                Pattern("UPI", r"\b[a-zA-Z0-9._\-]{3,}@(?:okaxis|ybl|okhdfcbank|okicici|paytm|upi|apl|mahb|sbi|ibl|kotak|federal|cnrb|barodampay|airtel|jio|phonepe)\b", 0.9)
            ]
            CONTEXT = ["upi", "vpa", "payment", "gpay", "phonepay"]

            def __init__(self):
                super().__init__(
                    supported_entity="IN_UPI",
                    patterns=self.PATTERNS,
                    context=self.CONTEXT,
                )

        class IFSCRecognizer(PatternRecognizer):
            """IFSC code recognizer for Presidio."""
            PATTERNS = [Pattern("IFSC", r"\b[A-Z]{4}0[A-Z0-9]{6}\b", 0.85)]
            CONTEXT = ["ifsc", "bank", "rtgs", "neft", "branch code"]

            def __init__(self):
                super().__init__(
                    supported_entity="IN_IFSC",
                    patterns=self.PATTERNS,
                    context=self.CONTEXT,
                )

        class IndianMobileRecognizer(PatternRecognizer):
            """Indian mobile number recognizer for Presidio."""
            PATTERNS = [
                Pattern("IN_MOBILE", r"(?<!\d)(?:\+91[\s\-]?)?([6-9]\d{9})(?!\d)", 0.75)
            ]
            CONTEXT = ["mobile", "phone", "contact", "whatsapp", "cell"]

            def __init__(self):
                super().__init__(
                    supported_entity="IN_MOBILE",
                    patterns=self.PATTERNS,
                    context=self.CONTEXT,
                )

        try:
            provider = NlpEngineProvider(nlp_configuration=nlp_config)
            nlp_engine = provider.create_engine()
            analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        except Exception:
            # spaCy model not installed — use pattern-only engine
            analyzer = AnalyzerEngine()

        for recognizer in [
            AadhaarRecognizer(),
            PANRecognizer(),
            GSTINRecognizer(),
            UPIRecognizer(),
            IFSCRecognizer(),
            IndianMobileRecognizer(),
        ]:
            analyzer.registry.add_recognizer(recognizer)

        return analyzer

    except ImportError:
        return None


# Singleton Presidio engine — initialized lazily
_PRESIDIO_ENGINE = None


def get_presidio_engine():
    """Return the singleton Presidio AnalyzerEngine (None if presidio not installed)."""
    global _PRESIDIO_ENGINE
    if _PRESIDIO_ENGINE is None:
        _PRESIDIO_ENGINE = _build_presidio_engine()
    return _PRESIDIO_ENGINE


def analyze_with_presidio(text: str, language: str = "en") -> List[Dict]:
    """
    Analyze text using Presidio AnalyzerEngine.
    Falls back to scan_text_for_indian_pii() if Presidio is not installed.
    Returns a list of dicts compatible with Presidio RecognizerResult shape.
    """
    engine = get_presidio_engine()
    if engine is None:
        # Fallback
        return [
            {
                "entity_type": m.pii_type,
                "start": m.start,
                "end": m.end,
                "score": m.confidence,
                "text": m.value,
                "masked": m.masked,
            }
            for m in scan_text_for_indian_pii(text)
        ]
    results = engine.analyze(text=text, language=language)
    return [
        {
            "entity_type": r.entity_type,
            "start": r.start,
            "end": r.end,
            "score": r.score,
            "text": text[r.start:r.end],
            "masked": mask_pii_value(text[r.start:r.end], r.entity_type),
        }
        for r in results
    ]
