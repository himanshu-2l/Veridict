"""Compliant DPDP Act §8(5) PII Log Masking Helper Template."""


def mask_aadhaar(val: str) -> str:
    digits = "".join(ch for ch in val if ch.isdigit())
    return f"XXXX-XXXX-{digits[-4:]}" if len(digits) >= 4 else "XXXX-XXXX-XXXX"


def mask_pan(val: str) -> str:
    return f"{val[:5]}****{val[-1]}" if len(val) == 10 else "XXXXX****X"
