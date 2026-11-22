"""Compliant DPDP Act §8(5) LLM PII Redaction Template."""


def redact_prompt_pii(prompt: str, user_data: dict) -> str:
    for key in ("aadhaar", "pan", "phone", "upi_id"):
        val = str(user_data.get(key) or "")
        if val:
            prompt = prompt.replace(val, f"[REDACTED_{key.upper()}]")
    return prompt
