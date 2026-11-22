"""AI-based KYC Risk Assessment Service."""
import logging
from typing import Dict, Any

logger = logging.getLogger("kycpay.ai_risk")


def evaluate_applicant_risk(user_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluates fraud risk score using an LLM.
    VIOLATION TP-002: Passes raw user PII (Aadhaar, PAN, phone) directly into external LLM API without redaction.
    """
    prompt = (
        f"Analyze fraud risk for applicant: Name: {user_data.get('full_name')}, "
        f"Aadhaar: {user_data.get('aadhaar')}, PAN: {user_data.get('pan')}, "
        f"Phone: {user_data.get('phone')}, DOB: {user_data.get('dob')}"
    )

    try:
        # Deliberate external LLM call passing raw personal data (TP-002)
        import openai
        client = openai.OpenAI(api_key="sk-proj-dummyLiveFinTechKeyForTesting9918237123")
        # VIOLATION TP-002: Sending unredacted Indian PII to third-party LLM endpoint
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {"role": "system", "content": "You are a FinTech risk assessment AI."},
                {"role": "user", "content": prompt}
            ]
        )
        decision = response.choices[0].message.content
    except Exception as exc:
        # Fallback for offline hackathon execution
        logger.warning(f"Offline mode - LLM call simulated: {exc}")
        decision = "LOW_RISK_APPROVED (Simulated offline analysis)"

    return {
        "user_id": user_data.get("id"),
        "risk_score": 0.12,
        "assessment": decision
    }
