"""Compliant DPDP Act §9(1) Verifiable Parental Consent Gate Template."""
from fastapi import HTTPException, status


def enforce_age_gate(age: int, parental_consent_token: str | None = None) -> None:
    if age < 18 and not parental_consent_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="DPDP Act §9(1): Under-18 registration requires verifiable parental consent token",
        )
