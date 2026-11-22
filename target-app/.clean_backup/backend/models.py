"""Database models for KycPay application."""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel


class UserRecord(BaseModel):
    id: int
    full_name: str
    email: str
    phone: str
    dob: str
    # VIOLATION SEC-001: Storing raw sensitive Indian identifiers in plaintext columns without encryption
    aadhaar: str
    pan: str
    upi_id: str
    is_deleted: bool = False
    created_at: datetime = datetime.utcnow()
    # VIOLATION RET-001: Missing retention TTL column (e.g. data_retention_expiry_date) or cleanup policy


class KYCVerifyRequest(BaseModel):
    user_id: int
    aadhaar: str
    pan: str
    phone: str


class RegisterRequest(BaseModel):
    full_name: str
    email: str
    phone: str
    dob: str  # Format: YYYY-MM-DD
    aadhaar: str
    pan: str
    upi_id: str


class PartnerSyncRequest(BaseModel):
    user_id: int
    partner_id: str
    consent_granted: Optional[bool] = None


class ConsentWithdrawRequest(BaseModel):
    user_id: int
