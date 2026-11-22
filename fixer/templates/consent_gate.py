"""Compliant DPDP Act §6(1) & §6(4) Consent Enforcement Middleware Template."""
import sqlite3
from fastapi import HTTPException


def require_active_consent(cursor: sqlite3.Cursor, user_id: int, consent_granted_override=True) -> None:
    """Blocks outbound processing if consent is explicitly false or withdrawn."""
    if consent_granted_override is False:
        raise HTTPException(status_code=403, detail="DPDP Act §6(1): Consent explicitly withheld")
    cursor.execute("SELECT granted FROM consent_logs WHERE user_id = ? ORDER BY id DESC LIMIT 1", (user_id,))
    row = cursor.fetchone()
    if not row or row[0] != 1:
        raise HTTPException(status_code=403, detail="DPDP Act §6(4): Active consent missing or withdrawn")
