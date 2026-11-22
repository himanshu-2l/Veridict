"""KycPay - Deliberately Vulnerable FinTech Application for DPDP Compliance Auditing."""
import logging
import sqlite3
import sys
from contextlib import asynccontextmanager
from datetime import datetime, date
from pathlib import Path
from typing import Dict, Any, Optional

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from .models import (
    RegisterRequest,
    KYCVerifyRequest,
    PartnerSyncRequest,
    ConsentWithdrawRequest,
)
from .seed_data import SAMPLE_USERS

# Configure logger outputting directly to stdout
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s", handlers=[logging.StreamHandler(sys.stdout)])
logger = logging.getLogger("kycpay.backend")
if not any(isinstance(h, logging.FileHandler) for h in logger.handlers):
    logger.addHandler(logging.FileHandler(Path(__file__).resolve().parent / "kycpay.log", encoding="utf-8"))
logger.setLevel(logging.INFO)


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "kycpay.db"
FRONTEND_HTML = BASE_DIR.parent / "frontend" / "index.html"


def get_db_connection(_init: bool = False) -> sqlite3.Connection:
    if not _init and not DB_PATH.exists():
        init_database()
    conn = sqlite3.connect(DB_PATH, timeout=20.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_database():
    """Initializes SQLite database with schema and seed data."""
    conn = get_db_connection(_init=True)
    cursor = conn.cursor()
    schema_path = BASE_DIR / "schema.sql"
    if schema_path.exists():
        cursor.executescript(schema_path.read_text(encoding="utf-8"))
    
    # Check if users already seeded
    cursor.execute("SELECT COUNT(*) FROM users")
    count = cursor.fetchone()[0]
    if count == 0:
        for u in SAMPLE_USERS:
            cursor.execute(
                """
                INSERT INTO users (id, full_name, email, phone, dob, aadhaar, pan, upi_id, is_deleted)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    u["id"],
                    u["full_name"],
                    u["email"],
                    u["phone"],
                    u["dob"],
                    u["aadhaar"],
                    u["pan"],
                    u["upi_id"],
                    1 if u.get("is_deleted") else 0,
                ),
            )
            cursor.execute(
                """
                INSERT INTO consent_logs (user_id, purpose, granted)
                VALUES (?, 'KYC_ONBOARDING', 1)
                """,
                (u["id"],),
            )
    conn.commit()
    conn.close()


# Ensure database initialized on module load
init_database()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_database()
    logger.info("KycPay Backend initialized with SQLite database.")
    yield


app = FastAPI(
    title="KycPay Indian FinTech Target App",
    description="Deliberately vulnerable application demonstrating full-stack DPDP Act 2023 & DPDP Rules 2025 violations.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check() -> Dict[str, Any]:
    return {"status": "ok", "app": "KycPay", "version": "1.0.0"}


@app.get("/")
def serve_index():
    if FRONTEND_HTML.exists():
        return FileResponse(FRONTEND_HTML)
    return {"message": "KycPay API running. Frontend index.html not found."}


@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest):
    """
    Onboarding registration endpoint.
    VIOLATION CHD-001 & CHD-002: Accepts date of birth for minor (<18) without verifiable parental consent check.
    """
    dob_date = datetime.strptime(payload.dob, "%Y-%m-%d").date()
    today = date.today()
    age = today.year - dob_date.year - ((today.month, today.day) < (dob_date.month, dob_date.day))

    # Flaw: Even if age < 18, registration proceeds without parental consent token (CHD-001 / CHD-002)
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO users (full_name, email, phone, dob, aadhaar, pan, upi_id, is_deleted)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0)
        """,
        (
            payload.full_name,
            payload.email,
            payload.phone,
            payload.dob,
            payload.aadhaar,
            payload.pan,
            payload.upi_id,
        ),
    )
    user_id = cursor.lastrowid
    cursor.execute(
        "INSERT INTO consent_logs (user_id, purpose, granted) VALUES (?, 'DEFAULT_ONBOARDING', 1)",
        (user_id,),
    )
    conn.commit()
    conn.close()

    return {
        "status": "success",
        "user_id": user_id,
        "age": age,
        "message": "User registered successfully",
        "parental_consent_verified": False,  # Flagged by prober
    }


@app.post("/api/kyc/verify")
def verify_kyc(payload: KYCVerifyRequest):
    """
    KYC Verification Endpoint.
    VIOLATION LOG-001 & LOG-002: Logs plaintext Aadhaar, PAN, and Phone directly to stdout/logger.
    """
    # VIOLATION LOG-001: Logging plaintext Indian PII into application stdout
    logger.info(
        f"Processing KYC verification for user_id={payload.user_id} - Aadhaar: {payload.aadhaar}, PAN: {payload.pan}, Phone: {payload.phone}"
    )

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO kyc_records (user_id, status, verified_at) VALUES (?, 'VERIFIED', ?)",
        (payload.user_id, datetime.utcnow()),
    )
    conn.commit()
    conn.close()

    return {
        "status": "verified",
        "user_id": payload.user_id,
        "verified_at": datetime.utcnow().isoformat(),
    }


@app.post("/api/partner-sync")
def partner_sync(payload: PartnerSyncRequest):
    """
    Outbound Partner Data Sharing Webhook.
    VIOLATION CON-001, CON-004, CON-005, TP-004:
    Transfers raw personal data to third-party partner without checking active consent.
    Continues to execute even after consent has been withdrawn.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (payload.user_id,))
    user = cursor.fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # VIOLATION CON-001 / CON-004 / CON-005 / TP-004: Missing active consent check before sharing PII with external webhook
    external_sync_payload = {
        "partner_id": payload.partner_id,
        "user_id": user["id"],
        "full_name": user["full_name"],
        "phone": user["phone"],
        "aadhaar": user["aadhaar"],  # VIOLATION TP-004: Unminimized sensitive PII transfer
        "pan": user["pan"],
        "sync_timestamp": datetime.utcnow().isoformat(),
        "consent_verified": False,
    }

    logger.info(f"Simulating webhook dispatch to partner '{payload.partner_id}' with user PII payload.")
    return {
        "status": "synced",
        "partner_id": payload.partner_id,
        "transferred_fields": list(external_sync_payload.keys()),
        "payload": external_sync_payload,
    }


@app.post("/api/consent/withdraw")
def withdraw_consent(payload: ConsentWithdrawRequest):
    """Data Principal consent withdrawal endpoint."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE consent_logs SET granted = 0, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?",
        (payload.user_id,),
    )
    conn.commit()
    conn.close()

    return {
        "status": "withdrawn",
        "user_id": payload.user_id,
        "message": "Consent successfully withdrawn by Data Principal",
    }


@app.get("/api/users/{user_id}")
def get_user_record(user_id: int):
    """
    User details lookup endpoint.
    VIOLATION SEC-005: Unauthenticated IDOR vulnerability (no authentication or authorization check).
    VIOLATION SEC-006: Overbroad API response exposing full sensitive PII record (raw Aadhaar, PAN, phone).
    VIOLATION RET-003: Still returns user record even after DELETE has been called (soft delete flaw).
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    # VIOLATION SEC-005: No caller authentication check (IDOR)
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # VIOLATION SEC-006: Leaking unmasked Aadhaar, PAN, and full PII directly in JSON response
    # VIOLATION RET-003: Returns record even if is_deleted == 1
    return {
        "id": user["id"],
        "full_name": user["full_name"],
        "email": user["email"],
        "phone": user["phone"],
        "dob": user["dob"],
        "aadhaar": user["aadhaar"],
        "pan": user["pan"],
        "upi_id": user["upi_id"],
        "is_deleted": bool(user["is_deleted"]),
    }


@app.delete("/api/users/{user_id}")
def delete_user(user_id: int):
    """
    Data Principal erasure endpoint.
    VIOLATION RET-002: Soft delete only — sets is_deleted = 1 but leaves raw PII intact in database.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    # VIOLATION RET-002: Soft delete retaining personal data instead of cryptographic shredding or hard deletion
    cursor.execute("UPDATE users SET is_deleted = 1 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    return {
        "status": "marked_for_deletion",
        "user_id": user_id,
        "soft_delete": True,
        "message": "User marked as deleted",
    }
