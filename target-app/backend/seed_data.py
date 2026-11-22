"""Seed fixtures for KycPay target application."""

# Seed user records for local testing and demonstration
SAMPLE_USERS = [
    {
        "id": 1,
        "full_name": "Rahul Sharma",
        "email": "rahul.sharma@example.com",
        "phone": "+919876543210",
        "dob": "1992-08-15",
        # VIOLATION DISC-001: Verhoeff-valid synthetic Aadhaar number hardcoded in code fixtures
        "aadhaar": "367598324152",
        # VIOLATION DISC-002: Synthetic Indian Permanent Account Number (PAN) hardcoded in code fixtures
        "pan": "ABCPE1234F",
        # VIOLATION DISC-003: Synthetic Unified Payments Interface (UPI) VPA hardcoded in code fixtures
        "upi_id": "rahul.sharma@okaxis",
        "is_deleted": False,
        "consent_granted": True,
    },
    {
        "id": 2,
        "full_name": "Priya Verma",
        "email": "priya.verma@example.com",
        "phone": "+919811223344",
        "dob": "1995-12-03",
        "aadhaar": "512345678901",
        "pan": "XYZPV5678K",
        "upi_id": "priya.verma@ybl",
        "is_deleted": False,
        "consent_granted": True,
    }
]
