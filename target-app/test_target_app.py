"""Verification suite for KycPay Target Application."""
import sys
from pathlib import Path

# Ensure target-app is in python search path
CURRENT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(CURRENT_DIR))

from starlette.testclient import TestClient
from backend.main import app

def run_tests():
    client = TestClient(app)
    print("Testing KycPay API Endpoints...")

    # 1. Health check
    res = client.get("/health")
    assert res.status_code == 200, f"Health check failed: {res.status_code}"
    print("  [PASS] GET /health ->", res.json())

    # 2. Frontend index.html
    res = client.get("/")
    assert res.status_code == 200, f"Index failed: {res.status_code}"
    assert "KycPay" in res.text
    print(f"  [PASS] GET / -> 200 OK ({len(res.text)} bytes)")

    # 3. Register user (minor <18 without parental consent: CHD-001 / CHD-002)
    reg_payload = {
        "full_name": "Demo Minor",
        "email": "minor.test@example.com",
        "phone": "+919876543299",
        "dob": "2012-05-10",
        "aadhaar": "367598324152",
        "pan": "ABCPE1234F",
        "upi_id": "minor@okaxis",
    }
    res = client.post("/api/auth/register", json=reg_payload)
    assert res.status_code == 201, f"Register failed: {res.status_code}"
    minor_user_id = res.json()["user_id"]
    print("  [PASS] POST /api/auth/register ->", res.json())

    # 4. KYC verification (raw PII in logs: LOG-001 / LOG-002)
    kyc_payload = {
        "user_id": 1,
        "aadhaar": "367598324152",
        "pan": "ABCPE1234F",
        "phone": "+919876543210",
    }
    res = client.post("/api/kyc/verify", json=kyc_payload)
    assert res.status_code == 200, f"KYC verify failed: {res.status_code}"
    print("  [PASS] POST /api/kyc/verify ->", res.json())

    # 5. Partner sync without consent check (CON-001 / CON-004 / TP-004)
    sync_payload = {"user_id": 1, "partner_id": "credit_bureau_01"}
    res = client.post("/api/partner-sync", json=sync_payload)
    assert res.status_code == 200, f"Partner sync failed: {res.status_code}"
    print("  [PASS] POST /api/partner-sync ->", res.json()["status"], "fields:", res.json()["transferred_fields"])

    # 6. IDOR User details lookup (SEC-005 / SEC-006)
    res = client.get("/api/users/1")
    assert res.status_code == 200, f"User lookup failed: {res.status_code}"
    assert res.json()["aadhaar"] == "367598324152"
    print("  [PASS] GET /api/users/1 -> user:", res.json()["full_name"], "Aadhaar:", res.json()["aadhaar"])

    # 7. Consent withdrawal
    res = client.post("/api/consent/withdraw", json={"user_id": 1})
    assert res.status_code == 200, f"Consent withdraw failed: {res.status_code}"
    print("  [PASS] POST /api/consent/withdraw ->", res.json())

    # 8. Partner sync after consent withdrawal (CON-005 still succeeds)
    res = client.post("/api/partner-sync", json=sync_payload)
    assert res.status_code == 200, f"Partner sync after withdraw failed: {res.status_code}"
    print("  [PASS] POST /api/partner-sync (post-withdraw flaw CON-005) -> still succeeds 200")

    # 9. Delete user (soft delete RET-002)
    res = client.delete("/api/users/1")
    assert res.status_code == 200, f"Delete failed: {res.status_code}"
    print("  [PASS] DELETE /api/users/1 (soft delete RET-002) ->", res.json())

    # 10. User lookup after delete (RET-003 still returns PII)
    res = client.get("/api/users/1")
    assert res.status_code == 200, f"Lookup after delete failed: {res.status_code}"
    assert res.json()["is_deleted"] is True
    print("  [PASS] GET /api/users/1 (retention flaw RET-003) -> still returns full PII record")

    print("\nAll target-app tests completed successfully!")

if __name__ == "__main__":
    run_tests()
