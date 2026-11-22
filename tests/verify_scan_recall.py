"""
Verification Script — DPDP Static Scan Recall against Ground Truth
Checks that the static engine detects planted DPDP violations in target-app/.
"""
import csv
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.orchestrator import run_static_scan


def test_ground_truth_recall():
    target = Path("target-app")
    gt_file = target / "ground_truth.csv"

    if not gt_file.exists():
        print(f"Error: {gt_file} not found.")
        sys.exit(1)

    with open(gt_file, "r", encoding="utf-8") as f:
        gt_rows = list(csv.DictReader(f))

    gt_checks = {r["check_id"]: r for r in gt_rows}

    print("Running static scan on target-app...")
    result = run_static_scan(str(target))

    print(f"\n--- Scan Summary ---")
    print(f"Compliance Score: {result.compliance_score}/100")
    print(f"Compliance Grade: {result.grade}")
    print(f"Duration:         {result.duration_seconds}s")
    print(f"Total Findings:   {len(result.findings)}")
    print(f"  CRITICAL:       {result.summary.critical}")
    print(f"  HIGH:           {result.summary.high}")
    print(f"  MEDIUM:         {result.summary.medium}")
    print(f"  LOW:            {result.summary.low}")
    print(f"Max Exposure:     INR {result.summary.max_statutory_exposure_inr_crore} Crore")

    detected_by_cid = {f.check_id: f for f in result.findings}

    print("\n--- Ground Truth Comparison (Target App) ---")
    matched = 0
    for cid in sorted(gt_checks.keys()):
        gt_info = gt_checks[cid]
        if cid in detected_by_cid:
            f = detected_by_cid[cid]
            gt_line = gt_info["line"]
            det_line = f.evidence.line
            print(f"  [PASS] {cid:<10} File: {f.evidence.file:<30} Line: {det_line:<4} (GT: {gt_line})")
            matched += 1
        else:
            print(f"  [FAIL] {cid:<10} File: {gt_info['file']:<30} Expected at line {gt_info['line']}")

    recall_pct = (matched / len(gt_checks)) * 100
    print(f"\nDetection Recall: {matched}/{len(gt_checks)} ({recall_pct:.1f}%)")

    # Target requirement: at least 18/20 (90%)
    assert matched >= 18, f"Expected at least 18/20 detections, got {matched}/{len(gt_checks)}"
    print("[SUCCESS] Recall meets requirement (>= 18/20)!")


if __name__ == "__main__":
    test_ground_truth_recall()
