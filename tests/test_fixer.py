"""
TDD Tests — Part B: Closed-Loop Auto-Fixer (fixer/patch_engine.py)
Seams under test:
  1. preview_patch(patch_id, target_path) -> unified .diff + target file path
  2. apply_patch(patch_id, target_path) -> writes fix, re-scans + re-probes, flips FAIL -> PASS
  3. reset_target_app(target_path) -> restores target-app to clean vulnerable state
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fixer.patch_engine import (
    FLAGSHIP_PATCH_IDS,
    apply_patch,
    preview_patch,
    reset_target_app,
)


@pytest.fixture(autouse=True)
def clean_target_around_tests():
    reset_target_app("./target-app")
    yield
    reset_target_app("./target-app")


class TestPreviewAndApplyFlagshipPatches:
    @pytest.mark.parametrize("patch_id", FLAGSHIP_PATCH_IDS)
    def test_preview_patch_produces_unified_diff(self, patch_id):
        preview = preview_patch(patch_id, "./target-app")
        assert preview["patch_id"] == patch_id
        assert preview["applicable"] is True
        assert "--- " in preview["diff"]
        assert "+++ " in preview["diff"]
        assert "@@" in preview["diff"]
        assert preview["target_file"]

    def test_closed_loop_log_mask_and_consent_gate_flip_probes_and_raise_score(self):
        # 1. Apply PATCH-LOG-MASK
        res_log = apply_patch("PATCH-LOG-MASK", "./target-app", run_probe=True)
        assert res_log["applied"] is True
        assert res_log["after_score"] > res_log["before_score"]
        assert "LOG-001" in res_log["resolved_findings"]
        assert "LOG-002" in res_log["resolved_findings"]
        probe_map_1 = {p["check_id"]: p["status"] for p in res_log["probes"]}
        assert probe_map_1["LOG-002"] == "PASS"

        # 2. Apply PATCH-CONSENT-GATE
        res_con = apply_patch("PATCH-CONSENT-GATE", "./target-app", run_probe=True)
        assert res_con["applied"] is True
        assert res_con["after_score"] > res_con["before_score"]
        assert "CON-001" in res_con["resolved_findings"]
        assert "TP-004" in res_con["resolved_findings"]
        probe_map_2 = {p["check_id"]: p["status"] for p in res_con["probes"]}
        assert probe_map_2["CON-004"] == "PASS"
        assert probe_map_2["CON-005"] == "PASS"

        # 3. Reset restores clean vulnerable state (back to baseline score & Grade F)
        reset_res = reset_target_app("./target-app")
        assert reset_res["reset"] is True
        assert reset_res["scan_result"].compliance_score == res_log["before_score"]
        assert reset_res["scan_result"].grade == "F"
