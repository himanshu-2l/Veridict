#!/usr/bin/env python3
"""
Reset Target App to Pristine Deliberately-Vulnerable State.
Enables repeated Red-to-Green-to-Red demo cycles.
"""
import os
import shutil
import sys
from pathlib import Path

TARGET_DIR = Path(__file__).resolve().parent
BACKUP_DIR = TARGET_DIR / ".clean_backup"

ITEMS_TO_MANAGE = [
    "backend",
    "frontend",
    "infra",
    "ground_truth.csv",
    "requirements.txt",
]


def create_backup():
    """Creates a snapshot of the clean vulnerable state."""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    for item_name in ITEMS_TO_MANAGE:
        src = TARGET_DIR / item_name
        dst = BACKUP_DIR / item_name
        if src.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db", "*.log"))
        elif src.is_file():
            shutil.copy2(src, dst)
    print(f"[RESET HELPER] Clean backup snapshot refreshed at: {BACKUP_DIR}")


def reset_target():
    """Restores target-app from clean backup and removes dynamic DB."""
    if not BACKUP_DIR.exists():
        print("[RESET HELPER] Initializing backup first...")
        create_backup()
        print("[RESET HELPER] Target already in pristine state.")
        return

    # Delete sqlite runtime db and log if present
    for runtime_file in [TARGET_DIR / "backend" / "kycpay.db", TARGET_DIR / "backend" / "kycpay.log"]:
        if runtime_file.exists():
            try:
                runtime_file.unlink()
                print(f"[RESET HELPER] Removed runtime file: {runtime_file.name}")
            except Exception as e:
                print(f"[RESET HELPER] Warning removing {runtime_file.name}: {e}")

    for item_name in ITEMS_TO_MANAGE:
        backup_item = BACKUP_DIR / item_name
        target_item = TARGET_DIR / item_name
        if not backup_item.exists():
            continue

        if backup_item.is_dir():
            if target_item.exists():
                shutil.rmtree(target_item)
            shutil.copytree(backup_item, target_item)
        elif backup_item.is_file():
            shutil.copy2(backup_item, target_item)

    print("[RESET HELPER] Successfully restored target-app to pristine vulnerable state.")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--create-backup":
        create_backup()
    else:
        reset_target()
