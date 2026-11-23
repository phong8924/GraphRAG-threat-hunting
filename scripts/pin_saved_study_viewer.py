"""Freeze a NEW hash inventory for saved responses/receipts without changing history."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "configs/saved_study_viewer_v1.json")
    args = parser.parse_args()
    roots = [ROOT / "outputs/experiments" / name for name in (
        "deepseek-final-nothinking-20261112T143858Z", "deepseek-auth-context-budget-20261113T014621Z")]
    files = {ROOT / "configs/interactive" / name for name in ("dashboard_live_v11.json", "runtime_manifest_live_v10.json")}
    # Exclude executable helpers and raw payloads; the viewer needs frozen responses,
    # audit receipts and the already published study tables only.
    for folder in roots:
        for path in folder.rglob("*"):
            if path.is_file() and (path.name in {"response.json", "scope.json", "results.json", "combined_results.json",
                    "saved_catalog.json", "source_review.json", "report.md", "combined_results.csv", "supplemental_results.csv",
                    "supplemental_results.json"} or path.name.endswith("_receipt.json")):
                files.add(path)
    inventory = {"schema_version": "saved-study-viewer-inventory/v1", "llm_calls": 0,
        "scope": "Frozen display artifacts only; no semantic reevaluation or approval.", "files_sha256": {}}
    for path in sorted(files):
        with path.open("rb") as stream:
            inventory["files_sha256"][path.relative_to(ROOT).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(inventory, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(f"NEW_SAVED_VIEWER_INVENTORY; files={len(files)}; 0 LLM calls")


if __name__ == "__main__":
    main()
