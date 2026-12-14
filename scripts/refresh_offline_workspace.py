"""Version the offline workspace for a new current UI without rewriting its historical manifest."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]


def main() -> None:
    from scripts.offline_workspace_runtime import ADAPTERS, freeze_files, verify_workspace
    from threat_hunting.evaluation import experimental_comparison as p
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "outputs/rebuild/20261112_workspace_v6/workspace_manifest.json")
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/rebuild/20261118_workspace_ui_v2/workspace_manifest.json")
    args = parser.parse_args()
    args.source = args.source.resolve()
    args.output = args.output.resolve()
    if args.output.exists():
        raise FileExistsError(args.output)
    manifest = p._read(args.source)
    kept = []
    for name, expected in manifest["files_sha256"].items():
        if name.startswith(("src/", "frontend/")) or name in ADAPTERS:
            continue
        path = ROOT / name
        if p.sha256(path) != expected:
            raise ValueError("Historical offline data changed: " + name)
        kept.append(path)
    kept.append(ROOT / "scripts/refresh_offline_workspace.py")
    manifest.update(profile_id="offline-source-current-ui-20261118-v2", files_sha256=freeze_files(kept),
        previous_manifest={"path": args.source.relative_to(ROOT).as_posix(), "sha256": p.sha256(args.source)},
        interpretation="Same offline consumers, current UI build/source; historical manifest remains unchanged; no generation/CTI/E5.")
    args.output.parent.mkdir(parents=True, exist_ok=False)
    p._write(args.output, manifest)
    verify_workspace(args.output)
    print("NEW_OFFLINE_UI_MANIFEST_VERIFIED; historical data/manifests preserved")


if __name__ == "__main__":
    main()
