"""Serve recovered-source BM25/graph review on localhost; generation is unavailable."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=ROOT / "outputs/rebuild/20261202_workspace_ui_v3/workspace_manifest.json")
    parser.add_argument("--port", type=int, default=8033)
    parser.add_argument("--check", action="store_true", help="Read/hash/schema check only; do not start a server")
    args = parser.parse_args()
    from scripts.offline_workspace_runtime import OfflineWorkspaceSession, create_offline_app, verify_workspace
    import uvicorn
    try:
        if args.check:
            verified = verify_workspace(args.manifest)
            print(json.dumps({"status": "ready_for_source_review", "generation_disabled": True,
                "benchmark_certified": False, "counts": verified["counts"], "llm_calls": 0}))
            return
        session = OfflineWorkspaceSession(args.manifest, ROOT / "outputs/demo" /
            datetime.now(timezone.utc).strftime("offline-source-%Y%m%dT%H%M%S%fZ"))
    except ValueError as exc:
        parser.exit(1, f"Offline workspace unavailable: ValueError: {exc}. See docs/OFFLINE_WORKSPACE.md; no generation attempted.\n")
    except OSError as exc:
        parser.exit(1, f"Offline workspace unavailable: {type(exc).__name__} (errno={exc.errno}). See docs/OFFLINE_WORKSPACE.md; no generation attempted.\n")
    print(f"OFFLINE SOURCE REVIEW · BM25 + graph · no E5/gate/LLM · http://127.0.0.1:{args.port}/", flush=True)
    uvicorn.run(create_offline_app(session), host="127.0.0.1", port=args.port, log_level="info")


if __name__ == "__main__":
    main()
