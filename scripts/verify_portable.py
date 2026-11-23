"""Verify this checkout's saved viewer and Live launcher with no model or LLM calls."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]


def forbidden(*args, **kwargs):
    raise AssertionError("Verification must not load credentials, E5, retrieval or an LLM")


def check_saved() -> dict:
    from fastapi.testclient import TestClient
    from scripts import serve_saved_study_results as viewer
    from threat_hunting.llm.config import LLMConfig
    from threat_hunting.llm.client import LLMClient
    assert viewer.ROOT.resolve() == ROOT
    inventory = json.loads(viewer.INVENTORY_PATH.read_text(encoding="utf-8"))["files_sha256"]
    for relative, expected in inventory.items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == expected, relative
    rows = viewer.verify_study_integrity()[2]["rows"]
    counts = Counter()
    with (patch.object(LLMClient, "generate", side_effect=forbidden),
          patch.object(LLMConfig, "from_env", side_effect=forbidden),
          patch.object(viewer.p, "prepare_branch", side_effect=forbidden),
          patch.object(viewer.p, "SentenceTransformerEmbeddingBackend", side_effect=forbidden)):
        with TestClient(viewer.create_saved_study_app()) as client:
            catalog = client.get("/results")
            assert catalog.status_code == 200
            html = catalog.text
            assert html.count("<table>") == 1 and html.count("<tr>") == 25
            assert "262144" not in html and "278528" not in html
            assert html.count("278.528 byte") == 1
            assert "Source review: needs_revision" in html
            for row in rows:
                cid, branch = row["case_id"], row["branch"]
                assert client.get(f"/?saved={cid}&branch={branch}").status_code == 200
                response = client.get("/experimental-api/saved", params={"case_id": cid, "branch": branch})
                assert response.status_code == 200, f"{cid}/{branch}: {response.status_code}"
                payload = response.json()
                counts[payload["outcome"]] += 1
                assert payload["provenance"]["new_api_calls_for_view"] == 0
                if row.get("response_path"):
                    original = json.loads((ROOT / row["response_path"]).read_text(encoding="utf-8"))
                    for field in ("report", "validation", "diagnostic", "generation_evidence"):
                        assert payload.get(field) == original.get(field), (cid, branch, field)
                if (cid, branch) == ("AUTH-DIRECT", "graphrag"):
                    assert payload["source_review"]["separate_review_status"] == "needs_revision"
            assert client.post("/experimental-api/hunt", json={}).status_code == 409
    assert counts == {"accepted_draft": 16, "validation_failed": 1, "abstain": 7}
    for path in (ROOT / "frontend/dist/assets").glob("*.js"):
        assert "Sinh l\u00fac" not in path.read_text(encoding="utf-8")
    assert "sentence_transformers" not in sys.modules and "torch" not in sys.modules
    return {"saved_rows": dict(counts), "saved_links": 24, "saved_inventory_hashes": len(inventory), "e5_loaded": False}


def check_live_launcher() -> dict:
    from threat_hunting.llm.config import LLMConfig
    from threat_hunting.llm.client import LLMClient
    text = (ROOT / "START_DASHBOARD_LIVE.cmd").read_text(encoding="utf-8")
    config = re.search(r"--config ([^ ]+)", text).group(1).replace("\\", "/")
    manifest = re.search(r"--manifest ([^ ]+)", text).group(1).replace("\\", "/")
    assert "--live --max-requests 6 --port 8034" in text
    model = json.loads((ROOT / manifest).read_text(encoding="utf-8"))["model"]
    thinking = model.get("thinking")
    synthetic = LLMConfig(provider=model["provider"], model_name=model["model_name"], base_url=model["base_url"],
        api_key="SYNTHETIC-VERIFICATION-ONLY", temperature=model["temperature"], max_tokens=model["max_tokens"],
        timeout_seconds=model["timeout_seconds"], thinking=thinking.get("type") if isinstance(thinking, dict) else None,
        max_retries=1)
    argv = [str(ROOT / "scripts/serve_current_interactive_ui.py"), "--config", config, "--manifest", manifest,
            "--live", "--max-requests", "6", "--port", "8034", "--check"]
    with (patch.object(LLMConfig, "from_env", return_value=synthetic),
          patch("threat_hunting.llm.config.load_dotenv", side_effect=forbidden),
          patch.object(LLMClient, "generate", side_effect=forbidden), patch.object(sys, "argv", argv)):
        runpy.run_path(str(ROOT / "scripts/serve_current_interactive_ui.py"), run_name="__main__")
    return {"live_launcher_check": "passed_with_synthetic_credentials", "config": config, "manifest": manifest}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--saved-only", action="store_true", help="No embedding/numerical packages or credentials required")
    args = parser.parse_args()
    result = check_saved()
    if not args.saved_only:
        for entry in json.loads((ROOT / "packaging/inputs.json").read_text(encoding="utf-8"))["inputs"]:
            path = ROOT / entry["path"]
            assert path.stat().st_size == entry["size_bytes"] and hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"], entry["filename"]
        result.update(check_live_launcher(), original_inputs=10)
    for name, module in tuple(sys.modules.items()):
        if name == "threat_hunting" or name.startswith(("threat_hunting.", "scripts.")):
            if file := getattr(module, "__file__", None):
                assert Path(file).resolve().is_relative_to(ROOT), f"Wrong checkout imported: {name}"
    result.update(checkout=str(ROOT), new_llm_calls=0, all_project_imports_local=True)
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
