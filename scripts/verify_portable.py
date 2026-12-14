"""Verify the published viewer and Live startup without an LLM request."""
from __future__ import annotations

import argparse
from collections import Counter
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
    raise AssertionError("Verification must not load real credentials or call an LLM")


def check_saved() -> dict:
    from fastapi.testclient import TestClient
    from scripts import serve_saved_study_results as viewer
    from threat_hunting.llm.client import LLMClient
    from threat_hunting.llm.config import LLMConfig

    questions = [json.loads(line) for line in (ROOT / "Cau_hoi_thuc_nghiem_210.jsonl").read_text(
        encoding="utf-8-sig").splitlines() if line.strip()]
    assert len(questions) == len({row["question_id"] for row in questions}) == 210
    assert Counter(row["scenario_id"] for row in questions) == {
        scenario: 70 for scenario, _ in viewer.SCENARIOS.values()
    }
    counts = Counter()
    with (patch.object(LLMClient, "generate", side_effect=forbidden),
          patch.object(LLMConfig, "from_env", side_effect=forbidden)):
        data = viewer.SavedBenchmark.load()
        with TestClient(viewer.create_saved_study_app(data)) as client:
            catalog = client.get("/results")
            assert catalog.status_code == 200
            assert catalog.text.count('class="question-row"') == 210 and catalog.text.count('>70 câu<') == 3
            assert "24 kết quả" not in catalog.text and "/study/" not in catalog.text
            config = client.get("/experimental-api/config").json()
            assert len(config["presets"]) == 210 and config["maximum_llm_requests"] == 0
            for question in questions:
                qid = question["question_id"]
                for branch in viewer.BRANCHES:
                    response = client.get("/experimental-api/saved", params={"case_id": qid, "branch": branch})
                    assert response.status_code == 200, (qid, branch)
                    payload = response.json()
                    row = data.rows[qid, branch]
                    assert payload["request"] == {
                        "query": question["question"], "scenario_id": question["scenario_id"], "branch": branch
                    }
                    assert payload["actual_answer"] == row.get("actual_answer")
                    assert payload["provenance"]["llm_http_attempts"] == 0
                    counts[branch, payload["outcome"]] += 1
            assert client.get("/view/PS-001/graphrag").status_code == 200
            assert client.get("/view/AUTH-DIRECT/rag", follow_redirects=False).headers["location"] == "/results"
            assert client.post("/experimental-api/hunt", json={}).status_code == 409
    assert counts == {
        ("rag", "answered"): 164, ("rag", "validation_failed"): 46,
        ("graphrag", "answered"): 167, ("graphrag", "validation_failed"): 29,
        ("graphrag", "abstain_insufficient_evidence"): 14,
    }
    assert "sentence_transformers" not in sys.modules and "torch" not in sys.modules
    return {"saved_questions": 210, "saved_pairs": sum(counts.values()), "original_responses": 406,
            "stopped_before_llm": 14, "validator_failed": 75, "e5_loaded_for_viewer": False}


def check_live_launcher() -> dict:
    from threat_hunting.llm.client import LLMClient
    from threat_hunting.llm.config import LLMConfig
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
            with path.open("rb") as handle:
                digest = hashlib.file_digest(handle, "sha256").hexdigest()
            assert path.stat().st_size == entry["size_bytes"] and digest == entry["sha256"], entry["filename"]
        result.update(check_live_launcher(), original_inputs=10)
    for name, module in tuple(sys.modules.items()):
        if name == "threat_hunting" or name.startswith(("threat_hunting.", "scripts.")):
            if file := getattr(module, "__file__", None):
                assert Path(file).resolve().is_relative_to(ROOT), f"Wrong checkout imported: {name}"
    result.update(new_llm_calls=0, all_project_imports_local=True)
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
