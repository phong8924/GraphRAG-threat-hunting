"""Saved-only viewer regressions; no retrieval, generation or original-data edits."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from scripts import serve_saved_study_results as viewer


def write(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.fixture
def synthetic_study(tmp_path, monkeypatch):
    """24 synthetic transport states, explicitly unrelated to security evidence."""
    base, supplement = tmp_path / "base", tmp_path / "supplement"
    config_path, pin_path = tmp_path / "config.json", tmp_path / "pin.json"
    (tmp_path / "frontend/dist").mkdir(parents=True)
    (tmp_path / "frontend/dist/index.html").write_text("SYNTHETIC UI", encoding="utf-8")
    config = {"gate_contract": "SYNTHETIC", "generation_contract": "SYNTHETIC", "validator_policy_id": "SYNTHETIC"}
    write(config_path, config)
    write(pin_path, {"config_sha256": sha256(config_path.read_bytes()).hexdigest(), "model": {}, "artifacts": {}})
    rows, catalog = [], {"entries": {}}
    for i in range(12):
        for branch in ("rag", "graphrag"):
            key = f"SYNTHETIC-{i}_{branch}"
            row = {"case_id": f"SYNTHETIC-{i}", "scenario_id": "mshta-powershell", "branch": branch,
                "query": "SYNTHETIC UI STATE", "outcome": "accepted_draft" if i < 8 else
                    "validation_failed" if i == 8 and branch == "rag" else "abstain", "llm_http_attempts": 0}
            if row["outcome"] != "abstain":
                response = {"request": {k: row[k] for k in ("query", "scenario_id", "branch")},
                    "outcome": row["outcome"], "report": {"direct_answer": "SYNTHETIC REPORT"} if i < 8 else None,
                    "validation": {"status": "passed" if i < 8 else "validation_failed"},
                    "diagnostic": {"SYNTHETIC": "rejected"} if i == 8 else None}
                path = base / key / "response.json"
                write(path, response)
                row["response_path"] = path.relative_to(tmp_path).as_posix()
                if i < 8:
                    catalog["entries"][key] = {"path": row["response_path"], "sha256": sha256(path.read_bytes()).hexdigest(),
                        "run_id": "SYNTHETIC", "source_manifest": "SYNTHETIC"}
            rows.append(row)
    write(base / "results.json", {"rows": rows})
    write(supplement / "combined_results.json", {"rows": rows, "original_results_sha256": sha256((base / "results.json").read_bytes()).hexdigest()})
    catalog["results_sha256"] = sha256((supplement / "combined_results.json").read_bytes()).hexdigest()
    write(supplement / "saved_catalog.json", catalog)
    inventory_path = tmp_path / "inventory.json"
    write(inventory_path, {"files_sha256": {p.relative_to(tmp_path).as_posix(): sha256(p.read_bytes()).hexdigest()
        for p in tmp_path.rglob("*.json")}})
    for name, value in {"ROOT": tmp_path, "BASELINE_DIR": base, "SUPPLEMENT_DIR": supplement,
            "CONFIG_PATH": config_path, "PIN_PATH": pin_path, "INVENTORY_PATH": inventory_path,
            "SOURCE_REVIEW_PATH": supplement / "source_review.json"}.items():
        monkeypatch.setattr(viewer, name, value)
    return rows


def test_all_states_open_without_source_consumers_or_e5(synthetic_study, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Saved viewer must not rerun retrieval/model/gate")
    for name in ("prepare_branch", "assess_query_scope", "SentenceTransformerEmbeddingBackend"):
        monkeypatch.setattr(viewer.p, name, forbidden)
    with TestClient(viewer.create_saved_study_app()) as client:
        for row in synthetic_study:
            data = client.get("/experimental-api/saved", params={"case_id": row["case_id"], "branch": row["branch"]}).json()
            assert data["outcome"] == row["outcome"]
            assert data["provenance"]["new_api_calls_for_view"] == 0
            assert data["graph_availability"]["status"] == "unavailable"
            if row["outcome"] == "validation_failed":
                assert data["diagnostic"] == {"SYNTHETIC": "rejected"}
        assert client.post("/experimental-api/hunt", json={}).status_code == 409
        assert client.get("/experimental-api/saved?case_id=UNKNOWN&branch=rag").status_code == 404
        page = client.get("/results").text
        assert page.count("Mở trên Dashboard 3 cột") == 24
        assert "soc_theme" in page and "data-theme=light" in page
        redirect = client.get("/view/SYNTHETIC-0/rag", follow_redirects=False)
        assert redirect.status_code == 303 and redirect.headers["location"] == "/?saved=SYNTHETIC-0&branch=rag"


@pytest.mark.parametrize("key", ["SYNTHETIC-0_rag", "SYNTHETIC-8_rag"])
def test_changed_accepted_or_rejected_response_is_rejected_every_time(synthetic_study, key):
    row = next(r for r in synthetic_study if f"{r['case_id']}_{r['branch']}" == key)
    first = viewer.load_saved_branch(row["case_id"], row["branch"])
    first["validation"]["status"] = "MUTATED COPY"
    assert viewer.load_saved_branch(row["case_id"], row["branch"])["validation"]["status"] != "MUTATED COPY"
    path = viewer.ROOT / row["response_path"]
    path.write_text(path.read_text() + " ", encoding="utf-8")
    with TestClient(viewer.create_saved_study_app()) as client:
        assert client.get("/experimental-api/saved", params={"case_id": row["case_id"], "branch": row["branch"]}).status_code == 409


def test_current_saved_24_rows_keep_frozen_outcomes_reports_and_review(monkeypatch):
    assert viewer.INVENTORY_PATH.is_file(), "Current 24-row viewer inventory is required"
    def forbidden(*args, **kwargs):
        pytest.fail("No saved-study retrieval/generation allowed")
    for name in ("prepare_branch", "assess_query_scope", "SentenceTransformerEmbeddingBackend"):
        monkeypatch.setattr(viewer.p, name, forbidden)
    rows = viewer.verify_study_integrity()[2]["rows"]
    counts = {}
    for row in rows:
        result = viewer.load_saved_branch(row["case_id"], row["branch"])
        counts[result["outcome"]] = counts.get(result["outcome"], 0) + 1
        if row.get("response_path"):
            original = viewer.p._read(viewer.ROOT / row["response_path"])
            for field in ("report", "validation", "diagnostic"):
                assert result.get(field) == original.get(field)
    assert counts == {"accepted_draft": 16, "validation_failed": 1, "abstain": 7}
    reviewed = viewer.load_saved_branch("AUTH-DIRECT", "graphrag")
    assert reviewed["source_review"]["separate_review_status"] == "needs_revision"
    assert reviewed["outcome"] == "accepted_draft"
