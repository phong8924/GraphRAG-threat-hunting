"""Verify the active replay viewer against the completed v15 collection."""
from collections import Counter
import json

from fastapi.testclient import TestClient
import pytest

from scripts.serve_saved_study_results import BRANCHES, CONFIG_PATH, ROOT, SavedBenchmark, create_saved_study_app


@pytest.fixture(scope="module")
def data():
    return SavedBenchmark.load()


@pytest.fixture(scope="module")
def client(data):
    return TestClient(create_saved_study_app(data))


def test_catalog_has_exactly_210_v15_questions_and_two_choices(client, data):
    view = client.get("/results")
    assert view.status_code == 200 and view.headers["cache-control"] == "no-store"
    assert view.text.count('class="question-row"') == 210
    assert view.text.count(">Xem RAG<") == view.text.count(">Xem GraphRAG<") == 210
    assert view.text.count(">70 câu<") == 3
    assert all(view.text.count(f'data-question="{q}"') == 1 for q in data.labels)
    assert all(label in view.text for label in set(data.labels.values()))
    assert "24 kết quả" not in view.text and "/study/" not in view.text
    config = client.get("/experimental-api/config").json()
    assert len(config["presets"]) == 210
    assert config["load_latest_on_open"] is False
    assert config["maximum_llm_requests"] == 0


def test_all_responses_are_exact_and_receipts_never_cross_pair(client):
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    original = (ROOT / config["results_file"]).read_text(encoding="utf-8").splitlines()
    rows = {(r["question_id"], r["branch"]): r for r in map(json.loads, original)}
    assert len(rows) == 420
    found = Counter()
    for (qid, branch), row in rows.items():
        response = client.get("/experimental-api/saved", params={"case_id": qid, "branch": branch})
        assert response.status_code == 200, (qid, branch, response.text[:300])
        saved = response.json()
        assert saved["benchmark_v15"]["question_id"] == qid
        assert saved["request"] == {"query": row["question"], "branch": branch, "scenario_id": row["scenario_id"]}
        assert saved["actual_answer"] == row.get("actual_answer")
        assert saved["outcome"] == row["outcome"]
        assert saved["provenance"]["context_sha256"] == row["context_sha256"]
        assert set(saved["benchmark_v15"]) == {
            "question_id", "question_type", "branch", "context_scope", "stopped_before_llm", "validator_status",
        }
        graph = saved["context"]["traversal"]
        assert (len(graph["nodes"]), len(graph["edges"])) == (row["returned_graph_nodes"], row["returned_graph_edges"])
        if branch == "rag":
            assert not graph["nodes"] and not graph["edges"]
        found["responses"] += saved["actual_answer"] is not None
        found["validator_failed"] += saved["benchmark_v15"]["validator_status"] == "validation_failed"
        found["preflight_stop"] += saved["benchmark_v15"]["stopped_before_llm"]
    assert found == {"responses": 406, "validator_failed": 75, "preflight_stop": 14}


@pytest.mark.parametrize("branch", BRANCHES)
def test_dashboard_deep_link_and_refresh(client, branch):
    url = f"/?saved=PS-001&branch={branch}"
    view = client.get(f"/view/PS-001/{branch}", follow_redirects=False)
    assert view.status_code == 303 and view.headers["location"] == url
    assert client.get(url).status_code == 200


@pytest.mark.parametrize("url", ["/view/PS-DIRECT/graphrag", "/?saved=AUTH-DIRECT&branch=rag", "/?view=saved-mshta"])
def test_old_bookmark_returns_catalog(client, url):
    assert client.get(url, follow_redirects=False).headers["location"] == "/results"


def test_old_artifacts_and_generation_are_unreachable(client):
    for url in ("/study/combined_results.csv", "/study/report.md", "/experimental-api/recent",
                "/experimental-api/fixture?outcome=abstain", "/live-results/current.json",
                "/experimental-api/saved?case_id=NET-CORRELATE&branch=rag"):
        assert client.get(url).status_code == 404
    assert client.post("/experimental-api/hunt").status_code == 409
