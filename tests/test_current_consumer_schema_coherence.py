"""Verify all delivered current consumers and source bindings without models/network."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from threat_hunting.ground_truth.schema import load_ground_truth_document
from threat_hunting.graph.schema import load_knowledge_graph
from threat_hunting.retrieval.schema import load_retrieval_corpus
from threat_hunting.retrieval.vector_schema import load_vector_index
from threat_hunting.retrieval.vector_search import retrieve_vector
from threat_hunting.graphrag.gate_signals import validate_graphrag_gate_signals
from threat_hunting.llm import generation_contract_v3 as policy
from threat_hunting.evaluation.experimental_comparison import validate_generated

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "configs/runtime_artifacts_live_v2.json"
SCENARIOS = ("purplesharp-ad", "mshta-powershell", "regsvr32-c2")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("scenario_id", SCENARIOS)
def test_current_consumer_schema_hash_chain_and_cti_vector_filter(scenario_id):
    registry = json.loads(REGISTRY.read_text(encoding="utf-8-sig"))
    entry = registry["scenarios"][scenario_id]
    paths = {key: ROOT / value for key, value in entry["paths"].items()}
    # These are available current inputs: missing/tampered files must fail, not skip.
    for path in paths.values():
        assert path.is_file(), f"Current consumer missing: {path.relative_to(ROOT)}"
        assert digest(path) == entry["sha256"][path.name]
    ground_truth = load_ground_truth_document(paths["gt_path"])
    corpus = load_retrieval_corpus(paths["corpus_path"])
    graph = load_knowledge_graph(paths["graph_path"])
    index = load_vector_index(paths["index_path"])
    assert ground_truth["scenario"]["scenario_id"] == corpus["scenario_id"] == graph["scenario_id"] == index["corpus_provenance"]["scenario_id"] == scenario_id
    assert corpus["source_ground_truth"]["sha256"] == graph["source_ground_truth"]["sha256"] == digest(paths["gt_path"])
    assert index["corpus_provenance"]["sha256"] == digest(paths["corpus_path"])
    assert corpus["review"]["review_status"] == graph["review"]["status"] == "pending_human_review"
    assert {chunk["chunk_id"] for chunk in corpus["chunks"]} == {record["chunk_id"] for record in index["records"]}
    cti_ids = {chunk["chunk_id"] for chunk in corpus["chunks"] if chunk["chunk_type"] == "cti_report"}
    assert cti_ids
    vector = next(record["vector"] for record in index["records"] if record["chunk_id"] in cti_ids)
    result = retrieve_vector(corpus, index, "Which CTI source is supplied?", corpus_sha256=digest(paths["corpus_path"]),
        embed_query=lambda _: [vector], chunk_types=["cti_report"])
    assert result["hits"]
    assert result["metadata"]["eligible_chunks"] == len(cti_ids)
    assert all(hit["chunk"]["chunk_id"] in cti_ids for hit in result["hits"])


def test_cti_gate_signal_vocabulary_keeps_legacy_fixture_and_counts_real_cti_type():
    signals = json.loads((ROOT / "tests/fixtures/graphrag/gate_signals/expected_gate_signals.json").read_text(encoding="utf-8"))
    validate_graphrag_gate_signals(signals)
    extended = deepcopy(signals)
    counts = extended["evidence_answerability"]["chunk_type_counts"]
    counts["scenario_summary"] -= 1
    counts["cti_report"] = 1
    validate_graphrag_gate_signals(extended)


def synthetic_context():
    observations = []
    for event, ref, status, substatus in ((4625, "jsonl:line:1", "0xdeadbeef", "0x12345678"),
                                       (4776, "jsonl:line:2", "0xabcd0123", None)):
        observations.append({"source_file": "synthetic.json", "raw_record_ref": ref,
            "canonical_fields": {"event_id": str(event), "provider": "Microsoft-Windows-Security-Auditing"},
            "original_fields": {"EventID": event, "Status": status, "SubStatus": substatus}})
    return policy.annotate_context({"query": {"text": "Which authentication fields are recorded?"},
        "retrieval": {"hits": [{"chunk": {"chunk_id": "synthetic-auth", "chunk_type": "evidence",
            "source": {"object_id": "synthetic-auth", "json_pointer": "/evidence/0"},
            "metadata": {"source_observations": observations}}}]}, "traversal": None})


def validate_text(text):
    context = synthetic_context()
    raw = {"verdict": "INSUFFICIENT_EVIDENCE", "executive_summary": "", "technical_analysis": text}
    return policy.validate_meaning(validate_generated(raw, context), raw, context)


@pytest.mark.parametrize("text", [
    "No source IP was recorded, but the host used C2 for tasking.",
    "Không có IP nguồn, nhưng host dùng C2 để nhận lệnh.",
    "C2 sent data but the account is unknown.",
])
def test_full_acceptance_validator_rejects_unrelated_negation_on_synthetic_sources(text):
    result = validate_text(text)
    assert result["status"] == "validation_failed"
    assert "unrequested_network_claim" in {item["code"] for item in result["issues"]}


@pytest.mark.parametrize("text", [
    "No evidence establishes C2, HTTP completion or exfiltration.",
    "Không có bằng chứng về kênh C2 trong dữ liệu hiện có.",
    "Telemetry does not prove the host used C2.",
])
def test_full_acceptance_validator_preserves_real_limits_on_synthetic_sources(text):
    result = validate_text(text)
    assert result["status"] == "passed", result["issues"]


@pytest.mark.parametrize("text,passed", [
    ("Event 4625 records Status 0xdeadbeef and SubStatus 0x12345678 (jsonl:line:1).", True),
    ("Event 4776 records Status 0xabcd0123 and does not record SubStatus (jsonl:line:2).", True),
    ("Event 4625 records Status 0xabcd0123 (jsonl:line:1).", False),
    ("Event 4776 records Status 0xabcd0123 (jsonl:line:1).", False),
    ("Sysmon Event 4625 records Status 0xdeadbeef (jsonl:line:1).", False),
])
def test_full_acceptance_validator_binds_event_provider_fields_and_citations(text, passed):
    result = validate_text(text)
    assert (result["status"] == "passed") is passed, result["issues"]
