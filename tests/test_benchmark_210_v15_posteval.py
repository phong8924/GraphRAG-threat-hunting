"""Known-answer claim fixtures. None of these rows is a benchmark result."""
import math
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import benchmark_210_v15_claim_metrics as metric


def statement(identifier, text, quote=None):
    return {"id": identifier, "text": text, "source_quote": quote or text}


def vote(identifier, verdict, *evidence):
    return {"claim_id": identifier, "verdict": verdict, "evidence": list(evidence),
            "rationale": "Phán quyết cố định cho dữ liệu kiểm thử."}


def fixture(name):
    qid = f"SYNTHETIC-{name}"
    row = {"question_id": qid, "branch": "rag", "scenario_id": "synthetic",
           "validator_status": "validation_failed", "context_scope": "sent_to_llm"}
    port, pid, zero = "Cổng đích 443", "PID 321", "Số byte là 0"
    unknown = "Bản ghi này không đủ dữ liệu để xác định số byte."
    if name == "correct_but_incomplete":
        row.update(reference=f"{port}. {pid}.", answer=port, context=f"{port}. {pid}.")
        claims = [statement("r1", port), statement("r2", pid)]
        answer_claims = [statement("a1", port)]
        comparisons = {
            "answer_vs_reference": [vote("a1", "entailed", port)],
            "reference_vs_answer": [vote("r1", "entailed", port), vote("r2", "not_supported")],
            "reference_vs_context": [vote("r1", "entailed", port), vote("r2", "entailed", pid)],
            "answer_vs_context": [vote("a1", "entailed", port)],
        }
        values = 2 / 3, 1.0, 1.0
    elif name == "unsupported_positive":
        row.update(reference=port, answer=f"{port}. {zero}.", context=f"{port}.")
        claims = [statement("r1", port)]
        answer_claims = [statement("a1", port), statement("a2", zero)]
        comparisons = {
            "answer_vs_reference": [vote("a1", "entailed", port), vote("a2", "not_supported")],
            "reference_vs_answer": [vote("r1", "entailed", port)],
            "reference_vs_context": [vote("r1", "entailed", port)],
            "answer_vs_context": [vote("a1", "entailed", port), vote("a2", "not_supported")],
        }
        values = 2 / 3, 1.0, 0.5
    elif name == "correct_scoped_insufficiency":
        record = "Nguồn duy nhất cho câu hỏi: một bản ghi kết nối, chỉ gồm PID và cổng đích."
        row.update(reference=unknown, answer=unknown, context=record)
        claims = [statement("r1", unknown)]
        answer_claims = [statement("a1", unknown)]
        comparisons = {
            "answer_vs_reference": [vote("a1", "entailed", unknown)],
            "reference_vs_answer": [vote("r1", "entailed", unknown)],
            "reference_vs_context": [vote("r1", "entailed", record)],
            "answer_vs_context": [vote("a1", "entailed", record)],
        }
        values = 1.0, 1.0, 1.0
    else:
        raise ValueError(name)
    ref = {"claims": metric.checked_claims(claims, row["reference"])}
    ref["claim_set_sha256"] = metric.claimset_hash(ref["claims"])
    judgment = {"judge": {"kind": "synthetic", "name": "fixed fixture"}, "answer_claims": answer_claims,
                "reference_claim_set_sha256": ref["claim_set_sha256"], "context_scope": row["context_scope"],
                "answer_sha256": metric.text_hash(row["answer"]), "evidence_sha256": metric.text_hash(row["context"]),
                "comparisons": comparisons}
    return row, ref, judgment, dict(zip(metric.METRICS, values))


CASES = ("correct_but_incomplete", "unsupported_positive", "correct_scoped_insufficiency")


@pytest.mark.parametrize("case", CASES)
def test_fixed_semantic_fixtures(case):
    row, ref, judgment, expected = fixture(case)
    scored, detail = metric.grade_pair(row, ref, judgment)
    assert scored["validator_status"] == "validation_failed"
    assert detail and all(record["claim"]["source_quote"] for record in detail)
    assert all(math.isclose(scored["metrics"][key]["value"], value) for key, value in expected.items())
    second, _ = metric.grade_pair({**row, "branch": "graphrag", "validator_status": "passed"}, ref, judgment)
    assert second["metrics"] == scored["metrics"]


def test_judge_must_not_invent_evidence():
    row, ref, judgment, _ = fixture("unsupported_positive")
    judgment["comparisons"]["answer_vs_context"][1] = vote("a2", "entailed", "Số byte là 0")
    with pytest.raises(ValueError, match="absent"):
        metric.grade_pair(row, ref, judgment)


def test_duplicate_and_missing_verdicts_fail_closed():
    row, ref, judgment, _ = fixture("correct_but_incomplete")
    judgment["comparisons"]["reference_vs_context"].pop()
    with pytest.raises(ValueError, match="cover"):
        metric.grade_pair(row, ref, judgment)
    judgment["comparisons"]["reference_vs_context"].append(judgment["comparisons"]["reference_vs_context"][0])
    with pytest.raises(ValueError, match="duplicate"):
        metric.grade_pair(row, ref, judgment)


def test_unresolved_entailment_stays_missing_in_macro_result():
    row, ref, judgment, _ = fixture("unsupported_positive")
    judgment["comparisons"]["answer_vs_context"][1] = vote("a2", "uncertain")
    scored, _ = metric.grade_pair(row, ref, judgment)
    unscored, _ = metric.grade_pair({**row, "branch": "graphrag"})
    assert scored["metrics"]["answer_faithfulness"]["status"] == "needs_review"
    assert scored["metrics"]["answer_faithfulness"]["value"] is None
    assert all(result["answer_faithfulness_macro_mean"] is None
               for result in metric.summary_rows([scored, unscored], {row["question_id"]}))


def test_missing_exact_context_does_not_discard_answer_f1():
    row, ref, judgment, _ = fixture("correct_but_incomplete")
    row["context"] = None
    judgment["evidence_sha256"] = None
    for name in ("reference_vs_context", "answer_vs_context"):
        del judgment["comparisons"][name]
    scored, _ = metric.grade_pair(row, ref, judgment)
    assert math.isclose(scored["metrics"]["answer_f1"]["value"], 2 / 3)
    assert all(scored["metrics"][name]["status"] == "missing_exact_context" for name in metric.METRICS[1:])


def test_no_response_is_zero_f1_not_zero_faithfulness():
    row, ref, judgment, _ = fixture("correct_but_incomplete")
    row.update(answer=None, context_scope="preflight_only_never_sent", validator_status="not_run", branch="graphrag")
    judgment.update(answer_claims=[], context_scope=row["context_scope"], answer_sha256=None,
                    comparisons={"reference_vs_context": judgment["comparisons"]["reference_vs_context"]})
    scored, _ = metric.grade_pair(row, ref, judgment)
    assert scored["metrics"]["answer_f1"]["value"] == 0
    assert scored["metrics"]["retrieved_context_claim_recall"]["value"] == 1
    assert scored["metrics"]["answer_faithfulness"] == {"value": None, "status": "not_applicable_no_response"}
