"""Export the v15 offline retrieval preflight and compare its paired eligibility with v14."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
from collections import Counter
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _cohort(statuses: dict[str, dict[str, str]]) -> dict[str, int]:
    result = Counter()
    for branches in statuses.values():
        rag = branches.get("rag") == "eligible"
        graph = branches.get("graphrag") == "eligible"
        if rag and graph:
            result["both_eligible"] += 1
        elif rag:
            result["rag_only"] += 1
        elif graph:
            result["graphrag_only"] += 1
        else:
            result["both_stopped"] += 1
    return {key: int(result.get(key, 0)) for key in ("both_eligible", "rag_only", "graphrag_only", "both_stopped")}


def _review_evidence(receipt: dict[str, Any]) -> dict[str, Any]:
    """Build a reviewable context excerpt; omit executable command payload fields."""
    snapshot = receipt.get("final_context_evidence") or {}
    redactions: list[str] = []
    payload_keys = {"commandline", "parentcommandline", "encodedcommand", "scriptblocktext", "scriptblock", "payload"}
    long_encoded = re.compile(r"(?i)(?:[A-Za-z0-9+/]{256,}={0,2}|-enc(?:odedcommand)?\s+[A-Za-z0-9+/]{128,})")

    def safe(value: Any, path: str = "evidence") -> Any:
        if isinstance(value, dict):
            result = {}
            for key, child in value.items():
                normalized = re.sub(r"[^a-z]", "", str(key).casefold())
                child_path = f"{path}.{key}"
                if normalized in payload_keys:
                    redactions.append(child_path)
                    continue
                result[key] = safe(child, child_path)
            return result
        if isinstance(value, list):
            return [safe(child, f"{path}[{index}]") for index, child in enumerate(value)]
        if isinstance(value, str) and (len(value) > 12000 or long_encoded.search(value)):
            redactions.append(path)
            return "[executable or long payload omitted; source reference retained]"
        return value

    projected = {
        "retrieval_hits": safe(snapshot.get("retrieval_hits", []), "retrieval_hits"),
        "graph_nodes": safe(snapshot.get("graph_nodes", []), "graph_nodes"),
        "graph_edges": safe(snapshot.get("graph_edges", []), "graph_edges"),
        "source_observation_catalog_keys": sorted((snapshot.get("source_observation_catalog") or {}).keys()),
        "raw_reference_catalog_keys": sorted((snapshot.get("raw_reference_catalog") or {}).keys()),
        "review_redaction_count": len(set(redactions)),
        "review_redaction_paths": sorted(set(redactions))[:20],
    }
    return projected


def export(config_path: Path) -> dict[str, Any]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    run_root = ROOT / config["output_directory"]
    db_path = run_root / "batch.sqlite3"
    v14_path = ROOT / "outputs/benchmark_210/benchmark-210-remediation-20261130-v14/preflight_pairs.jsonl"
    if not db_path.is_file() or not v14_path.is_file():
        raise FileNotFoundError("Expected v15 SQLite preflight and preserved v14 pair archive")

    baseline: dict[tuple[str, str], dict[str, Any]] = {}
    baseline_statuses: dict[str, dict[str, str]] = {}
    for row in _read_jsonl(v14_path):
        baseline[(row["question_id"], row["branch"])] = row
        baseline_statuses.setdefault(row["question_id"], {})[row["branch"]] = row["after"]["status"]

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    stored = conn.execute("SELECT sequence_no,question_id,scenario_id,branch,status,receipt_json FROM preflight_pairs WHERE run_id=? ORDER BY sequence_no",
                          (config["run_id"],)).fetchall()
    conn.close()
    if len(baseline) != 420 or len(stored) != 420:
        raise ValueError(f"Pair archive mismatch: v14={len(baseline)}, v15={len(stored)}, expected=420")

    current_statuses: dict[str, dict[str, str]] = {}
    report_rows: list[dict[str, Any]] = []
    jsonl_rows: list[dict[str, Any]] = []
    reason_counts: Counter[tuple[str, str, str]] = Counter()
    for dbrow in stored:
        receipt = json.loads(dbrow["receipt_json"])
        key = (receipt["question_id"], receipt["branch"])
        previous = baseline[key]
        current_statuses.setdefault(receipt["question_id"], {})[receipt["branch"]] = receipt["status"]
        for reason in receipt.get("blocking_reason_codes", []):
            reason_counts[(receipt["scenario_id"], receipt["branch"], reason)] += 1
        before, decision = previous["after"], receipt.get("eligibility_diagnostics", {})
        report_rows.append({
            "sequence_no": dbrow["sequence_no"], "question_id": receipt["question_id"],
            "scenario_id": receipt["scenario_id"], "branch": receipt["branch"],
            "question": receipt.get("question") or previous.get("question"),
            "v14_decision": before["status"], "v14_stage": before.get("stage"),
            "v14_reason_codes": json.dumps(before.get("reason_codes", []), ensure_ascii=False),
            "v15_decision": receipt["status"], "v15_blocking_reason": receipt.get("reason"),
            "v15_blocking_reason_codes": json.dumps(receipt.get("blocking_reason_codes", []), ensure_ascii=False),
            "query_scope_diagnostic": json.dumps(receipt.get("query_scope_diagnostic"), ensure_ascii=False),
            "non_blocking_gate_diagnostic": json.dumps(receipt.get("non_blocking_gate_diagnostic"), ensure_ascii=False),
            "context_relevance_diagnostic": json.dumps(decision, ensure_ascii=False),
            "context_utf8_bytes": receipt.get("context_utf8_bytes"),
            "messages_utf8_bytes": receipt.get("messages_utf8_bytes"),
            "maximum_context_utf8_bytes": decision.get("maximum_context_utf8_bytes"),
            "maximum_messages_utf8_bytes": decision.get("maximum_messages_utf8_bytes"),
            "graph_reduction_applied": receipt.get("graph_reduction_applied"),
            "graph_reduction_caps": json.dumps(receipt.get("graph_reduction_caps"), ensure_ascii=False),
            "graph_reduction_trials": json.dumps(receipt.get("graph_reduction_trials", []), ensure_ascii=False),
            "retrieval_hit_ids": json.dumps(receipt.get("retrieval_hit_ids", []), ensure_ascii=False),
            "returned_graph_nodes": receipt.get("returned_graph_nodes"),
            "returned_graph_edges": receipt.get("returned_graph_edges"),
            "traceable_source_references": json.dumps(receipt.get("traceable_source_references", []), ensure_ascii=False),
            "final_context_evidence_json": json.dumps(_review_evidence(receipt), ensure_ascii=False, sort_keys=True),
            "baseline_to_v15_transition": f"{before['status']}->{receipt['status']}",
            "error_message": receipt.get("error_message"),
        })
        safe_receipt = dict(receipt)
        safe_receipt["final_context_evidence"] = _review_evidence(receipt)
        safe_receipt["full_context_evidence_storage"] = "batch.sqlite3 preflight_pairs.receipt_json"
        jsonl_rows.append(safe_receipt)

    comparison = {
        "benchmark_v14": _cohort(baseline_statuses),
        "benchmark_v15": _cohort(current_statuses),
    }
    expected_v14 = {"both_eligible": 17, "rag_only": 1, "graphrag_only": 8, "both_stopped": 184}
    comparison["v14_matches_user_baseline"] = comparison["benchmark_v14"] == expected_v14
    comparison["question_count"] = len(current_statuses)
    comparison["pair_count"] = len(report_rows)
    comparison["interpretation"] = "Eligibility measures whether source-traceable related context reaches the LLM; it is not answer accuracy."
    summary = {
        "schema_version": "benchmark-210-evidence-preflight-report/v15",
        "run_id": config["run_id"], "baseline_run_id": config["benchmark_version"]["baseline_run_id"],
        "provider_http_attempts": 0, "planned_pairs": 420, "stored_pairs": len(report_rows),
        "eligible_pairs": sum(row["v15_decision"] == "eligible" for row in report_rows),
        "stopped_pairs": sum(row["v15_decision"] == "abstain" for row in report_rows),
        "runtime_errors": sum(row["v15_decision"] == "runtime_error" for row in report_rows),
        "projected_initial_api_requests": sum(row["v15_decision"] == "eligible" for row in report_rows),
        "projected_maximum_api_attempts_with_retries": sum(row["v15_decision"] == "eligible" for row in report_rows) * (1 + int(config["execution_policy"]["maximum_retries_per_generation"])),
        "model_generation_settings": json.loads((run_root / "preflight/preflight.json").read_text(encoding="utf-8")).get("model"),
        "current_machine_model_matches_manifest": json.loads((run_root / "preflight/preflight.json").read_text(encoding="utf-8")).get("current_machine_model_matches_manifest"),
        "model_settings_source": json.loads((run_root / "preflight/preflight.json").read_text(encoding="utf-8")).get("model_settings_source"),
        "current_live_readiness": "blocked_until_current_provider_model_settings_match_the_pinned_manifest" if not json.loads((run_root / "preflight/preflight.json").read_text(encoding="utf-8")).get("current_machine_model_matches_manifest") else "model_settings_match_pin",
        "answer_prompt_id": config["benchmark_version"]["answer_prompt_id"],
        "policy_id": config["benchmark_version"]["policy_id"],
        "same_context_and_message_limits": config["benchmark_version"]["same_context_and_message_byte_limits_for_both_branches"],
        "context_and_message_limits_bytes": {
            "context": config["inherited_parameters"]["maximum_context_utf8_bytes"],
            "messages": config["inherited_parameters"]["maximum_messages_utf8_bytes"],
        },
        "final_context_size_checks": {
            branch: {
                "eligible_pairs": sum(row["branch"] == branch and row["v15_decision"] == "eligible" for row in report_rows),
                "max_eligible_context_bytes": max((row["context_utf8_bytes"] or 0 for row in report_rows if row["branch"] == branch and row["v15_decision"] == "eligible"), default=0),
                "max_eligible_messages_bytes": max((row["messages_utf8_bytes"] or 0 for row in report_rows if row["branch"] == branch and row["v15_decision"] == "eligible"), default=0),
                "eligible_over_common_limits": sum(row["branch"] == branch and row["v15_decision"] == "eligible" and (
                    (row["context_utf8_bytes"] or 0) > config["inherited_parameters"]["maximum_context_utf8_bytes"]
                    or (row["messages_utf8_bytes"] or 0) > config["inherited_parameters"]["maximum_messages_utf8_bytes"]
                ) for row in report_rows),
                "stopped_over_common_limits": sum(row["branch"] == branch and row["v15_decision"] == "abstain" and "context_budget" in json.loads(row["v15_blocking_reason_codes"]) for row in report_rows),
            } for branch in config["branches"]
        },
        "graph_reduction_review": {
            "pairs_with_reduction_trials": sum(row["branch"] == "graphrag" and bool(json.loads(row["graph_reduction_trials"])) for row in report_rows),
            "accepted_reductions": sum(row["branch"] == "graphrag" and row["graph_reduction_applied"] is True for row in report_rows),
            "accepted_reductions_preserving_retrieval_hits": sum(row["branch"] == "graphrag" and row["graph_reduction_applied"] is True and any(
                trial.get("candidate_status") == "accepted_within_common_byte_limits" and trial.get("retrieval_hit_ids_preserved") is True
                for trial in json.loads(row["graph_reduction_trials"])) for row in report_rows),
            "accepted_reductions_preserving_source_references": sum(row["branch"] == "graphrag" and row["graph_reduction_applied"] is True and any(
                trial.get("candidate_status") == "accepted_within_common_byte_limits" and trial.get("source_references_preserved") is True
                for trial in json.loads(row["graph_reduction_trials"])) for row in report_rows),
            "accepted_reductions_preserving_source_observations": sum(row["branch"] == "graphrag" and row["graph_reduction_applied"] is True and any(
                trial.get("candidate_status") == "accepted_within_common_byte_limits" and trial.get("source_observations_preserved") is True
                for trial in json.loads(row["graph_reduction_trials"])) for row in report_rows),
        },
        "cohort_comparison": comparison,
        "blocking_reason_counts_by_scenario_branch": [
            {"scenario_id": scenario, "branch": branch, "reason": reason, "pairs": count}
            for (scenario, branch, reason), count in sorted(reason_counts.items())
        ],
        "accuracy_warning": "No eligibility count is interpreted as answer correctness; answer accuracy requires output review against evidence and the evaluation-only rubric.",
        "review_evidence_note": "CSV/JSONL evidence excerpts omit executable command payload fields and very long encoded strings; exact final evidence remains in the v15 SQLite receipts with source references.",
        "exact_context_receipts_in_sqlite": True,
        "report_builder_sha256": hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest(),
    }

    csv_path = run_root / "pair_comparison_v14_v15_review.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(report_rows[0]))
        writer.writeheader()
        writer.writerows(report_rows)
    (run_root / "preflight_pairs_v15_review.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n" for row in jsonl_rows),
        encoding="utf-8")
    cohort_path = run_root / "cohort_comparison_v14_v15.csv"
    with cohort_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["version", "both_eligible", "rag_only", "graphrag_only", "both_stopped", "questions"])
        writer.writeheader()
        for version, values in (("v14", comparison["benchmark_v14"]), ("v15", comparison["benchmark_v15"])):
            writer.writerow({"version": version, **values, "questions": sum(values.values())})
    stop_path = run_root / "stop_reasons_v15.csv"
    with stop_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["scenario_id", "branch", "reason", "pairs"])
        writer.writeheader()
        writer.writerows(summary["blocking_reason_counts_by_scenario_branch"])
    _write_json(run_root / "evidence_preflight_report_v15.json", summary)
    return summary


if __name__ == "__main__":
    config_arg = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "configs/evaluation/benchmark_210_evidence_v15.json"
    print(json.dumps(export(config_arg.resolve()), ensure_ascii=False, indent=2))
