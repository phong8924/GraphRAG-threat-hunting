"""Versioned 210-question live batch runner with a zero-request preflight.

The run has its own config, pin, SQLite database and output directory. The v20
release/preflight is not imported or read. Evidence projections and model messages
stay in memory; SQLite stores hashes and review receipts, never evidence_contract.json.
"""
from __future__ import annotations

import argparse
import csv
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
from typing import Any, Callable, Iterable
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from scripts import benchmark_210_offline as shared  # noqa: E402
from scripts import interactive_runtime as interactive  # noqa: E402
from scripts.current_interactive_runtime import environment_versions  # noqa: E402
from threat_hunting.evaluation import experimental_comparison as pipeline  # noqa: E402
from threat_hunting.llm.client import (  # noqa: E402
    LLMClient,
    LLMClientError,
    LLMConnectionError,
    LLMProviderError,
    LLMTimeoutError,
)
from threat_hunting.llm.config import LLMConfig  # noqa: E402
from threat_hunting.graphrag.orchestrator import GraphRAGOrchestrationError  # noqa: E402
from scripts import benchmark_210_evidence_policy_v15 as evidence_policy  # noqa: E402


RETRYABLE_HTTP = {500, 502, 503, 504}
STOP_HTTP = {401, 402, 403, 429}
QUOTA_WORDS = re.compile(
    r"quota|insufficient|balance|billing|credit|token.{0,24}(?:limit|exhaust|quota)|"
    r"(?:limit|exhaust).{0,24}token|\u989d\u5ea6|\u4f59\u989d|\u4f59\u91cf",
    re.IGNORECASE,
)
USAGE_FIELDS = {
    "prompt_tokens", "completion_tokens", "total_tokens",
    "prompt_cache_hit_tokens", "prompt_cache_miss_tokens",
    "reasoning_tokens", "cached_tokens", "audio_tokens",
}
COST_FIELDS = {"cost", "cost_usd", "total_cost", "total_cost_usd", "actual_cost_usd"}
SCHEMA = "benchmark-210-live-run/v1"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_sha(value: Any) -> str:
    return hashlib.sha256(pipeline.canonical_bytes(value)).hexdigest()


def safe_model_config(*, require_credentials: bool) -> tuple[LLMConfig, dict[str, Any]]:
    raw = LLMConfig.from_env(require_credentials=require_credentials)
    effective = LLMConfig(
        provider=raw.provider,
        model_name=raw.model_name,
        base_url=raw.base_url,
        api_key=raw.api_key,
        temperature=raw.temperature,
        max_tokens=raw.max_tokens,
        timeout_seconds=raw.timeout_seconds,
        max_retries=1,
        retry_delay_seconds=raw.retry_delay_seconds,
        thinking=raw.thinking,
    )
    return effective, pipeline._safe_config(effective)


def verify_batch_bindings(config_path: Path, config: dict[str, Any]) -> tuple[dict[str, Any], dict[str, dict[str, Path]], dict[str, Any]]:
    """Verify the current source/core/data closure without consulting the v20 release registry."""
    source_config_path = ROOT / config["source_config"]
    source_manifest_path = ROOT / config["source_manifest"]
    source_config = pipeline._read(source_config_path)
    source_manifest = pipeline._read(source_manifest_path)
    if config["branches"] != ["rag", "graphrag"] or source_config.get("branches") != config["branches"]:
        raise ValueError("Batch requires exactly the pinned rag and graphrag branches")
    if pipeline.sha256(source_config_path) != source_manifest["config_sha256"]:
        raise ValueError("Current source config differs from its interactive manifest")
    for key in (
        "runtime_artifacts", "gate_policy", "gate_contract", "generation_contract",
        "validator_policy_id", "retrieval", "graph_expansion",
        "maximum_context_utf8_bytes", "maximum_messages_utf8_bytes",
    ):
        if source_config.get(key) != config["inherited_parameters"].get(key):
            raise ValueError(f"Batch inherited parameter differs from source config: {key}")
    current_code = pipeline._code_manifest()
    if current_code != source_manifest["code_sha256"]:
        raise ValueError("Shared retrieval/generation code differs from the source manifest")
    for config_key, manifest_key in (
        ("gate_policy", "gate_policy_sha256"),
        ("runtime_artifacts", "runtime_artifacts_config_sha256"),
    ):
        if pipeline.sha256(ROOT / source_config[config_key]) != source_manifest[manifest_key]:
            raise ValueError(f"Pinned source artifact config hash mismatch: {config_key}")
    paths = pipeline._runtime_sources(ROOT / source_config["runtime_artifacts"])
    artifacts = pipeline._source_manifest(paths)
    if artifacts != source_manifest["artifacts"]:
        raise ValueError("Runtime corpus, graph, index or ground-truth source hashes differ")
    interactive.validate_consumers(paths)
    if pipeline.sha256(ROOT / "pyproject.toml") != source_manifest["dependency_spec_sha256"]:
        raise ValueError("Python dependency specification differs from source manifest")
    versions = environment_versions()
    if versions != source_manifest["environment"]:
        raise ValueError("Installed Python dependency versions differ from source manifest")

    raw_inputs: list[dict[str, Any]] = []
    for entry in config["raw_log_inputs"]:
        path = ROOT / entry["path"]
        if not path.is_file() or pipeline.sha256(path) != entry["sha256"]:
            raise ValueError(f"Selected raw-log hash mismatch: {entry['path']}")
        raw_inputs.append({"path": entry["path"], "sha256": entry["sha256"], "bytes": path.stat().st_size})
    return source_manifest, paths, {
        "source_config": config["source_config"],
        "source_config_sha256": pipeline.sha256(source_config_path),
        "source_manifest": config["source_manifest"],
        "source_manifest_sha256": pipeline.sha256(source_manifest_path),
        "shared_code_sha256": current_code,
        "runtime_artifacts": artifacts,
        "gate_policy_sha256": source_manifest["gate_policy_sha256"],
        "runtime_artifacts_config_sha256": source_manifest["runtime_artifacts_config_sha256"],
        "dependency_spec_sha256": source_manifest["dependency_spec_sha256"],
        "environment": versions,
        "raw_logs": raw_inputs,
        "source_interactive_generation_preflight_certified": source_manifest.get("generation_preflight_certified"),
        "source_interactive_manifest_is_batch_execution_dependency": True,
        "v20_release_registry_consulted": False,
    }


def build_pin(config_path: Path, config: dict[str, Any], question_path: Path,
              source_manifest: dict[str, Any], bindings: dict[str, Any],
              model: dict[str, Any]) -> dict[str, Any]:
    script_path = Path(__file__).resolve()
    helper_path = Path(shared.__file__).resolve()
    created_utc = now_utc()
    prior_pin_path = preflight_root(config) / "runtime_pin.json"
    if prior_pin_path.is_file():
        try:
            prior_pin = pipeline._read(prior_pin_path)
            if (prior_pin.get("runner_sha256") == pipeline.sha256(script_path)
                    and prior_pin.get("config_sha256") == pipeline.sha256(config_path)
                    and prior_pin.get("question_sha256") == pipeline.sha256(question_path)):
                created_utc = prior_pin.get("created_utc", created_utc)
        except (OSError, ValueError, TypeError):
            pass
    return {
        "schema_version": "benchmark-210-runtime-pin/v1",
        "run_id": config["run_id"],
        "purpose": "independent_210_question_batch",
        "config": config_path.relative_to(ROOT).as_posix(),
        "config_sha256": pipeline.sha256(config_path),
        "question_file": config["question_file"],
        "question_sha256": pipeline.sha256(question_path),
        "question_count": config["expected_question_count"],
        "scenario_counts": config["expected_scenario_counts"],
        "branches": config["branches"],
        "planned_question_branch_pairs": config["planned_question_branch_pairs"],
        "model": model,
        "source_model_metadata": source_manifest["model"],
        "generation_contract": config["inherited_parameters"]["generation_contract"],
        "gate_contract": config["inherited_parameters"]["gate_contract"],
        "validator_policy_id": config["inherited_parameters"]["validator_policy_id"],
        "execution_policy": config["execution_policy"],
        "cost_accounting": config["cost_accounting"],
        "bindings": bindings,
        "runner_sha256": pipeline.sha256(script_path),
        "shared_offline_store_helper_sha256": pipeline.sha256(helper_path),
        "source_code_manifest": source_manifest["code_sha256"],
        "benchmark_policy_id": config["benchmark_version"]["policy_id"],
        "answer_prompt_id": config["benchmark_version"]["answer_prompt_id"],
        "benchmark_policy_module_sha256": pipeline.sha256(Path(evidence_policy.__file__).resolve()),
        "created_utc": created_utc,
    }


def atomic_json(path: Path, value: Any) -> None:
    atomic_write(path, json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def replace_with_retry(source: Path, target: Path, *, retries: int = 12, delay_seconds: float = 0.25) -> None:
    """Retry transient Windows sharing violations while replacing generated outputs."""
    for attempt in range(retries):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt + 1 >= retries:
                raise
            time.sleep(delay_seconds)


def atomic_write(path: Path, content: str) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(content, encoding="utf-8", newline="\n")
    replace_with_retry(temp, path)


def ensure_pinned_file(path: Path, value: Any, *, resume: bool) -> str:
    data = (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    if path.exists():
        if not resume or path.read_bytes() != data:
            raise FileExistsError("This run already has a different pin/preflight; use the same run_id and --resume")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return digest


def refresh_pin_and_preflight_history(check_root: Path, database: Path, new_pin: dict[str, Any],
                                      new_pin_sha: str, run_id: str) -> None:
    """Version an existing live preflight before an explicit same-run refresh."""
    pin_path = check_root / "runtime_pin.json"
    preflight_path = check_root / "preflight.json"
    if not pin_path.is_file() or not preflight_path.is_file() or not database.is_file():
        raise ValueError("Pin refresh requires the prior pin, passed preflight, and SQLite run")
    old_pin = pipeline._read(pin_path)
    old_preflight = pipeline._read(preflight_path)
    old_pin_sha = pipeline.sha256(pin_path)
    if old_preflight.get("status") != "passed" or old_preflight.get("pin_sha256") != old_pin_sha:
        raise ValueError("Pin refresh found no internally consistent passed preflight to archive")
    if old_preflight.get("run_id") != run_id:
        raise ValueError("Pin refresh run_id differs from the prior preflight")
    if old_pin_sha == new_pin_sha:
        raise ValueError("Pin refresh was requested, but the runtime pin did not change")
    suffix = old_pin_sha[:12]
    archived_pin = check_root / f"runtime_pin_v1_{suffix}.json"
    archived_preflight = check_root / f"preflight_v1_{suffix}.json"
    if archived_pin.exists() or archived_preflight.exists():
        raise FileExistsError("Versioned preflight archive target already exists")
    if (database.parent / "live_worker.lock").exists():
        raise RuntimeError("Cannot refresh a pin while the live worker lock exists")

    pin_bytes = pin_path.read_bytes()
    preflight_bytes = preflight_path.read_bytes()
    conn = sqlite3.connect(database, timeout=30)
    try:
        prior_manifest = conn.execute("SELECT value FROM run_meta WHERE key='manifest_sha256'").fetchone()
        if not prior_manifest or prior_manifest[0] != old_pin_sha:
            raise ValueError("SQLite manifest hash does not match the current runtime pin")
        unresolved = conn.execute("SELECT attempt_id,question_id,branch FROM attempts WHERE run_id=? AND state IN ('reserved_inflight','sent_unknown') ORDER BY attempt_id LIMIT 1",
                                  (run_id,)).fetchone()
        if unresolved:
            raise ValueError(f"Cannot refresh pin with unresolved attempt {unresolved[0]} for {unresolved[1]}/{unresolved[2]}")
        conn.execute("CREATE TABLE IF NOT EXISTS preflight_pairs_v1_archive AS SELECT * FROM preflight_pairs WHERE 0")
        archived_count = conn.execute("SELECT COUNT(*) FROM preflight_pairs_v1_archive WHERE run_id=?", (run_id,)).fetchone()[0]
        receipt_count = conn.execute("SELECT COUNT(*) FROM preflight_pairs WHERE run_id=?", (run_id,)).fetchone()[0]
        if receipt_count != 420:
            raise ValueError(f"Cannot refresh incomplete preflight receipts ({receipt_count}/420)")
        if archived_count == 0:
            conn.execute("INSERT INTO preflight_pairs_v1_archive SELECT * FROM preflight_pairs WHERE run_id=?", (run_id,))
        elif archived_count != receipt_count:
            raise ValueError("Archived preflight receipt count differs from the current 420-pair preflight")

        # Keep exact old artifacts; tolerate a prior interrupted refresh only when copies match.
        if archived_pin.exists() and archived_pin.read_bytes() != pin_bytes:
            raise ValueError("Archived runtime pin exists with unexpected contents")
        if archived_preflight.exists() and archived_preflight.read_bytes() != preflight_bytes:
            raise ValueError("Archived preflight exists with unexpected contents")
        if not archived_pin.exists():
            atomic_write(archived_pin, pin_bytes.decode("utf-8"))
        if not archived_preflight.exists():
            atomic_write(archived_preflight, preflight_bytes.decode("utf-8"))
        atomic_json(pin_path, new_pin)
        preflight_path.unlink()
        conn.execute("DELETE FROM preflight_pairs WHERE run_id=?", (run_id,))
        conn.execute("UPDATE run_meta SET value=? WHERE key='manifest_sha256'", (new_pin_sha,))
        conn.commit()
    except Exception:
        conn.rollback()
        try:
            if pin_path.read_bytes() != pin_bytes:
                atomic_write(pin_path, pin_bytes.decode("utf-8"))
            if not preflight_path.exists():
                atomic_write(preflight_path, preflight_bytes.decode("utf-8"))
        except OSError:
            pass
        raise
    finally:
        conn.close()
    log_event(database.parent / "run_log.jsonl", {
        "event": "runtime_pin_refreshed_for_output_reliability",
        "run_id": run_id, "prior_pin_sha256": old_pin_sha, "runtime_pin_sha256": new_pin_sha,
        "archived_pin": str(archived_pin.relative_to(ROOT)),
        "archived_preflight": str(archived_preflight.relative_to(ROOT)),
        "archived_preflight_receipt_rows": receipt_count,
        "old_pin_created_utc": old_pin.get("created_utc"),
        "new_pin_created_utc": new_pin.get("created_utc"),
    })


def preflight_root(config: dict[str, Any]) -> Path:
    run_root = (ROOT / config["output_directory"]).resolve()
    target = (ROOT / config["preflight_directory"]).resolve()
    if target != run_root and run_root not in target.parents:
        raise ValueError("The separate preflight directory must stay inside this run's output directory")
    return target


def ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS preflight_pairs (
            run_id TEXT NOT NULL, question_id TEXT NOT NULL, scenario_id TEXT NOT NULL,
            branch TEXT NOT NULL, sequence_no INTEGER NOT NULL, status TEXT NOT NULL,
            reason TEXT, context_sha256 TEXT, messages_sha256 TEXT, retrieval_sha256 TEXT,
            evidence_contract_sha256 TEXT, receipt_json TEXT NOT NULL,
            PRIMARY KEY (run_id, question_id, branch), UNIQUE (run_id, sequence_no)
        );
        CREATE TABLE IF NOT EXISTS attempt_details (
            attempt_id INTEGER PRIMARY KEY, started_utc TEXT, finished_utc TEXT,
            http_status INTEGER, response_received INTEGER NOT NULL DEFAULT 0,
            token_usage_json TEXT, actual_cost_usd REAL, estimated_cost_usd REAL,
            unsettled_cost_usd REAL, provider_error_json TEXT
        );
    """)
    conn.commit()


def meta_get(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM run_meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else None


def meta_set(conn: sqlite3.Connection, key: str, value: Any) -> None:
    encoded = value if isinstance(value, str) else canonical_json(value)
    conn.execute("INSERT INTO run_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, encoded))
    conn.commit()


def make_all_pairs(questions: list[dict[str, str]], config: dict[str, Any]) -> list[tuple[int, dict[str, str], str]]:
    pairs: list[tuple[int, dict[str, str], str]] = []
    sequence = 0
    for question in shared.interleaved_questions(questions, config["scenario_order"]):
        for branch in config["branch_order"]:
            sequence += 1
            pairs.append((sequence, question, branch))
    if sequence != config["planned_question_branch_pairs"]:
        raise ValueError("Planned pair count differs from 210 questions x two branches")
    if len({(q["question_id"], b) for _, q, b in pairs}) != sequence:
        raise ValueError("Duplicate (question_id, branch) pair in the planned run")
    return pairs


def load_scenario_cache(scenario: str, paths: dict[str, dict[str, Path]],
                        cache: dict[str, dict[str, Any]], backend_box: dict[str, Any],
                        embedding_cache: dict[tuple[str, ...], Any]) -> dict[str, Any]:
    if scenario in cache:
        return cache[scenario]
    files = paths[scenario]
    corpus = pipeline.load_retrieval_corpus(files["corpus_path"])
    index = pipeline.load_vector_index(files["index_path"])
    if backend_box.get("backend") is None:
        embedding = index["embedding"]
        backend = pipeline.SentenceTransformerEmbeddingBackend(
            model_id=embedding["model_id"], model_revision=embedding["model_revision"],
            dimension=embedding["dimension"], device="cpu", batch_size=32, show_progress_bar=False)
        backend.load()
        backend_box["backend"] = backend

    class EmbeddingProxy:
        @staticmethod
        def embed_documents(texts: list[str]) -> Any:
            key = tuple(texts)
            if key not in embedding_cache:
                embedding_cache[key] = backend_box["backend"].embed_documents(texts)
            return embedding_cache[key]

    cached = {"files": files, "corpus": corpus, "index": index, "backend": EmbeddingProxy()}
    cache[scenario] = cached
    return cached


def prepare_pair(question: dict[str, str], branch: str, files: dict[str, Path],
                 corpus: dict[str, Any], index: dict[str, Any], backend: Any,
                 config: dict[str, Any], policy: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Retrieve on both branches, retain old gates as diagnostics, then use v15 evidence admission."""
    scope = pipeline.assess_query_scope(question["question"], corpus=corpus, graph={})
    receipt: dict[str, Any] = {
        "question_id": question["question_id"], "scenario_id": question["scenario_id"],
        "branch": branch, "question_sha256": hashlib.sha256(question["question"].encode("utf-8")).hexdigest(),
        "query_scope_decision": scope.get("decision"),
        "query_scope_stage": scope.get("abstention_stage"),
        "status": "runtime_error",
        "reason": None,
        "context_sha256": None, "messages_sha256": None, "retrieval_sha256": None,
        "evidence_contract_sha256": None, "retrieval_hit_ids": [],
        "evidence_references": [], "returned_graph_nodes": 0, "returned_graph_edges": 0,
        "context_utf8_bytes": None, "messages_utf8_bytes": None,
        "gate_decision": None, "eligibility_decision": None,
        "abstention_stage": None,
    }
    graph_trials: list[dict[str, Any]] = []

    def build(params: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        emitted: dict[str, Any] = {}

        def emit(name: str, value: Any) -> None:
            emitted[name] = value

        prepared_doc = pipeline.prepare_branch(question["question"], branch, files, corpus, index,
            backend, params, policy, emit)
        prepared_doc["messages"] = evidence_policy.build_messages(prepared_doc["messages"])
        context_bytes = len(pipeline.canonical_bytes(prepared_doc["context"]))
        messages_bytes = len(pipeline.canonical_bytes(prepared_doc["messages"]))
        prepared_doc["row"].update(
            context_utf8_bytes=context_bytes,
            messages_utf8_bytes=messages_bytes,
            context_sha256=canonical_sha(prepared_doc["context"]),
            messages_sha256=canonical_sha(prepared_doc["messages"]),
        )
        prepared_doc["budget_exceeded"] = (
            context_bytes > params["maximum_context_utf8_bytes"]
            or messages_bytes > params["maximum_messages_utf8_bytes"]
        )
        return prepared_doc, emitted

    params = deepcopy(config["inherited_parameters"])
    prepared, emitted = build(params)
    context = prepared["context"]
    if branch == "rag" and (context.get("graph_id") != "comparison-rag-no-graph"
                             or (context.get("metadata") or {}).get("traversal_performed") is not False):
        raise ValueError("RAG preflight enabled graph traversal")
    if branch == "graphrag" and (context.get("graph_id") == "comparison-rag-no-graph"
                                 or context.get("seed_mapping") is None):
        raise ValueError("GraphRAG preflight did not map hybrid hits to the configured graph")

    if branch == "graphrag" and prepared["budget_exceeded"]:
        baseline_hits = list(prepared["row"].get("retrieval_hit_ids", []))
        baseline_refs = evidence_policy.source_traceability(context)
        baseline_observations = set((context.get("source_observation_catalog") or {}).keys())
        for caps in config["benchmark_version"]["graph_reduction_candidates"]:
            candidate_params = deepcopy(params)
            candidate_params["graph_expansion"]["max_nodes"] = caps["max_nodes"]
            candidate_params["graph_expansion"]["max_edges"] = caps["max_edges"]
            try:
                candidate, candidate_emitted = build(candidate_params)
            except GraphRAGOrchestrationError as exc:
                trial = {"caps": caps, "candidate_status": "rejected_seed_capacity",
                         "error_type": type(exc).__name__, "error_message": str(exc)[:300]}
                graph_trials.append(trial)
                if "max_nodes must accommodate every seed node" in str(exc):
                    continue
                raise
            candidate_context = candidate["context"]
            hits_preserved = baseline_hits == candidate["row"].get("retrieval_hit_ids", [])
            refs_preserved = baseline_refs == evidence_policy.source_traceability(candidate_context)
            observations_preserved = baseline_observations == set(
                (candidate_context.get("source_observation_catalog") or {}).keys())
            trial = {"caps": caps, "candidate_status": "rejected", 
                     "context_utf8_bytes": candidate["row"].get("context_utf8_bytes"),
                     "messages_utf8_bytes": candidate["row"].get("messages_utf8_bytes"),
                     "retrieval_hit_ids_preserved": hits_preserved,
                     "source_references_preserved": refs_preserved,
                     "source_observations_preserved": observations_preserved}
            if not hits_preserved:
                trial["candidate_status"] = "rejected_retrieval_hit_loss"
            elif not refs_preserved:
                trial["candidate_status"] = "rejected_source_reference_loss"
            elif not observations_preserved:
                trial["candidate_status"] = "rejected_source_observation_loss"
            elif not candidate["budget_exceeded"]:
                trial["candidate_status"] = "accepted_within_common_byte_limits"
                prepared, emitted, params = candidate, candidate_emitted, candidate_params
                context = candidate_context
                graph_trials.append(trial)
                break
            else:
                trial["candidate_status"] = "rejected_byte_limit"
            graph_trials.append(trial)

    row = prepared["row"]
    gate = prepared["gate"]
    legacy_gate = emitted.get("legacy_gate") or gate
    topical = ((legacy_gate.get("stage_results") or {}).get("topical_relevance") or {})
    decision = evidence_policy.assess_context(question["question"], context, topical,
        maximum_context_bytes=params["maximum_context_utf8_bytes"],
        maximum_messages_bytes=params["maximum_messages_utf8_bytes"],
        context_bytes=row["context_utf8_bytes"], messages_bytes=row["messages_utf8_bytes"])
    final_decision = decision["decision"]
    reason = decision.get("reason")
    projection = emitted.get("evidence_contract")
    if projection is not None:
        receipt["evidence_contract_sha256"] = canonical_sha(projection)
    diagnostic_gate = {
        "decision": gate.get("decision"), "stage": gate.get("abstention_stage"),
        "reason_codes": list(gate.get("reason_codes") or []),
        "topical_relevance": topical,
        "legacy_gate_reason_codes": list(legacy_gate.get("reason_codes") or []),
    }
    receipt.update({
        "status": "eligible" if final_decision == "eligible" else "abstain",
        "reason": reason,
        "blocking_reason_codes": decision["blocking_reason_codes"],
        "eligibility_diagnostics": decision,
        "query_scope_diagnostic": {"decision": scope.get("decision"),
                                    "reason_codes": list(scope.get("reason_codes") or []),
                                    "abstention_stage": scope.get("abstention_stage")},
        "non_blocking_gate_diagnostic": diagnostic_gate,
        "diagnostic_only_policy": ["query_scope", "evidence_answerability", "unsupported_query_contract",
                                   "missing_requested_field", "insufficient_counting_witnesses", "unproven_relationship"],
        "context_sha256": row.get("context_sha256"),
        "messages_sha256": row.get("messages_sha256"),
        "retrieval_sha256": row.get("retrieval_sha256"),
        "retrieval_hit_ids": row.get("retrieval_hit_ids", []),
        "evidence_references": shared.source_references(context),
        "traceable_source_references": decision["source_references"],
        "final_context_evidence": evidence_policy.evidence_snapshot(context),
        "graph_reduction_trials": graph_trials,
        "graph_reduction_applied": any(t.get("candidate_status") == "accepted_within_common_byte_limits" for t in graph_trials),
        "graph_reduction_caps": next((t["caps"] for t in graph_trials if t.get("candidate_status") == "accepted_within_common_byte_limits"), None),
        "returned_graph_nodes": row.get("returned_graph_nodes", 0),
        "returned_graph_edges": row.get("returned_graph_edges", 0),
        "context_utf8_bytes": row.get("context_utf8_bytes"),
        "messages_utf8_bytes": row.get("messages_utf8_bytes"),
        "gate_decision": gate.get("decision"),
        "gate_stage": gate.get("abstention_stage"),
        "eligibility_decision": "proceed" if final_decision == "eligible" else "abstain",
        "budget_exceeded": "context_budget" in decision["blocking_reason_codes"],
        "abstention_stage": "context_budget" if "context_budget" in decision["blocking_reason_codes"] else "evidence_context",
    })
    return receipt, {"context": context, "messages": prepared["messages"]}


def save_preflight_receipt(conn: sqlite3.Connection, run_id: str, sequence: int,
                           receipt: dict[str, Any]) -> None:
    conn.execute("""INSERT INTO preflight_pairs (
        run_id,question_id,scenario_id,branch,sequence_no,status,reason,context_sha256,
        messages_sha256,retrieval_sha256,evidence_contract_sha256,receipt_json
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(run_id,question_id,branch) DO UPDATE SET
        sequence_no=excluded.sequence_no,status=excluded.status,reason=excluded.reason,
        context_sha256=excluded.context_sha256,messages_sha256=excluded.messages_sha256,
        retrieval_sha256=excluded.retrieval_sha256,evidence_contract_sha256=excluded.evidence_contract_sha256,
        receipt_json=excluded.receipt_json""", (
        run_id, receipt["question_id"], receipt["scenario_id"], receipt["branch"], sequence,
        receipt["status"], str(receipt.get("reason")) if receipt.get("reason") is not None else None,
        receipt.get("context_sha256"), receipt.get("messages_sha256"), receipt.get("retrieval_sha256"),
        receipt.get("evidence_contract_sha256"), canonical_json(receipt),
    ))
    conn.commit()


def preflight(config_path: Path, config: dict[str, Any], *, resume: bool,
              refresh_pin: bool = False) -> int:
    question_path = ROOT / config["question_file"]
    questions = shared.read_questions(question_path, config)
    source_manifest, paths, bindings = verify_batch_bindings(config_path, config)
    manifest_model = source_manifest["model"]
    _offline_model, machine_safe_model = safe_model_config(require_credentials=False)
    # Offline retrieval/preflight is bound to the source manifest, not the local
    # provider environment. Live execution still enforces an exact env-to-pin match.
    safe_model = manifest_model
    pin = build_pin(config_path, config, question_path, source_manifest, bindings, safe_model)
    run_root = ROOT / config["output_directory"]
    run_root.mkdir(parents=True, exist_ok=True)
    check_root = preflight_root(config)
    check_root.mkdir(parents=True, exist_ok=True)
    pin_path = check_root / "runtime_pin.json"
    preflight_path = check_root / "preflight.json"
    failed_path = check_root / "preflight_failed.json"
    database = run_root / "batch.sqlite3"
    if refresh_pin:
        if not resume:
            raise ValueError("--refresh-pin requires --preflight --resume for this same run_id")
        new_pin_bytes = (json.dumps(pin, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        refresh_pin_and_preflight_history(check_root, database, pin,
                                          hashlib.sha256(new_pin_bytes).hexdigest(), config["run_id"])
    pin_sha = ensure_pinned_file(pin_path, pin, resume=resume)
    if database.exists() and not resume:
        raise FileExistsError("Batch SQLite already exists; pass --resume for the same run_id")
    conn = shared.initialize_db(database, pin_sha, resume=database.exists())
    ensure_tables(conn)
    meta_set(conn, "phase", "benchmark_210_live_preflight")
    meta_set(conn, "run_id", config["run_id"])
    meta_set(conn, "mode", "live_batch_separate_from_offline_simulation")
    policy_doc = pipeline._read(ROOT / config["inherited_parameters"]["gate_policy"])
    policy = {key: policy_doc[key] for key in ("schema_version", "policy_id", "topical_relevance", "evidence_answerability")}
    scenario_cache: dict[str, dict[str, Any]] = {}
    backend_box: dict[str, Any] = {"backend": None}
    embedding_cache: dict[tuple[str, ...], Any] = {}
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    os.environ["HF_HUB_DISABLE_IMPLICIT_TOKEN"] = "1"

    all_pairs = make_all_pairs(questions, config)
    eligible_count = 0
    abstain_count = 0
    errors: list[dict[str, Any]] = []
    try:
        for sequence, question, branch in all_pairs:
            exists = conn.execute("SELECT status,receipt_json FROM preflight_pairs WHERE run_id=? AND question_id=? AND branch=?",
                                  (config["run_id"], question["question_id"], branch)).fetchone()
            if exists and resume:
                status = exists[0]
                eligible_count += status == "eligible"
                abstain_count += status == "abstain"
                if status == "runtime_error":
                    errors.append({"question_id": question["question_id"], "branch": branch, "reason": "prior_preflight_runtime_error"})
                continue
            try:
                selected = load_scenario_cache(question["scenario_id"], paths, scenario_cache, backend_box, embedding_cache)
                receipt, _prepared = prepare_pair(question, branch, selected["files"], selected["corpus"], selected["index"],
                    selected["backend"], config, policy)
            except Exception as exc:
                receipt = {"question_id": question["question_id"], "scenario_id": question["scenario_id"],
                    "branch": branch, "status": "runtime_error", "reason": type(exc).__name__,
                    "error_message": str(exc)[:500], "context_sha256": None, "messages_sha256": None,
                    "retrieval_sha256": None, "evidence_contract_sha256": None, "retrieval_hit_ids": [],
                    "evidence_references": [], "returned_graph_nodes": 0, "returned_graph_edges": 0}
                errors.append({"question_id": question["question_id"], "branch": branch,
                               "error_type": type(exc).__name__, "reason": str(exc)[:500]})
            save_preflight_receipt(conn, config["run_id"], sequence, receipt)
            eligible_count += receipt["status"] == "eligible"
            abstain_count += receipt["status"] == "abstain"
        stored_keys = {(row[0], row[1]) for row in conn.execute(
            "SELECT question_id,branch FROM preflight_pairs WHERE run_id=?", (config["run_id"],))}
        expected_keys = {(question["question_id"], branch) for _, question, branch in all_pairs}
        stored_count = len(stored_keys)
        unique_count = stored_count
        pair_set_matches = stored_keys == expected_keys
        eligible_count = conn.execute("SELECT COUNT(*) FROM preflight_pairs WHERE run_id=? AND status='eligible'", (config["run_id"],)).fetchone()[0]
        abstain_count = conn.execute("SELECT COUNT(*) FROM preflight_pairs WHERE run_id=? AND status='abstain'", (config["run_id"],)).fetchone()[0]
        error_count = conn.execute("SELECT COUNT(*) FROM preflight_pairs WHERE run_id=? AND status='runtime_error'", (config["run_id"],)).fetchone()[0]
        smoke: dict[str, Any] = {"status": "not_run", "provider_http_attempts": 0}
        first = conn.execute("SELECT receipt_json FROM preflight_pairs WHERE run_id=? AND status='eligible' ORDER BY sequence_no LIMIT 1",
                             (config["run_id"],)).fetchone()
        if first and backend_box["backend"] is not None:
            # Verify exact preparation/validator path with an isolated fake; no provider client is constructed.
            doc = json.loads(first[0])
            question = next(q for q in questions if q["question_id"] == doc["question_id"])
            selected = load_scenario_cache(question["scenario_id"], paths, scenario_cache, backend_box, embedding_cache)
            receipt, prepared = prepare_pair(question, doc["branch"], selected["files"], selected["corpus"],
                selected["index"], selected["backend"], config, policy)
            if prepared is None or receipt["messages_sha256"] != doc["messages_sha256"]:
                raise ValueError("Validator smoke input differs from frozen preflight receipt")
            smoke_model = LLMConfig(provider=safe_model["provider"], model_name=safe_model["model_name"],
                base_url=safe_model["base_url"], temperature=safe_model["temperature"],
                max_tokens=safe_model["max_tokens"], timeout_seconds=safe_model["timeout_seconds"],
                max_retries=1, thinking=(safe_model.get("thinking") or {}).get("type"))
            emitted: dict[str, Any] = {}
            generated, _ = pipeline.generate_branch(prepared["messages"], prepared["context"], smoke_model,
                client_factory=shared.MockClient, emit=lambda name, value: emitted.__setitem__(name, value)
                if name in {"validation", "validation_failure"} else None)
            smoke = {"status": "passed" if generated.get("validation_status") == "passed" else "failed",
                     "question_id": doc["question_id"], "branch": doc["branch"],
                     "validation_status": generated.get("validation_status"), "provider_http_attempts": 0,
                     "scope": "isolated_mock_validator_only"}
        elif error_count == 0:
            smoke = {"status": "not_applicable_no_eligible_pair", "provider_http_attempts": 0}

        status = "passed" if stored_count == 420 and unique_count == 420 and pair_set_matches and error_count == 0 and smoke["status"] in {"passed", "not_applicable_no_eligible_pair"} else "failed"
        preflight_doc = {
            "schema_version": "benchmark-210-live-preflight/v1", "run_id": config["run_id"],
            "status": status, "pin_sha256": pin_sha, "config_sha256": pin["config_sha256"],
            "question_sha256": pin["question_sha256"], "planned_pairs": 420,
            "unique_pairs": unique_count, "eligible_pairs": eligible_count,
            "projected_initial_api_requests": eligible_count,
            "projected_maximum_api_attempts_with_retries": eligible_count * (1 + int(config["execution_policy"]["maximum_retries_per_generation"])),
            "expected_pair_set_matches": pair_set_matches,
            "system_refusals": abstain_count, "runtime_errors": error_count,
            "all_pairs_prepared_by_live_runner": stored_count == 420,
            "validator_smoke": smoke, "provider_http_attempts": 0,
            "model": safe_model, "current_machine_model_matches_manifest": machine_safe_model == manifest_model,
            "model_settings_source": "pinned_source_manifest_for_offline_preflight",
            "bindings": bindings,
            "v20_preflight_or_release_pin_used": False,
            "evidence_contract_storage": "hash_receipt_only; full projection and messages remained in memory",
            "created_utc": now_utc(), "errors": errors,
        }
        if status == "passed":
            ensure_pinned_file(preflight_path, preflight_doc, resume=resume)
        else:
            atomic_json(failed_path, preflight_doc)
        meta_set(conn, "preflight_status", status)
        meta_set(conn, "preflight_sha256", pipeline.sha256(preflight_path if status == "passed" else failed_path))
        conn.close()
        conn = sqlite3.connect(database, timeout=30)
        restored = conn.execute("SELECT COUNT(*) FROM preflight_pairs WHERE run_id=?", (config["run_id"],)).fetchone()[0]
        if restored != stored_count:
            raise ValueError("SQLite close/reopen verification failed for live preflight")
        print(json.dumps({"status": status, "run_id": config["run_id"], "planned_pairs": 420,
            "unique_pairs": unique_count, "eligible_pairs": eligible_count, "system_refusals": abstain_count,
            "runtime_errors": error_count, "provider_http_attempts": 0,
            "pin": str(pin_path.relative_to(ROOT)),
            "preflight": str((preflight_path if status == "passed" else failed_path).relative_to(ROOT))},
            ensure_ascii=False), flush=True)
        return 0 if status == "passed" else 2
    finally:
        if conn:
            conn.close()


def numeric(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        return None
    return value


def extract_usage(body: bytes) -> tuple[dict[str, Any] | None, float | None]:
    try:
        document = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, None
    raw = document.get("usage") if isinstance(document, dict) else None
    if not isinstance(raw, dict):
        return None, None
    usage: dict[str, Any] = {}
    for key in USAGE_FIELDS:
        value = numeric(raw.get(key))
        if value is not None:
            usage[key] = value
    prompt_details = raw.get("prompt_tokens_details")
    if isinstance(prompt_details, dict):
        cached = numeric(prompt_details.get("cached_tokens"))
        if cached is not None:
            usage["prompt_cache_hit_tokens"] = cached
    billed = None
    for key in COST_FIELDS:
        value = numeric(raw.get(key))
        if value is not None:
            billed = float(value)
            usage["provider_reported_cost_field"] = key
            break
    return usage or None, billed


class CapturedResponse:
    """Transparent response wrapper that captures allowlisted usage before normal parsing."""
    def __init__(self, response: Any, client: "PacedLLMClient") -> None:
        self._response = response
        self._client = client

    def __enter__(self) -> "CapturedResponse":
        self._response.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        return self._response.__exit__(exc_type, exc, tb)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._response, name)

    def read(self, *args: Any, **kwargs: Any) -> bytes:
        body = self._response.read(*args, **kwargs)
        self._client.response_received = True
        self._client.response_sha256 = hashlib.sha256(body).hexdigest()
        self._client.last_usage, self._client.provider_reported_cost = extract_usage(body)
        return body


class PacedLLMClient(LLMClient):
    """Use the repository's LLMClient protocol while reserving and pacing every HTTP start."""
    def __init__(self, *, config: LLMConfig, before_send: Callable[[], int]) -> None:
        super().__init__(config=config)
        self.before_send = before_send
        self.current_attempt_id: int | None = None
        self.last_usage: dict[str, Any] | None = None
        self.provider_reported_cost: float | None = None
        self.response_received = False
        self.response_sha256: str | None = None
        self.http_error_status: int | None = None

    def generate(self, messages: list[dict[str, str]]) -> str:
        self.last_usage = None
        self.provider_reported_cost = None
        self.response_received = False
        self.response_sha256 = None
        self.http_error_status = None
        original = urllib.request.urlopen

        def wrapped_urlopen(*args: Any, **kwargs: Any) -> Any:
            self.current_attempt_id = self.before_send()
            try:
                return CapturedResponse(original(*args, **kwargs), self)
            except urllib.error.HTTPError as exc:
                self.http_error_status = exc.code
                raise

        urllib.request.urlopen = wrapped_urlopen
        try:
            return super().generate(messages)
        finally:
            urllib.request.urlopen = original


def log_event(path: Path, event: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(canonical_json({"timestamp_utc": now_utc(), **event}) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


class RequestPacer:
    """One global monotonic gap for branch changes and retries, with persisted resume safety."""
    def __init__(self, conn: sqlite3.Connection, config: dict[str, Any], run_root: Path,
                 question_id: str, branch: str, retry_after_seconds: float | None = None) -> None:
        self.conn = conn
        self.config = config
        self.run_root = run_root
        self.question_id = question_id
        self.branch = branch
        self.retry_after_seconds = retry_after_seconds
        self.last_monotonic: float | None = None

    def reserve(self) -> int:
        interval = float(self.config["execution_policy"]["minimum_seconds_between_http_starts"])
        maximum_attempts = int(self.config["execution_policy"]["maximum_http_attempts"])
        sent_so_far = int(self.conn.execute(
            "SELECT COUNT(*) FROM attempts WHERE run_id=? AND provider_http_attempt=1",
            (self.config["run_id"],),
        ).fetchone()[0])
        if sent_so_far >= maximum_attempts:
            raise RuntimeError("Configured HTTP attempt budget is exhausted; no request was sent")
        # Add one second of scheduling slack so transport-call overhead cannot reduce the 60s gap.
        wait_interval = interval + 1.0
        previous = self.conn.execute(
            "SELECT d.started_utc FROM attempts a JOIN attempt_details d ON d.attempt_id=a.attempt_id "
            "WHERE a.run_id=? AND a.provider_http_attempt=1 ORDER BY a.attempt_id DESC LIMIT 1",
            (self.config["run_id"],),
        ).fetchone()
        if self.last_monotonic is not None:
            due_in = wait_interval - (time.monotonic() - self.last_monotonic)
        elif previous:
            try:
                prior = datetime.fromisoformat(previous[0].replace("Z", "+00:00"))
                elapsed = (datetime.now(timezone.utc) - prior.astimezone(timezone.utc)).total_seconds()
                due_in = wait_interval - elapsed if elapsed >= 0 else wait_interval
            except (ValueError, TypeError):
                due_in = wait_interval
        else:
            due_in = 0.0
        if self.retry_after_seconds is not None:
            due_in = max(due_in, float(self.retry_after_seconds))
        while due_in > 0:
            time.sleep(min(1.0, due_in))
            due_in -= min(1.0, due_in)
        self.last_monotonic = time.monotonic()
        started = now_utc()
        attempt_no = self.conn.execute(
            "SELECT COALESCE(MAX(attempt_no),0)+1 FROM attempts WHERE run_id=? AND question_id=? AND branch=? AND attempt_kind='live_generation'",
            (self.config["run_id"], self.question_id, self.branch),
        ).fetchone()[0]
        cursor = self.conn.execute("""INSERT INTO attempts (
            run_id,question_id,branch,attempt_no,attempt_kind,provider_http_attempt,state
        ) VALUES (?,?,?,?,?,?,?)""", (self.config["run_id"], self.question_id, self.branch,
            attempt_no, "live_generation", 1, "reserved_inflight"))
        attempt_id = int(cursor.lastrowid)
        self.conn.execute("INSERT INTO attempt_details(attempt_id,started_utc) VALUES(?,?)", (attempt_id, started))
        meta_set(self.conn, "last_http_start_utc", started)
        current = int(meta_get(self.conn, "http_attempt_count") or "0") + 1
        meta_set(self.conn, "http_attempt_count", str(current))
        self.conn.commit()
        log_event(self.run_root / "run_log.jsonl", {"event": "http_request_reserved",
            "attempt_id": attempt_id, "question_id": self.question_id, "branch": self.branch,
            "attempt_no": attempt_no, "minimum_gap_seconds": interval,
            "maximum_http_attempts": self.config["execution_policy"]["maximum_http_attempts"]})
        return attempt_id


def quota_or_balance_error(error: dict[str, Any]) -> bool:
    status = error.get("http_status")
    diagnostic = error.get("diagnostic") if isinstance(error.get("diagnostic"), dict) else {}
    code = str(diagnostic.get("error_code") or "")
    kind = str(diagnostic.get("error_type") or error.get("kind") or "")
    message = str(diagnostic.get("message") or "")
    return status == 402 or bool(QUOTA_WORDS.search(" ".join((code, kind, message))))


def estimate_cost(usage: dict[str, Any] | None, provider_cost: float | None,
                  config: dict[str, Any]) -> tuple[float | None, float | None]:
    if provider_cost is not None:
        return float(provider_cost), None
    if not usage:
        return None, None
    rates = config["cost_accounting"]["deepseek_flash_usd_per_million_tokens"]
    prompt = numeric(usage.get("prompt_tokens"))
    completion = numeric(usage.get("completion_tokens"))
    if prompt is None or completion is None:
        return None, None
    cache_hit = numeric(usage.get("prompt_cache_hit_tokens")) or 0
    cache_miss = numeric(usage.get("prompt_cache_miss_tokens"))
    if cache_miss is None:
        cache_miss = max(0, prompt - cache_hit)
    # Provider response does not identify peak/off-peak billing. Use the peak rates as an
    # explicitly conservative usage estimate; never label this as provider-billed actual cost.
    estimate = (cache_hit * rates["input_cache_hit_peak"] +
                cache_miss * rates["input_cache_miss_peak"] +
                completion * rates["output_peak"]) / 1_000_000
    return None, estimate


def update_attempt(conn: sqlite3.Connection, attempt_id: int, *, state: str,
                   client: PacedLLMClient | None = None, provider_error: dict[str, Any] | None = None,
                   validation_status: str | None = None, unsettled_cost: float | None = None,
                   config: dict[str, Any]) -> dict[str, Any]:
    finished = now_utc()
    usage = client.last_usage if client else None
    provider_cost = client.provider_reported_cost if client else None
    actual_cost, estimate = estimate_cost(usage, provider_cost, config)
    status = client.http_error_status if client else None
    response_received = bool(client and (client.response_received or client.http_error_status is not None))
    response_sha = client.response_sha256 if client else None
    conn.execute("UPDATE attempts SET state=?,response_sha256=?,validation_status=? WHERE attempt_id=?",
                 (state, response_sha, validation_status, attempt_id))
    conn.execute("""UPDATE attempt_details SET finished_utc=?,http_status=?,response_received=?,
        token_usage_json=?,actual_cost_usd=?,estimated_cost_usd=?,unsettled_cost_usd=?,provider_error_json=?
        WHERE attempt_id=?""", (finished, status, int(response_received),
        canonical_json(usage) if usage else None, actual_cost, estimate, unsettled_cost,
        canonical_json(provider_error) if provider_error else None, attempt_id))
    conn.commit()
    return {"token_usage": usage, "actual_cost_usd": actual_cost,
            "estimated_cost_usd": estimate, "response_received": response_received,
            "response_sha256": response_sha, "http_status": status}


def save_branch_result(conn: sqlite3.Connection, config: dict[str, Any], row: dict[str, Any]) -> None:
    row["run_id"] = config["run_id"]
    row["mode"] = "live"
    data = canonical_json(row)
    conn.execute("""INSERT INTO branch_results (
        run_id,question_id,scenario_id,branch,question,outcome,gate_decision,eligibility_decision,
        abstention_stage,retrieval_sha256,context_sha256,messages_sha256,retrieval_hit_ids_json,
        evidence_references_json,returned_graph_nodes,returned_graph_edges,context_utf8_bytes,
        messages_utf8_bytes,validation_status,simulated_llm_calls,llm_http_attempts,processing_seconds,result_json
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(run_id,question_id,branch) DO UPDATE SET
        outcome=excluded.outcome,gate_decision=excluded.gate_decision,
        eligibility_decision=excluded.eligibility_decision,abstention_stage=excluded.abstention_stage,
        retrieval_sha256=excluded.retrieval_sha256,context_sha256=excluded.context_sha256,
        messages_sha256=excluded.messages_sha256,retrieval_hit_ids_json=excluded.retrieval_hit_ids_json,
        evidence_references_json=excluded.evidence_references_json,returned_graph_nodes=excluded.returned_graph_nodes,
        returned_graph_edges=excluded.returned_graph_edges,context_utf8_bytes=excluded.context_utf8_bytes,
        messages_utf8_bytes=excluded.messages_utf8_bytes,validation_status=excluded.validation_status,
        llm_http_attempts=excluded.llm_http_attempts,processing_seconds=excluded.processing_seconds,result_json=excluded.result_json""", (
        config["run_id"], row["question_id"], row["scenario_id"], row["branch"], row["question"], row["outcome"],
        row.get("gate_decision"), row.get("eligibility_decision"), row.get("abstention_stage"),
        row.get("retrieval_sha256"), row.get("context_sha256"), row.get("messages_sha256"),
        canonical_json(row.get("retrieval_hit_ids", [])), canonical_json(row.get("evidence_references", [])),
        int(row.get("returned_graph_nodes", 0) or 0), int(row.get("returned_graph_edges", 0) or 0),
        row.get("context_utf8_bytes"), row.get("messages_utf8_bytes"), row.get("validation_status"),
        0, int(row.get("llm_http_attempts", 0) or 0), float(row.get("processing_seconds", 0.0)), data,
    ))
    conn.commit()


def terminal_outcome(row: dict[str, Any]) -> bool:
    if row.get("outcome") in {"answered", "validation_failed", "abstain_insufficient_evidence",
                                "technical_error_final", "api_error_final"}:
        return True
    return False


def load_existing_results(conn: sqlite3.Connection, run_id: str) -> dict[tuple[str, str], dict[str, Any]]:
    rows = conn.execute("SELECT question_id,branch,result_json FROM branch_results WHERE run_id=?", (run_id,)).fetchall()
    return {(qid, branch): json.loads(doc) for qid, branch, doc in rows}


def has_unresolved_attempt(conn: sqlite3.Connection, run_id: str) -> tuple[int, str, str] | None:
    row = conn.execute("SELECT attempt_id,question_id,branch FROM attempts WHERE run_id=? AND state IN ('reserved_inflight','sent_unknown') ORDER BY attempt_id LIMIT 1",
                       (run_id,)).fetchone()
    return (int(row[0]), str(row[1]), str(row[2])) if row else None


def summarize(conn: sqlite3.Connection, config: dict[str, Any]) -> dict[str, Any]:
    run_id = config["run_id"]
    rows = [json.loads(r[0]) for r in conn.execute("SELECT result_json FROM branch_results WHERE run_id=?", (run_id,))]
    planned = {branch: set() for branch in config["branches"]}
    questions = shared.read_questions(ROOT / config["question_file"], config)
    for question in questions:
        for branch in config["branches"]:
            planned[branch].add(question["question_id"])
    by_branch: dict[str, list[dict[str, Any]]] = {branch: [] for branch in config["branches"]}
    for row in rows:
        by_branch[row["branch"]].append(row)
    summaries: dict[str, dict[str, Any]] = {}
    for branch, branch_rows in by_branch.items():
        finished = [r for r in branch_rows if terminal_outcome(r)]
        answer_count = sum(bool(r.get("actual_answer")) for r in finished)
        refusals = sum(r.get("outcome") == "abstain_insufficient_evidence" for r in finished)
        api_errors = sum(r.get("outcome") in {"quota_exhausted", "api_error_final", "api_error_retry_pending",
                                                   "provider_error_unresolved"} for r in branch_rows)
        technical = sum(r.get("outcome") == "technical_error_final" for r in finished)
        validation_failed = sum(r.get("outcome") == "validation_failed" for r in finished)
        ids = {r["question_id"] for r in finished}
        attempt_rows = conn.execute("""SELECT a.state,d.response_received,d.token_usage_json,
                d.actual_cost_usd,d.estimated_cost_usd,d.unsettled_cost_usd
            FROM attempts a JOIN attempt_details d ON d.attempt_id=a.attempt_id
            WHERE a.run_id=? AND a.branch=? AND a.provider_http_attempt=1 ORDER BY a.attempt_id""",
            (run_id, branch)).fetchall()
        actual_values = [float(r[3]) for r in attempt_rows if r[3] is not None]
        estimate_values = [float(r[4]) for r in attempt_rows if r[4] is not None]
        unsettled_values = [float(r[5]) for r in attempt_rows if r[5] is not None]
        cost_unreported = sum(r[3] is None for r in attempt_rows)
        usage_rows = [json.loads(r[2]) for r in attempt_rows if r[2]]
        unresolved_attempts = sum(r[0] in {"reserved_inflight", "sent_unknown"} for r in attempt_rows)
        actual_complete = not attempt_rows or (cost_unreported == 0 and unresolved_attempts == 0)
        token_totals = {
            key: sum(int(usage.get(key, 0)) for usage in usage_rows)
            for key in ("prompt_tokens", "completion_tokens", "total_tokens")
        }
        estimated_complete = not attempt_rows or len(estimate_values) == len(attempt_rows)
        summaries[branch] = {
            "planned_pairs": len(planned[branch]), "finished_pairs": len(finished),
            "answers_received": answer_count, "refused_insufficient_evidence": refusals,
            "api_errors": api_errors, "validation_failures": validation_failed,
            "technical_errors": technical, "errors_total": api_errors + technical + validation_failed,
            "missing_pairs": len(planned[branch] - ids),
            "http_attempts": int(conn.execute("SELECT COUNT(*) FROM attempts WHERE run_id=? AND branch=? AND provider_http_attempt=1",
                                               (run_id, branch)).fetchone()[0]),
            "actual_cost_usd": round(sum(actual_values), 8) if actual_complete else None,
            "provider_reported_cost_known_sum_usd": round(sum(actual_values), 8) if actual_values else None,
            "actual_cost_unreported_attempts": cost_unreported,
            "estimated_cost_usd_peak_rate": round(sum(estimate_values), 8) if estimated_complete else None,
            "estimated_cost_usd_peak_rate_known_sum": round(sum(estimate_values), 8) if estimate_values else None,
            "estimate_unavailable_attempts": len(attempt_rows) - len(estimate_values),
            "unsettled_cost_usd": round(sum(unsettled_values), 8) if unsettled_values else None,
            "unsettled_http_attempts": unresolved_attempts,
            "token_usage": token_totals,
        }
    return {"schema_version": "benchmark-210-live-summary/v1", "run_id": run_id,
            "planned_pairs": 420, "completed_result_rows": len(rows),
            "http_attempts": int(conn.execute("SELECT COUNT(*) FROM attempts WHERE run_id=? AND provider_http_attempt=1",
                                               (run_id,)).fetchone()[0]),
            "stop_reason": meta_get(conn, "stop_reason"), "branches": summaries}


def export_results(conn: sqlite3.Connection, config: dict[str, Any], run_root: Path) -> dict[str, Any]:
    run_id = config["run_id"]
    result_rows = conn.execute("SELECT result_json FROM branch_results WHERE run_id=? ORDER BY scenario_id,question_id,branch",
                               (run_id,)).fetchall()
    docs = [json.loads(row[0]) for row in result_rows]
    atomic_write(run_root / "results.jsonl", "".join(canonical_json(row) + "\n" for row in docs))
    questions = shared.read_questions(ROOT / config["question_file"], config)
    completed = {(row["question_id"], row["branch"]) for row in docs if terminal_outcome(row)}
    missing = [{"question_id": q["question_id"], "scenario_id": q["scenario_id"], "branch": branch}
               for q in questions for branch in config["branches"] if (q["question_id"], branch) not in completed]
    atomic_write(run_root / "missing_pairs.jsonl", "".join(canonical_json(row) + "\n" for row in missing))
    summary = summarize(conn, config)
    atomic_json(run_root / "summary.json", summary)
    with (run_root / "summary.csv.tmp").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=[
            "branch", "planned_pairs", "finished_pairs", "answers_received",
            "refused_insufficient_evidence", "api_errors", "validation_failures",
            "technical_errors", "errors_total", "missing_pairs", "http_attempts",
            "prompt_tokens", "completion_tokens", "total_tokens", "actual_cost_usd",
            "provider_reported_cost_known_sum_usd", "actual_cost_unreported_attempts",
            "estimated_cost_usd_peak_rate", "estimated_cost_usd_peak_rate_known_sum",
            "estimate_unavailable_attempts",
            "unsettled_cost_usd", "unsettled_http_attempts",
        ])
        writer.writeheader()
        for branch, row in summary["branches"].items():
            writer.writerow({key: row.get(key) for key in writer.fieldnames if key not in {"branch", "prompt_tokens", "completion_tokens", "total_tokens"}}
                | {"branch": branch,
                   "prompt_tokens": row["token_usage"]["prompt_tokens"],
                   "completion_tokens": row["token_usage"]["completion_tokens"],
                   "total_tokens": row["token_usage"]["total_tokens"]})
    replace_with_retry(run_root / "summary.csv.tmp", run_root / "summary.csv")
    progress = {"run_id": run_id, "planned_pairs": 420, "terminal_pairs": sum(v["finished_pairs"] for v in summary["branches"].values()),
                "pending_pairs": sum(v["missing_pairs"] for v in summary["branches"].values()),
                "http_attempts": summary["http_attempts"], "stop_reason": summary["stop_reason"],
                "branches": summary["branches"], "updated_utc": now_utc()}
    atomic_json(run_root / "progress.json", progress)
    return summary


def record_attempt_error(conn: sqlite3.Connection, config: dict[str, Any], attempt_id: int,
                         client: PacedLLMClient, error: dict[str, Any], *, state: str) -> dict[str, Any]:
    detail = update_attempt(conn, attempt_id, state=state, client=client,
                            provider_error=error,
                            unsettled_cost=None, config=config)
    detail["provider_error"] = error
    return detail


def make_client_factory(conn: sqlite3.Connection, config: dict[str, Any], run_root: Path,
                        question_id: str, branch: str,
                        retry_after_seconds: float | None = None) -> tuple[Callable[..., PacedLLMClient], dict[str, Any]]:
    box: dict[str, Any] = {}
    pacer = RequestPacer(conn, config, run_root, question_id, branch, retry_after_seconds)
    def factory(*, config: LLMConfig) -> PacedLLMClient:
        client = PacedLLMClient(config=config, before_send=pacer.reserve)
        box["client"] = client
        return client
    return factory, box


def prepare_live_input(question: dict[str, str], branch: str, selected: dict[str, Any],
                       config: dict[str, Any], policy: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    return prepare_pair(question, branch, selected["files"], selected["corpus"], selected["index"],
                        selected["backend"], config, policy)


def process_eligible_pair(conn: sqlite3.Connection, config: dict[str, Any], run_root: Path,
                          question: dict[str, str], branch: str, selected: dict[str, Any],
                          policy: dict[str, Any], model: LLMConfig,
                          pinned_receipt: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    started = time.perf_counter()
    receipt, prepared = prepare_live_input(question, branch, selected, config, policy)
    if prepared is None or receipt.get("status") != "eligible":
        raise ValueError("Live input is no longer eligible under its frozen preflight")
    for key in ("context_sha256", "messages_sha256", "retrieval_sha256", "evidence_contract_sha256"):
        if receipt.get(key) != pinned_receipt.get(key):
            raise ValueError(f"Live input hash differs from preflight: {key}")

    total_http_attempts = int(conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE run_id=? AND provider_http_attempt=1",
        (config["run_id"],),
    ).fetchone()[0])
    maximum_http_attempts = int(config["execution_policy"]["maximum_http_attempts"])
    if total_http_attempts >= maximum_http_attempts:
        row = {"question_id": question["question_id"], "scenario_id": question["scenario_id"],
            "branch": branch, "question": question["question"], "outcome": "attempt_budget_exhausted",
            "provider_error": {"kind": "configured_http_attempt_limit", "limit": maximum_http_attempts,
                               "automatic_retry": False},
            "llm_http_attempts": 0, "response_received": False,
            "processing_seconds": time.perf_counter() - started}
        save_branch_result(conn, config, row)
        return row, "http_attempt_budget_exhausted"

    prior = conn.execute("""SELECT attempt_no,state FROM attempts WHERE run_id=? AND question_id=?
        AND branch=? AND attempt_kind='live_generation' ORDER BY attempt_no""",
        (config["run_id"], question["question_id"], branch)).fetchall()
    if any(state in {"reserved_inflight", "sent_unknown"} for _, state in prior):
        return ({"question_id": question["question_id"], "scenario_id": question["scenario_id"],
            "branch": branch, "question": question["question"], "outcome": "provider_error_unresolved",
            "provider_error": {"kind": "unresolved_prior_http_attempt", "automatic_retry": False},
            "unsettled_cost_usd": None, "response_received": False, "llm_http_attempts": len(prior),
            "retrieval_sha256": receipt.get("retrieval_sha256"), "context_sha256": receipt.get("context_sha256"),
            "messages_sha256": receipt.get("messages_sha256"), "retrieval_hit_ids": receipt.get("retrieval_hit_ids", []),
            "evidence_references": receipt.get("evidence_references", []), "returned_graph_nodes": receipt.get("returned_graph_nodes", 0),
            "returned_graph_edges": receipt.get("returned_graph_edges", 0), "processing_seconds": time.perf_counter()-started},
            "unresolved_http_attempt_requires_reconciliation")

    retry_config = config["execution_policy"]
    max_retries = int(retry_config["maximum_retries_per_generation"])
    prior_total = len(prior)
    if prior_total > 1 + max_retries:
        return ({"question_id": question["question_id"], "scenario_id": question["scenario_id"],
            "branch": branch, "question": question["question"], "outcome": "api_error_final",
            "provider_error": {"kind": "configured_retry_budget_exhausted", "automatic_retry": False},
            "response_received": False, "llm_http_attempts": prior_total,
            "processing_seconds": time.perf_counter()-started}, None)

    attempt_index = prior_total
    retry_after: float | None = None
    previous_result = conn.execute(
        "SELECT result_json FROM branch_results WHERE run_id=? AND question_id=? AND branch=?",
        (config["run_id"], question["question_id"], branch),
    ).fetchone()
    if previous_result and prior_total:
        prior_doc = json.loads(previous_result[0])
        if prior_doc.get("outcome") == "api_error_retry_pending":
            prior_error = prior_doc.get("provider_error") or {}
            retry_after = prior_error.get("retry_after_seconds")
    while attempt_index <= max_retries:
        emitted: dict[str, Any] = {}
        client_factory, client_box = make_client_factory(conn, config, run_root,
            question["question_id"], branch, retry_after)
        retry_after = None
        try:
            generated, stopped = pipeline.generate_branch(prepared["messages"], prepared["context"], model,
                client_factory=client_factory, emit=lambda name, value: emitted.__setitem__(name, value)
                    if name in {"raw_model_output", "raw_report_before_sanitize", "validation", "validation_failure", "provider_diagnostic"} else None)
        except KeyboardInterrupt:
            interrupted_client: PacedLLMClient | None = client_box.get("client")
            if interrupted_client and interrupted_client.current_attempt_id:
                detail = record_attempt_error(conn, config, interrupted_client.current_attempt_id,
                    interrupted_client, {"kind": "interrupted_after_request_reservation",
                                         "automatic_retry": False, "reconciliation_required": True},
                    state="sent_unknown")
                log_event(run_root / "run_log.jsonl", {"event": "request_result_unresolved_after_interrupt",
                    "attempt_id": interrupted_client.current_attempt_id,
                    "question_id": question["question_id"], "branch": branch,
                    "response_received": detail["response_received"]})
            raise
        client: PacedLLMClient | None = client_box.get("client")
        current_attempt_id = client.current_attempt_id if client else None
        total_attempts = int(conn.execute("SELECT COUNT(*) FROM attempts WHERE run_id=? AND question_id=? AND branch=? AND attempt_kind='live_generation'",
            (config["run_id"], question["question_id"], branch)).fetchone()[0])
        base_row: dict[str, Any] = {
            "question_id": question["question_id"], "scenario_id": question["scenario_id"],
            "branch": branch, "question": question["question"], "retrieval_sha256": receipt["retrieval_sha256"],
            "context_sha256": receipt["context_sha256"], "messages_sha256": receipt["messages_sha256"],
            "retrieval_hit_ids": receipt.get("retrieval_hit_ids", []),
            "evidence_references": receipt.get("evidence_references", []),
            "returned_graph_nodes": receipt.get("returned_graph_nodes", 0),
            "returned_graph_edges": receipt.get("returned_graph_edges", 0),
            "context_utf8_bytes": receipt.get("context_utf8_bytes"),
            "messages_utf8_bytes": receipt.get("messages_utf8_bytes"),
            "gate_decision": receipt.get("gate_decision"),
            "eligibility_decision": receipt.get("eligibility_decision"),
            "abstention_stage": receipt.get("abstention_stage"),
            "llm_http_attempts": total_attempts, "response_received": bool(client and client.response_received),
            "token_usage": client.last_usage if client else None,
            "response_sha256": client.response_sha256 if client else None,
            "actual_cost_usd": None, "estimated_cost_usd": None,
            "processing_seconds": time.perf_counter() - started,
            "human_review_required": True,
        }
        error = generated.get("provider_error")
        response_received = bool(client and (client.response_received or client.http_error_status is not None))
        base_row["response_received"] = response_received
        if error:
            if client and current_attempt_id:
                if response_received:
                    state = "completed"
                    detail = record_attempt_error(conn, config, current_attempt_id, client, error, state=state)
                else:
                    state = "sent_unknown"
                    detail = record_attempt_error(conn, config, current_attempt_id, client, error, state=state)
                    base_row.update(outcome="provider_error_unresolved", provider_error=error,
                        unsettled_cost_usd=None, actual_cost_usd=None, response_received=False)
                    base_row["processing_seconds"] = time.perf_counter() - started
                    save_branch_result(conn, config, base_row)
                    return base_row, "unresolved_http_attempt_requires_reconciliation"
                base_row.update(token_usage=detail["token_usage"], actual_cost_usd=detail["actual_cost_usd"],
                                estimated_cost_usd=detail["estimated_cost_usd"])
            is_quota = quota_or_balance_error(error)
            status = error.get("http_status")
            if is_quota:
                base_row.update(outcome="quota_exhausted", provider_error=error, quota_or_balance_stop=True)
                save_branch_result(conn, config, base_row)
                return base_row, "provider_quota_or_balance"
            if status in STOP_HTTP:
                base_row.update(outcome="api_error_final", provider_error=error)
                save_branch_result(conn, config, base_row)
                return base_row, f"provider_http_{status}"
            retryable = status in retry_config["retryable_http_statuses"]
            if retryable and attempt_index < max_retries:
                retry_after = (error.get("retry_after_seconds") or
                    ((error.get("diagnostic") or {}).get("retry_after_seconds") if isinstance(error.get("diagnostic"), dict) else None))
                base_row.update(outcome="api_error_retry_pending", provider_error=error)
                save_branch_result(conn, config, base_row)
                log_event(run_root / "run_log.jsonl", {"event": "transient_api_error_retry_scheduled",
                    "question_id": question["question_id"], "branch": branch,
                    "attempt_id": current_attempt_id, "http_status": status,
                    "retry_number": attempt_index + 1, "maximum_retries": max_retries,
                    "retry_after_seconds": retry_after})
                attempt_index += 1
                continue
            base_row.update(outcome="api_error_final", provider_error=error)
            save_branch_result(conn, config, base_row)
            return base_row, None

        if client and current_attempt_id:
            detail = update_attempt(conn, current_attempt_id, state="completed", client=client,
                                    validation_status=generated.get("validation_status"), config=config)
            base_row.update(token_usage=detail["token_usage"], actual_cost_usd=detail["actual_cost_usd"],
                            estimated_cost_usd=detail["estimated_cost_usd"])
        answer = (emitted.get("raw_model_output") or {}).get("text")
        base_row["actual_answer"] = answer
        base_row["validation_status"] = generated.get("validation_status", "not_run")
        if generated.get("outcome") == "accepted_draft":
            base_row["outcome"] = "answered"
        elif generated.get("outcome") == "validation_failed":
            base_row["outcome"] = "validation_failed"
            base_row["validation_error_type"] = generated.get("error_type")
            base_row["validation_failure"] = emitted.get("validation_failure")
        else:
            base_row["outcome"] = "technical_error_final"
            base_row["provider_error"] = generated.get("provider_error")
        if "validation" in emitted:
            val = emitted["validation"]
            base_row["validation"] = val
        base_row["stopped_reason"] = stopped
        save_branch_result(conn, config, base_row)
        return base_row, None

    base_row = {"question_id": question["question_id"], "scenario_id": question["scenario_id"],
        "branch": branch, "question": question["question"], "outcome": "api_error_final",
        "provider_error": {"kind": "transient_retry_budget_exhausted", "automatic_retry": False},
        "llm_http_attempts": int(conn.execute("SELECT COUNT(*) FROM attempts WHERE run_id=? AND question_id=? AND branch=? AND attempt_kind='live_generation'",
            (config["run_id"], question["question_id"], branch)).fetchone()[0]),
        "processing_seconds": time.perf_counter() - started}
    save_branch_result(conn, config, base_row)
    return base_row, None


def is_quota_stop(row: dict[str, Any]) -> bool:
    return row.get("outcome") == "quota_exhausted" or quota_or_balance_error(row.get("provider_error", {}))


def process_pair_sequence(pairs: Iterable[Any], handler: Callable[[Any], tuple[dict[str, Any], str | None]],
                          on_result: Callable[[dict[str, Any]], None]) -> tuple[int, str | None]:
    """Shared stop loop used by live execution and the no-network quota-stop self-check."""
    processed = 0
    stop_reason = None
    for pair in pairs:
        result, stop_reason = handler(pair)
        on_result(result)
        processed += 1
        if stop_reason or is_quota_stop(result):
            stop_reason = stop_reason or "provider_quota_or_balance"
            break
    return processed, stop_reason


def quota_stop_self_check() -> dict[str, Any]:
    planned = [("Q1", "rag"), ("Q1", "graphrag"), ("Q2", "rag")]
    fake_requests = 0
    fake_pairs_processed: list[Any] = []

    def fake_handler(pair: Any) -> tuple[dict[str, Any], str | None]:
        nonlocal fake_requests
        fake_pairs_processed.append(pair)
        fake_requests += 1
        error = {"kind": "provider_error", "http_status": 402,
                 "diagnostic": {"error_code": "insufficient_quota", "message": "quota exhausted"}}
        assert quota_or_balance_error(error)
        return {"outcome": "quota_exhausted", "provider_error": error}, "provider_quota_or_balance"

    processed, stop_reason = process_pair_sequence(planned, fake_handler, lambda _: None)
    assert processed == 1 and fake_requests == 1 and fake_pairs_processed == [planned[0]]
    requests_after_quota = fake_requests - 1
    assert requests_after_quota == 0 and stop_reason == "provider_quota_or_balance"
    return {"status": "passed", "simulated_provider_requests": fake_requests,
            "requests_after_quota": requests_after_quota, "pairs_processed": processed,
            "next_branch_sent": False, "retry_sent": False}


def request_pacer_fake_clock_self_check() -> dict[str, Any]:
    """Exercise the real pacer across a branch switch and retry without wall-clock waiting."""
    clock = [1_800_000_000.0]
    slept: list[float] = []
    original_monotonic, original_sleep = time.monotonic, time.sleep
    original_datetime, original_now_utc, original_log_event = datetime, now_utc, log_event

    class FakeDateTime:
        @staticmethod
        def now(tz: Any = None) -> Any:
            return original_datetime.fromtimestamp(clock[0], tz or timezone.utc)

        @staticmethod
        def fromisoformat(value: str) -> Any:
            return original_datetime.fromisoformat(value)

    def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        clock[0] += seconds

    try:
        time.monotonic = lambda: clock[0]  # type: ignore[assignment]
        time.sleep = fake_sleep  # type: ignore[assignment]
        globals()["datetime"] = FakeDateTime
        globals()["now_utc"] = lambda: original_datetime.fromtimestamp(clock[0], timezone.utc).isoformat()
        globals()["log_event"] = lambda path, event: None
        conn = sqlite3.connect(":memory:")
        conn.executescript("""
            CREATE TABLE run_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE attempts(attempt_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, question_id TEXT,
                branch TEXT, attempt_no INTEGER, attempt_kind TEXT, provider_http_attempt INTEGER, state TEXT);
            CREATE TABLE attempt_details(attempt_id INTEGER PRIMARY KEY, started_utc TEXT);
        """)
        cfg = {"run_id": "pacer-fake-clock", "execution_policy": {
            "minimum_seconds_between_http_starts": 60, "maximum_http_attempts": 20}}
        RequestPacer(conn, cfg, ROOT, "NET-001", "rag").reserve()
        first_start = clock[0]
        clock[0] += 50
        RequestPacer(conn, cfg, ROOT, "NET-001", "graphrag").reserve()
        second_start = clock[0]
        clock[0] += 19
        RequestPacer(conn, cfg, ROOT, "NET-002", "rag", retry_after_seconds=5).reserve()
        third_start = clock[0]
        conn.close()
    finally:
        time.monotonic, time.sleep = original_monotonic, original_sleep  # type: ignore[assignment]
        globals()["datetime"] = original_datetime
        globals()["now_utc"] = original_now_utc
        globals()["log_event"] = original_log_event

    gaps = [second_start - first_start, third_start - second_start]
    assert gaps == [61.0, 61.0], gaps
    assert all(gap >= 60 for gap in gaps)
    return {"status": "passed", "simulated_http_starts": 3,
            "starts_cover_branch_switch_and_retry": True, "gaps_seconds": gaps,
            "real_wall_clock_wait_seconds": 0, "minimum_configured_gap_seconds": 60}


def resume_checkpoint_self_check() -> dict[str, Any]:
    """Use the runner's actual SQLite save/load helpers to test resume and per-pair commits."""
    conn = shared.initialize_db(Path(":memory:"), "a" * 64, resume=False)
    ensure_tables(conn)
    cfg = {"run_id": "resume-self-check"}
    existing_row = {"question_id": "NET-001", "scenario_id": "regsvr32-c2", "branch": "rag",
                    "question": "fixture", "outcome": "answered", "actual_answer": "stored"}
    save_branch_result(conn, cfg, existing_row)
    existing = load_existing_results(conn, cfg["run_id"])
    requests = 0
    pairs = [(1, {"question_id": "NET-001", "scenario_id": "regsvr32-c2", "question": "fixture"}, "rag"),
             (2, {"question_id": "NET-001", "scenario_id": "regsvr32-c2", "question": "fixture"}, "graphrag"),
             (3, {"question_id": "NET-002", "scenario_id": "regsvr32-c2", "question": "fixture"}, "rag")]

    def handler(item: Any) -> tuple[dict[str, Any], str | None]:
        nonlocal requests
        _, question, branch = item
        key = (question["question_id"], branch)
        prior = existing.get(key)
        if prior and terminal_outcome(prior):
            return prior, None
        requests += 1
        result = {"question_id": key[0], "scenario_id": question["scenario_id"], "branch": branch,
                  "question": question["question"], "outcome": "answered", "actual_answer": "new"}
        save_branch_result(conn, cfg, result)
        existing[key] = result
        return result, None

    checkpoints: list[int] = []

    def on_result(result: dict[str, Any]) -> None:
        found = conn.execute("SELECT COUNT(*) FROM branch_results WHERE run_id=? AND question_id=? AND branch=?",
                             (cfg["run_id"], result["question_id"], result["branch"])).fetchone()[0]
        assert found == 1
        checkpoints.append(int(found))

    processed, stop = process_pair_sequence(pairs, handler, on_result)
    final_rows = load_existing_results(conn, cfg["run_id"])
    conn.close()
    assert processed == 3 and stop is None and requests == 2
    assert len(final_rows) == 3 and len(checkpoints) == 3
    return {"status": "passed", "completed_pair_skipped_without_request": True,
            "new_pairs_checkpointed_immediately": len(checkpoints) - 1,
            "requests_sent_for_two_missing_pairs": requests, "terminal_pairs_after_resume": len(final_rows)}


def evidence_v15_self_check() -> dict[str, Any]:
    synthetic = evidence_policy.check_synthetic_cases()
    quota = quota_stop_self_check()
    pacer = request_pacer_fake_clock_self_check()
    resume = resume_checkpoint_self_check()
    assert "RequestPacer" not in __import__("inspect").getsource(preflight)
    assert synthetic["provider_http_attempts"] == 0 and quota["requests_after_quota"] == 0
    return {"status": "passed", "offline_cases": synthetic, "quota_stop": quota,
            "request_pacing": pacer, "resume_checkpoint": resume,
            "preflight_uses_request_pacer": False, "preflight_provider_http_attempts": 0}


def write_run_start(run_root: Path, conn: sqlite3.Connection, config: dict[str, Any],
                    pin_sha: str, *, resume: bool, command: list[str]) -> None:
    policy = config["execution_policy"]
    budget = {
        "run_id": config["run_id"], "workers": policy["workers"],
        "planned_pairs": config["planned_question_branch_pairs"],
        "maximum_http_attempts": policy["maximum_http_attempts"],
        "minimum_seconds_between_http_starts": policy["minimum_seconds_between_http_starts"],
        "maximum_retries_per_generation": policy["maximum_retries_per_generation"],
        "projected_initial_api_requests": int(conn.execute(
            "SELECT COUNT(*) FROM preflight_pairs WHERE run_id=? AND status='eligible'",
            (config["run_id"],),
        ).fetchone()[0]),
        "benchmark_policy_id": config["benchmark_version"]["policy_id"],
        "answer_prompt_id": config["benchmark_version"]["answer_prompt_id"],
        "retryable_http_statuses": policy["retryable_http_statuses"],
        "stop_http_statuses": policy["stop_http_statuses"],
        "usd_limit": policy["usd_limit"],
        "cost_accounting": config["cost_accounting"],
        "RUN_*_budget_overrides": {name: os.environ.get(name) for name in (
            "RUN_REQUEST_INTERVAL_SECONDS", "RUN_INITIAL_ATTEMPT_LIMIT",
            "RUN_RECOVERY_ATTEMPT_LIMIT", "RUN_TOTAL_ATTEMPT_LIMIT") if os.environ.get(name) is not None},
    }
    event = {"event": "live_run_resumed" if resume else "live_run_started",
        "run_id": config["run_id"], "runtime_pin_sha256": pin_sha,
        "effective_limits": budget, "command": command, "pid": os.getpid(),
        "api_key_logged": False, "answer_workbook_access": "none"}
    log_event(run_root / "run_log.jsonl", event)
    atomic_json(run_root / "worker.json", {"run_id": config["run_id"], "pid": os.getpid(),
        "mode": "foreground_exec_session", "log_file": str((run_root / "run_log.jsonl").relative_to(ROOT)),
        "lock_file": str((run_root / "live_worker.lock").relative_to(ROOT)),
        "progress_file": str((run_root / "progress.json").relative_to(ROOT)),
        "status_command": [sys.executable, str(Path(__file__).resolve()), "--config", config["config_path"], "--status"],
        "command": command, "started_utc": now_utc()})


def live_run(config_path: Path, config: dict[str, Any], *, resume: bool) -> int:
    run_root = ROOT / config["output_directory"]
    run_root.mkdir(parents=True, exist_ok=True)
    lock_path = run_root / "live_worker.lock"
    shared.acquire_lock(lock_path)
    try:
        return _live_run_locked(config_path, config, resume=resume)
    finally:
        try:
            lock_record = json.loads(lock_path.read_text(encoding="utf-8"))
            if int(lock_record.get("pid", -1)) == os.getpid():
                lock_path.unlink(missing_ok=True)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass


def _live_run_locked(config_path: Path, config: dict[str, Any], *, resume: bool) -> int:
    run_root = ROOT / config["output_directory"]
    check_root = preflight_root(config)
    pin_path = check_root / "runtime_pin.json"
    preflight_path = check_root / "preflight.json"
    database = run_root / "batch.sqlite3"
    if not pin_path.is_file() or not preflight_path.is_file() or not database.is_file():
        raise ValueError("Live blocked: separate batch pin and passed preflight are required")
    pin = pipeline._read(pin_path)
    preflight_doc = pipeline._read(preflight_path)
    pin_sha = pipeline.sha256(pin_path)
    if preflight_doc.get("status") != "passed" or preflight_doc.get("pin_sha256") != pin_sha:
        raise ValueError("Live blocked: preflight does not certify this exact runtime pin")
    if (preflight_doc.get("run_id") != config["run_id"] or preflight_doc.get("planned_pairs") != 420
            or preflight_doc.get("unique_pairs") != 420 or preflight_doc.get("expected_pair_set_matches") is not True):
        raise ValueError("Live blocked: separate preflight does not certify the exact 420-pair set")
    if pipeline.sha256(config_path) != pin["config_sha256"]:
        raise ValueError("Live blocked: batch config changed after pinning")
    if pipeline.sha256(Path(__file__).resolve()) != pin.get("runner_sha256"):
        raise ValueError("Live blocked: batch runner changed after pinning")
    if pipeline.sha256(Path(evidence_policy.__file__).resolve()) != pin.get("benchmark_policy_module_sha256"):
        raise ValueError("Live blocked: benchmark evidence/prompt policy module changed after pinning")
    if pipeline.sha256(Path(shared.__file__).resolve()) != pin.get("shared_offline_store_helper_sha256"):
        raise ValueError("Live blocked: SQLite/output helper changed after pinning")
    question_path = ROOT / config["question_file"]
    if pipeline.sha256(question_path) != pin.get("question_sha256"):
        raise ValueError("Live blocked: question file changed after pinning")
    questions = shared.read_questions(question_path, config)
    source_manifest, paths, bindings = verify_batch_bindings(config_path, config)
    model, safe_model = safe_model_config(require_credentials=True)
    if safe_model != pin["model"]:
        raise ValueError("Live blocked: provider/model/generation parameters differ from batch pin")
    if bindings != pin["bindings"]:
        raise ValueError("Live blocked: a pinned data, code, dependency, or source-manifest binding changed")

    conn = shared.initialize_db(database, pin_sha, resume=True)
    ensure_tables(conn)
    all_pairs = make_all_pairs(questions, config)
    preflight_count = conn.execute("SELECT COUNT(*) FROM preflight_pairs WHERE run_id=?", (config["run_id"],)).fetchone()[0]
    stored_keys = {(row[0], row[1]) for row in conn.execute(
        "SELECT question_id,branch FROM preflight_pairs WHERE run_id=?", (config["run_id"],))}
    expected_keys = {(question["question_id"], branch) for _, question, branch in all_pairs}
    if preflight_count != len(all_pairs) or stored_keys != expected_keys:
        conn.close()
        raise ValueError("Live blocked: SQLite preflight does not contain the exact 420 question/branch pairs")
    unresolved = has_unresolved_attempt(conn, config["run_id"])
    if unresolved:
        conn.close()
        attempt_id, qid, branch = unresolved
        raise ValueError(f"Live blocked: attempt {attempt_id} for {qid}/{branch} is sent-but-unresolved; reconcile before retry")
    prior_http_attempts = int(conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE run_id=? AND provider_http_attempt=1",
        (config["run_id"],),
    ).fetchone()[0])
    if prior_http_attempts > 0 and not resume:
        conn.close()
        raise ValueError("This live run has prior HTTP attempts; use --resume with the same run_id")
    meta_set(conn, "phase", "benchmark_210_live")
    meta_set(conn, "live_started", "true")
    meta_set(conn, "stop_reason", "resume_running" if resume else "running")
    command = [sys.executable, str(Path(__file__).resolve()), "--config", str(config_path), "--live"]
    if resume:
        command.append("--resume")
    write_run_start(run_root, conn, config, pin_sha, resume=resume, command=command)
    if resume:
        export_results(conn, config, run_root)

    policy_doc = pipeline._read(ROOT / config["inherited_parameters"]["gate_policy"])
    policy = {key: policy_doc[key] for key in ("schema_version", "policy_id", "topical_relevance", "evidence_answerability")}
    scenario_cache: dict[str, dict[str, Any]] = {}
    backend_box: dict[str, Any] = {"backend": None}
    embedding_cache: dict[tuple[str, ...], Any] = {}
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    os.environ["HF_HUB_DISABLE_IMPLICIT_TOKEN"] = "1"
    existing = load_existing_results(conn, config["run_id"])
    resumed_terminal_keys: set[tuple[str, str]] = set()
    stop_from_quota = False
    sequence_by_key = {(q["question_id"], branch): sequence for sequence, q, branch in all_pairs}

    def handler(item: tuple[int, dict[str, str], str]) -> tuple[dict[str, Any], str | None]:
        nonlocal stop_from_quota
        sequence, question, branch = item
        key = (question["question_id"], branch)
        prior_result = existing.get(key)
        if prior_result and terminal_outcome(prior_result):
            resumed_terminal_keys.add(key)
            return prior_result, None
        receipt_row = conn.execute("SELECT receipt_json FROM preflight_pairs WHERE run_id=? AND question_id=? AND branch=?",
                                  (config["run_id"], *key)).fetchone()
        if not receipt_row:
            result = {"question_id": key[0], "scenario_id": question["scenario_id"], "branch": branch,
                "question": question["question"], "outcome": "technical_error_final",
                "technical_error": "missing_pinned_preflight_pair", "response_received": False}
            save_branch_result(conn, config, result)
            return result, "preflight_pair_missing"
        receipt = json.loads(receipt_row[0])
        if receipt["status"] == "abstain":
            result = {"question_id": key[0], "scenario_id": question["scenario_id"], "branch": branch,
                "question": question["question"], "outcome": "abstain_insufficient_evidence",
                "abstention_reason": receipt.get("reason") or receipt.get("abstention_stage") or "insufficient_evidence",
                "abstention_stage": receipt.get("abstention_stage"),
                "scope_decision": receipt.get("query_scope_decision"),
                "gate_decision": receipt.get("gate_decision"),
                "eligibility_decision": receipt.get("eligibility_decision"),
                "retrieval_sha256": receipt.get("retrieval_sha256"),
                "context_sha256": receipt.get("context_sha256"), "messages_sha256": receipt.get("messages_sha256"),
                "retrieval_hit_ids": receipt.get("retrieval_hit_ids", []),
                "evidence_references": receipt.get("evidence_references", []),
                "returned_graph_nodes": receipt.get("returned_graph_nodes", 0),
                "returned_graph_edges": receipt.get("returned_graph_edges", 0),
                "llm_http_attempts": 0, "response_received": False,
                "actual_cost_usd": 0.0, "estimated_cost_usd": 0.0, "processing_seconds": 0.0}
            save_branch_result(conn, config, result)
            log_event(run_root / "run_log.jsonl", {"event": "system_refusal_saved",
                "question_id": key[0], "branch": branch, "reason": result["abstention_reason"]})
            existing[key] = result
            return result, None
        try:
            selected = load_scenario_cache(question["scenario_id"], paths, scenario_cache, backend_box, embedding_cache)
            result, stop = process_eligible_pair(conn, config, run_root, question, branch,
                selected, policy, model, receipt)
        except KeyboardInterrupt:
            unresolved_now = has_unresolved_attempt(conn, config["run_id"])
            if unresolved_now:
                attempt_id, qid, br = unresolved_now
                attempt_detail = conn.execute("""SELECT a.response_sha256,d.response_received,
                        d.token_usage_json,d.actual_cost_usd,d.estimated_cost_usd
                    FROM attempts a JOIN attempt_details d ON d.attempt_id=a.attempt_id
                    WHERE a.attempt_id=?""", (attempt_id,)).fetchone()
                result = {"question_id": qid, "scenario_id": question["scenario_id"], "branch": br,
                    "question": question["question"], "outcome": "provider_error_unresolved",
                    "provider_error": {"kind": "interrupted_after_request_reservation", "automatic_retry": False,
                                       "reconciliation_required": True},
                    "response_received": bool(attempt_detail[1]) if attempt_detail else False,
                    "response_sha256": attempt_detail[0] if attempt_detail else None,
                    "token_usage": json.loads(attempt_detail[2]) if attempt_detail and attempt_detail[2] else None,
                    "actual_cost_usd": attempt_detail[3] if attempt_detail else None,
                    "estimated_cost_usd": attempt_detail[4] if attempt_detail else None,
                    "unsettled_cost_usd": None,
                    "llm_http_attempts": int(conn.execute("SELECT COUNT(*) FROM attempts WHERE run_id=? AND question_id=? AND branch=? AND attempt_kind='live_generation'",
                        (config["run_id"], qid, br)).fetchone()[0])}
                save_branch_result(conn, config, result)
                existing[(qid, br)] = result
                log_event(run_root / "run_log.jsonl", {"event": "unresolved_attempt_saved",
                    "attempt_id": attempt_id, "question_id": qid, "branch": br,
                    "response_received": result["response_received"], "automatic_retry": False})
            export_results(conn, config, run_root)
            raise
        except Exception as exc:
            unresolved_now = has_unresolved_attempt(conn, config["run_id"])
            if unresolved_now:
                attempt_id, qid, br = unresolved_now
                conn.execute("UPDATE attempts SET state='sent_unknown' WHERE attempt_id=?", (attempt_id,))
                conn.execute("UPDATE attempt_details SET finished_utc=?,provider_error_json=? WHERE attempt_id=?",
                    (now_utc(), canonical_json({"kind": "runtime_error_after_request_reservation",
                        "error_type": type(exc).__name__, "automatic_retry": False,
                        "reconciliation_required": True}), attempt_id))
                conn.commit()
                result = {"question_id": qid, "scenario_id": question["scenario_id"], "branch": br,
                    "question": question["question"], "outcome": "provider_error_unresolved",
                    "provider_error": {"kind": "runtime_error_after_request_reservation",
                        "error_type": type(exc).__name__, "automatic_retry": False,
                        "reconciliation_required": True},
                    "response_received": False, "unsettled_cost_usd": None,
                    "llm_http_attempts": int(conn.execute("SELECT COUNT(*) FROM attempts WHERE run_id=? AND question_id=? AND branch=? AND attempt_kind='live_generation'",
                        (config["run_id"], qid, br)).fetchone()[0])}
                save_branch_result(conn, config, result)
                stop = "unresolved_http_attempt_requires_reconciliation"
            else:
                result = {"question_id": key[0], "scenario_id": question["scenario_id"], "branch": branch,
                    "question": question["question"], "outcome": "technical_error_final",
                    "technical_error": {"kind": type(exc).__name__, "message": str(exc)[:500]},
                    "response_received": False, "llm_http_attempts": 0}
                save_branch_result(conn, config, result)
                stop = "live_input_or_runtime_hash_error"
        existing[key] = result
        log_event(run_root / "run_log.jsonl", {"event": "branch_pair_saved",
            "sequence_no": sequence_by_key[key], "question_id": key[0], "branch": branch,
            "outcome": result.get("outcome"), "llm_http_attempts": result.get("llm_http_attempts", 0),
            "token_usage": result.get("token_usage"), "actual_cost_usd": result.get("actual_cost_usd"),
            "estimated_cost_usd": result.get("estimated_cost_usd")})
        if is_quota_stop(result):
            stop_from_quota = True
            meta_set(conn, "stop_reason", "provider_quota_or_balance")
        elif stop:
            meta_set(conn, "stop_reason", stop)
        return result, stop

    def on_result(result_row: dict[str, Any]) -> None:
        key = (result_row["question_id"], result_row["branch"])
        if key in resumed_terminal_keys:
            resumed_terminal_keys.remove(key)
            return
        export_results(conn, config, run_root)

    try:
        processed, stop_reason = process_pair_sequence(all_pairs, handler, on_result)
        if stop_reason:
            meta_set(conn, "stop_reason", stop_reason)
        else:
            meta_set(conn, "stop_reason", "complete" if summarize(conn, config)["branches"]["rag"]["missing_pairs"] == 0
                     and summarize(conn, config)["branches"]["graphrag"]["missing_pairs"] == 0 else "incomplete_or_budget_stop")
        summary = export_results(conn, config, run_root)
        print(json.dumps({"status": "stopped" if stop_reason else "complete",
            "run_id": config["run_id"], "processed_this_session": processed,
            "stop_reason": stop_reason or meta_get(conn, "stop_reason"),
            "http_attempts": summary["http_attempts"], "branches": summary["branches"],
            "results": str((run_root / "results.jsonl").relative_to(ROOT)),
            "summary": str((run_root / "summary.csv").relative_to(ROOT))}, ensure_ascii=False), flush=True)
        return 2 if stop_reason else 0
    except KeyboardInterrupt:
        meta_set(conn, "stop_reason", "interrupted_reconciliation_required")
        export_results(conn, config, run_root)
        raise
    finally:
        conn.close()


def status(config_path: Path, config: dict[str, Any]) -> int:
    run_root = ROOT / config["output_directory"]
    progress_path = run_root / "progress.json"
    if progress_path.is_file():
        print(progress_path.read_text(encoding="utf-8"), end="")
    else:
        print(json.dumps({"run_id": config["run_id"], "status": "not_started",
                          "preflight_exists": (preflight_root(config) / "preflight.json").is_file()}, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "configs/evaluation/benchmark_210_evidence_v15.json")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true", help="Run all 420 pairs with zero provider requests")
    mode.add_argument("--live", action="store_true", help="Run the exact pinned batch after a passed preflight")
    mode.add_argument("--self-check", action="store_true", help="Run offline answer, resume, quota, and fake-clock checks; no network client is constructed")
    mode.add_argument("--status", action="store_true", help="Read the separate live run progress")
    parser.add_argument("--resume", action="store_true", help="Continue this same live run_id after explicit operator restart")
    parser.add_argument("--refresh-pin", action="store_true",
                        help="Archive the prior same-run pin/preflight and recompute all preflight receipts")
    args = parser.parse_args(argv)
    if args.self_check:
        print(json.dumps(evidence_v15_self_check(), ensure_ascii=False))
        return 0
    config_path = args.config.resolve()
    config = pipeline._read(config_path)
    if config.get("schema_version") != "benchmark-210-live-config/v1":
        parser.error("Unsupported live batch config schema")
    if args.status:
        return status(config_path, config)
    config["config_path"] = config_path.relative_to(ROOT).as_posix()
    if args.resume and not args.live and not args.preflight:
        parser.error("--resume requires --live or --preflight")
    if args.refresh_pin and (not args.preflight or not args.resume):
        parser.error("--refresh-pin requires --preflight --resume")
    try:
        if args.preflight:
            return preflight(config_path, config, resume=args.resume, refresh_pin=args.refresh_pin)
        return live_run(config_path, config, resume=args.resume)
    except KeyboardInterrupt:
        print(json.dumps({"status": "interrupted", "run_id": config["run_id"],
            "http_attempts_sent": None, "use_status_command_to_reconcile": True}), flush=True)
        return 130
    except Exception as exc:
        reason = str(exc) if isinstance(exc, (ValueError, FileNotFoundError, FileExistsError)) else "inspect_run_log_and_sqlite"
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__,
            "reason": reason, "run_id": config["run_id"]}, ensure_ascii=False), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
