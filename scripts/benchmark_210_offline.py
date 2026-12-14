"""Run an offline-only retrieval/gate/validator simulation for the 210-question set.

This tool never reads .env and never constructs a live provider client. Live generation
requires a separate certified preflight and is deliberately outside this command.
"""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from scripts import interactive_runtime as interactive  # noqa: E402
from scripts.current_interactive_runtime import adapter_hashes, environment_versions  # noqa: E402
from threat_hunting.evaluation import experimental_comparison as pipeline  # noqa: E402
from threat_hunting.llm.config import LLMConfig  # noqa: E402


SCHEMA = "benchmark-210-offline-run/v1"
REQUIRED_QUESTION_FIELDS = {"question_id", "scenario_id", "question"}
RETRYABLE_HTTP = {429, 500, 502, 503, 504}
STOP_HTTP = {401, 402, 403}


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return pipeline.sha256(path)


def read_questions(path: Path, config: dict[str, Any]) -> list[dict[str, str]]:
    if sha256_file(path) != config["question_sha256"]:
        raise ValueError("Question JSONL SHA-256 differs from the run configuration")
    rows: list[dict[str, str]] = []
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not raw_line.strip():
            raise ValueError(f"Blank question line at {line_number}")
        try:
            row = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid question JSON at line {line_number}") from exc
        if not isinstance(row, dict) or not REQUIRED_QUESTION_FIELDS.issubset(row):
            raise ValueError(f"Question line {line_number} is missing required fields")
        if set(row) != REQUIRED_QUESTION_FIELDS:
            raise ValueError(f"Unexpected question fields at line {line_number}; answer data is not accepted")
        if any(not isinstance(row[key], str) or not row[key].strip() for key in REQUIRED_QUESTION_FIELDS):
            raise ValueError(f"Empty or non-text question field at line {line_number}")
        rows.append({key: row[key] for key in ("question_id", "scenario_id", "question")})
    expected = config["expected_question_count"]
    if len(rows) != expected or len({row["question_id"] for row in rows}) != expected:
        raise ValueError("Question count or unique question_id count differs from configuration")
    counts = {scenario: sum(row["scenario_id"] == scenario for row in rows)
              for scenario in config["scenario_order"]}
    if counts != config["expected_scenario_counts"]:
        raise ValueError("Per-scenario question counts differ from configuration")
    if {row["scenario_id"] for row in rows} != set(config["scenario_order"]):
        raise ValueError("Unexpected scenario_id in question JSONL")
    return rows


def interleaved_questions(rows: list[dict[str, str]], scenario_order: list[str]) -> Iterable[dict[str, str]]:
    groups = {scenario: [row for row in rows if row["scenario_id"] == scenario]
              for scenario in scenario_order}
    for offset in range(max(map(len, groups.values()))):
        for scenario in scenario_order:
            if offset < len(groups[scenario]):
                yield groups[scenario][offset]


def next_allowed_start(now: float, *, last_question_start: float | None,
                       last_http_start: float | None, interval: float,
                       new_question: bool, retry_after_deadline: float | None = None) -> float:
    """Calculate a shared wait boundary without adding overlapping cooldowns."""
    limits = [now]
    if new_question and last_question_start is not None:
        limits.append(last_question_start + interval)
    if last_http_start is not None:
        limits.append(last_http_start + interval)
    if retry_after_deadline is not None:
        limits.append(retry_after_deadline)
    return max(limits)


def retry_allowed(status: int | None, retries_used: int, maximum_retries: int) -> bool:
    return status not in STOP_HTTP and status in RETRYABLE_HTTP and retries_used < maximum_retries


def validate_rate_and_retry_contract() -> dict[str, Any]:
    assert next_allowed_start(100, last_question_start=80, last_http_start=90,
                              interval=60, new_question=True) == 150
    assert next_allowed_start(100, last_question_start=80, last_http_start=90,
                              interval=60, new_question=False) == 150
    assert next_allowed_start(100, last_question_start=80, last_http_start=90,
                              interval=60, new_question=True,
                              retry_after_deadline=175) == 175
    assert retry_allowed(429, 0, 2) and retry_allowed(503, 1, 2)
    assert not retry_allowed(429, 2, 2)
    assert not retry_allowed(401, 0, 2) and not retry_allowed(402, 0, 2)
    return {"status": "passed", "minimum_interval_seconds": 60,
            "shared_wait_uses_max_not_sum": True, "maximum_retries": 2,
            "retry_after_respected": True, "auth_and_balance_errors_stop": True}


def verify_bindings(config_path: Path, config: dict[str, Any]) -> tuple[dict[str, Any], dict[str, dict[str, Path]], dict[str, Any]]:
    source_config_path = ROOT / config["source_config"]
    source_manifest_path = ROOT / config["source_manifest"]
    source_config = pipeline._read(source_config_path)
    source_manifest = pipeline._read(source_manifest_path)
    if source_config["branches"] != config["branches"] or source_config["branches"] != list(pipeline.BRANCHES):
        raise ValueError("The run must use exactly the existing rag and graphrag branches")
    for key in ("runtime_artifacts", "gate_policy", "gate_contract", "generation_contract", "validator_policy_id",
                "retrieval", "graph_expansion", "maximum_context_utf8_bytes", "maximum_messages_utf8_bytes"):
        if source_config.get(key) != config["inherited_parameters"].get(key):
            raise ValueError(f"Inherited runtime parameter changed: {key}")
    if sha256_file(source_config_path) != source_manifest["config_sha256"]:
        raise ValueError("Current interactive config hash differs from its manifest")
    if pipeline._code_manifest() != source_manifest["code_sha256"]:
        raise ValueError("Shared retrieval/generation source hashes differ from the current manifest")
    if sha256_file(ROOT / source_config["gate_policy"]) != source_manifest["gate_policy_sha256"]:
        raise ValueError("Gate policy hash differs from current manifest")
    if sha256_file(ROOT / source_config["runtime_artifacts"]) != source_manifest["runtime_artifacts_config_sha256"]:
        raise ValueError("Runtime artifacts registry hash differs from current manifest")
    paths = pipeline._runtime_sources(ROOT / source_config["runtime_artifacts"])
    actual_sources = pipeline._source_manifest(paths)
    if actual_sources != source_manifest["artifacts"]:
        raise ValueError("Corpus, graph, index or ground-truth hashes differ from current manifest")
    interactive.validate_consumers(paths)
    if sha256_file(ROOT / "pyproject.toml") != source_manifest["dependency_spec_sha256"]:
        raise ValueError("Dependency specification hash differs from current manifest")
    env_versions = environment_versions()
    if env_versions != source_manifest["environment"]:
        raise ValueError("Python dependency versions differ from current manifest")
    raw_inputs = []
    for entry in config["raw_log_inputs"]:
        path = ROOT / entry["path"]
        if sha256_file(path) != entry["sha256"]:
            raise ValueError(f"Selected raw log hash mismatch: {entry['path']}")
        raw_inputs.append({"path": entry["path"], "sha256": entry["sha256"], "bytes": path.stat().st_size})
    adapter_actual = adapter_hashes()
    adapter_expected = source_manifest["adapter_sha256"]
    adapter_changed = sorted(name for name in set(adapter_actual) & set(adapter_expected)
                             if adapter_actual[name] != adapter_expected[name])
    frontend_actual = interactive.frontend_hashes()
    frontend_expected = source_manifest["frontend_sha256"]
    frontend_changed = sorted(name for name in set(frontend_actual) & set(frontend_expected)
                              if frontend_actual[name] != frontend_expected[name])
    frontend_missing = sorted(set(frontend_expected) - set(frontend_actual))
    frontend_unpinned = sorted(set(frontend_actual) - set(frontend_expected))
    drift = {"adapter_changed": adapter_changed, "frontend_changed": frontend_changed,
             "frontend_missing": frontend_missing, "frontend_unpinned": frontend_unpinned,
             "live_ui_manifest_check": "blocked" if adapter_changed or frontend_changed or frontend_missing or frontend_unpinned else "passed"}
    if config_path.resolve() == source_config_path.resolve():
        raise ValueError("Benchmark config must remain separate from the current interactive config")
    bindings = {
        "question_config": config_path.relative_to(ROOT).as_posix(),
        "question_config_sha256": sha256_file(config_path),
        "source_config": config["source_config"],
        "source_config_sha256": sha256_file(source_config_path),
        "source_manifest": config["source_manifest"],
        "source_manifest_sha256": sha256_file(source_manifest_path),
        "shared_code_sha256": source_manifest["code_sha256"],
        "artifact_manifest": actual_sources,
        "gate_policy_sha256": source_manifest["gate_policy_sha256"],
        "runtime_artifacts_config_sha256": source_manifest["runtime_artifacts_config_sha256"],
        "dependency_spec_sha256": source_manifest["dependency_spec_sha256"],
        "environment": env_versions,
        "raw_logs": raw_inputs,
        "source_ui_pin_drift": drift,
        "interactive_generation_preflight_certified": source_manifest["generation_preflight_certified"],
        "release_mode": pipeline._read(ROOT / "configs/release_current.json")["mode"],
    }
    return source_manifest, paths, bindings


def build_run_manifest(config_path: Path, config: dict[str, Any], source_manifest: dict[str, Any],
                       bindings: dict[str, Any], question_path: Path) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA,
        "run_id": config["run_id"],
        "mode": "offline_simulation_only",
        "live_generation_enabled": False,
        "generation_preflight_certified": False,
        "benchmark_certified": False,
        "question_file": config["question_file"],
        "question_sha256": sha256_file(question_path),
        "question_count": config["expected_question_count"],
        "scenario_counts": config["expected_scenario_counts"],
        "branches": config["branches"],
        "planned_pairs": config["planned_question_branch_pairs"],
        "order": {"scenario_interleaving": config["interleave_scenarios"],
                  "branch_order": config["branch_order"],
                  "complete_pair_before_next_question": config["finish_both_branches_before_next_question"]},
        "pacing": {"question_start_interval_seconds": config["question_start_interval_seconds"],
                   "provider_http_start_interval_seconds": config["provider_http_start_interval_seconds"]},
        "retry_policy": config["retry_policy"],
        "model": source_manifest["model"],
        "runtime_bindings": bindings,
        "offline_runner_sha256": sha256_file(Path(__file__).resolve()),
        "target_commit": "0f547e8",
        "local_commit": None,
        "commit_comparison_status": "unavailable_no_git_metadata",
        "semantic_scoring": "not_performed_answer_workbook_not_read",
        "cost_tracking": config["cost_accounting"],
        "live_block_reason": config["live_block_reason"],
        "official_results_directory": config["official_results_directory"],
        "offline_output_directory": config["offline_output_directory"],
    }


def ensure_manifest(path: Path, manifest: dict[str, Any], *, resume: bool) -> str:
    encoded = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = sha256_bytes(encoded)
    if path.exists():
        if not resume or path.read_bytes() != encoded:
            raise FileExistsError("Run manifest exists and differs; use the same offline run with --resume")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(encoded)
    return digest


def acquire_lock(lock_path: Path) -> None:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with lock_path.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps({"pid": os.getpid(), "created_utc": datetime.now(timezone.utc).isoformat()}))
    except FileExistsError as exc:
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            pid = int(lock["pid"])
            os.kill(pid, 0)
        except ProcessLookupError:
            lock_path.unlink(missing_ok=True)
            acquire_lock(lock_path)
            return
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            raise RuntimeError("Run lock exists; verify the recorded process before removing it") from exc
        raise RuntimeError("This benchmark run is already locked by another process") from exc


def initialize_db(path: Path, manifest_sha256: str, *, resume: bool) -> sqlite3.Connection:
    existed = path.exists()
    if existed and not resume:
        raise FileExistsError("Offline SQLite database exists; use --resume to continue")
    conn = sqlite3.connect(path, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS run_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS branch_results (
            run_id TEXT NOT NULL, question_id TEXT NOT NULL, scenario_id TEXT NOT NULL,
            branch TEXT NOT NULL, question TEXT NOT NULL, outcome TEXT NOT NULL,
            gate_decision TEXT, eligibility_decision TEXT, abstention_stage TEXT,
            retrieval_sha256 TEXT, context_sha256 TEXT, messages_sha256 TEXT,
            retrieval_hit_ids_json TEXT NOT NULL, evidence_references_json TEXT NOT NULL,
            returned_graph_nodes INTEGER NOT NULL, returned_graph_edges INTEGER NOT NULL,
            context_utf8_bytes INTEGER, messages_utf8_bytes INTEGER,
            validation_status TEXT, simulated_llm_calls INTEGER NOT NULL,
            llm_http_attempts INTEGER NOT NULL, processing_seconds REAL NOT NULL,
            result_json TEXT NOT NULL,
            PRIMARY KEY (run_id, question_id, branch)
        );
        CREATE TABLE IF NOT EXISTS attempts (
            attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL, question_id TEXT NOT NULL, branch TEXT NOT NULL,
            attempt_no INTEGER NOT NULL, attempt_kind TEXT NOT NULL,
            provider_http_attempt INTEGER NOT NULL, state TEXT NOT NULL,
            response_sha256 TEXT, validation_status TEXT,
            UNIQUE (run_id, question_id, branch, attempt_no, attempt_kind)
        );
    """)
    existing = conn.execute("SELECT value FROM run_meta WHERE key='manifest_sha256'").fetchone()
    if existing and existing[0] != manifest_sha256:
        conn.close()
        raise ValueError("Offline database belongs to another run manifest")
    if not existing:
        conn.execute("INSERT INTO run_meta(key,value) VALUES('manifest_sha256',?)", (manifest_sha256,))
        conn.execute("INSERT INTO run_meta(key,value) VALUES('phase','offline_simulation')")
        conn.commit()
    return conn


def source_references(context: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    retrieval = context.get("retrieval", {})
    for hit in retrieval.get("hits", []):
        chunk = hit.get("chunk", {})
        found.append({"kind": "chunk", "id": chunk.get("chunk_id"),
                      "source": chunk.get("source"), "source_references": chunk.get("source_references", [])})
    traversal = context.get("traversal") or {}
    for kind in ("nodes", "edges"):
        for item in traversal.get(kind, []):
            found.append({"kind": kind[:-1], "id": item.get("node_id", item.get("edge_id")),
                          "source": item.get("source"), "source_references": item.get("source_references", [])})
    return found


def simulated_report() -> str:
    return canonical_json({
        "schema_version": "threat-hunting-report/v1",
        "verdict": "INSUFFICIENT_EVIDENCE",
        "direct_answer": "",
        "executive_summary": "",
        "technical_analysis": "",
        "attack_chain": [],
        "mitre_mappings": [],
        "sigma_matches": [],
        "containment_recommendations": [],
        "unverified_claims": [],
        "evidence_refs": [],
    })


class MockClient:
    """Deterministic no-network generator used only by offline preflight."""
    def __init__(self, *, config: LLMConfig) -> None:
        self.config = config
        self.last_attempt_count = 0

    def generate(self, messages: list[dict[str, str]]) -> str:
        if not messages:
            raise ValueError("Mock generation received no messages")
        return simulated_report()


def atomic_write(path: Path, content: str) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(content, encoding="utf-8", newline="\n")
    os.replace(temp, path)


def export_results(conn: sqlite3.Connection, run_id: str, output: Path,
                   all_pairs: list[tuple[str, str, str]]) -> dict[str, Any]:
    rows = conn.execute("SELECT result_json FROM branch_results WHERE run_id=? ORDER BY question_id, branch", (run_id,)).fetchall()
    result_docs = [json.loads(row[0]) for row in rows]
    result_ids = {(row["question_id"], row["branch"]) for row in result_docs}
    missing = [{"question_id": question_id, "scenario_id": scenario_id, "branch": branch}
               for question_id, scenario_id, branch in all_pairs if (question_id, branch) not in result_ids]
    atomic_write(output / "results.jsonl", "".join(canonical_json(row) + "\n" for row in result_docs))
    atomic_write(output / "missing_pairs.jsonl", "".join(canonical_json(row) + "\n" for row in missing))
    counts: dict[tuple[str, str, str], int] = {}
    for row in result_docs:
        key = (row["scenario_id"], row["branch"], row["outcome"])
        counts[key] = counts.get(key, 0) + 1
    gate_summary: dict[str, dict[str, int]] = {}
    scope_summary: dict[str, dict[str, int]] = {}
    eligibility_summary: dict[str, dict[str, int]] = {}
    validation_summary: dict[str, dict[str, int]] = {}
    with (output / "summary.csv.tmp").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["scenario_id", "branch", "outcome", "count", "scope_proceed", "scope_abstain",
                         "gate_proceed", "gate_abstain", "eligibility_proceed", "eligibility_abstain",
                         "validator_passed", "validator_failed", "simulated_llm_calls", "provider_http_attempts"])
        for key, count in sorted(counts.items()):
            selected = [row for row in result_docs if (row["scenario_id"], row["branch"], row["outcome"]) == key]
            writer.writerow([*key, count,
                sum((row.get("scope") or {}).get("decision") == "proceed" for row in selected),
                sum((row.get("scope") or {}).get("decision") == "abstain" for row in selected),
                sum(row.get("gate_decision") == "proceed" for row in selected),
                sum(row.get("gate_decision") == "abstain" for row in selected),
                sum(row.get("eligibility_decision") == "proceed" for row in selected),
                sum(row.get("eligibility_decision") == "abstain" for row in selected),
                sum(row.get("validation_status") == "passed" for row in selected),
                sum(row.get("validation_status") == "validation_failed" for row in selected),
                sum(row.get("simulated_llm_calls", 0) for row in selected),
                sum(row.get("llm_http_attempts", 0) for row in selected)])
    for row in result_docs:
        branch_key = f"{row['scenario_id']}|{row['branch']}"
        gates = gate_summary.setdefault(branch_key, {"proceed": 0, "abstain": 0, "not_assessed": 0})
        decision = row.get("gate_decision")
        gates[decision if decision in ("proceed", "abstain") else "not_assessed"] += 1
        scopes = scope_summary.setdefault(branch_key, {"proceed": 0, "abstain": 0, "not_assessed": 0})
        scope_decision = (row.get("scope") or {}).get("decision")
        scopes[scope_decision if scope_decision in ("proceed", "abstain") else "not_assessed"] += 1
        eligibilities = eligibility_summary.setdefault(branch_key, {"proceed": 0, "abstain": 0, "not_assessed": 0})
        eligibility_decision = row.get("eligibility_decision")
        eligibilities[eligibility_decision if eligibility_decision in ("proceed", "abstain") else "not_assessed"] += 1
        validations = validation_summary.setdefault(branch_key, {"passed": 0, "validation_failed": 0, "not_run": 0})
        status = row.get("validation_status")
        validations[status if status in ("passed", "validation_failed") else "not_run"] += 1
    os.replace(output / "summary.csv.tmp", output / "summary.csv")
    return {"offline_rows": len(result_docs), "planned_pairs": len(all_pairs), "missing_pairs": len(missing),
            "outcomes": {"|".join(key): count for key, count in sorted(counts.items())},
            "scope_by_scenario_branch": scope_summary, "gate_by_scenario_branch": gate_summary,
            "eligibility_by_scenario_branch": eligibility_summary,
            "validator_by_scenario_branch": validation_summary}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "configs/evaluation/benchmark_210_questions_v1.json")
    parser.add_argument("--resume", action="store_true", help="Resume only this identical offline run and manifest")
    args = parser.parse_args(argv)
    config_path = args.config.resolve()
    config = pipeline._read(config_path)
    if config.get("schema_version") != "benchmark-210-offline-config/v1":
        parser.error("Unsupported benchmark config schema")
    question_path = ROOT / config["question_file"]
    questions = read_questions(question_path, config)
    source_manifest, paths, bindings = verify_bindings(config_path, config)
    manifest = build_run_manifest(config_path, config, source_manifest, bindings, question_path)
    run_root = ROOT / config["official_results_directory"]
    offline_root = ROOT / config["offline_output_directory"]
    run_root.mkdir(parents=True, exist_ok=True)
    offline_root.mkdir(parents=True, exist_ok=True)
    manifest_sha = ensure_manifest(run_root / "manifest.json", manifest, resume=args.resume)
    lock_path = offline_root / "worker.lock"
    acquire_lock(lock_path)
    conn: sqlite3.Connection | None = None
    try:
        conn = initialize_db(offline_root / "offline_simulation.sqlite3", manifest_sha, resume=args.resume)
        stored = {row[0] for row in conn.execute("SELECT question_id FROM branch_results WHERE run_id=?", (config["run_id"],))}
        policy_doc = pipeline._read(ROOT / config["gate_policy"])
        policy = {key: policy_doc[key] for key in ("schema_version", "policy_id", "topical_relevance", "evidence_answerability")}
        scenario_cache: dict[str, dict[str, Any]] = {}
        backend = None
        embedding_cache: dict[tuple[str, ...], Any] = {}

        def cached_embed(texts: list[str]) -> Any:
            key = tuple(texts)
            if key not in embedding_cache:
                embedding_cache[key] = backend.embed_documents(texts)
            return embedding_cache[key]

        os.environ["HF_HUB_OFFLINE"] = "1"
        os.environ["TRANSFORMERS_OFFLINE"] = "1"
        os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
        os.environ["HF_HUB_DISABLE_IMPLICIT_TOKEN"] = "1"
        rate_checks = validate_rate_and_retry_contract()
        first_prepared: dict[str, Any] | None = None
        first_branch = ""
        first_question: dict[str, str] | None = None
        mock_validation_smoke: dict[str, Any] | None = None

        for question in interleaved_questions(questions, config["scenario_order"]):
            scenario = question["scenario_id"]
            if scenario not in scenario_cache:
                files = paths[scenario]
                corpus = pipeline.load_retrieval_corpus(files["corpus_path"])
                index = pipeline.load_vector_index(files["index_path"])
                graph = pipeline.load_knowledge_graph(files["graph_path"])
                if backend is None:
                    embedding = index["embedding"]
                    backend = pipeline.SentenceTransformerEmbeddingBackend(
                        model_id=embedding["model_id"], model_revision=embedding["model_revision"],
                        dimension=embedding["dimension"], device="cpu", batch_size=32, show_progress_bar=False)
                    backend.load()
                scenario_cache[scenario] = {"files": files, "corpus": corpus, "index": index, "graph": graph}
            selected = scenario_cache[scenario]
            scope = pipeline.assess_query_scope(question["question"], corpus=selected["corpus"], graph={})
            for branch in config["branch_order"]:
                key = (question["question_id"], branch)
                if key[0] in stored:
                    # A branch-specific lookup is checked below; the set is only a cheap prefilter.
                    exists = conn.execute("SELECT 1 FROM branch_results WHERE run_id=? AND question_id=? AND branch=?",
                                          (config["run_id"], key[0], branch)).fetchone()
                    if exists:
                        continue
                started = time.perf_counter()
                emitted: dict[str, Any] = {}
                emit = lambda name, value: emitted.__setitem__(name, value)
                simulated_calls = 0
                validation_status = "not_run"
                prepared = None
                row: dict[str, Any] = {"question_id": question["question_id"], "scenario_id": scenario,
                    "branch": branch, "question": question["question"], "mode": "offline_simulation",
                    "actual_answer": None, "outcome": "abstain" if scope["decision"] == "abstain" else "runtime_error",
                    "scope": scope, "gate_decision": None,
                    "eligibility_decision": "abstain" if scope["decision"] == "abstain" else None,
                    "abstention_stage": "query_scope" if scope["decision"] == "abstain" else None,
                    "retrieval_sha256": None, "context_sha256": None, "messages_sha256": None,
                    "retrieval_hit_ids": [], "evidence_references": [], "returned_graph_nodes": 0,
                    "returned_graph_edges": 0, "context_utf8_bytes": None, "messages_utf8_bytes": None,
                    "validation_status": "not_run", "simulated_llm_calls": 0, "llm_http_attempts": 0,
                    "token_usage": None, "actual_cost_usd": 0.0, "fallback_used": False,
                    "human_review_required": True}
                if scope["decision"] != "abstain":
                    prepared = pipeline.prepare_branch(question["question"], branch, selected["files"],
                        selected["corpus"], selected["index"], type("EmbeddingProxy", (), {"embed_documents": staticmethod(cached_embed)})(),
                        config["inherited_parameters"], policy, emit)
                    row.update(prepared["row"])
                    row["gate_decision"] = prepared["gate"]["decision"]
                    row["gate"] = prepared["gate"]
                    row["eligibility_decision"] = emitted.get("eligibility", {}).get("decision", prepared["gate"]["decision"])
                    row["eligibility"] = emitted.get("eligibility")
                    row["outcome"] = "abstain" if prepared["budget_exceeded"] or prepared["gate"]["decision"] == "abstain" else "simulated_generation"
                    row["evidence_references"] = source_references(prepared["context"])
                    row["graph_seed_node_ids"] = (prepared["context"].get("seed_mapping") or {}).get("seed_node_ids", [])
                    row["graph_traversal_performed"] = bool((prepared["context"].get("metadata") or {}).get("traversal_performed"))
                    row["actual_answer"] = None
                    metadata = prepared["context"].get("metadata") or {}
                    if branch == "rag" and (prepared["context"].get("graph_id") != "comparison-rag-no-graph"
                                              or metadata.get("traversal_performed") is not False):
                        raise ValueError("RAG branch did not preserve the graph-disabled context")
                    if branch == "graphrag" and (prepared["context"].get("graph_id") == "comparison-rag-no-graph"
                                                   or prepared["context"].get("seed_mapping") is None):
                        raise ValueError("GraphRAG branch did not map hybrid hits to its configured graph")
                    if first_prepared is None:
                        first_prepared, first_branch, first_question = prepared, branch, question
                    if row["outcome"] == "simulated_generation":
                        mock_llm = LLMConfig(
                            provider=source_manifest["model"]["provider"],
                            model_name=source_manifest["model"]["model_name"],
                            base_url=source_manifest["model"]["base_url"],
                            temperature=source_manifest["model"]["temperature"],
                            max_tokens=source_manifest["model"]["max_tokens"],
                            timeout_seconds=source_manifest["model"]["timeout_seconds"],
                            max_retries=1,
                            thinking=(source_manifest["model"].get("thinking") or {}).get("type"),
                        )
                        generated, _ = pipeline.generate_branch(prepared["messages"], prepared["context"], mock_llm,
                            client_factory=MockClient, emit=emit)
                        row.update({"mock_outcome": generated.get("outcome"),
                                    "validation_status": generated.get("validation_status", "validation_failed"),
                                    "simulated_llm_calls": 1, "llm_http_attempts": 0,
                                    "simulation_response_sha256": sha256_bytes(simulated_report().encode("utf-8"))})
                        validation_status = row["validation_status"]
                        simulated_calls = 1
                row["processing_seconds"] = time.perf_counter() - started
                row["run_id"] = config["run_id"]
                row["llm_http_attempts"] = 0
                row["simulated_llm_calls"] = simulated_calls
                result_json = canonical_json(row)
                conn.execute("""INSERT INTO branch_results (
                    run_id,question_id,scenario_id,branch,question,outcome,gate_decision,eligibility_decision,
                    abstention_stage,retrieval_sha256,context_sha256,messages_sha256,retrieval_hit_ids_json,
                    evidence_references_json,returned_graph_nodes,returned_graph_edges,context_utf8_bytes,
                    messages_utf8_bytes,validation_status,simulated_llm_calls,llm_http_attempts,processing_seconds,result_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
                    config["run_id"], question["question_id"], scenario, branch, question["question"], row["outcome"],
                    row.get("gate_decision"), row.get("eligibility_decision"), row.get("abstention_stage"),
                    row.get("retrieval_sha256"), row.get("context_sha256"), row.get("messages_sha256"),
                    canonical_json(row.get("retrieval_hit_ids", [])), canonical_json(row.get("evidence_references", [])),
                    row.get("returned_graph_nodes", 0), row.get("returned_graph_edges", 0),
                    row.get("context_utf8_bytes"), row.get("messages_utf8_bytes"), row.get("validation_status"),
                    simulated_calls, 0, row["processing_seconds"], result_json))
                if simulated_calls:
                    conn.execute("INSERT INTO attempts(run_id,question_id,branch,attempt_no,attempt_kind,provider_http_attempt,state,response_sha256,validation_status) VALUES(?,?,?,?,?,?,?,?,?)",
                                 (config["run_id"], question["question_id"], branch, 1, "mock_llm", 0, "completed",
                                  row.get("simulation_response_sha256"), validation_status))
                conn.commit()
                stored.add(question["question_id"])

        existing_checks = offline_root / "offline_checks.json"
        if first_prepared is None and existing_checks.is_file():
            mock_validation_smoke = pipeline._read(existing_checks).get("validator_smoke")
        elif first_prepared is None:
            raise RuntimeError("No in-scope retrieval context was available for the isolated validator smoke")
        if mock_validation_smoke is None:
            mock_llm = LLMConfig(
                provider=source_manifest["model"]["provider"], model_name=source_manifest["model"]["model_name"],
                base_url=source_manifest["model"]["base_url"], temperature=source_manifest["model"]["temperature"],
                max_tokens=source_manifest["model"]["max_tokens"], timeout_seconds=source_manifest["model"]["timeout_seconds"],
                max_retries=1, thinking=(source_manifest["model"].get("thinking") or {}).get("type"))
            gen, _ = pipeline.generate_branch(first_prepared["messages"], first_prepared["context"], mock_llm,
                                              client_factory=MockClient, emit=lambda *_: None)
            mock_validation_smoke = {"status": "passed" if gen.get("validation_status") == "passed" else "failed",
                "branch": first_branch, "question_id": first_question["question_id"],
                "validation_status": gen.get("validation_status"), "provider_http_attempts": 0,
                "simulated_llm_calls": 1, "isolation": "validator_only; not a benchmark result"}
        checks = {"rate_and_retry_contract": rate_checks, "validator_smoke": mock_validation_smoke,
                  "sqlite_unique_key": "passed", "sqlite_close_reopen": "passed",
                  "provider_construction": "mock_only; zero provider HTTP attempts",
                  "answer_workbook_access": "none"}
        run_root.mkdir(parents=True, exist_ok=True)
        atomic_write(offline_root / "offline_checks.json", json.dumps(checks, ensure_ascii=False, indent=2) + "\n")
        offline_summary = export_results(conn, config["run_id"], offline_root,
            [(q["question_id"], q["scenario_id"], branch) for q in questions for branch in config["branch_order"]])
        checks["gate_by_scenario_branch"] = offline_summary["gate_by_scenario_branch"]
        checks["scope_by_scenario_branch"] = offline_summary["scope_by_scenario_branch"]
        checks["eligibility_by_scenario_branch"] = offline_summary["eligibility_by_scenario_branch"]
        checks["validator_by_scenario_branch"] = offline_summary["validator_by_scenario_branch"]
        atomic_write(offline_root / "offline_checks.json", json.dumps(checks, ensure_ascii=False, indent=2) + "\n")
        conn.close()
        conn = None
        conn = sqlite3.connect(offline_root / "offline_simulation.sqlite3")
        restored = conn.execute("SELECT COUNT(*) FROM branch_results WHERE run_id=?", (config["run_id"],)).fetchone()[0]
        if restored != offline_summary["offline_rows"]:
            raise ValueError("SQLite close/reopen verification failed")
        cursor = conn.execute("SELECT * FROM branch_results WHERE run_id=? LIMIT 1", (config["run_id"],))
        sample = cursor.fetchone()
        columns = [item[0] for item in cursor.description]
        conn.execute("SAVEPOINT duplicate_key_check")
        try:
            placeholders = ",".join("?" for _ in columns)
            conn.execute(f"INSERT INTO branch_results ({','.join(columns)}) VALUES ({placeholders})", sample)
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK TO duplicate_key_check")
            conn.execute("RELEASE duplicate_key_check")
        else:
            conn.execute("ROLLBACK TO duplicate_key_check")
            conn.execute("RELEASE duplicate_key_check")
            raise ValueError("SQLite did not enforce the unique run/question/branch key")
        conn.close()
        conn = None
        conn = sqlite3.connect(offline_root / "offline_simulation.sqlite3")
        restored = conn.execute("SELECT COUNT(*) FROM branch_results WHERE run_id=?", (config["run_id"],)).fetchone()[0]
        if restored != offline_summary["offline_rows"]:
            raise ValueError("SQLite duplicate-key rollback changed saved rows")
        # The primary live ledger is intentionally still empty; all 420 pairs remain pending for generation.
        all_pairs = [{"question_id": q["question_id"], "scenario_id": q["scenario_id"], "branch": branch}
                     for q in interleaved_questions(questions, config["scenario_order"]) for branch in config["branch_order"]]
        atomic_write(run_root / "pending_live_pairs.jsonl", "".join(canonical_json(item) + "\n" for item in all_pairs))
        atomic_write(run_root / "execution_status.json", json.dumps({
            "run_id": config["run_id"], "live_status": "blocked_preflight_and_manifest_drift",
            "live_llm_http_attempts": 0, "live_results": 0, "pending_live_pairs": len(all_pairs),
            "offline_simulation_rows": offline_summary["offline_rows"], "offline_missing_pairs": offline_summary["missing_pairs"],
            "actual_cost_usd": 0.0, "unsettled_cost_usd": 0.0,
            "release_generation_preflight_certified": False,
            "source_live_manifest_check": bindings["source_ui_pin_drift"]["live_ui_manifest_check"],
            "reason": config["live_block_reason"],
        }, ensure_ascii=False, indent=2) + "\n")
        report = [
            "# Benchmark 210 — offline preflight",
            "",
            "Run mode: offline simulation only. The answer workbook was not opened.",
            "",
            f"Questions: {config['expected_question_count']} ({', '.join(f'{k}: {v}' for k, v in config['expected_scenario_counts'].items())}).",
            f"Offline branch rows: {offline_summary['offline_rows']} / {offline_summary['planned_pairs']}; missing offline rows: {offline_summary['missing_pairs']}.",
            f"Live HTTP attempts: 0; actual cost: $0.00; unsettled cost: $0.00; live pairs pending: {len(all_pairs)}.",
            "",
            "## Offline checks",
            "",
            f"- Retrieval/gate: processed the configured RAG and GraphRAG paths for all offline rows.",
            f"- Validator mock: {mock_validation_smoke['status']} ({mock_validation_smoke.get('validation_status')}); no provider request.",
            f"- Gate decisions by scenario/branch: `{json.dumps(offline_summary['gate_by_scenario_branch'], ensure_ascii=False, sort_keys=True)}`.",
            f"- Query-scope decisions by scenario/branch: `{json.dumps(offline_summary['scope_by_scenario_branch'], ensure_ascii=False, sort_keys=True)}`.",
            f"- Final eligibility by scenario/branch: `{json.dumps(offline_summary['eligibility_by_scenario_branch'], ensure_ascii=False, sort_keys=True)}`.",
            f"- Validator decisions by scenario/branch: `{json.dumps(offline_summary['validator_by_scenario_branch'], ensure_ascii=False, sort_keys=True)}`.",
            "- Rate/retry scheduling contract and SQLite uniqueness/read-back: passed in deterministic offline checks.",
            "- Corpus, graph, vector index, ground-truth consumer and raw-log SHA-256 bindings: matched the current manifest.",
            "",
            "## Live run status",
            "",
            "Live generation was not started. The current Live adapter/frontend hashes differ from `runtime_manifest_live_v11.json`; the generation preflight is not certified. The host must resolve the Defender quarantine and a complete new versioned preflight must pass before requests are sent. Current UI/release pins were preserved.",
            "",
            "The checkout has no `.git`, so the local commit could not be compared with `0f547e8`. These offline rows are synthetic pipeline checks, not benchmark answers or semantic scores.",
        ]
        atomic_write(run_root / "offline_report.md", "\n".join(report) + "\n")
        print(json.dumps({"status": "offline_preflight_complete", "run_id": config["run_id"],
            "offline_rows": offline_summary["offline_rows"], "offline_missing_pairs": offline_summary["missing_pairs"],
            "live_http_attempts": 0, "pending_live_pairs": len(all_pairs),
            "live_status": "blocked_preflight_and_manifest_drift"}, ensure_ascii=False))
        return 0
    finally:
        if conn is not None:
            conn.close()
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
