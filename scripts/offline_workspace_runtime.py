"""Read-only BM25/graph source review, isolated from frozen E5/generation profiles."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import logging
from pathlib import Path
from threading import Lock
import time
from uuid import uuid4

from fastapi import HTTPException
from fastapi.responses import JSONResponse

from threat_hunting.evaluation.evidence_contract import project_evidence
from threat_hunting.graph import load_knowledge_graph, traverse_knowledge_graph
from threat_hunting.graphrag.query_scope import assess_query_scope
from threat_hunting.ground_truth import load_ground_truth_document
from threat_hunting.retrieval import load_retrieval_corpus
from threat_hunting.retrieval.lexical import retrieve_lexical
from threat_hunting.server.experimental import ExperimentalRequest, create_app, response_payload
from scripts.offline_presentation import scenario_presentation

ROOT = Path(__file__).resolve().parents[1]
ADAPTERS = ("scripts/rebuild_offline_workspace.py", "scripts/offline_workspace_runtime.py",
            "scripts/serve_offline_workspace.py", "scripts/offline_presentation.py", "START_DASHBOARD_OFFLINE.cmd")
PRESETS = (
    {"case_id": "AUTH-SOURCE", "scenario_id": "purplesharp-ad", "query": "Which accounts appear in PurpleSharp Event 4625 and 4776 authentication failures?"},
    {"case_id": "PS-SOURCE", "scenario_id": "mshta-powershell", "query": "Which process chain led to powershell.exe in the reviewed evidence?"},
    {"case_id": "NET-SOURCE", "scenario_id": "regsvr32-c2", "query": "To which remote IP address and port did regsvr32.exe connect?"},
)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def value_digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def code_files() -> set[Path]:
    from scripts.interactive_runtime import frontend_hashes
    paths = set((ROOT / "src/threat_hunting").rglob("*.py")) | {ROOT / name for name in ADAPTERS}
    paths |= {ROOT / name for name in frontend_hashes()}
    return paths


def freeze_files(files: list[Path]) -> dict[str, str]:
    return {path.relative_to(ROOT).as_posix(): digest(path) for path in sorted(set(files) | code_files())}


def verify_workspace(path: Path, *, validate_schema: bool = True) -> dict:
    manifest = json.loads(path.read_text(encoding="utf-8-sig"))
    if (manifest.get("schema_version") != "offline-source-workspace/v1" or
            manifest.get("purpose") != "offline_source_review" or manifest.get("generation_disabled") is not True or
            manifest.get("benchmark_certified") is not False or manifest.get("retrieval_method") != "bm25/v1"):
        raise ValueError("Require an offline source-review manifest; no generation is supported")
    scenarios = {preset["scenario_id"] for preset in PRESETS}
    if set(manifest["consumers"]) != scenarios:
        raise ValueError("Offline workspace requires the three existing scenarios")
    if not {p.relative_to(ROOT).as_posix() for p in code_files()} <= set(manifest["files_sha256"]):
        raise ValueError("Offline workspace source/build inventory is incomplete")
    for relative, expected in manifest["files_sha256"].items():
        candidate = (ROOT / relative).resolve()
        if not candidate.is_relative_to(ROOT) or digest(candidate) != expected:
            raise ValueError("Offline workspace file/hash mismatch: " + relative)
    for sid, entries in manifest["consumers"].items():
        if set(entries) != {"gt_path", "corpus_path", "graph_path"} or not set(entries.values()) <= set(manifest["files_sha256"]):
            raise ValueError("Offline workspace consumer inventory is incomplete")
        if validate_schema:
            gt = load_ground_truth_document(ROOT / entries["gt_path"])
            corpus = load_retrieval_corpus(ROOT / entries["corpus_path"])
            graph = load_knowledge_graph(ROOT / entries["graph_path"])
            if any(doc["scenario_id"] != sid for doc in (gt["scenario"], corpus, graph)):
                raise ValueError("Offline workspace scenario mismatch")
            if corpus["source_ground_truth"] != graph["source_ground_truth"] or corpus["source_ground_truth"]["sha256"] != digest(ROOT / entries["gt_path"]):
                raise ValueError("Offline workspace ground-truth binding mismatch")
            if gt["review"]["review_status"] != "pending_human_review":
                raise ValueError("Rebuilt sources must remain pending human review")
    return manifest


def source_key(value: dict) -> str:
    """Graph seeds match exact source identity; never match a plausible label."""
    return json.dumps({key: value[key] for key in ("object_type", "object_id", "json_pointer")}, sort_keys=True, separators=(",", ":"))


def lexical_context(corpus: dict, graph: dict | None, query: str) -> dict:
    retrieval = retrieve_lexical(corpus, query, top_k=5)
    context = {"schema_version": "offline-source-context/v1", "scenario_id": corpus["scenario_id"],
        "source_ground_truth": deepcopy(corpus["source_ground_truth"]), "query": deepcopy(retrieval["query"]),
        "retrieval": retrieval, "traversal": {}, "warnings": ["BM25 source review only; gate/E5/LLM not executed."]}
    if graph is not None:
        sources = {source_key(hit["chunk"]["source"]) for hit in retrieval["hits"]}
        seeds = {node["node_id"] for node in graph["nodes"] if source_key(node["source"]) in sources}
        for edge in graph["edges"]:
            if source_key(edge["source"]) in sources:
                seeds.update((edge["source_node_id"], edge["target_node_id"]))
        if seeds:
            context["traversal"] = traverse_knowledge_graph(graph, seed_node_ids=sorted(seeds), direction="both",
                                                          max_depth=2, max_nodes=100, max_edges=200)
    return context


class OfflineWorkspaceSession:
    """Existing dashboard protocol; fresh source review never constructs an LLM client."""

    def __init__(self, manifest_path: Path, output: Path) -> None:
        self.manifest_path = manifest_path.resolve()
        self.manifest = verify_workspace(self.manifest_path)
        self.manifest_sha256 = digest(self.manifest_path)
        self.config = {"profile_id": self.manifest["profile_id"]}
        self.lock = Lock()
        self.stopped: str | None = None
        self.output = output.resolve()
        if not self.output.is_relative_to(ROOT / "outputs/demo") or self.output == ROOT / "outputs/demo":
            raise ValueError("Use a NEW child of outputs/demo for offline receipts")
        self.output.mkdir(parents=True, exist_ok=False)

    def metadata(self) -> dict:
        return {"mode": "experimental_offline_demo", "runtime_mode": "offline_source_review", "retrieval_only": True,
            "profile_id": self.manifest["profile_id"], "generation_disabled": True,
            "saved_replay_available": False, "benchmark_certified": False, "generation_preflight_certified": False,
            "llm_http_attempts": 0, "maximum_llm_requests": 0, "stopped_reason": self.stopped,
            "retrieval_method": "bm25/v1", "cti_available": self.manifest["cti_available"],
            "artifact_profiles": [{"id": self.manifest["profile_id"], "label": "Recovered originals · BM25 + graph · source review"}],
            "release_limitation": "Workspace dựng lại từ dữ liệu gốc đã kiểm hash. Chỉ xem nguồn bằng BM25 + JSON graph; chưa chạy E5, source gate, CTI hoặc LLM. Không phải benchmark hay câu trả lời được nghiệm thu.",
            "human_review_required": True, "fallback": False, "automatic_retry": False}

    def presets(self) -> list[dict]:
        return deepcopy(list(PRESETS))

    def saved(self, case_id: str, branch: str) -> dict:
        raise HTTPException(409, "This workspace has no historical replay. Use fresh offline source review.")

    def run(self, request: ExperimentalRequest) -> dict | JSONResponse:
        with self.lock:
            if self.stopped:
                return JSONResponse(status_code=507, content=response_payload(request,
                    {"outcome": "persistence_error", "llm_http_attempts": 0, "fallback_used": False,
                     "persistence_error": {"stage": "session_stopped"}}, {}, self.metadata(),
                    {"mode": "offline_source_review", "benchmark_result": False}))
            if digest(self.manifest_path) != self.manifest_sha256:
                raise HTTPException(409, "Offline workspace manifest changed; restart only after verifying a new version")
            try:
                verify_workspace(self.manifest_path, validate_schema=False)
                paths = self.manifest["consumers"][request.scenario_id]
                corpus = load_retrieval_corpus(ROOT / paths["corpus_path"])
                scope = assess_query_scope(request.query, corpus=corpus, graph={})
                artifacts = {"scope": scope}
                presentation = None
                row = {"outcome": "abstain" if scope["decision"] == "abstain" else "offline_source_review",
                       "llm_http_attempts": 0, "fallback_used": False, "validation_status": "not_run",
                       "gate_decision": "not_assessed", "eligibility_decision": "not_assessed"}
                if scope["decision"] == "abstain":
                    row.update(abstention_stage="query_scope")
                else:
                    started = time.perf_counter()
                    graph = load_knowledge_graph(ROOT / paths["graph_path"]) if request.branch == "graphrag" else None
                    context = lexical_context(corpus, graph, request.query)
                    row["retrieval_context_seconds"] = time.perf_counter() - started
                    artifacts.update(context=context, evidence_contract=project_evidence(context))
                    gt_path = paths["gt_path"]
                    document = load_ground_truth_document(ROOT / gt_path)
                    presentation = scenario_presentation(document, gt_path, self.manifest["files_sha256"][gt_path])
                if digest(self.manifest_path) != self.manifest_sha256:
                    raise ValueError("Manifest changed during source review")
                verify_workspace(self.manifest_path, validate_schema=False)
            except (OSError, ValueError) as exc:
                logging.getLogger(__name__).warning("Offline workspace verification failed (%s): %s", type(exc).__name__, exc if isinstance(exc, ValueError) else exc.errno)
                raise HTTPException(409, "Offline workspace artifacts are missing, invalid or changed; no source result accepted") from exc
            response = response_payload(request, row, artifacts, self.metadata(),
                {"mode": "offline_source_review", "workspace_manifest_sha256": self.manifest_sha256,
                 "llm_requests_this_review": 0, "benchmark_result": False, "data_origin": "recovered_public_originals"})
            if presentation is not None:
                response["presentation"] = presentation
            receipt = {"schema_version": "offline-source-review-receipt/v1", "manifest_sha256": self.manifest_sha256,
                "query_sha256": value_digest(request.model_dump()), "context_sha256": value_digest(artifacts.get("context")),
                "presentation_sha256": value_digest(response.get("presentation")),
                "outcome": row["outcome"], "llm_http_attempts": 0, "benchmark_result": False}
            try:
                target = self.output / (uuid4().hex + ".json")
                with target.open("x", encoding="utf-8") as stream:
                    json.dump(receipt, stream, sort_keys=True)
                if json.loads(target.read_text(encoding="utf-8")) != receipt:
                    raise OSError("Offline receipt read-back mismatch")
            except (OSError, ValueError):
                self.stopped = "persistence_error"
                response.update(outcome="persistence_error")
                response["result"] = {**row, "outcome": "persistence_error", "computed_outcome": row["outcome"]}
                response["configuration"] = self.metadata()
                return JSONResponse(status_code=507, content=response)
            return response


def create_offline_app(session: OfflineWorkspaceSession):
    return create_app(session)
