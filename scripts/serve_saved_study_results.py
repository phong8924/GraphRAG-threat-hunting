"""Serve the completed benchmark v15 on the existing read-only results dashboard."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import gzip
import hashlib
from html import escape
import json
from pathlib import Path
import re
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "configs/evaluation/benchmark_210_v15_viewer_v2.json"
DIST = ROOT / "frontend/dist"
CATALOG_ASSETS = ROOT / "frontend/saved-results"
RUN_ID = "benchmark-210-evidence-20261130-v15"
BRANCHES = ("rag", "graphrag")
SCENARIOS = {
    "PS": ("mshta-powershell", "PowerShell qua MSHTA"),
    "AUTH": ("purplesharp-ad", "Xác thực Active Directory"),
    "NET": ("regsvr32-c2", "Kết nối mạng Regsvr32"),
}
KEY_FIELDS = ("context_sha256", "messages_sha256", "retrieval_sha256")


def file_sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def pinned_file(config: dict, kind: str) -> Path:
    path = (ROOT / config[f"{kind}_file"]).resolve()
    if not path.is_relative_to(ROOT.resolve()) or file_sha256(path) != config[f"{kind}_sha256"]:
        raise ValueError(f"Saved benchmark {kind} file hash mismatch")
    return path


@dataclass(frozen=True)
class SavedBenchmark:
    rows: dict[tuple[str, str], dict]
    labels: dict[str, str]
    evidence: dict[tuple[str, str], dict]

    @classmethod
    def load(cls) -> SavedBenchmark:
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
        if config["run_id"] != RUN_ID or config["schema_version"] != "saved-benchmark-viewer/v2":
            raise ValueError("Expected the saved benchmark v15 profile")
        labels = config["type_labels"]
        expected = {f"{prefix}-{n:03d}" for prefix in SCENARIOS for n in range(1, 71)}
        if labels.keys() != expected or any(not isinstance(v, str) or not v.strip() for v in labels.values()):
            raise ValueError("Expected the original question type for each of the 210 IDs")
        results, evidence = pinned_file(config, "results"), pinned_file(config, "evidence")
        rows = {}
        with results.open(encoding="utf-8-sig") as handle:
            for line in handle:
                if not line.strip():
                    continue
                row = json.loads(line)
                key = (row["question_id"], row["branch"])
                if key in rows or key[0] not in expected or key[1] not in BRANCHES:
                    raise ValueError(f"Invalid or duplicate saved pair: {key}")
                prefix = key[0].split("-", 1)[0]
                if (row["run_id"], row["mode"], row["scenario_id"]) != (RUN_ID, "live", SCENARIOS[prefix][0]):
                    raise ValueError(f"Incorrect run or scenario for {key}")
                rows[key] = row
        if set(rows) != {(q, b) for q in expected for b in BRANCHES}:
            raise ValueError("Expected all 420 v15 question and branch pairs")
        if any(rows[q, "rag"]["question"] != rows[q, "graphrag"]["question"] for q in expected):
            raise ValueError("The two branches must have the same question text")
        preflight = {}
        with gzip.open(evidence, "rt", encoding="utf-8") as handle:
            for line in handle:
                receipt = json.loads(line)
                key = (receipt["question_id"], receipt["branch"])
                if key in preflight or key not in rows:
                    raise ValueError(f"Invalid or duplicate evidence pair: {key}")
                preflight[key] = receipt
        if preflight.keys() != rows.keys():
            raise ValueError("Saved JSONL and evidence pairs do not agree")
        counts: Counter = Counter()
        for key, row in rows.items():
            receipt = preflight[key]
            status, reason = receipt["status"], receipt["reason"]
            if any(receipt[k] != row[k] for k in KEY_FIELDS):
                raise ValueError(f"Preflight hash does not match {key}")
            snapshot = receipt["final_context_evidence"]
            if (len(snapshot["graph_nodes"]), len(snapshot["graph_edges"])) != (
                row["returned_graph_nodes"], row["returned_graph_edges"]
            ):
                raise ValueError(f"Saved graph counts do not match {key}")
            outcome, answer = row["outcome"], row.get("actual_answer")
            if outcome in {"answered", "validation_failed"}:
                if status != "eligible" or row.get("response_received") is not True or not isinstance(answer, str) or not answer.strip():
                    raise ValueError(f"No original answer for {key}")
            elif (outcome != "abstain_insufficient_evidence"
                  or (key[1], status, reason, row["llm_http_attempts"]) != ("graphrag", "abstain", "context_budget", 0)
                  or answer is not None or row.get("response_received") is not False):
                raise ValueError(f"Unexpected preflight stop at {key}")
            counts[key[1], outcome] += 1
        if counts != {("rag", "answered"): 164, ("rag", "validation_failed"): 46,
                      ("graphrag", "answered"): 167, ("graphrag", "validation_failed"): 29,
                      ("graphrag", "abstain_insufficient_evidence"): 14}:
            raise ValueError("Saved response/validator counts differ from the v15 collection")
        return cls(rows, labels, preflight)

    def config(self) -> dict:
        return {
            "mode": "historical_replay_only", "runtime_mode": "benchmark_v15_saved",
            "benchmark_v15_viewer": True, "saved_study_viewer": True,
            "generation_disabled": True, "maximum_llm_requests": 0, "llm_http_attempts": 0,
            "saved_replay_available": True, "legacy_available": False,
            "load_latest_on_open": False, "stopped_reason": None, "profile_id": RUN_ID,
            "presets": [{"case_id": q, "query": self.rows[q, "rag"]["question"],
                         "scenario_id": self.rows[q, "rag"]["scenario_id"]} for q in sorted(self.labels)],
        }

    def branch(self, qid: str, branch: str) -> dict:
        row = self.rows.get((qid, branch))
        if row is None:
            raise HTTPException(404, "Không tìm thấy cặp câu và nhánh trong v15")
        snapshot = self.evidence[qid, branch]["final_context_evidence"]
        raw = row.get("actual_answer")
        stopped = row["outcome"] == "abstain_insufficient_evidence"
        hits = snapshot.get("retrieval_hits") or []
        nodes, edges = snapshot.get("graph_nodes") or [], snapshot.get("graph_edges") or []
        refs, observations = snapshot.get("raw_reference_catalog") or {}, snapshot.get("source_observation_catalog") or {}
        return {
            "request": {"query": row["question"], "scenario_id": row["scenario_id"], "branch": branch},
            "outcome": row["outcome"],
            "actual_answer": raw,
            "report": parse_answer(raw),
            "benchmark_v15": {"question_id": qid, "question_type": self.labels[qid], "branch": branch,
                "context_scope": "preflight_only" if stopped else "sent_to_llm",
                "stopped_before_llm": stopped, "validator_status": row.get("validation_status")},
            "context": {"retrieval": {"hits": [{"chunk": chunk} for chunk in hits]},
                "traversal": {"nodes": nodes, "edges": edges},
                "raw_reference_catalog": refs, "source_observation_catalog": observations},
            "result": {"fallback_used": False}, "configuration": {},
            "provenance": {"mode": "benchmark_v15_saved", "source_run_id": RUN_ID,
                           "context_sha256": row["context_sha256"], "llm_http_attempts": 0},
            "display_origin": "saved", "validation": {"status": row.get("validation_status")} if raw else None,
            "evidence_contract": {"units": [chunk_unit(chunk, refs, observations) for chunk in hits]},
            "graph_availability": {"status": "available" if nodes or edges else "unavailable",
                                   "message": "Lượt này không có nút hoặc cạnh đã lưu." if not nodes and not edges else ""},
        }


def parse_answer(raw: str | None) -> dict | None:
    if raw is None:
        return None
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE)
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def chunk_unit(chunk: dict, catalog: dict, observations: dict) -> dict:
    found: set[tuple[str, str]] = set()
    visited: set[tuple[str, str]] = set()

    def visit(obj, *, resolve: bool = True):
        if isinstance(obj, dict):
            if obj.get("source_file") and obj.get("raw_record_ref"):
                found.add((obj["source_file"], obj["raw_record_ref"]))
            if resolve:
                for field, entries in (("raw_reference_key", catalog), ("source_observation_key", observations)):
                    key = obj.get(field)
                    if isinstance(key, str) and key in entries and (field, key) not in visited:
                        visited.add((field, key))
                        visit(entries[key])
            for value in obj.values():
                if isinstance(value, (dict, list)):
                    visit(value, resolve=resolve)
        elif isinstance(obj, list):
            for value in obj:
                visit(value, resolve=resolve)

    visit(chunk)
    return {
        "origin": {"kind": "chunk", "item_id": chunk["chunk_id"]},
        "source": chunk.get("source") or {},
        "status": chunk.get("status"), "text": chunk.get("content"),
        "source_references": [{"source_file": f, "raw_record_ref": r} for f, r in sorted(found)],
        "title": chunk.get("title"), "properties": {"source_object": chunk},
    }


def catalog_html(data: SavedBenchmark) -> str:
    sections = []
    for prefix, (_, title) in SCENARIOS.items():
        entries = [q for q in sorted(data.labels) if q.startswith(prefix + "-")]
        by_type: dict[str, list[str]] = {}
        for q in entries:
            by_type.setdefault(data.labels[q], []).append(q)
        groups = []
        for label, ids in sorted(by_type.items()):
            buttons_rows = []
            for q in ids:
                query = escape(data.rows[q, "rag"]["question"])
                buttons_rows.append(
                    f'<li class="question-row" data-question="{q}"><code>{q}</code><span>{query}</span>'
                    f'<div class="branch-links"><a href="/view/{q}/rag">Xem RAG</a>'
                    f'<a href="/view/{q}/graphrag">Xem GraphRAG</a></div></li>'
                )
            groups.append(
                f'<details class="question-group" data-group="{prefix}:{escape(label)}">'
                f'<summary><span>{escape(label)}</span><span class="count">{len(ids)} câu</span></summary>'
                f'<ul>{"".join(buttons_rows)}</ul></details>'
            )
        sections.append(
            f'<details class="scenario" data-group="{prefix}">'
            f'<summary><span class="scenario-name"><code>{prefix}</code> {escape(title)}</span>'
            f'<span class="count">{len(entries)} câu</span></summary>{"".join(groups)}</details>'
        )
    return f"""<!doctype html>
<html lang="vi" data-theme="dark"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kết quả benchmark v15 · SOC Threat Hunting</title>
<link rel="stylesheet" href="/results/catalog.css"><script src="/results/catalog.js" defer></script></head>
<body><main>
<header><p class="product">SOC THREAT HUNTING</p><button id="theme" type="button">Đổi sáng / tối</button></header>
<h1>Danh mục kết quả benchmark v15</h1>
<p class="coverage">210 câu · 420 lượt · 406 phản hồi LLM · 14 lượt dừng trước LLM</p>
<div class="search"><label for="query">Tìm câu hỏi</label>
<input type="search" id="query" placeholder="Nhập mã câu hoặc nội dung" autocomplete="off">
<output id="match-count" aria-live="polite">210 câu</output></div>
<p id="no-matches" hidden>Không tìm thấy câu hỏi phù hợp.</p>
<div id="catalog">{"".join(sections)}</div></main></body></html>"""


def create_saved_study_app(benchmark: SavedBenchmark | None = None) -> FastAPI:
    data = benchmark or SavedBenchmark.load()
    app = FastAPI(title="SOC Threat Hunting · benchmark v15", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def read_only_view(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'"
        )
        return response

    @app.get("/experimental-api/config")
    def get_config():
        return data.config()

    @app.get("/experimental-api/saved")
    def get_saved(case_id: str, branch: str):
        return data.branch(case_id, branch)

    @app.post("/experimental-api/hunt")
    def no_generation():
        raise HTTPException(409, "Benchmark v15 chỉ đọc kết quả đã lưu.")

    @app.get("/view/{case_id}/{branch}")
    def open_saved(case_id: str, branch: str):
        if (case_id, branch) not in data.rows:
            return RedirectResponse("/results", status_code=303)
        return RedirectResponse("/?" + urlencode({"saved": case_id, "branch": branch}), status_code=303)

    @app.get("/")
    def dashboard(saved: str | None = None, branch: str | None = None):
        if (saved, branch) not in data.rows:
            return RedirectResponse("/results", status_code=303)
        return FileResponse(DIST / "index.html", media_type="text/html")

    @app.get("/results", response_class=HTMLResponse)
    def results_catalog():
        return catalog_html(data)

    @app.get("/results/catalog.css")
    def css():
        return FileResponse(CATALOG_ASSETS / "catalog.css", media_type="text/css")

    @app.get("/results/catalog.js")
    def js():
        return FileResponse(CATALOG_ASSETS / "catalog.js", media_type="text/javascript")

    # Only the shared dashboard bundles are served. No public saved-result fixtures.
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="shared-dashboard-assets")
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8035)
    parser.add_argument("--check", action="store_true", help="Verify the stored benchmark without serving HTTP")
    args = parser.parse_args()
    try:
        data = SavedBenchmark.load()
    except (OSError, EOFError, ValueError, KeyError) as exc:
        parser.exit(1, f"Saved benchmark viewer unavailable: {exc}\n")
    if args.check:
        print(f"SAVED_BENCHMARK_V15_READY; questions={len(data.labels)}; pairs={len(data.rows)}; 0 LLM calls")
        return
    import uvicorn
    print(f"SOC THREAT HUNTING · v15 · http://127.0.0.1:{args.port}/results", flush=True)
    uvicorn.run(create_saved_study_app(data), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
