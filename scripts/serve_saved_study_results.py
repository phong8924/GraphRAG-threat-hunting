"""Read-only 24-branch viewer for saved DeepSeek paired study + context-budget supplement.

Zero LLM HTTP calls and zero .env / API-key dependency. Original experiment
directories, view_adjusted_results.py, and run_final.py remain untouched.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
from html import escape
import json
import os
from pathlib import Path, PureWindowsPath
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

for _var in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_HUB_DISABLE_TELEMETRY", "HF_HUB_DISABLE_IMPLICIT_TOKEN"):
    os.environ[_var] = "1"

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from threat_hunting.evaluation import experimental_comparison as p
from threat_hunting.server.experimental import ExperimentalRequest, FIXTURE_IDS, response_payload, synthetic_fixture

SUPPLEMENT_DIR = ROOT / "outputs/experiments/deepseek-auth-context-budget-20261113T014621Z"
BASELINE_DIR = ROOT / "outputs/experiments/deepseek-final-nothinking-20261112T143858Z"
CONFIG_PATH = ROOT / "configs/interactive/dashboard_live_v11.json"
PIN_PATH = ROOT / "configs/interactive/runtime_manifest_live_v10.json"
SOURCE_REVIEW_PATH = SUPPLEMENT_DIR / "source_review.json"
INVENTORY_PATH = ROOT / "configs/saved_study_viewer_v1.json"

def verify_study_integrity() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Verify saved table bindings. Source consumers are optional display resources."""
    for required in (SUPPLEMENT_DIR / "combined_results.json", SUPPLEMENT_DIR / "saved_catalog.json",
                     BASELINE_DIR / "results.json", CONFIG_PATH, PIN_PATH):
        if not required.is_file():
            raise ValueError(f"Missing saved study artifact: {required.relative_to(ROOT).as_posix()}")
    config = p._read(CONFIG_PATH)
    pin = p._read(PIN_PATH)
    if p.sha256(CONFIG_PATH) != pin["config_sha256"]:
        raise ValueError("Saved study config hash mismatch")
    inventory = p._read(INVENTORY_PATH)
    for path in (CONFIG_PATH, PIN_PATH, SUPPLEMENT_DIR / "combined_results.json",
                 SUPPLEMENT_DIR / "saved_catalog.json", BASELINE_DIR / "results.json"):
        _verified_read(path, inventory)
    combined = p._read(SUPPLEMENT_DIR / "combined_results.json")
    if p.sha256(BASELINE_DIR / "results.json") != combined["original_results_sha256"]:
        raise ValueError("Original frozen baseline results changed")
    catalog = p._read(SUPPLEMENT_DIR / "saved_catalog.json")
    if p.sha256(SUPPLEMENT_DIR / "combined_results.json") != catalog["results_sha256"]:
        raise ValueError("Adjusted combined_results/saved_catalog hash mismatch")
    if len(combined["rows"]) != 24 or len({(r["case_id"], r["branch"]) for r in combined["rows"]}) != 24:
        raise ValueError("Saved study requires 24 unique branches")
    return config, pin, combined, catalog


def study_metadata() -> dict[str, Any]:
    config, pin, combined, _ = verify_study_integrity()
    presets = {r["case_id"]: {"case_id": r["case_id"], "scenario_id": r["scenario_id"], "query": r["query"]}
               for r in combined["rows"]}
    profile_id = SUPPLEMENT_DIR.name + "-saved-view"
    return {
        "mode": "historical_replay_only",
        "runtime_mode": "saved_study_viewer",
        "saved_study_viewer": True,
        "current_source_profile": False,
        "load_latest_on_open": True,
        "generation_disabled": True,
        "saved_replay_available": True,
        "legacy_available": False,
        "benchmark_certified": False,
        "generation_preflight_certified": False,
        "human_review_required": True,
        "fallback": False,
        "automatic_retry": False,
        "maximum_llm_requests": 0,
        "llm_http_attempts": 0,
        "stopped_reason": None,
        "profile_id": profile_id,
        "gate_contract": config["gate_contract"],
        "generation_contract": config["generation_contract"],
        "validator_policy_id": config["validator_policy_id"],
        "config": config,
        "model": deepcopy(pin["model"]),
        "artifacts": deepcopy(pin["artifacts"]),
        "fixture_ids": list(FIXTURE_IDS),
        "release_limitation": (
            "Bộ 24 kết quả đã lưu (16 accepted_draft, 1 validation_failed, 7 abstain) sau điều chỉnh "
            "context cap cho đúng 2 AUTH/GraphRAG; 22 dòng gốc giữ nguyên. 0 API calls khi xem; "
            "accepted_draft không phải semantic accuracy."
        ),
        "presets": list(presets.values()),
        "artifact_profiles": [
            {"id": profile_id, "label": "Đã lưu · 24 nhánh DeepSeek (sau điều chỉnh context cap)"}
        ],
    }


def _checked_path(relative: str) -> Path:
    if (not isinstance(relative, str) or not relative or PureWindowsPath(relative).drive
            or relative.startswith(("/", "\\"))):
        raise ValueError("Saved study path must be relative")
    path = (ROOT / relative.replace("\\", "/")).resolve()
    if not path.is_relative_to(ROOT.resolve()):
        raise ValueError("Saved study path escapes repository")
    return path


def _verified_read(path: Path, inventory: dict) -> dict:
    relative = path.resolve().relative_to(ROOT.resolve()).as_posix()
    expected = inventory["files_sha256"].get(relative)
    if not expected or not path.is_file() or p.sha256(path) != expected:
        raise ValueError("Saved artifact missing or hash mismatch: " + relative)
    return p._read(path)


def _pointer_value(document: Any, pointer: str) -> Any:
    if not isinstance(pointer, str) or (pointer and not pointer.startswith("/")):
        raise ValueError("Invalid source receipt pointer")
    for raw in pointer.split("/")[1:]:
        key = raw.replace("~1", "/").replace("~0", "~")
        document = document[int(key)] if isinstance(document, list) else document[key]
    return document


def _rebuild_branch_context(row: dict[str, Any], config: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Project recorded source objects; never rerun retrieval, E5, gate or validator."""
    inventory = p._read(INVENTORY_PATH)
    key = f"{row['case_id']}_{row['branch']}"
    directory = _checked_path(row["response_path"]).parent if row.get("response_path") else BASELINE_DIR / key
    artifacts: dict[str, Any] = {}
    for name in ("scope", "gate", "eligibility"):
        path = directory / (name + (".json" if name == "scope" else "_receipt.json"))
        if path.is_file():
            data = _verified_read(path, inventory)
            artifacts[name] = data.get("decision_metadata", data)
    receipt_path = directory / "evidence_contract_receipt.json"
    receipt = _verified_read(receipt_path, inventory) if receipt_path.is_file() else {}
    context: dict[str, Any] = {"scenario_id": row["scenario_id"], "source_ground_truth": {},
        "retrieval": {"hits": []}, "traversal": {"nodes": [], "edges": []},
        "display_projection": "Recorded source objects only; not the exact serialized historical context or a rerun."}
    documents: dict[str, dict] = {}
    try:
        bindings = receipt.get("source_bindings", {})
        gt = bindings.get("gt_path")
        if gt:
            context["source_ground_truth"] = {**gt, "scenario_id": row["scenario_id"]}
        for ref in receipt.get("evidence", []):
            field = ref["consumer"]
            if field not in documents:
                binding = bindings[field]
                path = _checked_path(binding["path"])
                if not path.is_file() or p.sha256(path) != binding["sha256"]:
                    raise ValueError("Recorded source consumer unavailable")
                documents[field] = p._read(path)
            item = _pointer_value(documents[field], ref["json_pointer"])
            if hashlib.sha256(p.canonical_bytes(item)).hexdigest() != ref["object_sha256"]:
                raise ValueError("Recorded source object hash mismatch")
            kind = ref["origin"]["kind"]
            if item.get(kind + "_id") != ref["origin"]["item_id"]:
                raise ValueError("Recorded source identity mismatch")
            if kind == "chunk":
                context["retrieval"]["hits"].append({"chunk": deepcopy(item)})
            elif kind in {"node", "edge"}:
                context["traversal"]["nodes" if kind == "node" else "edges"].append(deepcopy(item))
        from threat_hunting.evaluation.evidence_contract import project_evidence
        artifacts["evidence_contract"] = project_evidence(context)
        available = bool(context["traversal"]["nodes"])
        artifacts["graph_availability"] = {"status": "available" if available else "unavailable",
            "message": "Đồ thị từ source receipts đã lưu; không chạy lại retrieval/gate." if available else
                "Nhánh đã lưu không có graph nodes trong source receipts; vẫn hiển thị kết quả gốc."}
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        context.update(retrieval={"hits": []}, traversal=None)
        artifacts["graph_availability"] = {"status": "unavailable", "message":
            "Thiếu hoặc sai hash tài nguyên nguồn cục bộ. Đồ thị không khả dụng; vẫn giữ câu trả lời và diagnostic đã lưu. Không tải E5 hoặc gọi LLM."}
    return {"context": context}, artifacts


def load_saved_branch(case_id: str, branch: str) -> dict[str, Any]:
    try:
        config, _, combined, catalog = verify_study_integrity()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise HTTPException(409, str(exc)) from exc
    key = f"{case_id}_{branch}"
    row = next((r for r in combined["rows"] if f"{r['case_id']}_{r['branch']}" == key), None)
    if row is None:
        raise HTTPException(404, "Unknown study case_id or branch")
    try:
        prepared, artifacts = _rebuild_branch_context(row, config)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise HTTPException(409, "Saved receipt integrity check failed") from exc
    meta = study_metadata()
    adjusted = bool(row.get("context_budget_adjusted"))
    source_run = SUPPLEMENT_DIR.name if adjusted else BASELINE_DIR.name
    source_manifest = "configs/interactive/runtime_manifest_live_v10.json" if adjusted else "configs/interactive/runtime_manifest_live_v9.json"
    caption = source_run + (" · sau điều chỉnh context cap 262144 → 278528 byte" if adjusted else " · ngân sách context gốc")

    entry = catalog["entries"].get(key)
    if entry is not None:
        resp_file = _checked_path(entry["path"])
        if not resp_file.is_relative_to(ROOT.resolve()) or not resp_file.is_file() or p.sha256(resp_file) != entry["sha256"]:
            raise HTTPException(409, "Saved response file missing or hash mismatch")
        try:
            response = _verified_read(resp_file, p._read(INVENTORY_PATH))
        except (OSError, ValueError) as exc:
            raise HTTPException(409, "Saved response file missing or hash mismatch") from exc
        if response.get("outcome") != "accepted_draft" or response.get("validation", {}).get("status") != "passed":
            raise HTTPException(409, "Accepted response binding failed")
        original_prov = deepcopy(response.get("provenance") or {})
        response.update(
            context=prepared["context"],
            messages=artifacts.get("messages"),
            evidence_contract=artifacts.get("evidence_contract"),
            configuration=meta,
            display_origin="saved",
            display_compact=False,
        )
        response["provenance"] = {
            **original_prov,
            "mode": "saved_experimental_replay",
            "source_execution_mode": original_prov.get("mode", "current_source_paired_run"),
            "source_generation_profile": caption,
            "source_run_id": entry["run_id"],
            "context_budget_adjusted": adjusted,
            "historical_validator_policy": {"policy_id": config["validator_policy_id"]},
            "historical_llm_http_attempts": row["llm_http_attempts"],
            "historical_messages_sha256": row.get("messages_sha256"),
            "llm_http_attempts": 0,
            "new_api_calls_for_view": 0,
            "source_response_sha256": entry["sha256"],
            "source_runtime_manifest": entry["source_manifest"],
            "application_context_cap_at_generation": 278528 if adjusted else 262144,
            "messages_cap_at_generation": 294912,
        }
    else:
        branch_dir = BASELINE_DIR / key
        resp_file = branch_dir / "response.json"
        if resp_file.is_file():
            try:
                response = _verified_read(resp_file, p._read(INVENTORY_PATH))
            except (OSError, ValueError) as exc:
                raise HTTPException(409, "Saved response file missing or hash mismatch") from exc
            original_prov = deepcopy(response.get("provenance") or {})
            response.update(
                report=None,
                context=prepared["context"],
                messages=artifacts.get("messages"),
                evidence_contract=artifacts.get("evidence_contract"),
                configuration=meta,
                display_origin="saved",
                display_compact=False,
            )
            response["provenance"] = {
                **original_prov,
                "mode": "saved_experimental_replay",
                "source_generation_profile": caption,
                "source_run_id": source_run,
                "context_budget_adjusted": False,
                "historical_validator_policy": {"policy_id": config["validator_policy_id"]},
                "historical_llm_http_attempts": row["llm_http_attempts"],
                "historical_messages_sha256": row.get("messages_sha256"),
                "llm_http_attempts": 0,
                "new_api_calls_for_view": 0,
                "source_response_sha256": p.sha256(resp_file),
                "source_runtime_manifest": source_manifest,
            }
        else:
            req_model = ExperimentalRequest(query=row["query"], scenario_id=row["scenario_id"], branch=row["branch"])
            response = response_payload(
                req_model,
                deepcopy(row),
                artifacts,
                meta,
                {
                    "mode": "saved_experimental_replay",
                    "source_generation_profile": caption,
                    "source_run_id": source_run,
                    "context_budget_adjusted": False,
                    "historical_validator_policy": {"policy_id": config["validator_policy_id"]},
                    "historical_llm_http_attempts": row["llm_http_attempts"],
                    "historical_messages_sha256": row.get("messages_sha256"),
                    "llm_http_attempts": 0,
                    "new_api_calls_for_view": 0,
                    "source_runtime_manifest": source_manifest,
                },
            )
            response["display_origin"] = "saved"
            response["display_compact"] = False

    if key == "AUTH-DIRECT_graphrag" and SOURCE_REVIEW_PATH.is_file():
        response["source_review"] = _verified_read(SOURCE_REVIEW_PATH, p._read(INVENTORY_PATH))
    response["graph_availability"] = artifacts.get("graph_availability")
    response["provenance"]["context_display_scope"] = "receipt_source_projection; no reevaluation"
    return deepcopy(response)


def create_saved_study_app() -> FastAPI:
    app = FastAPI(title="Saved 24-branch DeepSeek study viewer", docs_url=None, redoc_url=None)

    def _check_profile(profile: str | None) -> None:
        expected = SUPPLEMENT_DIR.name + "-saved-view"
        if profile not in {None, expected}:
            raise HTTPException(422, "Unknown saved study profile")

    @app.get("/experimental-api/config")
    def get_config(profile: str | None = None) -> dict[str, Any]:
        _check_profile(profile)
        try:
            return study_metadata()
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/experimental-api/recent")
    def get_recent(request: Request, profile: str | None = None) -> dict[str, Any] | None:
        _check_profile(profile)
        _, _, combined, _ = verify_study_integrity()
        rows = combined["rows"]
        if not rows:
            return None
        cookie_key = request.cookies.get("saved_adjusted_case", "PS-DIRECT_graphrag")
        selected = next((r for r in rows if f"{r['case_id']}_{r['branch']}" == cookie_key), rows[0])
        return load_saved_branch(selected["case_id"], selected["branch"])

    @app.get("/experimental-api/saved")
    def get_saved(case_id: str, branch: str, profile: str | None = None) -> dict[str, Any]:
        _check_profile(profile)
        return load_saved_branch(case_id, branch)

    @app.get("/experimental-api/fixture")
    def get_fixture(outcome: str) -> dict[str, Any]:
        try:
            return synthetic_fixture(outcome, study_metadata())
        except KeyError as exc:
            raise HTTPException(404, "Unknown labeled fixture") from exc

    @app.post("/experimental-api/hunt")
    def post_hunt() -> None:
        raise HTTPException(409, "Trình xem kết quả đã lưu: generation bị tắt (0 API calls mới). Chọn câu hỏi và bấm xem bản lưu.")

    @app.get("/view/{case_id}/{branch}")
    def select_view(case_id: str, branch: str) -> RedirectResponse:
        _, _, combined, _ = verify_study_integrity()
        key = f"{case_id}_{branch}"
        if not any(f"{r['case_id']}_{r['branch']}" == key for r in combined["rows"]):
            raise HTTPException(404, "Unknown study case_id or branch")
        redirect = RedirectResponse(f"/?saved={case_id}&branch={branch}", status_code=303)
        redirect.set_cookie("saved_adjusted_case", key, httponly=True, samesite="strict")
        return redirect

    @app.get("/results", response_class=HTMLResponse)
    def results_catalog() -> str:
        _, _, combined, _ = verify_study_integrity()
        review_doc = _verified_read(SOURCE_REVIEW_PATH, p._read(INVENTORY_PATH)) if SOURCE_REVIEW_PATH.is_file() else None
        rows_html = []
        for r in combined["rows"]:
            cid = r["case_id"]
            br = r["branch"]
            outcome = r["outcome"]
            badge_cls = (
                "badge-ok" if outcome == "accepted_draft"
                else "badge-err" if outcome == "validation_failed"
                else "badge-warn"
            )
            tokens = (r.get("provider_usage") or {}).get("total_tokens", "—")
            note = ""
            if review_doc and cid == review_doc.get("case_id") and br == review_doc.get("branch"):
                note = f"Source review: {review_doc.get('separate_review_status')}"
            href = f"/?saved={escape(cid)}&branch={escape(br)}"
            rows_html.append(
                f"<tr>"
                f"<td><code>{escape(cid)}</code></td>"
                f"<td><code>{escape(br.upper())}</code></td>"
                f"<td>{escape(r['scenario_id'])}</td>"
                f"<td><span class='badge {badge_cls}'>{escape(outcome)}</span></td>"
                f"<td>{escape(str(tokens))}</td>"
                f"<td>{escape(note)}</td>"
                f"<td><a class='btn' href='{href}'>Mở trên Dashboard 3 cột →</a></td>"
                f"</tr>"
            )
        return (
            "<!doctype html><html lang='vi'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Danh mục 24 kết quả DeepSeek đã lưu</title>"
            "<style>"
            ":root{color-scheme:dark light;--bg:#0B0E14;--card:#141923;--border:rgba(255,255,255,0.12);--text:#F3F4F6;--muted:#9CA3AF;--accent:#06B6D4}"
            "html[data-theme=light]{--bg:#ECEFF4;--card:#FFFFFF;--border:rgba(15,23,42,0.14);--text:#111827;--muted:#4B5563;--accent:#0369A1;color-scheme:light}"
            "body{margin:0;padding:24px;background:var(--bg);color:var(--text);font-family:Inter,system-ui,sans-serif;line-height:1.5}"
            ".wrap{max-width:1280px;margin:0 auto;background:var(--card);border:1px solid var(--border);border-radius:16px;padding:24px}"
            "h1{margin:0 0 8px;font-size:20px}p{margin:6px 0;color:var(--muted);font-size:13px}"
            ".toolbar{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}"
            ".btn{display:inline-block;padding:6px 12px;border-radius:8px;border:1px solid var(--accent);color:var(--accent);text-decoration:none;font-size:12px;font-weight:600}"
            ".btn:hover{opacity:0.85}"
            "table{width:100%;border-collapse:collapse;margin-top:12px;font-size:12px}"
            "th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border)}"
            "th{font-size:11px;text-transform:uppercase;color:var(--muted)}"
            ".badge{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}"
            ".badge-ok{background:rgba(16,185,129,0.15);color:#34D399}"
            ".badge-err{background:rgba(239,68,68,0.15);color:#FCA5A5}"
            ".badge-warn{background:rgba(245,158,11,0.15);color:#FCD34D}"
            "html[data-theme=light] .badge-ok{color:#047857}html[data-theme=light] .badge-err{color:#B91C1C}html[data-theme=light] .badge-warn{color:#92400E}"
            ".table-wrap{overflow-x:auto}.btn{background:transparent;cursor:pointer}"
            "</style><script>function theme(value){document.documentElement.dataset.theme=value;document.documentElement.classList.toggle('dark',value==='dark');try{localStorage.setItem('soc_theme',value)}catch{}}"
            "try{theme(localStorage.getItem('soc_theme')||'dark')}catch{theme('dark')}</script></head><body><div class='wrap'>"
            "<h1>Danh mục 24 nhánh thực nghiệm DeepSeek đã lưu (0 API calls mới)</h1>"
            "<p>Gồm đủ 16 <code>accepted_draft</code>, 1 <code>validation_failed</code> (<code>NET-CORRELATE/GraphRAG</code>) và 7 <code>abstain</code>. "
            "<code>accepted_draft</code> không đồng nghĩa semantic accuracy.</p>"
            "<p>Giới hạn ngữ cảnh của cấu hình bàn giao: 278.528 byte</p>"
            "<div class='toolbar'>"
            "<button type='button' class='btn' onclick=\"theme(document.documentElement.dataset.theme==='dark'?'light':'dark')\">Đổi Sáng / Tối</button>"
            "<a class='btn' href='/'>← Mở Dashboard 3 cột</a>"
            "<a class='btn' href='/study/combined_results.csv'>Tải CSV tổng hợp 24 dòng</a>"
            "<a class='btn' href='/study/supplemental_results.csv'>Tải CSV bổ sung 2 dòng</a>"
            "<a class='btn' href='/study/report.md'>Xem báo cáo Markdown</a>"
            "</div>"
            "<div class='table-wrap'><table><thead><tr><th>Case</th><th>Nhánh</th><th>Kịch bản</th><th>Kết quả</th><th>Tổng Tokens</th><th>Ghi chú provenance / review</th><th>Thao tác</th></tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody></table></div></div></body></html>"
        )

    @app.get("/study/{name}")
    def download_study_file(name: str) -> FileResponse:
        if name not in {"supplemental_results.json", "supplemental_results.csv", "combined_results.json", "combined_results.csv", "report.md"}:
            raise HTTPException(404, "Unknown study artifact")
        path = SUPPLEMENT_DIR / name
        inventory = p._read(INVENTORY_PATH)
        if p.sha256(path) != inventory["files_sha256"].get(path.relative_to(ROOT).as_posix()):
            raise HTTPException(409, "Saved download artifact hash mismatch")
        return FileResponse(path)

    app.mount("/", StaticFiles(directory=ROOT / "frontend/dist", html=True), name="saved-study-frontend")
    return app


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8035)
    parser.add_argument("--check", action="store_true", help="Verify saved study integrity only; do not start HTTP server")
    args = parser.parse_args()
    try:
        _, _, combined, catalog = verify_study_integrity()
    except Exception as exc:
        parser.exit(1, f"Saved study viewer unavailable: {type(exc).__name__}: {exc}\n")
    if args.check:
        print(f"SAVED_STUDY_VIEWER_READY; rows={len(combined['rows'])}; accepted={len(catalog['entries'])}; 0 LLM calls")
        return
    import uvicorn
    print(f"SAVED STUDY VIEWER (24 branches · 0 API calls) · http://127.0.0.1:{args.port}/results", flush=True)
    uvicorn.run(create_saved_study_app(), host="127.0.0.1", port=args.port, log_level="info")


if __name__ == "__main__":
    main()
