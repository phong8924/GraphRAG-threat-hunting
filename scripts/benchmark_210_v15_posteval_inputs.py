"""Read the frozen benchmark and reconstruct its message evidence without an LLM."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import sqlite3
import sys
from typing import Any
from xml.etree import ElementTree as ET
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
RUN_ID = "benchmark-210-evidence-20261130-v15"
RUN = ROOT / "outputs/benchmark_210" / RUN_ID
DEFAULT_OUT = ROOT / "outputs/benchmark_210_posteval" / f"{RUN_ID}-v1"
CONFIG = ROOT / "configs/evaluation/benchmark_210_evidence_v15.json"
BRANCHES = ("rag", "graphrag")
Pair = tuple[str, str]
HASH_FIELDS = ("context_sha256", "messages_sha256", "retrieval_sha256", "evidence_contract_sha256")
NS = {"x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
REL_ID = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
SHEET = "210 câu hỏi"


def block_network() -> None:
    def guard(event, _):
        if event in {"socket.connect", "socket.sendto", "socket.getaddrinfo", "socket.gethostbyname"}:
            raise RuntimeError(f"Offline post-evaluation forbids {event}")
    sys.addaudithook(guard)
    os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1",
                      HF_HUB_DISABLE_TELEMETRY="1", HF_HUB_DISABLE_IMPLICIT_TOKEN="1")


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def jsonl(path: Path):
    with path.open(encoding="utf-8-sig") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value: Any) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write("\n")


def readonly(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def indexed(rows, key):
    result = {}
    for row in rows:
        value = key(row)
        if value in result:
            raise ValueError(f"Duplicate primary key {value}")
        result[value] = row
    return result


def pair_key(row: dict) -> Pair:
    return (row["question_id"], row["branch"])


def workbook_rows(path: Path) -> dict[str, dict]:
    """Read the frozen worksheet without loading formulas or editing workbook parts."""
    with ZipFile(path) as archive:
        strings = ["".join(v.text or "" for v in node.findall(".//x:t", NS))
                   for node in ET.fromstring(archive.read("xl/sharedStrings.xml"))] \
            if "xl/sharedStrings.xml" in archive.namelist() else []
        sheet = next(s for s in ET.fromstring(archive.read("xl/workbook.xml")).findall("x:sheets/x:sheet", NS)
                     if s.get("name") == SHEET)
        target = next(r.get("Target") for r in ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
                      if r.get("Id") == sheet.get(REL_ID) and r.get("TargetMode") != "External")
        source = target.lstrip("/") if target.startswith("/") else posixpath.normpath("xl/" + target)
        rows = []
        for row in ET.fromstring(archive.read(source)).findall("x:sheetData/x:row", NS):
            cells = {}
            for cell in row.findall("x:c", NS):
                column = re.match(r"[A-Z]+", cell.attrib["r"])[0]
                kind, value = cell.get("t"), cell.findtext("x:v", None, NS)
                if column in {"A", "C", "F", "G", "J", "L"} and cell.find("x:f", NS) is not None:
                    raise ValueError(f"Evaluation cell {cell.attrib['r']} must be a frozen value")
                if kind == "s":
                    value = strings[int(value)] if value is not None else ""
                elif kind == "inlineStr":
                    value = "".join(t.text or "" for t in cell.findall(".//x:t", NS))
                cells[column] = (value or "").strip()
            if row.get("r") == "1":
                if (cells.get("A"), cells.get("F"), cells.get("G")) != ("Mã câu", "Câu hỏi gửi hệ thống", "Đáp án chuẩn"):
                    raise ValueError("Frozen answer sheet headers changed")
            elif cells.get("A"):
                if not cells.get("G") or not cells.get("L"):
                    raise ValueError(f"Missing reference or rubric for {cells['A']}")
                num = row.attrib["r"]
                rows.append({"question_id": cells["A"], "question_type": cells.get("C"),
                             "question": cells["F"], "reference": cells["G"], "rubric": cells["L"],
                             "reference_source_hint": cells.get("J"),
                             "locator": {"sheet": SHEET, "answer_cell": f"G{num}", "rubric_cell": f"L{num}"}})
    return indexed(rows, lambda row: row["question_id"])


@dataclass
class Inputs:
    questions: dict[str, dict]
    references: dict[str, dict]
    results: dict[Pair, dict]
    preflight: dict[Pair, dict]
    hashes: dict[str, str]


def load_inputs() -> Inputs:
    manifest = RUN / "evaluation/evaluation_manifest_v15.json"
    frozen = read_json(manifest)
    if frozen["run_id"] != RUN_ID or frozen["evaluation_boundary"]["generation_branches"] != list(BRANCHES):
        raise ValueError("Evaluation manifest belongs to a different benchmark")
    lock = frozen["frozen_inputs"]
    qpath, workbook = ROOT / lock["question_file"], ROOT / lock["answer_workbook"]
    if (digest(qpath), digest(workbook)) != (lock["question_sha256"], lock["answer_workbook_sha256"]):
        raise ValueError("Frozen question or workbook hash differs")
    questions = indexed(jsonl(qpath), lambda row: row["question_id"])
    refs = workbook_rows(workbook)
    if len(questions) != 210 or len(refs) != 210 or set(refs) != set(questions):
        raise ValueError("Workbook does not contain the exact 210 question IDs")
    if any(refs[key]["question"] != row["question"] for key, row in questions.items()):
        raise ValueError("Workbook question text differs from benchmark input")
    expected = {(qid, branch) for qid in questions for branch in BRANCHES}
    result_path, database = RUN / "results.jsonl", RUN / "batch.sqlite3"
    results = indexed(jsonl(result_path), pair_key)
    with closing(readonly(database)) as conn:
        if conn.execute("SELECT value FROM run_meta WHERE key='stop_reason'").fetchone() != ("complete",):
            raise ValueError("SQLite run is not complete")
        saved = {(q, b): json.loads(raw) for q, b, raw in conn.execute(
            "SELECT question_id,branch,result_json FROM branch_results WHERE run_id=?", (RUN_ID,))}
        preflight = {(q, b): json.loads(raw) for q, b, raw in conn.execute(
            "SELECT question_id,branch,receipt_json FROM preflight_pairs WHERE run_id=?", (RUN_ID,))}
    if not set(results) == set(saved) == set(preflight) == expected or results != saved:
        raise ValueError("SQLite, JSONL and pinned preflight do not agree on the exact 420 pairs")
    for key, row in results.items():
        q = questions[key[0]]
        rec = preflight[key]
        if (row["run_id"], row["mode"], row["question"], row["scenario_id"]) != (
            RUN_ID, "live", q["question"], q["scenario_id"]
        ) or pair_key(rec) != key:
            raise ValueError(f"Benchmark row provenance differs for {key}")
        if any(row.get(h) != rec[h] for h in HASH_FIELDS[:3]):
            raise ValueError(f"Stored generation and preflight hashes differ for {key}")
        if row.get("response_received") is True and row.get("actual_answer"):
            if rec["status"] != "eligible" or row["outcome"] not in {"answered", "validation_failed"}:
                raise ValueError(f"Response is not a terminal eligible pair at {key}")
        elif not (key[1] == "graphrag" and row["outcome"] == "abstain_insufficient_evidence"
                  and rec["status"] == "abstain" and rec["reason"] == "context_budget" and row["llm_http_attempts"] == 0):
            raise ValueError(f"Unexpected no-response outcome at {key}")
    if Counter(b for (q, b), row in results.items() if row.get("actual_answer")) != {"rag": 210, "graphrag": 196}:
        raise ValueError("Response coverage differs from the official v15 collection")
    if sum(row["outcome"] == "validation_failed" for row in results.values()) != 75:
        raise ValueError("Validation failure count differs from the official v15 collection")
    return Inputs(questions, refs, results, preflight, {
        "questions": lock["question_sha256"], "workbook": lock["answer_workbook_sha256"],
        "evaluation_manifest": digest(manifest), "results_jsonl": digest(result_path), "batch_sqlite3": digest(database),
    })


def prompt_evidence(messages: list[dict]) -> str:
    """Keep the verbatim source blocks from the hash-verified user message."""
    content = messages[1]["content"]
    begin = "=== CONTEXT PHÁP Y & TRI THỨC AN TOÀN THÔNG TIN ==="
    end = "\n\nHÃY PHÂN TÍCH VÀ XUẤT RA BÁO CÁO"
    derived = "\n[DERIVED SOURCE MEANING — exact identifiers and claim bindings]\n"
    focus = "\n[QUESTION FOCUS — derived from user request, not evaluation criteria]\n"
    first = content.index(begin)
    last = content.index(end, first)
    projection = content.rindex(derived, last)
    projection_end = content.rindex(focus, projection)
    return content[first:last] + "\n" + content[projection:projection_end]


def replay(out: Path) -> dict:
    sys.path.insert(0, str(ROOT))
    from scripts import benchmark_210_live_v15 as runner

    inputs = load_inputs()
    cfg = read_json(CONFIG)
    pin_path = RUN / "preflight/runtime_pin.json"
    pin, pre = read_json(pin_path), read_json(RUN / "preflight/preflight.json")
    if (pre["status"] != "passed" or pre["pin_sha256"] != digest(pin_path) or pin["config_sha256"] != digest(CONFIG)
            or pin["runner_sha256"] != digest(Path(runner.__file__))
            or pin["benchmark_policy_module_sha256"] != digest(Path(runner.evidence_policy.__file__))
            or pin["shared_offline_store_helper_sha256"] != digest(Path(runner.shared.__file__))):
        raise ValueError("Pinned replay runner, policy, or preflight differs")
    _, paths, bindings = runner.verify_batch_bindings(CONFIG, cfg)
    if bindings != pin["bindings"]:
        raise ValueError("Pinned replay bindings differ")
    doc = read_json(ROOT / cfg["inherited_parameters"]["gate_policy"])
    policy = {k: doc[k] for k in ("schema_version", "policy_id", "topical_relevance", "evidence_answerability")}
    pairs = runner.make_all_pairs(list(inputs.questions.values()), cfg)
    out.mkdir(parents=True, exist_ok=True)
    target = out / "replayed_contexts.sqlite3"
    # Exclusive creation prevents replacement of an earlier reconstruction.
    with target.open("xb"):
        pass
    counts = Counter()
    failures = []
    scenario_cache, backend, embeddings = {}, {"backend": None}, {}
    with closing(sqlite3.connect(target)) as conn:
        conn.execute("""CREATE TABLE contexts (
            question_id TEXT, branch TEXT, scope TEXT, context_sha256 TEXT,
            messages_sha256 TEXT, messages_bytes BLOB, failure TEXT, PRIMARY KEY(question_id,branch)
        )""")
        for seq, q, branch in pairs:
            key = (q["question_id"], branch)
            prior = inputs.preflight[key]
            scope = "sent_to_llm" if prior["status"] == "eligible" else "preflight_only_never_sent"
            failure = None
            message_bytes = None
            try:
                selected = runner.load_scenario_cache(q["scenario_id"], paths, scenario_cache, backend, embeddings)
                receipt, prepared = runner.prepare_pair(q, branch, selected["files"], selected["corpus"],
                    selected["index"], selected["backend"], cfg, policy)
                differs = [h for h in (*HASH_FIELDS, "status", "reason") if receipt.get(h) != prior.get(h)]
                if prepared is None or differs:
                    raise ValueError(f"Replay mismatch: {', '.join(differs) or 'messages unavailable'}")
                message_bytes = canonical_bytes(prepared["messages"])
                if (hashlib.sha256(message_bytes).hexdigest() != prior["messages_sha256"]
                        or hashlib.sha256(canonical_bytes(prepared["context"])).hexdigest() != prior["context_sha256"]):
                    raise ValueError("Replay object hashes do not match the pinned receipt")
                prompt_evidence(prepared["messages"])
            except (OSError, PermissionError, ValueError, RuntimeError, KeyError) as exc:
                message_bytes = None
                failure = f"{type(exc).__name__}: {str(exc)[:280]}"
                failures.append({"question_id": key[0], "branch": branch, "scope": scope, "error": failure})
            conn.execute("INSERT INTO contexts VALUES(?,?,?,?,?,?,?)", (*key, scope, prior["context_sha256"],
                prior["messages_sha256"], message_bytes, failure))
            conn.commit()
            counts[(scope, "hash_verified" if message_bytes is not None else "unavailable")] += 1
            if seq % 70 == 0:
                print(json.dumps({"replay_pair": seq, "unavailable": len(failures)}), flush=True)
    report = {"run_id": RUN_ID, "provider_http_attempts": 0, "pair_count": len(pairs),
              "input_hashes": inputs.hashes, "runtime_pin_sha256": digest(pin_path),
              "counts": [{"scope": k[0], "status": k[1], "pairs": v} for k, v in sorted(counts.items())],
              "failures": failures}
    write_json(out / "context_replay.json", report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    block_network()
    result = replay(args.output)
    print(json.dumps({k: result[k] for k in ("pair_count", "provider_http_attempts", "counts")}, ensure_ascii=False))
