"""Generate a new viewer evidence export and manifest from the frozen v15 batch."""
from __future__ import annotations

import argparse
from contextlib import closing
import gzip
import json
from pathlib import Path
import sqlite3

from serve_saved_study_results import KEY_FIELDS, ROOT, RUN_ID, file_sha256

SOURCE_CONFIG = ROOT / "configs/evaluation/benchmark_210_v15_viewer.json"
EVIDENCE = Path("outputs/benchmark_210") / RUN_ID / "viewer_evidence.jsonl.gz"
MANIFEST = ROOT / "configs/evaluation/benchmark_210_v15_viewer_v2.json"


def export(database: Path, evidence: Path, manifest: Path) -> None:
    original = json.loads(SOURCE_CONFIG.read_text(encoding="utf-8"))
    results = ROOT / original["results_file"]
    if file_sha256(database) != original["sqlite_sha256"] or file_sha256(results) != original["results_sha256"]:
        raise ValueError("The batch database or results differ from the original v15 pin")
    if evidence.exists() or manifest.exists():
        raise FileExistsError("Choose new export and manifest paths")
    relative_evidence = evidence.resolve().relative_to(ROOT)
    with results.open(encoding="utf-8-sig") as handle:
        rows = [json.loads(line) for line in handle if line.strip()]
    by_pair = {(row["question_id"], row["branch"]): row for row in rows}
    if len(rows) != 420 or len(by_pair) != 420:
        raise ValueError("Expected 420 unique v15 result pairs")
    exported = []
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        stop = conn.execute("SELECT value FROM run_meta WHERE key='stop_reason'").fetchone()
        result_rows = conn.execute(
            "SELECT question_id, branch, result_json FROM branch_results WHERE run_id=?", (RUN_ID,)
        ).fetchall()
        if stop != ("complete",) or len(result_rows) != 420 or {
            (qid, branch): json.loads(raw) for qid, branch, raw in result_rows
        } != by_pair:
            raise ValueError("The complete original database and the exported results must agree")
        receipts = conn.execute(
            """SELECT question_id, branch, status, reason, context_sha256, messages_sha256,
                      retrieval_sha256, evidence_contract_sha256, receipt_json
               FROM preflight_pairs WHERE run_id=? ORDER BY question_id, branch""", (RUN_ID,)
        )
        seen = set()
        for qid, branch, status, reason, context, messages, retrieval, contract, raw in receipts:
            key = (qid, branch)
            row = by_pair[key]
            receipt = json.loads(raw)
            hashes = dict(zip(KEY_FIELDS, (context, messages, retrieval), strict=True))
            if key in seen or (receipt["question_id"], receipt["branch"]) != key or any(
                row[field] != value or receipt[field] != value for field, value in hashes.items()
            ):
                raise ValueError(f"Inconsistent preflight receipt for {key}")
            seen.add(key)
            exported.append({"question_id": qid, "branch": branch, "status": status, "reason": reason,
                             **hashes, "evidence_contract_sha256": contract,
                             "final_context_evidence": receipt["final_context_evidence"]})
        if seen != by_pair.keys():
            raise ValueError("Expected one evidence receipt for every v15 result pair")
    with evidence.open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
        for receipt in exported:
            compressed.write((json.dumps(receipt, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
    config = {k: v for k, v in original.items() if k not in {"sqlite_file", "sqlite_sha256"}}
    config.update(schema_version="saved-benchmark-viewer/v2",
                  source_sqlite_sha256=original["sqlite_sha256"],
                  evidence_file=relative_evidence.as_posix(),
                  evidence_sha256=file_sha256(evidence))
    with manifest.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(config, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--evidence", type=Path, default=ROOT / EVIDENCE)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    args = parser.parse_args()
    export(args.database, args.evidence, args.manifest)
    print("EXPORTED_V15_VIEWER; pairs=420; 0 LLM calls")


if __name__ == "__main__":
    main()

