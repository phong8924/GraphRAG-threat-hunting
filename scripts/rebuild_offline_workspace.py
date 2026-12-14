"""Build NEW reviewable GT/corpus/graphs from recovered originals, without E5 or LLM.

This is a BM25 source-review workspace, not a replacement for a frozen experiment.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from scripts import extract_mshta_evidence, evaluate_mshta_sigma, resolve_mshta_mitre, build_mshta_ground_truth
from threat_hunting.evidence.integrated import authentication_adapter, regsvr32_adapter, enrich_consumers, finish
from threat_hunting.evidence.process_network import read_aligned, correlate_process_network
from threat_hunting.graph import build_knowledge_graph, load_knowledge_graph
from threat_hunting.ground_truth import load_ground_truth_document
from threat_hunting.retrieval import build_retrieval_corpus, load_retrieval_corpus
from threat_hunting.sigma.process_offline import evaluate_process_rule


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def save(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")
    if read(path) != value:
        raise OSError("Read-back mismatch: " + path.name)


def rebuild(output: Path, canonical_dir: Path) -> dict:
    from scripts.offline_workspace_runtime import digest, freeze_files, verify_workspace
    output, canonical_dir = output.resolve(), canonical_dir.resolve()
    if not output.is_relative_to((ROOT / "outputs/rebuild").resolve()) or output == ROOT / "outputs/rebuild":
        raise ValueError("Use a NEW child directory of outputs/rebuild")
    if output.exists():
        raise FileExistsError(output)
    inventory = read(ROOT / "packaging/inputs.json")
    normalized = read(canonical_dir / "manifest.json")
    if (normalized["status"] != "completed" or normalized["failed_count"] or
            normalized["total_input_records"] != 29510 or normalized["total_output_events"] != 29510 or
            normalized["total_dropped_records"] != 0):
        raise ValueError("Require complete selected normalization, with no dropped records")
    by_name = {row["source_filename"]: row for row in normalized["files"]}
    for entry in inventory["inputs"]:
        path = ROOT / entry["path"]
        if not path.resolve().is_relative_to(ROOT / "data") or digest(path) != entry["sha256"]:
            raise ValueError("Selected original changed: " + entry["filename"])
        if entry["filename"] in by_name:
            row = by_name[entry["filename"]]
            canonical = canonical_dir / row["canonical_events"]
            if not canonical.resolve().is_relative_to(canonical_dir) or digest(canonical) != row["canonical_events_sha256"] or row["source_sha256"] != entry["sha256"]:
                raise ValueError("Canonical/raw binding mismatch")
            entry.update(canonical_path=canonical.relative_to(ROOT).as_posix(), canonical_sha256=row["canonical_events_sha256"])
    selected = {entry["filename"]: entry for entry in inventory["inputs"]}
    output.mkdir(parents=True, exist_ok=False)
    save(output / "input_inventory.json", inventory)
    def path(name: str) -> Path:
        return ROOT / selected[name]["path"]
    def canonical(name: str) -> Path:
        return ROOT / selected[name]["canonical_path"]
    def provenance(sid: str) -> list[dict]:
        return [{"input_id": "recovered-original-" + str(i), "input_type": "recovered_public_input",
                 "path": entry["path"], "schema_version": "source-bytes/v1", "sha256": entry["sha256"], "scenario_id": sid}
                for i, entry in enumerate(inventory["inputs"])]
    # The complete authentication survey includes view deduplication and safe ATT&CK resolution.
    subprocess.run([sys.executable, "-B", str(ROOT / "scripts/build_authentication_gap.py"),
                    "--inventory", str(output / "input_inventory.json"), "--output", str(output / "authentication")],
                   cwd=ROOT, check=True)
    auth = output / "authentication"
    techniques = read(auth / "mitre_resolution.json")["techniques"]
    authentication = authentication_adapter(*[read(auth / name) for name in (
        "authentication_survey.json", "authentication_correlation.json", "password_spraying_candidates.json",
        "logon_investigation.json", "sigma_rc4_evaluation.json", "scenario_ground_truth.json")],
        techniques, provenance("purplesharp-ad"))
    # This value is derived from the new complete survey, rather than a dataset-specific constant.
    authentication["summary"]["observed_behavior"][1] = (
        f"Observed {read(auth / 'logon_investigation.json')['success_count']} successful logons; same-name associations and privileges are context only.")
    regname = "empire_launcher_sct_regsvr32_2020-07-21232741.json"
    rows, stats = read_aligned(path(regname), canonical(regname), selected[regname]["sha256"], selected[regname]["canonical_sha256"])
    correlation = correlate_process_network(rows)
    sigma = [evaluate_process_rule(path(name), rows) for name in (
        "proc_creation_win_regsvr32_http_ip_pattern.yml", "proc_creation_win_regsvr32_susp_child_process.yml", "proc_creation_win_regsvr32_susp_parent.yml")]
    save(output / "regsvr32_survey.json", {"stats": stats, "correlation": correlation, "sigma": sigma})
    regsvr32 = regsvr32_adapter(correlation, sigma, techniques, provenance("regsvr32-c2"))
    mshta_name = "cmd_mshta_vbscript_execute_psh_2020-10-2202580804.json"
    evidence, review, resolution = [output / (name + ".json") for name in ("mshta_evidence", "mshta_sigma", "mshta_mitre")]
    extract_mshta_evidence.run_extraction(canonical(mshta_name), canonical_dir / "canonical_schema.json", evidence)
    evaluate_mshta_sigma.run_review(rule_paths=[path(name) for name in (
        "proc_creation_win_mshta_susp_child_processes.yml", "proc_creation_win_mshta_susp_execution.yml")],
        canonical_events_path=canonical(mshta_name), canonical_schema_path=canonical_dir / "canonical_schema.json",
        evidence_path=evidence, output_path=review)
    resolve_mshta_mitre.run_resolution(sigma_input=review, mitre_bundle=path("enterprise-attack.json"),
        manifest_path=ROOT / "configs/knowledge/mitre_enterprise_attack.json", output_path=resolution,
        scenario_id="mshta-powershell", overwrite=False)
    config = deepcopy(read(ROOT / "configs/ground_truth/mshta_powershell.json"))
    config["scenario"]["description"] = "cmd.exe launched mshta.exe, which launched PowerShell with Get-Service sysmon; completion, output and service state are unverified."
    config["summary"]["observed_behavior"][-1] = "PowerShell was launched with -noexit -command Get-Service sysmon; cmdlet completion and service state are not established."
    config["summary"]["limitations"].extend([
        "The full raw file includes conhost, temporary-file deletion and event-log clearing outside the two process-creation groups; no destructive intent is established.",
        "Source clock conflicts are preserved; no timezone correction or physical attack duration is inferred."])
    config_path = output / "mshta_build_config.json"
    save(config_path, config)
    mshta_path = output / "mshta_ground_truth_core.json"
    build_mshta_ground_truth.build_document(scenario_evidence_path=evidence, sigma_review_path=review,
        mitre_resolution_path=resolution, build_config_path=config_path, output_path=mshta_path,
        expected_scenario_evidence_sha256=digest(evidence), expected_sigma_review_sha256=digest(review),
        expected_mitre_resolution_sha256=digest(resolution), expected_build_config_sha256=digest(config_path), overwrite=False)
    mshta = read(mshta_path)
    mshta["schema_version"] = "scenario-ground-truth/v3"
    mshta["input_provenance"].extend(provenance("mshta-powershell"))
    docs = {"purplesharp-ad": authentication, "mshta-powershell": mshta, "regsvr32-c2": regsvr32}
    consumers, counts = {}, {}
    for sid, document in docs.items():
        document = finish(document)
        directory = output / "consumers" / sid
        gt = directory / "scenario_ground_truth.json"
        save(gt, document)
        load_ground_truth_document(gt)
        corpus = build_retrieval_corpus(document, source_ground_truth_path=gt.relative_to(ROOT).as_posix(), source_ground_truth_sha256=digest(gt))
        graph = build_knowledge_graph(document, ground_truth_path=gt.relative_to(ROOT).as_posix(), ground_truth_sha256=digest(gt))
        enrich_consumers(document, corpus, graph)
        save(directory / "retrieval_corpus.json", corpus)
        save(directory / "knowledge_graph.json", graph)
        load_retrieval_corpus(directory / "retrieval_corpus.json")
        load_knowledge_graph(directory / "knowledge_graph.json")
        consumers[sid] = {kind: (directory / name).relative_to(ROOT).as_posix() for kind, name in (
            ("gt_path", "scenario_ground_truth.json"), ("corpus_path", "retrieval_corpus.json"), ("graph_path", "knowledge_graph.json"))}
        counts[sid] = {"evidence_groups": len(document["evidence"]), "chunks": len(corpus["chunks"]), "nodes": len(graph["nodes"]), "edges": len(graph["edges"])}
    files = [ROOT / entry["path"] for entry in inventory["inputs"]]
    files.extend([canonical_dir / "manifest.json", canonical_dir / "canonical_schema.json",
        ROOT / "packaging/inputs.json", ROOT / "configs/knowledge/mitre_enterprise_attack.json",
        ROOT / "configs/knowledge/derived/win_security_password_spray_correlation.yml"])
    files.extend(p for p in output.rglob("*") if p.is_file())
    files.extend(canonical_dir / item["canonical_events"] for item in normalized["files"])
    manifest = {"schema_version": "offline-source-workspace/v1", "purpose": "offline_source_review", "profile_id": "offline-source-" + output.name,
        "generation_disabled": True, "benchmark_certified": False, "retrieval_method": "bm25/v1", "cti_available": False,
        "consumers": consumers, "counts": counts, "files_sha256": freeze_files(files), "review_status": "pending_human_review"}
    manifest_path = output / "workspace_manifest.json"
    save(manifest_path, manifest)
    verify_workspace(manifest_path)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--canonical-dir", required=True, type=Path)
    args = parser.parse_args()
    result = rebuild(args.output, args.canonical_dir)
    print(json.dumps({"status": "passed", "counts": result["counts"], "llm_calls": 0}))
