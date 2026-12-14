"""Validate auditable claim judgments and calculate the frozen v15 metrics."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
import re

RELATIONS = {
    "answer_vs_reference": ("answer", "reference"),
    "reference_vs_answer": ("reference", "answer"),
    "reference_vs_context": ("reference", "context"),
    "answer_vs_context": ("answer", "context"),
}
VERDICTS = {"entailed", "contradicted", "not_supported", "uncertain"}
METRICS = ("answer_f1", "retrieved_context_claim_recall", "answer_faithfulness")


def text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def claimset_hash(claims: list[dict]) -> str:
    return text_hash(json.dumps(claims, ensure_ascii=False, sort_keys=True, separators=(",", ":")))


def checked_claims(claims, source: str, *, allow_empty: bool = False) -> list[dict]:
    if not isinstance(claims, list) or (not claims and not allow_empty):
        raise ValueError("Expected a list of atomic claims")
    ids, texts, checked = set(), set(), []
    for c in claims:
        if not isinstance(c, dict):
            raise ValueError("Every claim must be an object")
        identifier = c.get("id")
        text, quote = c.get("text"), c.get("source_quote")
        if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", identifier) or identifier in ids:
            raise ValueError(f"Invalid or duplicate claim ID: {identifier}")
        if not isinstance(text, str) or not text.strip() or not isinstance(quote, str) or not quote.strip() or quote not in source:
            raise ValueError(f"Missing text or exact claim anchor: {identifier}")
        folded = " ".join(text.casefold().split())
        if folded in texts:
            raise ValueError(f"Duplicate claim text: {identifier}")
        ids.add(identifier)
        texts.add(folded)
        start = source.index(quote)
        checked.append({"id": identifier, "text": text, "source_quote": quote, "source_start": start,
                        "source_end": start + len(quote)})
    return checked


def verified_decisions(entries, claims: list[dict], target: str) -> list[dict]:
    if not isinstance(entries, list):
        raise ValueError("Comparison judgments must be a list")
    ids = {c["id"]: c for c in claims}
    found = {}
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("Every judgment must be an object")
        key, verdict = item.get("claim_id"), item.get("verdict")
        if key not in ids or key in found or verdict not in VERDICTS:
            raise ValueError(f"Invalid, duplicate, or extra claim judgment: {key}")
        rationale, quotes = item.get("rationale"), item.get("evidence", [])
        if not isinstance(rationale, str) or not rationale.strip() or not isinstance(quotes, list):
            raise ValueError(f"Missing rationale or invalid evidence: {key}")
        if verdict in {"entailed", "contradicted"} and not quotes:
            raise ValueError(f"Verdict requires verbatim evidence: {key}")
        evidence = []
        for quote in quotes:
            if not isinstance(quote, str) or not quote.strip() or quote not in target:
                raise ValueError(f"Evidence quote is absent from the comparison source: {key}")
            start = target.index(quote)
            evidence.append({"quote": quote, "start": start, "end": start + len(quote)})
        found[key] = {"claim": ids[key], "verdict": verdict, "rationale": rationale, "evidence": evidence}
    if set(found) != set(ids):
        raise ValueError("Judgments do not cover the entire claim set")
    return [found[c["id"]] for c in claims]


def fraction(entries: list[dict]) -> dict:
    votes = Counter(x["verdict"] for x in entries)
    unknown = votes["uncertain"]
    denominator, numerator = len(entries), votes["entailed"]
    return {
        "value": None if unknown or not denominator else numerator / denominator,
        "status": "needs_review" if unknown else "not_applicable_no_claims" if not denominator else "scored",
        "numerator": numerator, "denominator": denominator, "uncertain": unknown,
    }


def grade_pair(row: dict, ref: dict | None = None, judgment: dict | None = None) -> tuple[dict, list[dict]]:
    """Consume independent semantic decisions. This function never infers entailment."""
    sources = {"reference": row["reference"], "answer": row.get("answer"), "context": row.get("context")}
    responded = sources["answer"] is not None
    scope = row["context_scope"]
    answer_status = "not_applicable_no_response"
    missing_context = "missing_exact_context"
    metrics = {
        "answer_f1": {"value": None, "status": "pending_judgment"} if responded else {
            "value": 0.0, "status": "zero_no_response"},
        "retrieved_context_claim_recall": {"value": None,
            "status": "pending_judgment" if sources["context"] is not None else missing_context},
        "answer_faithfulness": {"value": None,
            "status": (answer_status if not responded else missing_context if sources["context"] is None
                       else "pending_judgment")},
    }
    record = {**{k: row[k] for k in ("question_id", "scenario_id", "branch", "validator_status", "context_scope")},
              "context_status": "hash_verified" if sources["context"] is not None else missing_context,
              "answer_sha256": text_hash(sources["answer"]) if responded else None,
              "evidence_sha256": text_hash(sources["context"]) if sources["context"] is not None else None,
              "reference_sha256": text_hash(sources["reference"]),
              "responded": responded, "metrics": metrics}
    if judgment is None:
        return record, []
    if ref is None:
        raise ValueError("Judgment needs the common reference claim set")
    claims_by_source = {"reference": ref["claims"]}
    if responded:
        claims_by_source["answer"] = checked_claims(judgment["answer_claims"], sources["answer"], allow_empty=True)
    elif judgment.get("answer_claims"):
        raise ValueError("No answer claims may be supplied for a stopped pair")

    metadata = judgment.get("judge")
    if (not isinstance(metadata, dict) or metadata.get("kind") not in {"human", "model", "synthetic"}
            or not isinstance(metadata.get("name"), str) or not metadata["name"].strip()):
        raise ValueError("Missing reviewer or model provenance")
    expected_hashes = {"reference_claim_set_sha256": ref["claim_set_sha256"],
                       "answer_sha256": record["answer_sha256"], "evidence_sha256": record["evidence_sha256"],
                       "context_scope": scope}
    if any(judgment.get(k) != v for k, v in expected_hashes.items()):
        raise ValueError("Judgment does not match the frozen answer, context or reference claim set")
    comparisons = judgment["comparisons"]
    applicable = {name for name, (subject, target) in RELATIONS.items()
                  if subject in claims_by_source and sources[target] is not None}
    if not isinstance(comparisons, dict) or not comparisons.keys() <= applicable:
        raise ValueError("Judgment contains a comparison with missing inputs")
    detail = []
    rates = {}
    for name, entries in comparisons.items():
        source_kind, target_kind = RELATIONS[name]
        checked = verified_decisions(entries, claims_by_source[source_kind], sources[target_kind])
        rates[name] = fraction(checked)
        detail.extend({"question_id": row["question_id"], "branch": row["branch"], "comparison": name,
                       "claim_source": source_kind, "evidence_source": target_kind,
                       "judge": metadata, **expected_hashes, **item} for item in checked)

    precision, recall = rates.get("answer_vs_reference"), rates.get("reference_vs_answer")
    if precision is not None and recall is not None:
        p = precision["value"]
        r = recall["value"]
        if precision["status"] == "not_applicable_no_claims":
            p = 0.0
        metrics["answer_f1"] = {"value": (2 * p * r / (p + r) if p + r else 0.0)
            if p is not None and r is not None else None,
            "status": "scored" if p is not None and r is not None else "needs_review",
            "precision": precision, "recall": recall}
    if "reference_vs_context" in rates:
        metrics["retrieved_context_claim_recall"] = rates["reference_vs_context"]
    if "answer_vs_context" in rates:
        metrics["answer_faithfulness"] = rates["answer_vs_context"]
    return record, detail


def summary_rows(scores: list[dict], question_ids: set[str], *, paired: bool = False) -> list[dict]:
    rows = []
    for branch in ("rag", "graphrag"):
        selected = [r for r in scores if r["branch"] == branch and r["question_id"] in question_ids]
        if len(selected) != len(question_ids) or {r["question_id"] for r in selected} != question_ids:
            raise ValueError("Aggregation must contain one row per question and branch")
        output = {"cohort": "paired_responded" if paired else "whole_system", "branch": branch,
                  "questions": len(selected), "responses": sum(r["responded"] for r in selected),
                  "stops": sum(not r["responded"] for r in selected),
                  "validator_passed": sum(r["validator_status"] == "passed" for r in selected),
                  "validator_failed": sum(r["validator_status"] == "validation_failed" for r in selected)}
        for name in METRICS:
            eligible = [r["metrics"][name] for r in selected
                        if not r["metrics"][name]["status"].startswith("not_applicable")]
            values = [m["value"] for m in eligible if m["value"] is not None]
            output[f"{name}_n_applicable"] = len(eligible)
            output[f"{name}_n_scored_or_fixed"] = len(values)
            output[f"{name}_macro_mean"] = (math.fsum(values) / len(eligible)
                if eligible and len(values) == len(eligible) else None)
        rows.append(output)
    if paired:
        diff = {"cohort": "paired_responded", "branch": "graphrag_minus_rag", "questions": len(question_ids)}
        by_pair = {(r["question_id"], r["branch"]): r for r in scores}
        for name in METRICS:
            per_question = [(by_pair[q, "rag"]["metrics"][name], by_pair[q, "graphrag"]["metrics"][name])
                            for q in sorted(question_ids)]
            measurable = [(a, b) for a, b in per_question if not any(
                m["status"].startswith("not_applicable") for m in (a, b))]
            differences = [b["value"] - a["value"] for a, b in measurable
                           if a["value"] is not None and b["value"] is not None]
            diff[f"{name}_n_applicable"] = len(measurable)
            diff[f"{name}_n_scored_or_fixed"] = len(differences)
            diff[f"{name}_macro_mean"] = (math.fsum(differences) / len(measurable)
                if measurable and len(differences) == len(measurable) else None)
        rows.append(diff)
    return rows
