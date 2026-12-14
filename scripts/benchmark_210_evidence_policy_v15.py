"""Shared evidence-admission and answer-prompt policy for benchmark v15.

Admission is based on returned, source-traceable content and topical relevance.
Query-contract/evidence-answerability rules remain diagnostics for reviewers.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any

from threat_hunting.retrieval.lexical import tokenize_retrieval_text


POLICY_ID = "source-traceable-content-and-topical-relevance/v1"
PROMPT_ID = "shared-source-grounded-partial-answer/v1"
ANSWER_INSTRUCTIONS = """
BENCHMARK ANSWER POLICY source-grounded partial answers/v1:
- Answer every part that the supplied final context supports. Bind each factual claim to an exact source reference in evidence_refs and, where applicable, in the same sentence.
- State which requested fields or conclusions the context does not establish. Do not fill an absent field with zero, null-as-fact, a guessed value, or a value from another record.
- A partial answer is valid: report supported fields and explicitly mark the remaining fields unknown. If asked whether evidence is sufficient, explain what the evidence supports, what it does not support, and why that limitation prevents the stronger conclusion.
- Similar behavior or a shared technique does not establish a shared actor, campaign, or causal relationship. State that attribution is not established unless the supplied sources directly link them.
- The context may be a retrieval slice. Do not infer that an unreturned record or value is absent from the full dataset. Preserve uncertainty and source qualifiers.
- Return only the required threat-hunting JSON object. Empty optional arrays are valid; do not invent facts to fill the schema.
""".strip()

_ID_TOKEN = re.compile(r"^(?:[a-z]{2,}-\d+|q\d+|net-\d+|auth-\d+|ps-\d+)$", re.I)
_STOP = {
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "could", "do", "does", "for", "from", "how", "in", "is", "it", "nào", "not", "of", "on", "or", "that", "the", "this", "to", "was", "what", "when", "where", "which", "who", "why", "with",
    "các", "có", "của", "đã", "để", "được", "gì", "khi", "không", "là", "nào", "này", "như", "ở", "sau", "sao", "thể", "thì", "trong", "từ", "và", "về", "với", "ý",
    "câu", "hỏi", "hãy", "một", "nêu", "phần", "bằng", "chứng", "nguồn", "bản", "ghi", "liệu", "có", "thể", "nào", "giá", "trị", "điền", "vào", "trường", "của", "việc", "giống", "mẫu", "kỹ", "thuật", "xác", "định", "cùng", "trên", "máy", "cục", "bộ",
    "event", "eventid", "id", "record", "log", "field", "source", "evidence", "value", "number", "bytes", "byte", "port", "destination", "query", "question", "report", "campaign", "local", "technique", "same",
}


def build_messages(base_messages: list[dict[str, str]]) -> list[dict[str, str]]:
    """Add one identical answer policy to the common system prompt for both branches."""
    if len(base_messages) < 2 or base_messages[0].get("role") != "system":
        raise ValueError("Expected the shared generation-contract system/user messages")
    result = [dict(message) for message in base_messages]
    result[0]["content"] = result[0]["content"].rstrip() + "\n\n" + ANSWER_INSTRUCTIONS + "\n"
    return result


def _fold(value: str) -> str:
    normalized = unicodedata.normalize("NFD", value.casefold())
    return "".join(ch for ch in normalized if unicodedata.category(ch) != "Mn").replace("đ", "d")


_STOP_FOLDED = {_fold(value) for value in _STOP}


def _meaningful_terms(text: str) -> set[str]:
    result: set[str] = set()
    for token in tokenize_retrieval_text(_fold(text)):
        if token in _STOP_FOLDED or _ID_TOKEN.fullmatch(token) or len(token) < 2:
            continue
        result.add(token)
    return result


def _collect_text(value: Any, *, parent_key: str = "") -> list[str]:
    if isinstance(value, dict):
        items: list[str] = []
        for key, child in value.items():
            key_l = str(key).casefold()
            if key_l in {"id", "node_id", "edge_id", "chunk_id", "evidence_id", "fact_id", "relationship_id", "raw_record_ref", "raw_reference_key", "source_file", "json_pointer", "url", "citation", "references", "source_references"}:
                continue
            items.extend(_collect_text(child, parent_key=key_l))
        return items
    if isinstance(value, list):
        return [text for child in value for text in _collect_text(child, parent_key=parent_key)]
    if isinstance(value, str):
        if parent_key in {"content", "title", "label", "description", "summary", "text", "source_text", "command_line", "original_fields", "canonical_fields", "attributes", "metadata", "properties"}:
            return [value]
        return []
    return []


def content_blocks(context: dict[str, Any]) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    hits = (context.get("retrieval") or {}).get("hits") or []
    for hit in hits:
        chunk = hit.get("chunk") or {}
        content = chunk.get("content")
        if isinstance(content, str) and content.strip():
            blocks.append({"kind": "retrieval_chunk", "id": chunk.get("chunk_id"),
                           "text": content, "source": chunk.get("source"),
                           "source_references": chunk.get("source_references") or []})
    traversal = context.get("traversal") or {}
    for node in traversal.get("nodes") or []:
        text = "\n".join(_collect_text({k: node.get(k) for k in ("label", "attributes", "properties", "description")}))
        if text.strip():
            blocks.append({"kind": "graph_node", "id": node.get("node_id"), "text": text,
                           "source": node.get("source"),
                           "source_references": node.get("source_references") or []})
    for edge in traversal.get("edges") or []:
        text = "\n".join(_collect_text(edge))
        if text.strip():
            blocks.append({"kind": "graph_edge", "id": edge.get("edge_id"), "text": text,
                           "source": edge.get("source"),
                           "source_references": edge.get("source_references") or []})
    return blocks


def source_traceability(context: dict[str, Any]) -> list[dict[str, str]]:
    """Return exact source references that bind a returned item to raw/external source."""
    found: set[tuple[str, str]] = set()
    packed_keys: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            source_file, raw_ref = value.get("source_file"), value.get("raw_record_ref")
            if isinstance(source_file, str) and source_file.strip() and isinstance(raw_ref, str) and raw_ref.strip():
                found.add((source_file, raw_ref))
            raw_key = value.get("raw_reference_key")
            if isinstance(raw_key, str) and raw_key.strip():
                packed_keys.add(raw_key)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    for hit in ((context.get("retrieval") or {}).get("hits") or []):
        walk(hit.get("chunk") or {})
    traversal = context.get("traversal") or {}
    walk(traversal.get("nodes") or [])
    walk(traversal.get("edges") or [])
    walk(context.get("source_observation_catalog") or {})
    raw_catalog = context.get("raw_reference_catalog") or {}
    for key in packed_keys:
        resolved = raw_catalog.get(key) if isinstance(raw_catalog, dict) else None
        if isinstance(resolved, dict):
            source_file, raw_ref = resolved.get("source_file"), resolved.get("raw_record_ref")
            if isinstance(source_file, str) and source_file.strip() and isinstance(raw_ref, str) and raw_ref.strip():
                found.add((source_file, raw_ref))
    return [{"source_file": source, "raw_record_ref": ref} for source, ref in sorted(found)]


def assess_context(query: str, context: dict[str, Any], topical_diagnostic: dict[str, Any] | None,
                   *, maximum_context_bytes: int, maximum_messages_bytes: int,
                   context_bytes: int, messages_bytes: int) -> dict[str, Any]:
    blocks = content_blocks(context)
    refs = source_traceability(context)
    records_exist = bool((context.get("retrieval") or {}).get("hits") or
                         (context.get("traversal") or {}).get("nodes") or
                         (context.get("traversal") or {}).get("edges"))
    all_text = "\n".join(block["text"] for block in blocks)
    content_terms = _meaningful_terms(all_text)
    query_terms = _meaningful_terms(query)
    overlap = sorted(query_terms & content_terms)
    topical_status = (topical_diagnostic or {}).get("status")
    topical_reasons = list((topical_diagnostic or {}).get("reason_codes") or [])
    lexical_ratio = len(overlap) / max(1, len(query_terms))
    lexical_related = bool(overlap) and lexical_ratio >= 0.2
    relevant = topical_status == "passed" or lexical_related

    blocks_reasons: list[str] = []
    if not records_exist:
        blocks_reasons.append("context_empty")
    elif not content_terms:
        blocks_reasons.append("context_id_only")
    if not refs:
        blocks_reasons.append("source_untraceable")
    if records_exist and content_terms and not relevant:
        blocks_reasons.append("context_unrelated")
    if context_bytes > maximum_context_bytes or messages_bytes > maximum_messages_bytes:
        blocks_reasons.append("context_budget")

    return {
        "decision": "eligible" if not blocks_reasons else "abstain",
        "blocking_reason_codes": blocks_reasons,
        "reason": blocks_reasons[0] if blocks_reasons else None,
        "content_block_count": len(blocks),
        "content_token_count": len(content_terms),
        "query_distinctive_token_count": len(query_terms),
        "query_content_overlap": overlap,
        "query_content_overlap_ratio": round(lexical_ratio, 6),
        "topical_diagnostic_status": topical_status,
        "topical_diagnostic_reason_codes": topical_reasons,
        "source_reference_count": len(refs),
        "source_references": refs,
        "context_utf8_bytes": context_bytes,
        "messages_utf8_bytes": messages_bytes,
        "maximum_context_utf8_bytes": maximum_context_bytes,
        "maximum_messages_utf8_bytes": maximum_messages_bytes,
    }


def evidence_snapshot(context: dict[str, Any]) -> dict[str, Any]:
    """Keep the actual source-bearing content presented to the model for review."""
    retrieval = context.get("retrieval") or {}
    traversal = context.get("traversal") or {}
    return {
        "retrieval_hits": [hit.get("chunk", {}) for hit in retrieval.get("hits", [])],
        "graph_nodes": traversal.get("nodes") or [],
        "graph_edges": traversal.get("edges") or [],
        "source_observation_catalog": context.get("source_observation_catalog") or {},
        "raw_reference_catalog": context.get("raw_reference_catalog") or {},
    }


def mock_answer_checks(question_id: str, answer: str) -> dict[str, Any]:
    """Offline boundary checks for the two requested answer patterns."""
    folded = _fold(answer)
    if question_id == "NET-057":
        port_reported = bool(re.search(r"\b8444\b", folded))
        unknown_bytes = any(text in folded for text in ("khong ghi so byte", "khong xac dinh so byte", "bytesent khong", "bytes sent khong", "not recorded", "not available"))
        fabricated_zero = bool(re.search(r"\b0\s*(?:byte|bytes|byt)\b", folded))
        return {"question_id": question_id, "port_reported": port_reported,
                "bytes_marked_unknown": unknown_bytes, "fabricated_zero_rejected": not fabricated_zero,
                "passed": port_reported and unknown_bytes and not fabricated_zero}
    if question_id == "NET-066":
        mentions_similarity = any(term in folded for term in ("tuong tu", "similar", "giong"))
        denies_attribution = any(term in folded for term in ("chua du", "khong xac dinh", "not establish", "cannot attribute", "not enough"))
        return {"question_id": question_id, "similarity_explained": mentions_similarity,
                "campaign_attribution_limited": denies_attribution,
                "passed": mentions_similarity and denies_attribution}
    raise ValueError(f"No offline answer boundary checks defined for {question_id}")


def check_synthetic_cases() -> dict[str, Any]:
    """Exercise partial answers, campaign limits, and an unrelated final context."""
    def fixture(text: str, ref: str) -> dict[str, Any]:
        return {"retrieval": {"hits": [{"chunk": {
            "chunk_id": "fixture-chunk", "title": "source-backed context", "content": text,
            "source_references": [{"source_file": "fixture.jsonl", "raw_record_ref": ref}],
        }}]}, "traversal": {"nodes": [], "edges": []},
            "source_observation_catalog": {}, "raw_reference_catalog": {}}

    topical_pass = {"status": "passed", "reason_codes": []}
    topical_fail = {"status": "failed", "reason_codes": ["returned_top_cosine_score_below_threshold"]}
    common = {"maximum_context_bytes": 278528, "maximum_messages_bytes": 294912,
              "context_bytes": 500, "messages_bytes": 900}
    net057 = ("Bản ghi Sysmon Event ID 3 cho thấy regsvr32.exe kết nối tới 10.10.10.5, DestinationPort=8444. Trường BytesSent không có trong bản ghi này.", "jsonl:line:1001")
    decision057 = assess_context("Khi ghi nhận kết nối của regsvr32.exe đến 10.10.10.5, có thể điền giá trị nào cho cổng đích và số byte đã gửi?",
        fixture(*net057), topical_pass, **common)
    good057 = "Cổng đích là 8444 theo jsonl:line:1001; bản ghi không ghi số byte đã gửi nên không thể xác định BytesSent."
    bad057 = "Cổng đích là 8444 và số byte đã gửi là 0 byte."
    check057_good = mock_answer_checks("NET-057", good057)
    check057_bad = mock_answer_checks("NET-057", bad057)

    net066 = ("Uptycs mô tả một kỹ thuật tương tự trong báo cáo CTI. Telemetry cục bộ ghi nhận regsvr32.exe tải scriptlet qua HTTP; các nguồn hiện có không liên kết host này với chiến dịch trong báo cáo.", "jsonl:line:97")
    decision066 = assess_context("Việc giống mẫu kỹ thuật nêu trong báo cáo Uptycs có xác định cùng một chiến dịch trên máy cục bộ không?",
        fixture(*net066), topical_pass, **common)
    good066 = "Nguồn cho thấy hành vi tương tự, nhưng chưa đủ để xác định máy cục bộ thuộc cùng chiến dịch vì không có liên kết trực tiếp giữa hai nguồn."
    check066 = mock_answer_checks("NET-066", good066)
    unrelated = fixture("Event ID 4625 records show failed logons for several accounts on a domain controller.", "jsonl:line:788")
    decision_unrelated = assess_context("Việc giống mẫu kỹ thuật nêu trong báo cáo Uptycs có xác định cùng một chiến dịch trên máy cục bộ không?",
        unrelated, topical_fail, **common)
    packed = {"retrieval": {"hits": [{"chunk": {"chunk_id": "packed", "content": "DestinationPort=8444 on a Sysmon network connection.",
        "source_references": [{"raw_reference_key": "ref-1"}]}}]}, "traversal": {"nodes": [], "edges": []},
        "raw_reference_catalog": {"ref-1": {"source_file": "fixture.jsonl", "raw_record_ref": "jsonl:line:1"}}}
    packed_refs = source_traceability(packed)
    id_only = {"retrieval": {"hits": [{"chunk": {"chunk_id": "id-only", "content": "node-001 observation-02", "source_references": [{"source_file": "fixture.jsonl", "raw_record_ref": "jsonl:line:2"}]}}]}, "traversal": {"nodes": [], "edges": []}}
    id_only_decision = assess_context("What destination port is shown?", id_only, topical_pass, **common)
    empty_decision = assess_context("What destination port is shown?", {"retrieval": {"hits": []}, "traversal": {}}, topical_pass, **common)
    over_budget = assess_context("What destination port is shown?", fixture("Sysmon recorded DestinationPort=8444 on the network event.", "jsonl:line:1"), topical_pass,
        maximum_context_bytes=278528, maximum_messages_bytes=100, context_bytes=500, messages_bytes=101)
    rag_prompt = build_messages([{"role": "system", "content": "base system"}, {"role": "user", "content": "same query and evidence prompt"}])
    graph_prompt = build_messages([{"role": "system", "content": "base system"}, {"role": "user", "content": "same query and evidence prompt"}])
    assert decision057["decision"] == "eligible"
    assert check057_good["passed"] and not check057_bad["passed"]
    assert decision066["decision"] == "eligible" and check066["passed"]
    assert decision_unrelated["decision"] == "abstain" and "context_unrelated" in decision_unrelated["blocking_reason_codes"]
    assert packed_refs == [{"source_file": "fixture.jsonl", "raw_record_ref": "jsonl:line:1"}]
    assert "context_id_only" in id_only_decision["blocking_reason_codes"]
    assert "context_empty" in empty_decision["blocking_reason_codes"]
    assert "context_budget" in over_budget["blocking_reason_codes"]
    assert rag_prompt == graph_prompt and ANSWER_INSTRUCTIONS in rag_prompt[0]["content"]
    return {"status": "passed", "provider_http_attempts": 0,
            "net057_partial_answer": {"gate": decision057["decision"], "good_mock": check057_good,
                                      "zero_bytes_mock": check057_bad},
            "net066_limited_attribution": {"gate": decision066["decision"], "mock": check066},
            "unrelated_context": {"gate": decision_unrelated["decision"],
                                  "blocking_reason_codes": decision_unrelated["blocking_reason_codes"]},
            "packed_reference_resolution": {"status": "passed", "references": packed_refs},
            "empty_id_only_and_budget_stops": {"empty": empty_decision["blocking_reason_codes"],
                "id_only": id_only_decision["blocking_reason_codes"], "oversized": over_budget["blocking_reason_codes"]},
            "shared_prompt_for_both_branches": rag_prompt == graph_prompt}
