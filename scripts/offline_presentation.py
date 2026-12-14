"""Deterministic scenario overview from validated GT; never an LLM report or verdict."""
from __future__ import annotations

from copy import deepcopy
import re


TITLES = {
    "purplesharp-ad": ("Dấu vết xác thực trên nhiều tài khoản", "Đối chiếu đăng nhập thất bại và yêu cầu vé Kerberos trong dữ liệu PurpleSharp."),
    "mshta-powershell": ("MSHTA khởi tạo PowerShell", "Theo dõi quan hệ cmd.exe → mshta.exe → powershell.exe và đối chiếu từng nhóm bằng chứng."),
    "regsvr32-c2": ("Regsvr32 và kết nối mạng", "Khám phá quan hệ tiến trình, lệnh scriptlet HTTP và các kết nối mạng quan sát được."),
}
EVIDENCE_TITLES = {
    "authentication_failure": "Xác thực thất bại — hai nguồn telemetry",
    "authentication_success": "Các bản ghi đăng nhập thành công",
    "kerberos_ticket_request": "Yêu cầu vé dịch vụ Kerberos",
    "process_creation": "Khởi tạo tiến trình",
    "network_connection": "Kết nối mạng quan sát được",
}
RELATION_LABELS = {"process_spawn": "khởi tạo", "connected_to": "kết nối đến", "attempted_authentication": "thử xác thực với"}
LIMITS = {
    "purplesharp-ad": ["4625 và 4776 có thể là hai góc nhìn của cùng một lần thử; không cộng thành hai lần tấn công.",
        "Đăng nhập thành công và RC4 ticket không tự chứng minh cracking, password spraying thành công hoặc tài khoản bị chiếm."],
    "mshta-powershell": ["Lệnh khởi tạo PowerShell không chứng minh Get-Service sysmon hoàn tất, có đầu ra hoặc xác định trạng thái dịch vụ.",
        "Phần trình bày tập trung vào hai nhóm khởi tạo tiến trình; các hoạt động khác trong file phải được review riêng."],
    "regsvr32-c2": ["Lệnh HTTP và kết nối mạng không chứng minh tải thành công, nội dung phản hồi, C2 đã xác nhận hoặc rò rỉ dữ liệu.",
        "Liên kết tiến trình và network cần giữ đúng host, GUID/lifetime và trạng thái tương quan."],
}


def scenario_presentation(document: dict, source_path: str, source_sha256: str) -> dict:
    """Keep a full-scenario overview SEPARATE from the query's supplied context."""
    sid = document["scenario"]["scenario_id"]
    title, description = TITLES.get(sid, (document["scenario"]["scenario_name"], "Tổng quan các nguồn đã được chuẩn hóa."))
    entities = {item["entity_id"]: item for item in document["entities"]}
    cards = []
    references = set()
    for index, item in enumerate(document["evidence"]):
        refs = item["source_references"]
        references.update((ref["source_file"], ref["raw_record_ref"]) for ref in refs)
        event_ids = sorted({str(obs["event_id"]) for obs in item["observations"] if obs.get("event_id") is not None})
        cards.append({"evidence_id": item["evidence_id"], "title": EVIDENCE_TITLES.get(item["evidence_type"], item["evidence_type"]),
            "summary": item["summary"], "status": item["status"], "observation_count": len(item["observations"]),
            "event_ids": event_ids, "source_references": deepcopy(refs), "json_pointer": f"/evidence/{index}"})
    relations = []
    for index, item in enumerate(document["relationships"]):
        source, target = entities[item["source_entity_id"]], entities[item["target_entity_id"]]
        relations.append({"relationship_id": item["relationship_id"], "source": source["name"], "target": target["name"],
            "action": RELATION_LABELS.get(item["relationship_type"], item["relationship_type"]), "status": item["status"],
            "source_references": deepcopy(item["source_references"]), "json_pointer": f"/relationships/{index}"})
    # Raw-record order is only a presentation order, not a claim about physical attack timing.
    def reference_order(item: dict) -> int:
        numbers = [int(m.group(1)) for ref in item["source_references"] if (m := re.search(r":(\d+)$", ref["raw_record_ref"]))]
        return min(numbers, default=0)
    relations.sort(key=reference_order)
    return {"schema_version": "source-presentation/v1", "scope": "scenario_overview", "scenario_id": sid,
        "title": title, "description": description, "not_llm_generated": True, "review_status": document["review"]["review_status"],
        "source_ground_truth": {"path": source_path, "sha256": source_sha256},
        "metrics": [{"label": "Nhóm bằng chứng", "value": len(cards)}, {"label": "Bản ghi nguồn", "value": len(references)},
                    {"label": "Quan hệ", "value": len(relations)}, {"label": "Sigma ứng viên", "value": len(document["sigma_findings"])}],
        "evidence_cards": cards, "relationships": relations,
        "techniques": [{"external_id": item["external_id"], "name": item["name"], "status": item["status"],
            "evidence_support": item["evidence_support"], "json_pointer": f"/mitre_assessments/{index}"}
            for index, item in enumerate(document["mitre_assessments"])],
        "limitations": deepcopy(LIMITS.get(sid, [])), "source_limitations": deepcopy(document["summary"]["limitations"])}
