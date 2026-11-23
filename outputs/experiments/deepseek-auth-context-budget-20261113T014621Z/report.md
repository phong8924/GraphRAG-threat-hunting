# PurpleSharp / GraphRAG: bổ sung sau điều chỉnh ngân sách context

Chỉ gọi AUTH-DIRECT và AUTH-CORRELATE / GraphRAG. Không gọi lại 22 dòng khác; bộ gốc giữ nguyên.
Profile dashboard_live_v11 / runtime_manifest_live_v10 được tạo bằng pin_current_interactive.py.
Context cap 262144 → 278528 byte; messages cap 294912 không đổi. Không cắt bằng chứng; context/messages/retrieval hashes khớp bản gốc.
Model/thinking/temperature/output/prompt/retrieval/graph expansion/gate/validator không đổi. DeepSeek flash, thinking disabled, output16384, temperature0.

| Câu / GraphRAG | Context UTF-8 | Messages UTF-8 | Token input ước lượng | Prompt tokens thực | Completion | Trạng thái | HTTP |
|---|---:|---:|---:|---:|---:|---|---:|
|AUTH-DIRECT|264043|278904|78940|95003|847|accepted_draft|1|
|AUTH-CORRELATE|267872|280962|79571|95817|1393|accepted_draft|1|

Ước lượng = ceil(0,3 × ASCII chars + 1 × non-ASCII chars) + 1024 framing. Hệ số non-ASCII là giả định bảo thủ cho văn bản trộn JSON/Vietnamese, không phải tokenizer chính xác.
Kiểm tra ngân sách thêm bằng 1 token/byte messages + 1024 framing + 16384 output; đây là planning estimate, usage thực từ provider là số chuẩn.
DeepSeek công bố context 1M, max output384K; dùng ngưỡng bảo thủ1000000 khi kiểm tra. Xem budget_measurement.json từng câu và execution_manifest.json.

Nguồn chính thức: [model limits](https://api-docs.deepseek.com/quick_start/pricing/), [API parameters](https://api-docs.deepseek.com/api/create-chat-completion/), [token estimation](https://api-docs.deepseek.com/quick_start/token_usage/).

## Tổng hợp sau điều chỉnh — không ghi đè bộ gốc

| Nhánh | accepted_draft | validation_failed | abstain | truncated | provider_error/rate_limited | not_run | HTTP tích lũy |
|---|---:|---:|---:|---:|---:|---:|---:|
|rag|6|0|6|0|0|0|6|
|graphrag|10|1|1|0|0|0|11|

accepted_draft là trạng thái validator, không phải accuracy hoặc human approval. Đánh giá nội dung/citations riêng; không sửa Word.
Chi phí tiền tệ chưa biết nếu provider không trả cost; không ghi0. Token usage được giữ riêng theo attempt và từng nhánh.

Files: supplemental_results.json/csv (2 dòng); combined_results.json/csv (24 dòng với source config/run mỗi dòng).
Mỗi thư mục câu chứa response.json, citations_resolved.json, attempt_01/provider_response.json, validation.json hoặc validation_failure.json và source receipts.
Dashboard saved view: /results, /view/AUTH-DIRECT/graphrag và /view/AUTH-CORRELATE/graphrag; 0 API calls khi xem.

## Chốt sau khi người dùng xác nhận ảnh

Người dùng đã xác nhận bản chụp đạt. Bản chụp thật AUTH-DIRECT được giữ tại `AUTH-DIRECT_saved_accepted.jpg`; không gọi LLM để hiển thị hoặc chụp. Đây là chấp nhận hình thức ảnh, không phải duyệt nhãn an ninh hoặc tính đúng ngữ nghĩa.

Đối chiếu nguồn tập trung phát hiện AUTH-DIRECT có một caveat sai: response nói context thiếu ánh xạ từng dòng 4625 sang tài khoản/Status/SubStatus, trong khi context đã gửi chứa đủ bảy ánh xạ trong source_observations. Xem `source_review.json` với context hash và từng raw_record_ref. Ghi riêng `needs_revision`; không sửa response, validation `passed` hoặc outcome `accepted_draft`, không regenerate. AUTH-CORRELATE chưa được coi là đã qua đầy đủ semantic review. Không dùng số accepted làm accuracy hoặc kết luận mọi mệnh đề đều đúng.
