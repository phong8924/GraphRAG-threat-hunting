# Tái lập và hậu đánh giá benchmark v15

Benchmark `benchmark-210-evidence-20261130-v15` chạy hai nhánh trên cùng 210 câu. [Cấu hình gốc](../configs/evaluation/benchmark_210_evidence_v15.json) ghi đầu vào, cấu hình retrieval, giới hạn ngữ cảnh và chính sách preflight. `summary.csv`, `summary.json`, `preflight/preflight.json`, `preflight/runtime_pin.json` và `evaluation/evaluation_manifest_v15.json` trong thư mục run là artifact gốc. Bộ câu hỏi JSONL có hash đã pin và không chứa đáp án tham chiếu.

## Kiểm tra ngoại tuyến

Sau khi cài `requirements.lock` và chạy `scripts/prepare_embedding.py` theo README, chạy hợp đồng runner với dữ liệu giả lập.

```powershell
.\.venv\Scripts\python.exe -B scripts/benchmark_210_live_v15.py --self-check
.\.venv\Scripts\python.exe -B -m pytest -q tests/test_saved_study_viewer.py tests/test_benchmark_210_v15_posteval.py
```

Để chạy preflight đầy đủ, tạo bản sao cấu hình trong `configs/evaluation/`, đặt `run_id` mới, đổi `output_directory`, `preflight_directory` và `simulated_results_directory` sang các đường dẫn mới dưới `outputs/benchmark_210/`. Chạy từ thư mục gốc với `--config` trỏ tới bản sao và `--preflight`. Giữ nguyên cấu hình gốc, mã và pin lịch sử. Runner kiểm SHA-256 của câu hỏi, log, code và artifact cùng phiên bản dependency trước khi chuẩn bị 420 lượt. Preflight dựng ngữ cảnh và kiểm thử mock, với 0 request LLM. Thành phần `benchmark_210_evidence_report_v15.py` dùng để đối chiếu preflight v15 với v14 khi có kho v14 riêng.

## Bản xuất chỉ đọc

Dùng `scripts/export_benchmark_210_viewer.py --database <path>` khi có SQLite gốc đã pin. Công cụ kiểm SHA-256 của SQLite và JSONL, kiểm đối ứng 420 dòng, rồi xuất khóa cặp, trạng thái preflight, hash và bản chụp bằng chứng cuối. Bản xuất giữ retrieval hits, nodes, edges, raw reference catalog và source observation catalog. Manifest viewer v2 pin riêng JSONL gốc và gói bằng chứng. Các giá trị phản hồi, bằng chứng và điểm tự động giữ nguyên. SQLite gốc và bảng vận hành đi kèm được lưu riêng.

## Đánh giá ngữ nghĩa

Bộ chấm triển khai giao thức theo mệnh đề, lấy ý tưởng từ RAGChecker. Mỗi mệnh đề giữ thực thể, phạm vi, thời gian, phủ định và giá trị. Người chấm chọn `entailed`, `contradicted`, `not_supported` hoặc `uncertain`. Chỉ `entailed` được tính vào tử số. Kết luận ủng hộ hoặc bác bỏ cần trích đoạn nguyên văn. `uncertain` giữ điểm liên quan ở trạng thái chờ. Validator của benchmark không quyết định phán quyết.

| Chỉ số | Phép đối chiếu |
| --- | --- |
| Answer F1 | Precision theo ý câu trả lời được đáp án hỗ trợ, recall theo ý đáp án được câu trả lời đáp ứng |
| Claim Recall | Tỷ lệ ý trong đáp án được ngữ cảnh truy xuất hỗ trợ |
| Faithfulness | Tỷ lệ ý trong câu trả lời được ngữ cảnh đã gửi hỗ trợ |

[Kết quả hậu đánh giá công khai](../benchmarks/evaluation/v15/README.md) có 420 bản ghi Answer F1. Trong đó 406 lượt có phản hồi được chấm và 14 lượt dừng trước LLM có F1 bằng 0 theo quy ước toàn hệ thống. Cả 420 lượt đã đối chiếu tính toàn vẹn, gồm kiểm SHA-256 trên 406 chuỗi phản hồi nguyên văn. Bảng ghép cặp dùng 196 câu có hai phản hồi. Claim Recall và Faithfulness chỉ được báo cáo trên mẫu 21 câu, gồm 42 lượt có phản hồi và ngữ cảnh đã đối chiếu.

Phán quyết dùng AI hỗ trợ. Số lượt có xác nhận ngữ nghĩa độc lập của chuyên gia con người được ghi nhận là 0. [Hồ sơ readiness](../outputs/benchmark_210_posteval/benchmark-210-evidence-20261130-v15-v1/review/readiness/) ghi trạng thái trước khi có điểm để lưu lịch sử.

Với dữ liệu gốc được phép sử dụng, `benchmark_210_v15_posteval_inputs.py --output <new-path>` đọc workbook đáp án để hậu đánh giá, đối chiếu SQLite v15 và dựng lại ngữ cảnh từ pin. `benchmark_210_v15_posteval.py --contexts <new-path> prepare --output <review-path>` chuẩn bị hồ sơ. Lệnh `score` tiếp nhận `--reference-claims` và `--judgments` đã rà soát, rồi ghi ra `--output` mới. Dữ liệu đáp án, rubrics và phán quyết đứng ngoài pipeline generation.
