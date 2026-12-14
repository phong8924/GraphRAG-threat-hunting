# Hậu đánh giá benchmark v15

Benchmark gồm **210 câu**, 70 câu mỗi kịch bản, và hai nhánh RAG + LLM (baseline) và GraphRAG + LLM. Phán quyết dùng AI hỗ trợ phân rã câu trả lời và đáp án tham chiếu thành các ý rồi đối chiếu.

| Phạm vi | Số lượng |
| --- | ---: |
| Lượt có bản ghi Answer F1 | 420 |
| Phản hồi thực tế được chấm | 406 |
| Lượt dừng trước LLM nhận F1 bằng 0 theo quy ước | 14 |
| Lượt đã đối chiếu tính toàn vẹn giữa benchmark gốc, workbook điểm và JSONL phán quyết | 420 |
| SHA-256 khớp trên chuỗi `actual_answer` gốc, mã hóa UTF-8 | 406 |
| Lượt mẫu ngữ cảnh có điểm và ngữ cảnh đối chiếu SHA-256 | 42 |
| Lượt có xác nhận ngữ nghĩa độc lập của chuyên gia con người được ghi nhận | 0 |

Tình trạng validator đi theo benchmark gốc. Tất cả 75 phản hồi trượt validator đều được giữ. Trường `validation_status` để trống ở các lượt GraphRAG vượt giới hạn ngữ cảnh và dừng trước bước gọi LLM.

## Chỉ số

- **Answer F1** dùng `2TP / (2TP + FP + FN)` cho phần `actual_answer.direct_answer`. TP là số ý tham chiếu được trả lời đúng, FP là số ý sai hoặc mâu thuẫn, FN là số ý tham chiếu còn thiếu. Khi chưa có phản hồi, F1 toàn hệ thống bằng 0. SHA-256 dùng toàn bộ phản hồi gốc để đối chiếu nguồn. Phạm vi chấm điểm là phần trả lời trực tiếp.
- **Claim Recall** chia số ý tham chiếu được ngữ cảnh truy xuất hỗ trợ cho tổng số ý tham chiếu.
- **Faithfulness** chia số ý trong câu trả lời được ngữ cảnh hỗ trợ cho tổng số ý trong câu trả lời đã đối chiếu.

Các chỉ số được lấy trung bình cộng theo câu trong phạm vi tương ứng. Toàn hệ thống và bảng kịch bản giữ đầy đủ các lượt dừng. Bảng ghép cặp chỉ dùng 196 câu có hai phản hồi. Claim Recall và Faithfulness áp dụng phương pháp tham khảo RAGChecker trên mẫu 21 câu, gồm bảy câu mỗi kịch bản và hai nhánh cho mỗi câu. Mã tái tính dùng trực tiếp các số đếm đã đối chiếu, không phụ thuộc thư viện RAGChecker. Phạm vi của hai chỉ số ngữ cảnh là mẫu 21 câu.

## Tệp công khai

| Tệp | Nội dung |
| --- | --- |
| [scores_420.csv](scores_420.csv) | Mã câu, kịch bản, nhóm câu, nhánh, trạng thái phản hồi và validator, TP, FP, FN, Answer F1 |
| [paired_comparison_196.csv](paired_comparison_196.csv) | F1 hai nhánh, chênh lệch GraphRAG trừ RAG và thứ tự theo từng câu ghép cặp |
| [scenario_summary.csv](scenario_summary.csv) | Độ phủ, trạng thái validator và F1 trung bình theo kịch bản và nhánh |
| [evaluation_summary.json](evaluation_summary.json) | Số lượng mẫu, phạm vi và chỉ số tổng hợp |
| [evidence_review_21.csv](evidence_review_21.csv) | Số đếm và chỉ số của 42 lượt thuộc mẫu đánh giá ngữ cảnh |

Các CSV dùng UTF-8 có BOM để Excel nhận đúng tiếng Việt. Chỉ số trong CSV và JSON có giá trị từ 0 đến 1. Gói điểm chỉ chứa mã câu, nhãn phân loại, trạng thái và số liệu đã đối chiếu. Các tệp nằm ngoài luồng retrieval, generation và dashboard.

## Tái tính ngoại tuyến

Từ thư mục gốc repository:

```powershell
python -B benchmarks/evaluation/v15/recalculate.py
python -B benchmarks/evaluation/v15/recalculate.py --output-dir .tmp/v15-recalculated
```

Lệnh đầu kiểm cặp câu–nhánh, tính lại chỉ số từ hai CSV đầu vào và in kết quả JSON. Lệnh sau ghi ba bảng tổng hợp vào thư mục mới. Cả hai chỉ dùng thư viện chuẩn Python và không gọi LLM.

