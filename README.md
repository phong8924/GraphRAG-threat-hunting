# RAG, GraphRAG và LLM cho truy tìm mối đe dọa ATTT

Đồ án **Nghiên cứu mô hình kết hợp RAG, GraphRAG, LLM và ứng dụng truy tìm mối đe dọa ATTT** xây dựng trợ lý điều tra dựa trên bằng chứng. Hai nhánh dùng cùng bộ câu hỏi, nguồn tri thức và cấu hình LLM để so sánh ngữ cảnh truy xuất và câu trả lời.

## Kiến trúc

Log Mordor được chuẩn hóa và liên kết với Sigma, MITRE ATT&CK và CTI. RAG truy xuất văn bản bằng BM25 và E5. GraphRAG bổ sung quan hệ giữa các thực thể trong đồ thị tri thức. Evidence gate kiểm tra ngữ cảnh trước khi gửi đến LLM. Validator kiểm tra đầu ra theo hợp đồng của hệ thống. Dashboard React và Cytoscape.js hiển thị ba cột gồm bằng chứng, đồ thị và câu trả lời. Backend sử dụng Python, FastAPI và Uvicorn. Bộ công cụ giao diện dùng TypeScript và Vite.

| Kịch bản | Phạm vi điều tra |
| --- | --- |
| AUTH | Password spraying và Kerberoasting. Hệ thống đối chiếu Event ID 4625 và 4776 để tránh đếm hai lần cùng một lần xác thực. |
| PS | Chuỗi MSHTA và PowerShell từ log tiến trình. Việc khởi chạy PowerShell chỉ cho thấy lệnh được truyền vào tiến trình. |
| NET | Regsvr32, scriptlet qua HTTP và quan hệ tiến trình–mạng. Các nhãn kỹ thuật và kết luận về C2 cần người phân tích rà soát. |

## Benchmark v15

Bộ benchmark có **210 câu**, chia đều cho ba kịch bản. Mỗi câu được đánh giá trên hai nhánh, với **RAG + LLM** làm baseline và **GraphRAG + LLM** là nhánh so sánh. Thiết kế tạo **420 lượt** và thu được **406 phản hồi LLM**.

| Nhánh | Lượt | Phản hồi LLM | Qua validator | Trượt validator | Dừng trước LLM do giới hạn ngữ cảnh |
| --- | ---: | ---: | ---: | ---: | ---: |
| RAG + LLM | 210 | 210 | 164 | 46 | 0 |
| GraphRAG + LLM | 210 | 196 | 167 | 29 | 14 |
| **Tổng** | **420** | **406** | **331** | **75** | **14** |

Validator kiểm tra đầu ra theo các quy tắc của hệ thống. Answer F1 đo mức độ phù hợp của phần trả lời trực tiếp với đáp án tham chiếu. Phương pháp chấm phân rã câu trả lời và đáp án thành các ý rồi dùng AI hỗ trợ đối chiếu. Điểm là trung bình cộng F1 theo câu. Các phán quyết ngữ nghĩa hiện chưa có xác nhận độc lập của chuyên gia con người.

### Answer F1 toàn hệ thống

| Số câu mỗi nhánh | RAG | GraphRAG |
| ---: | ---: | ---: |
| 210 | 67,90% | 72,94% |

Mẫu số giữ cả 75 phản hồi trượt validator và 14 lượt GraphRAG dừng trước LLM. Các lượt dừng nhận F1 bằng 0.

### Answer F1 trên 196 câu có phản hồi từ cả hai nhánh

| RAG | GraphRAG | RAG cao hơn | GraphRAG cao hơn | Bằng nhau |
| ---: | ---: | ---: | ---: | ---: |
| 66,73% | 78,15% | 8 | 45 | 143 |

### Answer F1 theo kịch bản

| Kịch bản (70 câu mỗi nhánh) | RAG | GraphRAG |
| --- | ---: | ---: |
| MSHTA–PowerShell | 60,76% | 72,71% |
| Password spraying / AD | 77,14% | 66,67% |
| Regsvr32–C2 | 65,81% | 79,43% |

### Claim Recall và Faithfulness trên mẫu 21 câu

| Chỉ số | RAG | GraphRAG |
| --- | ---: | ---: |
| Claim Recall | 80,95% | 88,10% |
| Faithfulness | 95,24% | 95,63% |

Hai chỉ số trên dùng phương pháp tham khảo RAGChecker và chỉ mô tả 42 lượt thuộc mẫu 21 câu. Xem [phương pháp và tệp điểm](benchmarks/evaluation/v15/README.md), [điểm từng lượt](benchmarks/evaluation/v15/scores_420.csv) và [tổng hợp chỉ số](benchmarks/evaluation/v15/evaluation_summary.json). Tính lại ngoại tuyến bằng thư viện chuẩn Python từ thư mục gốc.

```powershell
python -B benchmarks/evaluation/v15/recalculate.py
```

## Cài đặt trên Windows

Cần Python **3.12**, Git và Git LFS. Repository có sẵn `frontend/dist`. Chỉ cần Node.js/npm khi build hoặc kiểm thử giao diện.

```powershell
git clone https://github.com/phong8924/GraphRAG-threat-hunting.git
cd GraphRAG-threat-hunting
git lfs install
git lfs pull
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-viewer.lock
```

Hai input lớn ATT&CK và PurpleSharp dùng Git LFS. Danh mục 10 input gốc, kích thước và SHA-256 được ghi trong [packaging/inputs.json](packaging/inputs.json). Có thể khôi phục input còn thiếu bằng `.\.venv\Scripts\python.exe -B scripts/restore_public_inputs.py --download`. Công cụ kiểm revision và hash, đồng thời từ chối ghi đè input có hash sai.

### Xem kết quả đã lưu trên cổng 8035

```powershell
.\START_RESULTS_DEEPSEEK.cmd
.\.venv\Scripts\python.exe -B scripts/verify_portable.py --saved-only
```

Mở [danh mục 210 câu](http://127.0.0.1:8035/results). Tìm theo mã hoặc nội dung, mở nhóm câu hỏi rồi chọn RAG hoặc GraphRAG. Viewer đọc phản hồi nguyên văn từ `results.jsonl` và bằng chứng, đồ thị, tham chiếu nguồn từ bản xuất nén đã pin. Bằng chứng của lượt dừng được đánh dấu là dữ liệu preflight. Chế độ chỉ đọc hoạt động ngoại tuyến, không cần `.env`, API key, E5 hoặc SQLite gốc. Chạy lệnh kiểm tra trong cửa sổ khác nếu launcher đang phục vụ trang.

### Chạy Live trên cổng 8034

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -B scripts/prepare_embedding.py
.\.venv\Scripts\python.exe -B scripts/prepare_embedding.py --check
if (-not (Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }
```

Điền `LLM_API_KEY` của tài khoản được phép dùng vào `.env`. Giữ nguyên cấu hình công khai đã pin trong `.env.example`, gồm DeepSeek `deepseek-flash`, `LLM_THINKING=disabled`, temperature 0, 16384 token đầu ra và timeout 180 giây. E5 được tải vào cache người dùng và khóa revision trong [packaging/embedding_download.json](packaging/embedding_download.json). Giữ API key và cache ngoài Git.

```powershell
.\.venv\Scripts\python.exe -B scripts/verify_portable.py
.\START_DASHBOARD_LIVE.cmd
```

Mở [dashboard Live](http://127.0.0.1:8034/). Chọn kịch bản và nhánh, bật Live rồi gửi câu hỏi. Mở trang không tự gửi request. Phiên Live có tối đa 6 request và không tự thử lại hay chuyển nhà cung cấp. Kiểm tra bằng `verify_portable.py` dùng credentials giả lập và 0 request LLM. Nếu thay code, build hoặc cấu hình đã pin, hãy tạo manifest mới bằng `scripts/pin_current_interactive.py` và cập nhật launcher.

## Thực nghiệm và hậu đánh giá

Cấu hình gốc và pin lịch sử được giữ để đối chiếu. Dùng thư mục đầu ra mới khi chuẩn bị một lần preflight riêng. Xem [hướng dẫn benchmark v15](docs/BENCHMARK_V15.md) để kiểm thử runner ngoại tuyến, tạo cấu hình tái lập và tìm hiểu phương pháp chấm. Đáp án tham chiếu chỉ đi vào hậu đánh giá. Workbook, SQLite vận hành gốc và gói rà soát mù không nằm trong bản phân phối.

## Cấu trúc thư mục

| Đường dẫn | Nội dung |
| --- | --- |
| `src/threat_hunting/` | Chuẩn hóa, truy xuất, đồ thị, evidence gate, validator và API |
| `frontend/` | Mã giao diện, danh mục câu hỏi và bản build |
| `scripts/`, `tests/` | Launcher backend, runner, kiểm tra tính di động và bộ chấm |
| `configs/`, `benchmarks/` | Cấu hình đã pin và các bộ câu hỏi Live |
| `benchmarks/evaluation/v15/` | Điểm hậu đánh giá và công cụ tính lại ngoại tuyến |
| `Cau_hoi_thuc_nghiem_210.jsonl` | Bộ câu hỏi benchmark v15 |
| `outputs/benchmark_210/` | Phản hồi, tổng hợp, bằng chứng và provenance v15 |
| `data/`, `packaging/`, `LICENSES/` | Log, nguồn tri thức, SHA-256, nguồn phát hành và điều khoản phân phối |

Kết quả dựa trên ba kịch bản và dữ liệu đã chọn. Các câu trả lời là dự thảo điều tra, cần kiểm tra log gốc và trích dẫn trước khi xác nhận. Live là chức năng hỏi đáp riêng với cấu hình đã pin. Hồ sơ `integrated-final-direct-v20` chỉ dùng cho phát lại lịch sử.

Nguồn dữ liệu và ghi công gồm OTRF Security Datasets (Mordor), Sigma, MITRE ATT&CK và các nguồn CTI được ghim. Xem [danh mục giấy phép](packaging/license_sources.json), [nguồn CTI](packaging/cti_sources.json) và [LICENSES](LICENSES/).

[Video demo](Video%20Demo/web.mp4) ghi lại giao diện trước benchmark 210 câu.
