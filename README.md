# RAG / GraphRAG + LLM cho Threat Hunting

Đồ án **Nghiên cứu mô hình kết hợp RAG, GraphRAG, LLM và ứng dụng truy tìm mối đe dọa ATTT**. Hệ thống truy xuất log và tri thức Sigma, MITRE ATT&CK, CTI bằng BM25 + E5; GraphRAG bổ sung quan hệ từ JSON graph. LLM tạo bản nháp có citations qua evidence gate và validator; kết quả vẫn cần người duyệt.

Ba kịch bản thử nghiệm:

- **PurpleSharp:** password spraying và Kerberoasting; không đếm đôi các bản ghi 4625/4776 của cùng lần xác thực.
- **MSHTA → PowerShell:** VBScript và quan hệ cha–con. Log khởi chạy không chứng minh cmdlet hoàn tất hoặc trạng thái dịch vụ.
- **Regsvr32:** scriptlet HTTP và quan hệ tiến trình–mạng; không tự kết luận C2 đã được xác nhận.

## Cài sau khi clone

Windows, Python **3.12**, Git và Git LFS. Node.js/npm chỉ cần khi sửa hoặc build lại UI; `frontend/dist` đã được cung cấp.

```powershell
git clone https://github.com/phong8924/GraphRAG-threat-hunting.git
cd GraphRAG-threat-hunting
git lfs install
git lfs pull
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-viewer.lock
.venv\Scripts\python.exe -m pip install --no-deps -e .
```

Hai file lớn ATT&CK/PurpleSharp dùng LFS. Cả 10 input gốc và các consumers đã có trong repo; `packaging/inputs.json` ghi tên, size và SHA-256. Nếu thiếu input sau clone, chạy `scripts/restore_public_inputs.py --download` bằng Python của `.venv`; tool chỉ khôi phục đúng revision/hash, không ghi đè raw sai hash.

## 1. Xem 24 kết quả đã lưu

```powershell
.\START_RESULTS_DEEPSEEK.cmd
```

Mở **http://127.0.0.1:8035/results**. Không cần `.env`, API key, E5 model/cache hoặc tải Torch/Sentence Transformers để đọc. Viewer chỉ đọc responses và source receipts đã lưu; không chạy lại retrieval/gate/LLM. Thiếu tài nguyên đồ thị cục bộ sẽ có thông báo, câu trả lời gốc vẫn được giữ.

Bảng gồm **16 `accepted_draft`, 1 `validation_failed`, 7 `abstain`**. Ghi chú `AUTH-DIRECT/GraphRAG: needs_revision` tách khỏi validation gốc; `accepted_draft` không phải accuracy hoặc human approval. Metadata/timestamps lịch sử giữ nguyên trong dữ liệu/API.

Kiểm tra chế độ này, không gọi LLM:

```powershell
.venv\Scripts\python.exe -B scripts\verify_portable.py --saved-only
```

## 2. Chạy Live

Cài thêm numerical/embedding stack đúng phiên bản và tải E5 công khai (khoảng 0,5 GB; tải một lần vào cache người dùng):

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.lock
.venv\Scripts\python.exe -B scripts\prepare_embedding.py
.venv\Scripts\python.exe -B scripts\prepare_embedding.py --check
Copy-Item .env.example .env
```

Chỉ tạo `.env` nếu chưa có, rồi tự điền `LLM_API_KEY` của tài khoản được phép dùng. Giữ các public settings trong `.env.example` khớp manifest: `generic_openai`, `https://api.deepseek.com`, `deepseek-flash`, thinking disabled, temperature 0, max_tokens 16384, timeout 180 s. Không đưa `.env` hoặc khóa thật lên Git.

E5 được khóa ở `intfloat/multilingual-e5-small`, revision `614241f622f53c4eeff9890bdc4f31cfecc418b3`; `packaging/embedding_download.json` ghi hash từng file. `prepare_embedding.py` không gọi LLM và không đọc `.env`; nếu dùng cache riêng, đặt `HF_HUB_CACHE` trong môi trường shell trước khi tải và chạy.

```powershell
.\START_DASHBOARD_LIVE.cmd
```

Mở **http://127.0.0.1:8034/**. Chọn kịch bản/nhánh, bật Live rõ ràng rồi gửi câu hỏi. Tối đa 6 requests/phiên, không tự retry/fallback; request thật có thể tính phí theo nhà cung cấp. Viewer **8035** và Live **8034** mở đồng thời được.

Live dùng `configs/interactive/dashboard_live_v12.json` và manifest riêng `runtime_manifest_live_repo_20261123_v1.json`. Khi đổi code/build/model/settings hoặc môi trường đã pin, tạo config/manifest **mới** bằng `scripts/pin_current_interactive.py`, rồi cập nhật tham số launcher; không sửa hash hoặc ghi đè pin/kết quả lịch sử.

Kiểm tra dữ liệu, 24 kết quả và startup Live với credentials giả lập, **0 LLM calls**:

```powershell
.venv\Scripts\python.exe -B scripts\verify_portable.py
```

## Dữ liệu và ghi công

Giữ nguyên `data/`, consumers, source receipts và các kết quả lịch sử trong `outputs/`. Các file provenance lịch sử còn thiếu được liệt kê tại `packaging/missing_historical_provenance.json`; chúng không phải tài nguyên cần để hai launcher hiện tại khởi động. Chưa khẳng định tái dựng đầy đủ quá trình tạo dữ liệu lịch sử.

Xem giấy phép/ghi công trong `LICENSES/`, `packaging/license_sources.json` và `packaging/cti_sources.json`. Không tự gán giấy phép mới cho code dự án. `.gitignore` loại credentials, môi trường ảo, dependency/cache, kết quả phiên mới và các báo cáo đóng gói nội bộ; các tệp runtime được giữ theo đường dẫn cụ thể.
