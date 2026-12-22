# Sentinel · Snort IDS Lab

Repo bài tập môn **Bảo mật và An toàn hệ thống thông tin**: dùng Snort 3 phát hiện
dấu hiệu trên lưu lượng lab, phân tích cảnh báo và so sánh rule bằng lượt thử có
nhãn. Nhóm 3 người: Trần Văn Phước, Phạm Anh Quyền, Nguyễn Trần Hà Tĩnh. Rubric
và hạn nộp chưa được cung cấp.

Phạm vi chính là ứng dụng IDS local. Có thêm module Random Forest/Hybrid OR
offline theo yêu cầu; LLM, MITRE mapping, risk scoring, tương quan nhiều nguồn,
IPS và tự động chặn nằm ngoài phạm vi.

## Chạy dashboard

Ubuntu với Python 3.11+:

```bash
bash scripts/setup.sh
make run
```

Mở **http://127.0.0.1:8765**. API: http://127.0.0.1:8765/docs. Chọn dataset
`demo` để xem fixture có gắn nhãn mô phỏng. App bind loopback, không cần domain,
CDN hoặc hosting; `SENTINEL_PORT` đổi cổng, `SENTINEL_DB` đổi SQLite, và
`SENTINEL_DEMO=0` tắt dữ liệu demo. Dừng bằng Ctrl+C.

Trong terminal thứ hai, `make load-evidence` nhập các bằng chứng đã lưu, không
cần chạy lại Snort. Dataset `benchmark-abc` chứa 72 quyết định A/B/C và 98 alert
thật của C; mở Đánh giá hoặc Cảnh báo → Chi tiết → Xem gói tin liên quan.
Dataset `mixed-live` chứa 39 quyết định (B replay, C live, C replay) và 49 alert
C live; cùng bảng CPU/RSS, nguồn chồng lấn và chẩn đoán quét chậm.

Mục **ML Lab** hiển thị kết quả đã đo trên CICIDS2017 Improved, và so sánh
Snort C, Random Forest, Hybrid OR trên cùng các PCAP có nhãn. Có thể xem ngay
khi chạy app. Huấn luyện và inference CLI tùy chọn, xem [ML_EXPERIMENT](docs/ML_EXPERIMENT.md).

## Chạy Snort và thực nghiệm

Cần Docker đang chạy. Lần đầu có thể tải image Snort 3 của Talos (~457 MB nén).
Image được ghim theo digest trong scripts và docs.

```bash
# Offline: sinh PCAP tổng hợp, kiểm tra rule, chạy Snort thật
make sensor-smoke

# Live lab cô lập: cần dashboard chạy ở terminal khác
make live-lab

# A/B trên 44 PCAP có nhãn, cùng input cho hai bộ rule
make benchmark

# Cải tiến: tự chọn C từ calibration riêng rồi đo A/B/C trên holdout
make benchmark-abc

# Mixed traffic live C, B/C embedded PCAP replay, CPU/RSS
make mixed-live
```

`make live-lab` tạo một Docker bridge nội bộ `172.30.86.0/24`, chạy HTTP target,
client giới hạn và Snort passive, thu PCAP, nhập JSONL vào dashboard, rồi xóa
container/mạng lab. Nó không publish port và không gửi traffic ra ngoài lab.
Để lặp lại mà vẫn giữ artifact trước đó, chọn thư mục khác, ví dụ:

```bash
.venv/bin/python scripts/live_lab.py --output output/live-lab-run-02
.venv/bin/python scripts/benchmark.py --output output/benchmark-run-02
```

Lần chạy đã kiểm chứng được lưu tại [`docs/evidence`](docs/evidence/README.md);
báo cáo phân tích ở [EXPERIMENT_REPORT](docs/EXPERIMENT_REPORT.md). Lab chủ động
dùng payload lành tính và không chứng minh khai thác thành công. Mọi dữ liệu
benchmark là PCAP do dự án tạo, không phải traffic người dùng hay mạng công cộng.

## Tính năng cốt lõi

- Dashboard: thống kê, timeline, lọc/search theo IP/SID/type/severity, thời gian,
  dataset và phân trang; CSV theo đúng khoảng thời gian đang chọn.
- Nhập Snort `alert_json` JSONL, giữ raw event, báo lỗi theo dòng, hash input,
  chống trùng và tách dataset. Lịch sử lưu year/offset và chi tiết lỗi.
- Xem xét incident, mở từng alert/raw JSON, lưu trạng thái/ghi chú và audit trail;
  xuất CSV hoặc hồ sơ JSON kèm SHA-256.
- Hiển thị trạng thái heartbeat của Snort/file watcher có nhãn rõ là do agent
  khai báo; trạng thái API không được coi là xác minh độc lập sensor.
- Năm rule giáo dục cho ICMP/TCP SYN rate, HTTP URI SQLi/XSS pattern và marker.
- Tính TP/FP/TN/FN, Precision/Recall/F1/FPR từ từng lượt thử có ground truth.
- CLI watcher có cursor bền, bỏ dòng chưa hoàn tất, xử lý truncate/rotation;
  tích hợp Snort offline và live lab chạy ngoài HTTP API.
- Cấu hình C dùng Port Scan Inspector và HTTP query/body; sweep ngưỡng trên
  calibration, đánh giá A/B/C trên holdout, phân tích FP/FN theo kịch bản và
  thời điểm alert đầu tiên. Đối chiếu PCAP với raw event, TCP flags, cổng đích,
  handshake, HTTP line và hash. Màn hình alert phân trang tại API.

Rule chỉ phát hiện điều kiện khớp. Chúng không xác nhận ứng dụng có lỗ hổng hoặc
đã bị khai thác. Ngưỡng, phân loại mức và grouping 60 giây phục vụ bài lab, không
phải cấu hình production.

## Kiểm chứng

```bash
make check          # hợp đồng repo, artifact hash/metrics, 42 Python tests
npm ci
make test-ui        # 7 DOM/API tests
npx playwright install chromium   # nếu máy chưa có browser binary
make test-browser   # Chromium desktop/mobile
```

Đã chạy Snort 3.10.0.0 trên 94 gói offline: 25 alerts, đủ 5 SID. Controlled-live
lab thu 264 gói và 31 alerts. A/B dùng 44 lượt/config; rule tinh chỉnh có
Precision 90.9%, Recall 76.9%, FPR 11.1% trên bộ PCAP nhỏ, lặp lại và tổng hợp.
Phép đo A/B/C mới ngày 22-12-2026 dùng 16 PCAP calibration và 24 PCAP holdout
mỗi cấu hình. B đạt F1 47.6%, C đạt F1 88.9%, Precision 80%, Recall 100%, FPR 25%
trên cùng holdout. Còn 3 FP; kết quả thuộc tập constructed đã chọn.
Mixed-live ngày 22-12-2026 có 13 nguồn chồng lấn, 990 frame được giữ; B replay
F1 50%, C live và C replay F1 80%, Recall 85.7%, FPR 33.3%. Snort C dùng CPU
trung bình 1.756% một lõi, RSS đỉnh 49.238 MiB trong phép đo. Phép đo chẩn đoán
22 frame của nguồn quét chậm cho thấy C phát hiện ở replay riêng nhưng bỏ sót
trong replay hỗn hợp. Chi tiết ở [phụ lục PDF](docs/report/Sentinel_Experiment_Update_EN.pdf)
và [Word](docs/report/Sentinel_Experiment_Update_EN.docx).
Đọc [VERIFICATION](docs/VERIFICATION.md) để hiểu giới hạn; ảnh browser thật nằm
ở `docs/evidence/ui/`.

## Tổ chức repo cho AI agent

Bắt đầu từ [AGENTS.md](AGENTS.md). Hướng dẫn Codex/Claude/Gemini/Copilot/Cursor/
Windsurf trỏ về cùng quy ước; kế hoạch và trạng thái task nằm trong repo.

| Tài liệu | Nội dung |
|---|---|
| [STATUS.md](STATUS.md) | Trạng thái task và evidence được sinh tự động |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Phụ thuộc, nghiệm thu, phân chia việc nhóm 3 |
| [docs/HANDOFF.md](docs/HANDOFF.md) | Điểm tiếp tục cho phiên/agent kế tiếp |
| [docs/AI_SKILLS.md](docs/AI_SKILLS.md) | 5 skill dự án trong `.agents/skills/` |
| [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) | Yêu cầu trong và ngoài phạm vi |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Kiến trúc, lab local và luồng dữ liệu |
| [docs/API.md](docs/API.md) | Contract API |
| [docs/LAB_RUNBOOK.md](docs/LAB_RUNBOOK.md) | Cài đặt, chạy offline/live, benchmark |
| [docs/EXPERIMENT_REPORT.md](docs/EXPERIMENT_REPORT.md) | Phương pháp và kết quả đã đo |
| [docs/SOURCES.md](docs/SOURCES.md) | Tài liệu tham khảo |

Trạng thái duy nhất là `docs/project-state.json`. Task chỉ DONE khi có lệnh/kết
quả xác minh. Chạy `python3 scripts/status.py` để xem tiến độ.

## Bàn giao

```bash
make package
```

Tạo `dist/sentinel-snort-lab.zip`; giữ source, tests, skills, run evidence, PCAP
nhỏ và screenshots; bỏ venv, node_modules, database/runtime state, cache và
credentials, `tmp/`. Gói chứa báo cáo PDF/Word và slide của phiên trước, phụ lục
PDF/Word tiếng Anh 2 trang cập nhật A/B/C và mixed-live, cùng báo cáo thực nghiệm Markdown.
Kiểm tra hash/metrics sau giải
nén bằng `make verify-evidence`.

Mô hình live đã kiểm thử chạy Docker ngay trên Ubuntu host. VM riêng là lựa chọn
để nhóm trình bày sensor trên topology khác, không phải điều kiện để chạy bản
core hoặc controlled-live lab này.

### ML cải tiến (offline)

ML Lab có phiên 26 đặc trưng và 5 cấu hình finalist, XGBoost được chọn trên
validation, thêm thử nghiệm Hybrid hiệu chỉnh bằng PCAP tổng hợp mới.
Xem [phương pháp, chỉ số và tái lập](docs/ML_ENHANCED.md).

### ML thích nghi với lab

192 workload tổng hợp có split theo phiên, XGBoost lab và fine-tune booster
public, ablation TCP gate/ML và TreeSHAP trong ML Lab. Xem
[ML_ADAPTATION](docs/ML_ADAPTATION.md) để biết kết quả và tái lập.
