# Kế hoạch triển khai Sentinel

Trạng thái duy nhất nằm trong `docs/project-state.json`; `STATUS.md` được sinh
từ đó. Bảng này giữ định nghĩa việc và nghiệm thu, tránh hai bảng trạng thái lệch nhau.

| Task | Phụ thuộc | Kết quả và nghiệm thu |
|---|---|---|
| GOV-01 | — | AGENTS, adapters, scope, architecture, API, plan, status, handoff; validator chạy qua |
| GOV-02 | GOV-01 | Skills có YAML hợp lệ, trigger rõ, dẫn đến file thật, không phụ thuộc máy tác giả |
| BE-01 | GOV-01 | Parser/SQLite/import: IPv4/IPv6, thời gian, invalid lines, dedup, dataset isolation có tests |
| BE-02 | BE-01 | Snapshot, grouping cơ bản, review/export/metrics; tests API và mẫu số 0 |
| UI-01 | BE-02 | Dashboard, bộ lọc, chi tiết, import, review, export, evaluation, rule/lab guide hoạt động |
| LAB-01 | GOV-01 | 5 rule và Snort config; kiểm tra cú pháp bằng Snort thật, ghi phiên bản |
| LAB-02 | LAB-01, BE-02 | PCAP tổng hợp, Snort chạy thật, import cảnh báo vào dataset riêng, artifact xác minh |
| QA-01 | UI-01, LAB-02 | Unit/integration, DOM smoke với API thật, syntax frontend và artifacts Snort |
| QA-02 | QA-01 | Xem trực tiếp desktop/mobile trong Chromium, bàn phím/dialog/download và console; lưu screenshots/evidence |
| DOC-01 | QA-01, GOV-02 | README, runbook, demo script, phân công nhóm, nguồn, ZIP bàn giao và handoff |
| CORE-03 | BE-02 | Lọc thời gian UTC, lịch sử nhập gồm lỗi/year/offset và audit review; kiểm thử schema nâng cấp giữ dữ liệu |
| CORE-04 | CORE-03 | Agent heartbeat qua CLI, hiển thị fresh/stale/stopped có nhãn khai báo; app không tự giả sensor online |
| LAB-03 | LAB-02 | Hai container trong bridge internal, HTTP/ICMP/SYN có giới hạn, Snort live và PCAP capture thật; tự cleanup |
| LAB-04 | LAB-03 | Bộ lượt thử có nhãn cố định, hai cấu hình Snort chạy thật trên cùng PCAP, CSV và metrics tái lập |
| QA-03 | CORE-04, LAB-04 | Browser Chromium desktop/mobile, import/review/export/refresh, screenshots; tích hợp artifacts thật |
| DOC-02 | QA-03 | Báo cáo kết quả chạy, runbook live/benchmark, evidence và ZIP cuối |
| DOC-03 | DOC-02 | Slide Canva 10 phút cho 3 người, ảnh lab thật, kịch bản nói riêng và link bàn giao |
| DOC-04 | DOC-03 | 20-slide English Canva deck, 10-minute script for three speakers, authentic lab screenshots, and updated handoff |
| DOC-05 | DOC-04 | Add 3–4 additional authentic app screenshots to the English deck; verify visual balance and update Canva/PPTX/script links |

| DOC-06 | DOC-05 | English report using the supplied five-part/three-chapter PDF structure, matching covers and typography; named team/supervisor, verified web references, genuine result screenshots; render and inspect final PDF |
| CORE-05 | BE-02 | CSV validation theo dòng, khóa chuẩn hóa và metric theo kịch bản; regression tests |
| LAB-05 | LAB-04 | Rule C, hiệu chỉnh trên PCAP riêng, chốt config trước holdout; A/B/C cùng PCAP, lưu hash/alert/metrics/giới hạn |
| CORE-06 | CORE-05, CORE-04 | Đối chiếu alert với PCAP đã đăng ký, xem packet/flow và thống kê TCP, kiểm tra API/browser |
| QA-04 | LAB-05, CORE-06 | Kiểm thử toàn luồng, cập nhật tài liệu và ZIP cuối |
| LAB-06 | LAB-05, LAB-03 | Mixed traffic nhiều nguồn trong bridge internal, Snort C live, B/C replay trên cùng PCAP, kiểm ground truth và CPU/RSS thực đo |
| CORE-07 | LAB-06, CORE-06 | Nhập evidence mixed-live, hiển thị metrics/tài nguyên và gắn PCAP; API/browser verify |
| QA-05 | CORE-07, QA-04 | Kiểm toàn luồng, tài liệu thực nghiệm và ZIP cập nhật |
| ML-01 | BE-02, QA-05 | Thực nghiệm opt-in Random Forest trên CICIDS2017 Improved; chia ngày, audit mẫu/nhãn/phiên bản, giữ model runtime |
| ML-02 | ML-01, CORE-07 | Trích xuất subset flow feature tương thích trên PCAP lab, so sánh Snort C/ML/Hybrid OR cùng đơn vị có nhãn |
| ML-03 | ML-02 | Dashboard ML riêng có provenance/metric, CLI tái lập, kiểm chứng và package không chứa dataset/model runtime |
| ML-04 | ML-03 | So sánh 14/26 feature, 9 cấu hình cây và ngưỡng trên validation thứ Năm; kiểm thử thứ Sáu |
| ML-05 | ML-04 | Snort C trên PCAP calibration/holdout tổng hợp mới; chọn chính sách Hybrid và đánh giá theo lượt |
| ML-06 | ML-05 | API, dashboard, xác minh bằng chứng và ZIP bàn giao phiên ML cải tiến |
| ML-07 | ML-06 | 192 workload tổng hợp trong 12 capture có nhãn, split theo session và replay Snort C |
| ML-08 | ML-07 | Transfer XGBoost, 14/26 feature ablation, fusion gate-only, SHAP và holdout |
| ML-09 | ML-08 | API, dashboard và bằng chứng reproducible ML lab thích nghi |

## Trình tự ưu tiên

1. Chuẩn hóa repo và kỹ năng, ghi trạng thái thật.
2. Hoàn thiện backend, kiểm thử dữ liệu và API.
3. Frontend hoạt động trên API thật, không để nút giả.
4. Xác minh Snort offline trên PCAP tổng hợp; tích hợp đầu ra thật.
5. Kiểm chứng toàn luồng, đóng gói, tài liệu bàn giao.

QA-02 đã được kiểm tra với Chromium headless trên desktop/mobile. QA-03 giữ
workflow đầy đủ liên kết browser với bằng chứng live và A/B đã đo. DOC-02 lưu
báo cáo, ảnh và artifact có thể xác minh lại.

## Backlog mở rộng — không tự thực hiện

`EXT-01` tương quan đa nguồn; `EXT-02` ATT&CK mapping; `EXT-03` risk scoring;
`EXT-04` anomaly ML; `EXT-05` IPS inline. Chỉ đưa thành task khi người dùng yêu
cầu. Không tính các mục này vào mức hoàn thành MVP.

## Chia nhóm 3 người

- Người 1: LAB-01/LAB-02, bằng chứng gói tin, sơ đồ và vận hành mạng.
- Người 2: BE-01/BE-02, rule tuning, ground truth, chỉ số và phân tích kết quả.
- Người 3: UI-01, tích hợp, UX, demo và đóng gói.
- Cả nhóm: QA, báo cáo và nắm nguyên lý phần việc của mình.

Thành viên: Trần Văn Phước (23IT217), Phạm Anh Quyền (23IT.B181), Nguyễn Trần Hà Tĩnh (23IT.B225). Giảng viên: TS. Đặng Quang Hiển. Phân vai ở trên vẫn là gợi ý, không phải xác nhận đóng góp cá nhân hay chữ ký.
