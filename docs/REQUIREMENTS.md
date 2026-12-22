# Phạm vi sản phẩm và nghiệm thu

## Bối cảnh

Đồ án nhóm 3 người môn Bảo mật và An toàn hệ thống thông tin. Bản đầu cần có đủ
chức năng cốt lõi để trình diễn và tiếp tục phát triển. Thành viên đã được cung cấp: Trần Văn Phước (23IT217), Phạm Anh Quyền
(23IT.B181), Nguyễn Trần Hà Tĩnh (23IT.B225). Giảng viên: TS. Đặng Quang Hiển.
Chưa nhận rubric hoặc hạn nộp cụ thể; không tự điền thông tin chưa được cung cấp.

## Chức năng trong phạm vi

| ID | Yêu cầu | Tiêu chí nghiệm thu |
|---|---|---|
| FR-01 | Cảm biến Snort 3 | Bộ rule được Snort thực kiểm tra cú pháp; có runbook live/offline |
| FR-02 | Kịch bản lab | Bình thường, ICMP tăng, TCP SYN tăng, HTTP SQLi/XSS pattern, marker lành tính; giới hạn ở lab |
| FR-03 | Nhập dữ liệu | Snort alert_json JSONL; chỉ rõ năm/múi giờ khi log thiếu; dòng lỗi không làm mất dòng hợp lệ |
| FR-04 | Lưu trữ | SQLite; nhập lại cùng dữ liệu không tăng số sự kiện; dataset tách biệt |
| FR-05 | Dashboard | Thống kê, biểu đồ, bảng cảnh báo, tìm kiếm/lọc, chi tiết raw event |
| FR-06 | Xem xét | Nhóm cảnh báo cơ bản theo nguồn/đích/loại/cửa sổ; xem alert trong incident, lưu trạng thái/ghi chú và audit |
| FR-07 | Xuất dữ liệu | CSV cảnh báo theo time range và JSON hồ sơ/audit; hash bản xuất; không suy đoán thành công tấn công |
| FR-08 | Đánh giá | CSV từng lượt thử có ground truth; TP/FP/TN/FN, Precision/Recall/F1/FPR; mẫu số 0 = không xác định |
| FR-09 | Demo | Fixture tổng hợp có nhãn, seed idempotent; không giả kết quả đo Snort |
| FR-10 | Tái lập | Setup, run, test, đóng gói; README, kiến trúc, plan, status và handoff |
| FR-11 | AI handoff | AGENTS.md, adapters nhiều công cụ, skills trong repo, trạng thái đọc bằng máy |
| FR-12 | Nguồn và tiến độ | Import history giữ hash/year/offset/parser errors; trạng thái sensor heartbeat có nhãn khai báo |
| FR-13 | Rule tuning | Cấu hình C với port_scan và HTTP query/body; chọn ngưỡng trên calibration, A/B/C cùng holdout, lưu rule/hash/metrics |
| FR-14 | Phân tích PCAP | Liên kết raw event với PCAP được lưu/đăng ký; frame ứng viên, flow, TCP handshake/cổng, hash, giới hạn dữ liệu rõ |
| FR-15 | Cải thiện đánh giá và tải dữ liệu | Validation CSV, metric theo kịch bản, phân trang alert ở API; kiểm thử desktop/mobile |
| FR-16 | Mixed-live lab | Workload gán nhãn nhiều IP đồng thời, capture giới hạn, C live và B/C replay, CPU/RSS đo thật, cleanup và hash/metric xác minh |
| FR-17 | ML lab tùy chọn | RF train/test chia ngày trên CICIDS2017 Improved, so sánh với Snort C/Hybrid OR trên PCAP có nhãn; chỉ hiển thị số đo offline đã lưu, dataset/model runtime ngoài ZIP |

## Ngoài phạm vi bản chính

Tương quan nhiều nguồn log tự động, MITRE mapping, risk scoring, ML chạy realtime, LLM,
IPS inline, tự động chặn, triển khai Internet, phân quyền nhiều người, hệ thống
SOC production. Không đưa vào UI như tính năng đã hoàn thiện.

## Điều kiện phi chức năng

- Mặc định localhost:8765, không mở cổng router.
- Controlled-live lab trên Docker internal bridge đã chạy; VM riêng là topology
  thay thế nếu rubric yêu cầu, không phải dependency của bản core.
- UI có trạng thái loading/empty/error và dùng được ở màn hình hẹp.
- Lưu raw data phục vụ phân tích; log từ nguồn bên ngoài luôn coi là untrusted.
- Không giao việc quan trọng cho nút giả, số liệu hardcode không có nhãn, endpoint stub.
- Bản repo có controlled-live và A/B constructed test; chúng không thay cho đánh
  giá trên traffic độc lập/production hoặc bài đo hiệu năng throughput.

## Định nghĩa bản nộp

Source, lock dependencies, rule/config Snort, sample inputs, scripts tái lập, test,
hướng dẫn demo, phân công 3 người và báo cáo tình trạng thật. Kết quả kiểm chứng
được ghi rõ nguồn, phiên bản công cụ và ngày chạy. ZIP không chứa virtualenv,
database runtime, cache hay credentials.

ML cải tiến do người dùng yêu cầu ở phần nghiên cứu tùy chọn (ML-04..06);
nghiệm thu bằng validation riêng cho model/threshold, PCAP calibration và
holdout có nhãn, replay Snort thật, kiểm chứng độc lập và hiển thị provenance.
Core vẫn không phụ thuộc thư viện ML. Chi tiết [ML_ENHANCED](ML_ENHANCED.md).

ML-07..09 mở rộng nghiên cứu tùy chọn với dataset PCAP 192 workload chia theo
session, lựa chọn model/threshold dựa trên validation, fine-tune, ablation
gate-only/OR/gate+ML và giải thích TreeSHAP. Xem [ML_ADAPTATION](ML_ADAPTATION.md).
