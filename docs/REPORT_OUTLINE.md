# Khung báo cáo nộp

Báo cáo nội dung đã viết nằm tại [EXPERIMENT_REPORT.md](EXPERIMENT_REPORT.md).
Tài liệu này là checklist để điều chỉnh theo mẫu/rubric chính thức của lớp.

## Cấu trúc đề xuất

1. Bìa: tên môn, đề tài, lớp, nhóm và thành viên thật.
2. Tóm tắt, mục tiêu và phạm vi.
3. Cơ sở: TCP/IP, IDS/IPS, Snort signature/rule, alert/PCAP, đánh giá classifier.
4. Phân tích yêu cầu và sơ đồ topology thực tế.
5. Thiết kế Snort, rule, backend, database và dashboard.
6. Lab setup, test plan, ground-truth và quy trình thu evidence.
7. Kết quả offline, controlled-live, A/B metrics và phân tích FP/FN.
8. Rủi ro/giới hạn, kết luận và kiến nghị.
9. Phụ lục: rule, lệnh chạy, PCAP/JSONL hash, test, phân công.

## Dữ kiện đã có trong repo

- Offline Snort: 94 packet, 25 alerts.
- Controlled-live Docker lab: 264 captured packet, 31 alerts, 5 SID.
- A/B: 44 PCAP/config; local rule TP=20, FP=2, TN=16, FN=6.
- 29 Python tests, 7 DOM tests, 2 Chromium desktop/mobile flows.
- Screenshots và packet/log artifacts ở [evidence index](evidence/README.md).

Không đưa metric demo thành metric thực nghiệm. Khi nhóm làm lại ở topology
khác, ghi riêng ngày, interface, source/target, phiên bản và artifact hash; không
thay số cũ nếu chưa tái tạo phép chạy.

## Trước khi nộp

- [ ] Điền tên/lớp/giảng viên/học kỳ đúng thực tế.
- [ ] So khớp format, số trang, cách trích dẫn với rubric.
- [ ] Thay sơ đồ minh họa bằng sơ đồ topology nhóm trình diễn thật nếu thay đổi.
- [ ] Cả ba thành viên hiểu mỗi rule, mỗi metric, false positives/negatives.
- [ ] Chạy `make check`, xem demo theo [DEMO_SCRIPT](DEMO_SCRIPT.md), lưu bản ZIP mới.
