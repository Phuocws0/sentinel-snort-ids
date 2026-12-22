---
name: sentinel-snort-lab
description: Develop and validate Sentinel Snort 3 rules, isolated lab scenarios, synthetic PCAPs, and real sensor output provenance.
---

# Snort và lab

Đọc `sensor/README.md`, `docs/LAB_RUNBOOK.md`, `sensor/local.rules`.

- Cảm biến thực là Snort 3 bên ngoài backend; kiểm tra version trước cú pháp.
- Dùng SID local riêng, tăng rev khi đổi rule; giải thích điều kiện và báo nhầm.
- SYN rate chỉ là tần suất, không tự chứng minh scan/flood. HTTP marker là lành tính.
- Việc thử chỉ trong loopback, mạng riêng do nhóm quản lý hoặc PCAP offline.
- Không chuyển lab thành quét mạng thật hay thêm evasion/exploit không được yêu cầu.
- Ghi rõ dữ liệu: PCAP tổng hợp, log Snort thật trên PCAP tổng hợp, hoặc capture live.
- Cùng PCAP và rule revision để tái lập. Giữ hash inputs và stdout/exit code.
- Không ghi đã chạy Snort nếu mới parse fixture JSONL. Không gọi kết quả PCAP nhỏ
  là đánh giá recall/hiệu năng trên mạng thật.
- Giới hạn dung lượng log/PCAP; không cài image/VM nặng nếu bản có sẵn đáp ứng được.

Khi không có Snort, hoàn thiện file và runbook, ghi task chưa xác minh. Tra tài
liệu chính thức trong `docs/SOURCES.md` khi cú pháp không chắc; không trộn Snort 2/3.
