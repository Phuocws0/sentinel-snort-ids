# Kịch bản demo 6–8 phút

## Chuẩn bị trước buổi demo

```bash
bash scripts/setup.sh
make run
```

App chạy ở http://127.0.0.1:8765. Để trình bày số liệu đã chạy mà không cần
Docker trong buổi demo, nạp evidence được lưu cùng repo:

```bash
python3 scripts/import_log.py docs/evidence/live/alert_json.txt \
  --dataset live-lab --year 2026 --offset +00:00
python3 scripts/import_log.py docs/evidence/benchmark/trials.csv \
  --kind evaluation --dataset benchmark
```

Hai lệnh import idempotent; có thể chạy trước giờ trình bày. Nếu muốn chạy lại
thí nghiệm thì Docker cần hoạt động, xem [LAB_RUNBOOK](LAB_RUNBOOK.md).

## Trình bày

1. **45 giây — vấn đề:** IDS quan sát dấu hiệu theo rule; alert chưa chứng minh
   exploit. Nêu phạm vi core: Snort 3 passive + dashboard local, không IPS/ML.
2. **60 giây — dashboard:** mở demo và chỉ rõ banner dữ liệu mô phỏng; đổi sang
   `live-lab`, hiển thị 31 alert từ lần Snort chạy trong Docker internal lab.
3. **90 giây — bằng chứng:** lọc theo thời gian, xem incident, mở alert/raw JSON,
   ghi review, xuất JSON/CSV. Mở Sources để chỉ lịch sử nhập/hash/audit và nhấn
   hash không xác thực nguồn người gửi.
4. **90 giây — rule:** chỉ ra ICMP/SYN detection_filter 20/10 giây và rule HTTP URI;
   marker SID 1000005 chỉ xác nhận đường pipeline, không phải tấn công.
5. **120 giây — kết quả A/B:** dataset `benchmark` có 44 trial/config. So sánh
   baseline FP=18/FPR=100% với local FP=2/FPR=11.1%; đồng thời local có FN=6,
   Recall=76.9%. Nêu recipe nhỏ/lặp và không khái quát ra ngoài lab.
6. **45 giây — code và teamwork:** mở AGENTS/skills/plan/STATUS, giải thích ba
   mảng công việc và cho biết tên thành viên cần nhóm điền theo phân công thật.

## Câu hỏi thường gặp

- **Có phải website public?** Không; app local ở loopback, không cần Internet.
- **Cần hai VM không?** Không cho lab đã chạy: Docker bridge internal mô phỏng
  sensor/target/client ngay trên Ubuntu. VM có thể dùng nếu giảng viên yêu cầu
  topology riêng; cần kiểm tra lại interface/config theo môi trường đó.
- **Đã chặn được tấn công?** Không; Snort chạy passive IDS, không có chức năng IPS.
- **31 alerts có nghĩa 31 cuộc tấn công?** Không; alert là rule match trên traffic
  lab, một activity có thể sinh nhiều alert hoặc chỉ dấu hiệu kiểm tra.
- **Tỉ lệ benchmark áp dụng thực tế?** Không. Chúng mô tả 44 PCAP constructed,
  có 22 recipe lặp hai lần.
- **Vì sao local bỏ sót?** Ngưỡng rate bỏ lỡ scan chậm; chữ ký URI hẹp không khớp
  SQLi/XSS pattern khác.
- **TLS có được phân tích không?** Không giải mã TLS; URI nội bộ là HTTP rõ.
- **Tại sao có heartbeat sensor stopped?** App hiển thị trạng thái agent khai báo;
  sau khi kết thúc phép chạy, sensor lab đã dừng và tài nguyên Docker được dọn.

## Demo phần cải tiến A/B/C

Sau `make run`, chạy `make load-evidence` trong terminal thứ hai. Chọn dataset
`benchmark-abc`, mở Đánh giá để trình bày 16 calibration và 24 holdout/config.
So sánh B và C trên cùng holdout: F1 47.6% → 88.9%, FN 7 → 0, FP 4 → 3.
Nêu rõ ba FP còn lại (burst HTTP, scan được phép, tìm kiếm mã HTML). Mở Cảnh báo,
tìm `122:1`, vào Chi tiết → Xem gói tin liên quan, chỉ số frame và các handshake
quan sát. Các timestamp PCAP holdout là tổng hợp; kết quả chỉ mô tả bộ test đó.

## Demo mixed-live

Chọn `mixed-live` sau `make load-evidence`, xem Đánh giá để trình bày 13 workload
nguồn chồng lấn, 990 frame, B replay F1 50%, C live/replay F1 80%, 2 FP và 1 FN.
Chỉ ra CPU trung bình 1.756% một lõi và RSS đỉnh 49.238 MiB từ tiến trình Snort;
tốc độ capture khoảng 90 frame/s thuộc tải nhỏ đã đo. Giải thích chẩn đoán:
22 frame slow scan tách từ PCAP, rule C giữ nguyên, replay riêng có alert trong
khi replay hỗn hợp bỏ sót. Mở Cảnh báo, tìm `1000012` và xem POST trong PCAP.
