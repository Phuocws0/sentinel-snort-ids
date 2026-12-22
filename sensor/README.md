# Cảm biến Snort 3

`local.rules`: 5 rule local; `snort.lua`: cấu hình HTTP/TCP/ICMP cho mạng lab.
Snort thực thi bên ngoài backend. Xem [runbook](../docs/LAB_RUNBOOK.md).

SID 1000001: Echo Request vượt 20/10s. SID 1000002: SYN vượt 20/10s, không tự
phân biệt scan với flood. SID 1000003/4: mẫu SQLi/XSS trên URI HTTP đã chuẩn hóa;
không bao phủ mọi payload, POST body hay HTTPS mã hóa. SID 1000005: marker lành tính.

Các ngưỡng là tham số lab. `any -> HOME_NET` có chủ ý vì máy tạo lưu lượng có thể
cùng subnet; không dùng EXTERNAL_NET=!HOME_NET rồi vô tình bỏ qua máy thử nghiệm.
Thay HOME_NET theo mạng thật trước live lab, không quét máy ngoài phạm vi quản lý.

Cấu hình C thêm `snort-c.lua` và template `improved.rules`. `make benchmark-abc`
chọn ngưỡng từ bốn ứng viên trên calibration rồi lưu rule được chọn trước khi
chạy holdout. Rule C đã đo được giữ tại [C_selected.rules](../docs/evidence/abc/rules/C_selected.rules).
Inspector TCP one-to-one dùng GID 122; các SID 1000010–1000015 bổ sung mẫu SQL
comparison/XSS ở HTTP query hoặc body. Ngưỡng và inspector vẫn phục vụ lab.
