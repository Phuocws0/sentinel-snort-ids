---
name: sentinel-dashboard
description: Build and verify the local Sentinel dashboard and its API-backed filtering, import, review, export, and evaluation flows.
---

# Dashboard cốt lõi

Đọc `docs/REQUIREMENTS.md`, `docs/API.md` và `frontend/` trước khi sửa.

- Dùng HTML/CSS/JS có sẵn, cùng origin với FastAPI; không thêm CDN bắt buộc.
- Hiển thị nguồn demo hay dữ liệu nhập ở mọi màn hình có số liệu.
- Dữ liệu từ log là untrusted: textContent hoặc escape có kiểm soát trước innerHTML.
- Tìm kiếm/lọc phải thực sự thay đổi kết quả và có trạng thái không tìm thấy.
- Nút nhập, ghi chú, export phải gọi API thật; hiển thị lỗi server có ích.
- Refresh theo chu kỳ phải được ghi là refresh; không giả sensor đang online.
- Không thêm MITRE/risk score/AI hoặc tương quan đa nguồn vào bản core.
- Giữ font dễ đọc, focus bàn phím, nhãn form và bố cục dùng được ở 390 px.

Kiểm tra bằng API tests và browser khi có. Nếu chưa có browser QA, ghi rõ giới
hạn thay vì khẳng định giao diện đã được kiểm chứng trực quan.
