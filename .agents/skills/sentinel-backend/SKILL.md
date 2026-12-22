---
name: sentinel-backend
description: Implement or change Sentinel log parsing, SQLite persistence, HTTP APIs, evidence export, and experiment metrics.
---

# Backend và dữ liệu

Đọc `docs/API.md`, `docs/ARCHITECTURE.md` và tests liên quan.

- Giữ dataset `demo` riêng; origin synthetic không được đổi thành imported.
- Snort timestamp thiếu năm cần year/offset do người nhập chỉ định. Chuẩn hóa UTC,
  giữ raw event, không dựa vào múi giờ máy chạy hoặc tự đoán năm hiện tại.
- Một dòng lỗi trả số dòng; không làm mất dòng tốt. Import lại phải idempotent.
- Hỗ trợ IP đúng chuẩn, cổng 0–65535; dùng SQL tham số hóa và giới hạn input.
- Không đọc đường dẫn tùy ý từ HTTP, không chạy lệnh capture/Snort từ browser input.
- Chỉ số từ lượt thử có ground truth. TN/FN không suy ra từ alert log.
- Precision/FPR mẫu số 0 trả null. So sánh cần cùng run_id/ground truth.
- Grouping 60 giây là quy ước UI, không khẳng định có một chiến dịch tấn công.
- Export CSV chống công thức; JSON evidence có provenance và hash toàn vẹn.

Kiểm chứng với `make test`; thêm trường hợp biên khi thay đổi hành vi và cập nhật
contract cùng trạng thái. Không thêm service/ORM/message broker khi SQLite đủ dùng.
