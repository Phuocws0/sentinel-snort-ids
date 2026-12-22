---
name: sentinel-handoff
description: Resume work in the Sentinel Snort repository, select a task, and maintain verifiable progress and handoff records.
---

# Tiếp nhận và bàn giao

Đọc `AGENTS.md`, `docs/HANDOFF.md`, `docs/project-state.json`, rồi phần task
liên quan trong `IMPLEMENTATION_PLAN.md`. Tất cả đường dẫn ở đây tính từ root repo.

- Nếu đã có task cụ thể, tiếp tục task đó; nếu chưa có, chọn TODO có dependency DONE.
- Dùng `scripts/status.py` để nhận việc và cập nhật trạng thái; không sửa STATUS.md
  trực tiếp và không tạo tracker thứ hai.
- Kiểm tra mã hiện có trước khi làm lại. Backend có file chưa đồng nghĩa API chạy.
- Ghi bằng chứng thực chạy, ghi rõ test/check nào chưa thực hiện và vì sao.
- Kết thúc cập nhật HANDOFF với task kế tiếp, lệnh kế tiếp và giới hạn đang có.
- Giữ phạm vi `core-only-local`; không tự chuyển backlog EXT thành việc phải làm.

`DONE` đòi hỏi acceptance của task được đáp ứng. Một dependency bị thiếu là lý do
để ghi BLOCKED khi phù hợp, không phải lý do bịa kết quả kiểm chứng.
