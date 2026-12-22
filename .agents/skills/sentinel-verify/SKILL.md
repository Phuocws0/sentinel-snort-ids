---
name: sentinel-verify
description: Verify Sentinel core functionality and repository handoff, audit demo versus measured claims, and package a reproducible submission.
---

# Xác minh và đóng gói

Đọc acceptance task trong `IMPLEMENTATION_PLAN.md` và `docs/REQUIREMENTS.md`.

- `make check`: cấu trúc repo, parser/DB/API/evaluation tests và syntax frontend.
- Kiểm tra browser: filter, import, ghi chú lưu qua reload, export, mobile, console.
- Kiểm tra Snort riêng theo runbook; app health không thay cho sensor health.
- Không dùng fixture synthetic để khẳng định phần trăm phát hiện thực tế.
- Kiểm tra báo cáo không có kết quả chạy chưa làm, giả tên thành viên hoặc sensor status.
- ZIP loại `.venv`, `.git`, database, secrets và cache; giữ source, lockfile, tests,
  skills, docs và inputs nhỏ đủ chạy lại. Xác minh nội dung ZIP sau đóng gói.
- Ghi lệnh và kết quả quan sát vào `docs/VERIFICATION.md`, cập nhật task và HANDOFF.

Không chạy lại toàn bộ suite nhiều lần sau khi đã pass nếu không có thay đổi hay
vấn đề mới; ưu tiên check đúng phạm vi, sau đó bàn giao phần còn thiếu minh bạch.
