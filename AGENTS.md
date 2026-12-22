# Sentinel — hướng dẫn chung cho mọi AI agent

## Mục tiêu và quyết định của người dùng

Đồ án cuối kỳ Bảo mật và An toàn hệ thống thông tin, nhóm 3 người:
**Phát hiện và phân tích tấn công mạng bằng Snort IDS**.
Hoàn thiện phần cốt lõi, có thể chạy lại và bàn giao sớm. Không thêm tính năng
mở rộng để làm đẹp phạm vi. Môi trường local Ubuntu, RAM 16 GB, ổ đĩa có hạn.
Không cần hosting, tên miền hay triển khai Internet.

## Đọc trước khi làm việc

1. `AGENTS.md` — chỉ dẫn chung.
2. `STATUS.md` — bản hiển thị tiến độ; đọc thời điểm xác minh.
3. `docs/project-state.json` — trạng thái tác vụ duy nhất có thẩm quyền.
4. `docs/REQUIREMENTS.md` — phạm vi và tiêu chí nghiệm thu.
5. `docs/ARCHITECTURE.md` — cấu trúc, luồng dữ liệu và ranh giới.
6. `IMPLEMENTATION_PLAN.md` — nhiệm vụ, phụ thuộc và kiểm chứng.
7. `docs/AI_SKILLS.md` — chọn skill trong `.agents/skills/` theo phần việc.
8. Đọc contract/runbook tương ứng trước khi sửa phần đó.

Không cần đọc toàn repo hoặc mọi skill cho một sửa đổi nhỏ.
Nếu thiếu thông tin trong chat, dùng `docs/HANDOFF.md` để tiếp tục.

## Cách làm việc và cập nhật trạng thái

- Chọn ID nhiệm vụ từ kế hoạch, kiểm tra phụ thuộc và trạng thái trước khi sửa.
- `python3 scripts/status.py start TASK-ID --owner <tên-agent>` để nhận việc.
- Chỉ một owner sửa cùng nhiệm vụ; không ghi đè công việc đang có owner khác.
- Không tự tạo/spawn agent chỉ vì repo hỗ trợ nhiều agent. Dùng tác vụ song song
  khi người dùng đã yêu cầu; phân vùng file và giữ một người tích hợp.
- Hoàn thành phải có bằng chứng: lệnh thực chạy, kết quả và artifact nếu có.
- `python3 scripts/status.py done TASK-ID --evidence 'lệnh; kết quả quan sát'`.
- Dùng `blocked` cho phụ thuộc thật sự; ghi lý do và bước gỡ chặn.
- `python3 scripts/status.py render` cập nhật `STATUS.md` từ JSON.
- Cập nhật `docs/HANDOFF.md` ở cuối phiên: đã làm, còn thiếu, lệnh kế tiếp.
- Không ghi DONE cho một skeleton, mã chưa chạy, kiểm thử thất bại hoặc kết quả
  chỉ được suy đoán. Tệp tồn tại chưa đủ chứng minh tính năng hoạt động.
- Nếu code và docs khác nhau, xác minh code/test rồi cập nhật cả hai; không coi
  một lời ghi chú cũ là bằng chứng mới.

## Ranh giới kỹ thuật

- Backend Python/FastAPI, SQLite, frontend HTML/CSS/JS cùng origin, không cần Node build.
- Backend không giả làm Snort. Snort là tiến trình/cảm biến riêng.
- Phân biệt `demo` (synthetic fixture) và dataset do người dùng nhập (`lab` mặc định).
- Không tự trộn demo vào số liệu thực nghiệm. Không bịa kết quả Snort hay phần trăm.
- Dùng SQL tham số hóa; không thực thi shell từ input HTTP; không nhận đường dẫn
  tùy ý từ browser để đọc/ghi file.
- UI render dữ liệu log bằng textContent/escaping. CSV phải phòng formula injection.
- Bảo toàn raw event, thời gian gốc, hash bản nhập và lỗi parser có số dòng.
- PCAP/log/evaluation phải phân biệt: gói tin tổng hợp, output Snort thật trên
  PCAP tổng hợp, và lưu lượng thu thực tế. Chúng là ba nguồn khác nhau.
- Lưu log nhập chưa xác thực nguồn; SHA-256 chứng minh toàn vẹn byte, không tự
  chứng minh nguồn gốc hoặc chain of custody.
- Một alert chỉ chứng minh điều kiện rule khớp; không khẳng định khai thác thành công.
- Gom cảnh báo cơ bản phục vụ xem xét không phải hệ thống tương quan đa nguồn.
- Ngoài phạm vi bản chính: ML/LLM, MITRE mapping, risk scoring, tương quan đa nguồn,
  chặn IP tự động, IPS inline, multi-user auth, SIEM lớn, cloud deployment.

## Kiểm chứng

```bash
bash scripts/setup.sh
make check
make run
# http://127.0.0.1:8765 ; OpenAPI /docs
```

Các script hoặc bước chưa hoàn thiện phải được nêu trong STATUS, không quảng cáo
như đã dùng được. Chạy test phù hợp với thay đổi; không bỏ qua test báo lỗi.
Không tải lại dependencies, browser hoặc image lớn khi bản có sẵn đáp ứng được.
Không cần cài VM hoặc thay đổi firewall của máy chủ để hoàn thiện bản repo.

## Bàn giao

Tóm tắt thay đổi, bằng chứng kiểm thử, giới hạn còn lại, TASK-ID kế tiếp. Giữ file
cấu hình, notebook, dataset và tài liệu người dùng ngoài repo này nguyên trạng.
Không commit credentials, database runtime, virtualenv hoặc PCAP chứa dữ liệu riêng.
