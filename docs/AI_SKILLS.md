# Kỹ năng trong repo

Các skill là Markdown có YAML frontmatter, không cần tài khoản hay MCP riêng.
Codex có thể phát hiện `.agents/skills/`; công cụ khác đọc catalog này theo
adapter. Không giả định mọi IDE tự động tải skill: khi không auto-discover,
agent mở `SKILL.md` tương ứng như một tệp chỉ dẫn bình thường.

| Skill | Khi sử dụng |
|---|---|
| [sentinel-handoff](../.agents/skills/sentinel-handoff/SKILL.md) | Nhận repo, tiếp tục công việc, đổi task, cập nhật trạng thái hoặc bàn giao |
| [sentinel-backend](../.agents/skills/sentinel-backend/SKILL.md) | Parser, SQLite, API, export và tính chỉ số |
| [sentinel-dashboard](../.agents/skills/sentinel-dashboard/SKILL.md) | Giao diện, bộ lọc, trạng thái và tương tác API |
| [sentinel-snort-lab](../.agents/skills/sentinel-snort-lab/SKILL.md) | Rule Snort, PCAP, offline/live lab và provenance |
| [sentinel-verify](../.agents/skills/sentinel-verify/SKILL.md) | Kiểm thử, xác minh tuyên bố, chuẩn bị bàn giao và ZIP |

Ví dụ prompt cho bất kỳ agent:

> Đọc AGENTS.md và dùng skill sentinel-handoff. Tiếp tục task TODO đầu tiên đã
> đủ phụ thuộc; chạy kiểm chứng và cập nhật state/handoff trước khi kết thúc.

Kiểm tra cấu trúc: `python3 scripts/check_repo.py`.
Skill hỗ trợ quy trình của repo, không cấp quyền truy cập mạng ngoài lab,
publish, xóa dữ liệu hoặc thực hiện hành động ngoài yêu cầu người dùng.
