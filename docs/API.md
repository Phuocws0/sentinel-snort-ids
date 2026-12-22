# HTTP API · v0.1

OpenAPI tại `/docs` khi app chạy. Service chỉ bind loopback trong lệnh chuẩn.
API không tự capture mạng hoặc khởi chạy Snort; import không xác thực độc lập
nguồn log.

| Method | Path | Mục đích |
|---|---|---|
| GET | `/api/health` | Trạng thái app, không phải sensor health |
| GET | `/api/datasets` | Danh sách dataset |
| GET | `/api/snapshot?dataset=demo&start=...&end=...` | Stats, alerts, incidents, timeline, import history, sensors, audit, UTC range |
| POST | `/api/import` | Nhập Snort JSONL hoặc evaluation CSV |
| POST | `/api/demo` | Seed fixture nếu chưa có; không reset |
| PATCH | `/api/incidents/{id}` | Ghi status/note theo dataset và audit |
| POST | `/api/sensors/heartbeat` | Lưu trạng thái do watcher/sensor khai báo |
| GET | `/api/evaluation?dataset=lab` | Metrics, trial rows, theo kịch bản; metadata phép đo nếu CSV trùng evidence A/B/C hoặc mixed-live |
| GET | `/api/ml-experiment` | Báo cáo ML flow public và trial lab đã lưu, `available`, `public`, `lab`; kiểm liên kết hash report/model, không chạy inference HTTP |
| GET | `/api/alerts?dataset=lab&limit=50&offset=0` | Alert page; lọc `search`, `severity`, `category`, `start`, `end` |
| GET | `/api/alerts/{id}/packets?dataset=lab` | Đối chiếu PCAP đã lưu/đăng ký với raw event và thống kê cặp IP |
| GET | `/api/evaluation.csv?dataset=lab` | Export trial CSV |
| GET | `/api/rules` | Metadata và nội dung 5 rule local |
| GET | `/api/export.csv?dataset=lab&start=...&end=...` | Alerts theo dataset/range |
| GET | `/api/evidence/{id}?dataset=lab` | Incident JSON, audit history và header SHA-256 |

## Lọc thời gian

`start` và `end` nhận ISO-8601 có timezone. Backend đổi UTC trước khi lọc. Nếu
cả hai có mặt, start phải trước end; thiếu timezone hoặc range ngược trả 422.
Không gửi tham số nghĩa là toàn thời gian. Export CSV dùng cùng range như
dashboard.

## Nhập Snort JSONL

```json
{"dataset":"lab","kind":"snort","text":"{...}\n","year":2026,"offset":"+07:00"}
```

Rule cần `GID:SID:REV`; địa chỉ/cổng có thể theo cặp `src_addr`/`dst_addr` và
port, hoặc dạng endpoint được parser hỗ trợ. ISO-8601 được ưu tiên. Timestamp
`MM/DD-HH:mm:ss.ffffff` cần khai báo year/offset; backend không đoán múi giờ.
Mỗi lần tối đa 10.000 dòng, 5 MB text. Dòng hợp lệ được lưu ngay cả khi dòng khác
lỗi. Response trả accepted/duplicates/rejected/errors/hash. Import toàn lỗi trả
422 nhưng vẫn ghi lịch sử, chi tiết tối đa 30 lỗi parser được giữ trong DB.

`demo` chỉ là fixture và không nhận input. Dataset 1–40 ký tự `[A-Za-z0-9_-]`.
Unique fingerprint trong cùng dataset ngăn alert nhập lại.

## Evaluation CSV

Header: `config,run_id,scenario,label,predicted`; nhãn và kết quả chỉ nhận 0/1.
Cột văn bản thiếu/không hợp lệ và khóa trùng sau khi trim trả 422 kèm số dòng;
CSV được kiểm tra hoàn chỉnh trước khi upsert.
Cùng config + run_id được upsert. Confusion matrix tính theo một lượt thử, không
đếm từng alert thành TP. Chỉ so sánh config khi cùng run IDs và ground truth;
mẫu số bằng 0 hiển thị `null`.

## Alert page và PCAP

Alert page mặc định 50 dòng, tối đa 200 dòng, `offset` bắt đầu 0. Truy vấn không
có lọc text/category sử dụng SQL LIMIT/OFFSET và index `(dataset,kind,timestamp)`;
lọc catalog thực hiện phía server sau khi enrich. `metadata_only=true` trên
snapshot trả metadata/heartbeat/history/range để màn hình alert không tải toàn
bộ snapshot. Overview và incident vẫn dùng snapshot đầy đủ.

Endpoint packets chỉ nhận dataset và ID event thuộc dataset. Kết quả có
`status` (`matched`, `candidates`, `context_only`, `unavailable`), provenance,
hash PCAP, frame/flow và thống kê handshake. Bản có PCAP giữ từ lab hoặc đăng ký
qua CLI `scripts/register_capture.py`, hỗ trợ PCAP classic Ethernet/IPv4 tối đa
8 MiB/100.000 frame. Liên kết dựa trên fingerprint event; PCAP đăng ký là khai báo
nguồn của operator. Candidate cùng tuple và thời gian ±20 ms; `matched` cần số
frame, timestamp ±1 µs và `pkt_gen=raw`. Gói reassembly có thể khác frame vật lý.
Không có input đường dẫn từ browser. JSON response chỉ chứa flow/pair liên quan
và tối đa 40 frame luồng.

## Review và evidence

Status: `new`, `investigating`, `confirmed`, `false_positive`, `closed`. `confirmed`
là đánh giá của người xem xét, không chứng minh khai thác. 404 nếu incident không
thuộc dataset đã gửi. Mỗi cập nhật ghi audit append-only.

JSON evidence có incident, alert raw data và review history. SHA-256 giúp kiểm tra
tính toàn vẹn của file export; không tự chứng minh danh tính người gửi, nguồn log
hay chain of custody bên ngoài ứng dụng.

## Heartbeat

```json
{"sensor_id":"snort-live","dataset":"live-lab","reported_state":"running","mode":"live","version":"Snort++ 3.10.0.0","message":"capture active"}
```

State: `running`, `watching`, `stopped`, `error`; mode: `live`, `offline`,
`file-watcher`. Snapshot trả `received_at`, `age_seconds`, `fresh` (15 giây).
Đây là trạng thái do agent khai báo, không phải kiểm tra tiến trình Snort từ xa.

## Chính sách

Schema SQLite hiện tại là version 3; nâng cấp thêm bảng captures/capture_events
và index theo migration
additive. App kiểm tra Host, từ chối cross-origin write, giới hạn request và
đặt response headers cơ bản. MVP không có đăng nhập, không dùng nhiều người và
không phù hợp expose lên Internet công cộng.

### GET /api/ml-enhanced

Read-only report cải tiến offline: `available`, `public`, `finalists`,
`fusion`. Trả `available: false` nếu chưa có evidence; HTTP 409 nếu hash
liên kết giữa các report khác nhau. Public đánh giá theo flow; fusion theo
lượt thử nguồn. Không chạy inference trong HTTP.

### GET /api/ml-adaptation

Read-only báo cáo lab thích nghi gồm `available`, `report`, `shap`.
Trả HTTP 409 khi hash liên kết selection hoặc SHAP sai.
Report chứa tập validation, holdout và capture cũ hồi cứu; metric theo workload.
SHAP là đóng góp raw log-odds lớp attack, chỉ trên holdout đã lưu.
API không tải model hay chạy inference từ input HTTP.
