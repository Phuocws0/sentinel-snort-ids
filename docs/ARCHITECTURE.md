# Kiến trúc Sentinel

## Mô hình đã chạy

```text
Ubuntu host
├── Browser ── same-origin HTTP ── FastAPI :8765 ── SQLite
│                                    ▲       ▲
│                                    │       └── file watcher/import CLI
│                                    │
└── Docker internal bridge 172.30.86.0/24
    ├── Snort 3 + AF_PACKET PCAP capture (passive)
    ├── HTTP target lành tính :8080
    └── client bounded: HTTP, ICMP, TCP SYN
```

Ứng dụng chạy loopback; Docker lab dùng bridge `--internal`, không publish port.
Live runner tự tạo và dọn container/network. PCAP/alerts giữ trên host. Mixed-live
dùng bridge `172.30.87.0/24` với 13 nguồn đồng thời và C live, B/C replay offline
trên capture lọc riêng; CPU/RSS từ `/proc` của tiến trình Snort. Đây là
mô hình controlled-live đã chạy trong repo; không yêu cầu cấu hình VM riêng.

## Thành phần

- `backend/parsers.py`: JSONL Snort, địa chỉ/cổng/timezone, CSV evaluation.
- `backend/store.py`: SQLite v3, event fingerprint, dedup, review audit, import
  history, sensor heartbeats, lưu PCAP đăng ký và liên kết fingerprint.
- `backend/packets.py`: giải mã classic Ethernet/IPv4 PCAP có giới hạn, đối chiếu
  raw event, tuple/thời gian/số frame, phân tích TCP handshake trong cửa sổ.
- `backend/analysis.py`: enrich theo catalog, nhóm incident trong cửa sổ UTC
  cố định 60 giây, dashboard stats và confusion metrics.
- `ml/`: module thử nghiệm offline, đọc CSV ZIP, trích xuất subset flow feature,
  model RF cố định và tính quyết định cùng trial với Snort C. CLI huấn luyện và
  inference chạy riêng; `GET /api/ml-experiment` đọc báo cáo retained. Không cần
  sklearn để khởi động FastAPI hoặc xem kết quả. Xem [ML_EXPERIMENT](ML_EXPERIMENT.md).
- `backend/main.py`: API, validation, local boundary và static frontend.
- `frontend/`: HTML/CSS/JS không cần CDN hoặc build; dialog raw/review/import.
- `sensor/`: Snort 3 config, 5 rule local, broad baseline giáo dục và cấu hình C
  với `port_scan` + HTTP query/body patterns.
- `lab/`: harmless HTTP target/client, packet builders và trial manifest.
- `scripts/`: runner Snort offline/live/A-B, file watcher, import, verify, package
  và task status.
- `docs/evidence/`: artifact gốc đã chạy, benchmark có nhãn và browser screenshots.
- `.agents/skills/`: 5 skill phạm vi hẹp cho các agent tiếp tục repo.

## Dòng dữ liệu

1. Snort xuất JSONL; watcher/CLI hoặc người dùng import vào dataset.
2. Parser kiểm tra mỗi dòng, chuẩn hóa timestamp về UTC và giữ raw JSON.
3. Store ghi unique fingerprint theo dataset, hash nội dung import và lỗi parser.
4. Analysis phân nhóm theo source/destination/category và cửa sổ phút UTC.
5. Analyst xem từng alert trong incident, cập nhật review; raw event không bị đổi.
6. Dashboard tự refresh mỗi 10 giây; export giữ dataset và time range được chọn.
7. Heartbeat hiển thị trạng thái do process agent khai báo, gắn nhãn rõ trên UI.

## SQLite v3

- `events`: raw payload và normalized fields; unique `(dataset, kind, fingerprint)`.
- `cases`: trial label/result; unique `(dataset, config, run_id)`.
- `reviews`: trạng thái/ghi chú hiện tại của incident.
- `review_log`: lịch sử thay đổi review append-only.
- `imports`: hash, accepted/duplicate/rejected và chi tiết giả định/error.
- `sensors`: heartbeat mới nhất theo sensor ID.
- `captures`, `capture_events`: BLOB PCAP đã đăng ký với dataset/hash, liên kết
  fingerprint event và hash JSONL do operator khai báo.

Migration v1 → v2 → v3 thêm details, index và bảng mới, giữ hàng cũ. Database runtime
được tạo tự động trong `data/` và không đưa vào ZIP.

## Ranh giới và giới hạn

- API không chạy shell, capture packet hay khởi động Snort.
- Import/API heartbeat không xác thực độc lập tiến trình hoặc nguồn dữ liệu.
- Snort chạy passive; không IPS/inline, không chặn traffic.
- Rule lab HTTP nhìn URI rõ, không decrypt TLS hoặc bao quát tất cả payload.
- Grouping cố định hỗ trợ review, không khẳng định nhiều alert là cùng một cuộc
  tấn công.
- Dataset demo là fixture. Trial label thuộc PCAP constructed, nhỏ và lặp lại;
  không suy rộng metric ra ngoài lab.
- Security policy app local-only; không tài khoản, không phù hợp public hosting.

Luồng nghiên cứu ML thích nghi: PCAP lab theo session → feature flow offline →
XGBoost public/lab/fine-tune → validation chọn model/threshold → holdout và
ablation Snort/ML → report + TreeSHAP → `GET /api/ml-adaptation` → ML Lab.
Các model runtime nằm ngoài ZIP. Chi tiết [ML_ADAPTATION](ML_ADAPTATION.md).
