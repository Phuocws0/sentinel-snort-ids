# Runbook Snort IDS

## 1. Yêu cầu và chạy ứng dụng

Đã thực hiện trên Ubuntu host 16 GB RAM. Cần Python 3.11+, Docker Engine đang
chạy và quyền dùng Docker. `bash scripts/setup.sh` tạo `.venv`; dashboard dùng
FastAPI/SQLite, không cần Node để chạy app.

```bash
bash scripts/setup.sh
make run
```

Giữ app chạy ở terminal đầu tại `http://127.0.0.1:8765`. Docker image Talos
Snort được ghim digest:

```text
ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f
```

Lần đầu kéo image khoảng 457 MB nén. Container offline/live chọn đúng binary
Snort 3.10.0.0 và `SNORT_LUA_PATH`; không cần cài Snort vào host.

## 2. Offline PCAP smoke

```bash
make sensor-smoke
python3 scripts/import_log.py output/sensor-smoke/alert_json.txt \
  --dataset snort-offline --year 2026 --offset +00:00
```

Sinh 94 gói Ethernet/IPv4 tổng hợp có checksum, kiểm tra cấu hình bằng Snort `-T`,
đọc PCAP offline rồi xuất `alert_json`. Không phát gói ra interface. Dashboard
chọn dataset `snort-offline`. Script thay riêng output alert do nó sinh khi chạy
lại; source và DB không bị xóa.

## 3. Controlled-live Docker lab

Chạy khi dashboard còn hoạt động:

```bash
make live-lab
```

Runner thực hiện các bước:

1. Tạo Docker bridge internal `172.30.86.0/24`; không có port publish.
2. Chạy target HTTP lành tính tại `172.30.86.20:8080` và Snort passive trong
   container giới hạn tài nguyên.
3. Chạy ephemeral client `172.30.86.21` tới đúng địa chỉ private của lab: 4 URI
   (normal, marker, SQLi pattern, XSS pattern), 32 ICMP echo và 32 SYN ở tối đa
   20 packet/giây.
4. Capture PCAP, chờ Snort flush alert_json, xác nhận đủ SID, nhập dữ liệu/
   heartbeat vào dataset `live-lab`.
5. Dừng/xóa container target và bridge; giữ PCAP, JSONL và log trong
   `output/live-lab/`.

Container target chạy Python HTTP server an toàn, escape input và không thực thi
SQL/JavaScript. Thử nghiệm không nhằm chiếm quyền máy chủ. Lab có `NET_RAW` chỉ
trong container; không dùng `--privileged` hoặc host networking. `-k none` tắt
checksum validation của Snort do đặc tính offload của virtual Ethernet trong
phép thử này.

Để giữ kết quả cũ, dùng thư mục mới cho lần tiếp theo:

```bash
.venv/bin/python scripts/live_lab.py --output output/live-lab-run-02 \
  --dataset live-lab-02
```

Runner kiểm tra dataset/API trước khi import; lỗi sẽ giữ logs để chẩn đoán và
vẫn cố dọn các tài nguyên lab do nó tạo.

## 4. A/B benchmark

```bash
.venv/bin/python scripts/benchmark.py --output output/benchmark
```

Script tạo 44 PCAP đã gán nhãn trước, chạy baseline và local rules trên cùng
input trong container `--network none`, tính prediction theo source IP và SID
1000001–1000004, ghi CSV/report rồi nhập 88 dòng vào dataset `benchmark`.
Marker SID 1000005 là benign pipeline check, không tính thành phát hiện tấn công.

Mỗi trial là recipe nhỏ do repo tạo, gồm 22 tình huống lặp 2 lần. Đây không phải
sample độc lập thực địa. Baseline cố ý rộng; không coi đó là bộ production. Không
dùng elapsed time có startup container làm throughput của Snort. Khi lặp benchmark,
chọn thư mục output mới để bảo toàn bằng chứng cũ.

## 5. File watcher và import thủ công

```bash
python3 scripts/watch_log.py /path/to/alert_json.txt \
  --dataset live-lab --year 2026 --offset +00:00
```

Watcher gửi dòng đã kết thúc newline, lưu cursor trong `data/inbox/`, nhận diện
truncate/rotation và gửi heartbeat `watching`/`stopped`. Heartbeat là khai báo
của watcher, không xác minh Snort. Dừng bằng Ctrl+C. Có thể dùng `--once` để
kiểm tra file một lần. Parser/import chống trùng nếu server nhận event trước khi
client kịp ghi cursor.

Import một file đã lưu:

```bash
python3 scripts/import_log.py /path/to/alert_json.txt --dataset lab \
  --year 2026 --offset +07:00
python3 scripts/import_log.py docs/evidence/benchmark/trials.csv \
  --kind evaluation --dataset benchmark
```

Chọn đúng timezone của Snort khi log không có offset. API lưu giả định và chi
tiết lỗi trong history; xem tab “Nguồn & lịch sử”.

### A/B/C và đối chiếu PCAP (bản cải tiến)

```bash
make run                                     # terminal 1
make load-evidence                           # terminal 2, nhập evidence đã lưu
.venv/bin/python scripts/benchmark_abc.py --output output/abc-run-02
make verify-evidence
```

`benchmark_abc.py` tạo tập calibration 16 PCAP, kiểm Snort `-T` và chạy bốn cặp
ngưỡng, lưu rule C đã chọn trước khi sinh holdout 24 PCAP. A/B/C chạy cùng tập
holdout (Docker `--network none`). Kết quả holdout và thời điểm alert đầu được
giữ riêng, có thể dùng `--no-import` cho lần chạy chỉ cần artifact. Nếu muốn
nhập alert C của lần mới, dùng `scripts/import_log.py` với dataset riêng, năm
2026 và offset +00:00. Mỗi PCAP holdout có source IP riêng trong manifest.

Dataset `benchmark-abc` được `make load-evidence` nhập từ evidence đã lưu (CSV
72 kết quả + 98 alert của C). Tab Đánh giá hiển thị chỉ số theo kịch bản;
Cảnh báo → tìm `122:1` → Chi tiết → Xem gói tin liên quan. Với capture do nhóm
tự tạo, nhập JSONL rồi đăng ký PCAP/JSONL tương ứng bằng CLI local:

```bash
.venv/bin/python scripts/import_log.py capture-alerts.jsonl --dataset my-lab --year 2026 --offset +00:00
.venv/bin/python scripts/register_capture.py capture.pcap capture-alerts.jsonl --dataset my-lab --year 2026 --offset +00:00
```

CLI dùng `SENTINEL_DB` giống app, hoặc khai báo `--db`. Mỗi PCAP classic Ethernet
tối đa 8 MiB, 100.000 frame; parser packet tập trung IPv4/TCP/UDP/ICMP. CLI khai báo
liên hệ log–capture qua fingerprint, API kiểm hash file và đối chiếu tuple/time;
không tự xác minh người gửi. PCAP và liên kết runtime nằm trong SQLite, không
đưa vào ZIP. Với benchmark nhiều PCAP, đăng ký từng PCAP cùng subset JSONL từ
đúng lần đọc PCAP đó.

### Mixed-live C và B/C replay

```bash
make mixed-live
# Giữ lần chạy trước và lưu vào thư mục mới
.venv/bin/python scripts/mixed_live.py --output output/mixed-run-02 --dataset mixed-live-02
make verify-evidence
```

Runner dùng image Snort đã ghim, tạo bridge `172.30.87.0/24 --internal`, target
`172.30.87.20`, 13 client nguồn riêng, barrier đồng bộ. Không publish port hoặc
chạy privileged; target cần NET_RAW và DAC_OVERRIDE cho binary Snort trong image.
Client chỉ có NET_RAW, không nhận target từ input. Capture lọc cặp IP lab, giới
hạn 8 MiB. Snort C live và capture được dừng, container/bridge được dọn trước
khi B/C offline replay trên PCAP. Resource sample của Snort đo bằng `/proc`.
Lần chạy dùng thư mục output mới, `--no-import` nếu không cần app. Kết quả
diagnostic tách subset slow scan giữ nguyên frame và rule C, nằm ngoài metric.
Dataset mặc định của runner là `mixed-live-run`; dataset evidence `mixed-live`
giữ phép đo đã lưu. Để xem PCAP của lần mới, đăng ký `mixed-capture.pcap` và
`alert_json.txt` tương ứng bằng `scripts/register_capture.py` cùng dataset/năm
và offset UTC của report.

Để xem evidence giữ trong repo, `make run` rồi `make load-evidence`, chọn
`mixed-live`. Dashboard Đánh giá hiển thị cả live/replay, CPU/RSS và chẩn đoán;
Cảnh báo → tìm `1000012` (SQL body) → Chi tiết → Xem gói tin liên quan.

## 6. Xử lý sự cố

- **Không kết nối API:** chắc chắn `make run` đang chạy ở port 8765; dùng
  `SENTINEL_PORT` nếu đổi cổng và truyền URL tương ứng cho script.
- **Docker image chưa tải:** chạy lại lệnh; kiểm tra Docker service/quyền socket.
- **Snort không thấy HTTP:** xem `sensor/snort.lua` binder có port 8080; giữ
  HOME_NET đúng subnet lab.
- **Thiếu alert/rule:** mở `snort-live.log` hoặc `config-check.log`; kiểm tra `-T`
  trước khi chạy.
- **Import giờ lệch:** xác nhận year/offset của sensor, không dựa vào giờ máy
  dashboard.
- **Duplicate:** watcher/API idempotent; accepted=0 và duplicates>0 là kết quả
  mong đợi khi nhập lại cùng event.
- **JSONL có dòng lỗi:** lịch sử import giữ lỗi theo dòng; sửa log nguồn rồi
  nhập lại. Dòng tốt khác vẫn được nhận.

Đầy đủ hash, run metrics và giới hạn xem [EXPERIMENT_REPORT](EXPERIMENT_REPORT.md)
và [evidence index](evidence/README.md).
