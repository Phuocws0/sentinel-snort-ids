# Báo cáo đề tài: Phân tích tấn công mạng với Snort IDS

**Môn:** Bảo mật và An toàn hệ thống thông tin  
**Nhóm:** Trần Văn Phước (23IT217), Phạm Anh Quyền (23IT.B181), Nguyễn Trần Hà Tĩnh (23IT.B225)  
**Giảng viên:** TS. Đặng Quang Hiển  
**Báo cáo tiếng Anh theo mẫu:** [PDF 47 trang](report/Sentinel_Information_System_Security_Report_EN.pdf)  
**Ngày chạy lab:** 30-11-2026 UTC  
**Trạng thái tài liệu:** kết quả kỹ thuật đã có; báo cáo tiếng Anh theo mẫu đã được dựng và kiểm tra; cần đối chiếu rubric khi được cung cấp.

## Tóm tắt

Đề tài xây dựng một pipeline cục bộ để quan sát lưu lượng bằng Snort 3, chuyển
cảnh báo `alert_json` vào SQLite, hỗ trợ analyst kiểm tra raw event/PCAP và
ghi nhận đánh giá. Hệ thống có offline PCAP smoke test, một controlled-live
Docker lab khép kín và phép so sánh hai bộ rule trên cùng PCAP có ground truth.

Trong live lab, Snort capture **264 gói** và sinh **31 alerts** gồm năm SID của
dự án. Trong A/B test với 44 PCAP mỗi cấu hình, baseline có Recall 100% nhưng
FPR 100% trên tập nhỏ; rule local đạt Precision 90.9%, Recall 76.9%, FPR 11.1%.
Rule local giảm báo nhầm trên các case này, đồng thời bỏ lỡ một số mẫu chậm hoặc
khác pattern. Các số liệu chỉ mô tả bộ PCAP tổng hợp, không khái quát ra mạng
thực tế.

## 1. Bối cảnh, mục tiêu và câu hỏi

IDS phát hiện và ghi nhận dấu hiệu phù hợp với chính sách/rule. Một alert không
đồng nghĩa exploit thành công; analyst phải đối chiếu packet capture, endpoint,
ứng dụng và bối cảnh. Hệ thống chọn Snort 3 dạng passive IDS, không inline IPS.

Mục tiêu:

1. Viết và kiểm tra rule Snort 3 cho ICMP echo rate, TCP SYN rate và HTTP URI
   patterns.
2. Tạo gói tin có thể tái lập, chạy engine thật, nhập alert vào dashboard.
3. Đánh giá theo từng lượt thử có nhãn thay vì lấy số alert làm số phát hiện.
4. Theo dõi nguồn dữ liệu, review history, hash và các giới hạn bằng chứng.

Câu hỏi thử nghiệm: so với baseline rộng được dùng để minh họa, rule local giữ
được bao nhiêu positive và giảm bao nhiêu false positive trên cùng một bộ test?

## 2. Cơ sở lý thuyết gắn với môn học

- TCP/IP và ICMP/SYN flood là nền cho lưu lượng echo và SYN trong lab.
- IDS signature so khớp điều kiện đã định nghĩa; IPS có khả năng chặn inline,
  nhưng không nằm trong phiên bản này.
- HTTP inspection có thể kiểm tra URI rõ; HTTPS mã hóa payload nên rule URI
  không nhìn thấy nội dung nếu không có giải mã được cấu hình.
- Log cảnh báo và full packet capture phục vụ những câu hỏi khác nhau: JSONL
  cung cấp sự kiện gọn; PCAP cho phép đối chiếu gói tin gốc.
- Detection rate phải dựa trên ground truth cho từng trial. Evidence hash giúp
  phát hiện thay đổi file sau khi export, nhưng không tự xác minh nguồn gốc hoặc
  chuỗi quản lý bằng chứng.

Các module tham khảo và slide tương ứng được liệt kê tại [SOURCES](SOURCES.md).

## 3. Thiết kế hệ thống

Dashboard FastAPI/SQLite chạy trên Ubuntu host tại loopback. Snort và traffic
generator chạy riêng trong Docker bridge internal `172.30.86.0/24`; app không
nhận quyền capture. Snort xuất JSONL, runner giữ PCAP/hash rồi gửi kết quả vào
API. UI hỗ trợ filter, review, history, export và evaluation. Đây là ứng dụng
local; không triển khai public website.

### Bộ rule local

| SID | Ý tưởng | Điều kiện chính | Giới hạn |
|---:|---|---|---|
| 1000001 | ICMP echo tăng | ≥20 echo từ source trong 10 giây | Echo hợp lệ cũng có thể báo; lab threshold |
| 1000002 | TCP SYN tăng | ≥20 SYN từ source trong 10 giây | Không chứng minh port scan hay DoS thành công |
| 1000003 | SQLi pattern | HTTP URI có `union` rồi `select` | Không nhận mọi SQLi/encoding/POST body |
| 1000004 | XSS pattern | HTTP URI có `<script` | Bỏ lỡ event-handler/vector khác; không chứng minh chạy script |
| 1000005 | Pipeline marker | URI có `/lab-marker` | Lành tính, loại khỏi attack metric |

Baseline A cố ý alert trên mọi SYN/ICMP echo và broad HTTP text. Baseline là
đối chứng sư phạm có độ ồn cao; không đại diện ruleset chính thức.

## 4. Phương pháp thực nghiệm

### 4.1 Offline smoke

Generator tạo 94 Ethernet/IPv4 packets với checksum hợp lệ. Snort 3.10.0.0 xác
nhận config `-T`, đọc PCAP offline và xuất JSONL. Không có packet nào phát ra
network interface. Kết quả: 25 alerts, đủ năm SID; HTTP bình thường trong fixture
không alert.

### 4.2 Controlled-live

Docker tạo bridge internal, không công bố port. Target là Python HTTP server
lành tính, escape input. Client gửi bốn request HTTP, 32 ICMP echo và 32 SYN ở
tốc độ tối đa 20 packet/giây; chỉ destination của lab được mã hóa cố định trong
client. Snort capture trên interface của container, chế độ passive. Kết quả PCAP,
alert JSONL và hash được giữ trong [live evidence](evidence/live/verification.json).

### 4.3 A/B ground truth

Tạo trước 22 recipe PCAP, mỗi recipe lặp 2 lần, tổng 44 trial: normal HTTP, benign
marker, ICMP/SYN ở các mức khác nhau, HTTP pattern, slow scan và alternative
payload patterns. Label được khai báo trong manifest **trước khi** chạy Snort.
Hai config chạy offline trên đúng các PCAP đó. Một trial được dự đoán positive
khi source IP xuất hiện trong alert SID 1000001–1000004. Marker SID 1000005 bị
bỏ qua. Công thức và dữ liệu gốc nằm tại [benchmark evidence](evidence/benchmark/).

## 5. Kết quả

### Live

| Đo lường | Kết quả |
|---|---:|
| Gói tin capture | 264 |
| Alert JSONL | 31 |
| SID quan sát | 1000001, 1000002, 1000003, 1000004, 1000005 |
| Dòng nhập dashboard | 31 accepted, 0 rejected |

Live capture có traffic phụ trợ như handshake/response nên số PCAP packets không
bằng số application trials. Kiểm chứng hash, packet count và alert SID được tự
động lặp lại bằng `make verify-evidence`.

### A/B

| Cấu hình | n | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A · baseline | 44 | 26 | 18 | 0 | 0 | 59.1% | 100.0% | 74.3% | 100.0% |
| B · local rules | 44 | 20 | 2 | 16 | 6 | 90.9% | 76.9% | 83.3% | 11.1% |

Rule local bỏ lỡ hai lượt mỗi loại `slow-scan`, `sqli-other-pattern`,
`xss-other-pattern`; các case được lặp hai lần nên thành sáu FN. Hai FP là hai
lượt `legitimate-http-burst`. Baseline dự đoán mọi trial positive trong fixture,
do đó không có TN và có FPR 100%.

Kết quả gợi ý ngưỡng/rule hẹp giảm false positives với các benign case đã chọn,
nhưng đổi lại bỏ lỡ scan chậm và URI dùng pattern khác. Đây là mô tả tập test,
không phải kết luận thống kê tổng quát. Nhóm không dùng test set này để tối ưu
ngược threshold; các ngưỡng được cấu hình trước.

## 6. Phân tích bảo mật và giới hạn

1. **Signature coverage:** rule URI mẫu minh họa cơ chế; attacker có thể dùng
   biến thể khác, encoding, POST body hoặc TLS. Alert absence không chứng minh
   lưu lượng lành tính.
2. **Ngưỡng:** SYN/ICMP rate có thể bỏ lỡ traffic thấp/chậm và báo nhầm traffic
   hợp lệ tăng đột biến. Ngưỡng 20/10 giây chỉ phục vụ lab.
3. **Tập mẫu:** 44 trial được sinh tổng hợp, recipe lặp hai lần, không độc lập,
   quy mô nhỏ. Cần đánh giá thêm với traffic đại diện và ground truth được rà soát.
4. **Bằng chứng:** hash bảo vệ tính toàn vẹn sau khi xuất; người nhập, máy nguồn
   và thời điểm capture chưa được xác thực mật mã từ xa.
5. **Topology:** Docker internal network kiểm tra pipeline an toàn và tái lập;
   chưa đo throughput NIC vật lý hoặc vận hành sensor trên switch mirror.
6. **Snort checksum:** live runner tắt Snort checksum validation do virtual
   interface/offload; điều này chỉ áp dụng container lab.

## 7. Kết luận và công việc nhóm

Project đã thực hiện từ rule/PCAP đến Snort alert, SQLite, UI review và đánh giá
theo ground truth. Thử nghiệm cho thấy baseline rộng gây nhiều false positive;
rule pattern hẹp cải thiện precision trên fixture nhưng có false negative đã
liệt kê. Câu trả lời phù hợp là dùng IDS để hỗ trợ analyst và tiếp tục kiểm chứng,
không coi một signature là verdict về thành công tấn công.

Gợi ý chia trách nhiệm (không thay tên thành viên thật):

- Thành viên 1: Snort rule, mô hình mạng lab, PCAP và vận hành capture.
- Thành viên 2: ground truth, metric, giải thích FP/FN và giới hạn phương pháp.
- Thành viên 3: backend/dashboard, import/export, review và kịch bản trình diễn.
- Cả nhóm: đọc code, trình bày cơ sở lý thuyết và đối chiếu rubric trước khi nộp.

## 8. Tái lập

```bash
bash scripts/setup.sh
make run                         # terminal 1
make sensor-smoke                # terminal 2
make live-lab                    # cần Docker, app chạy ở 8765
make benchmark                   # cần Docker, app chạy ở 8765
make check
npm ci && npm test && npx playwright test
make package
```

Nếu chỉ cần trình diễn dữ liệu đã lưu trong repo, import artifact thay vì chạy
lại Docker:

```bash
python3 scripts/import_log.py docs/evidence/live/alert_json.txt \
  --dataset live-lab --year 2026 --offset +00:00
python3 scripts/import_log.py docs/evidence/benchmark/trials.csv \
  --kind evaluation --dataset benchmark
```

Hash inputs, PCAPs, report JSON, screenshots và quy trình xác minh được liệt kê
trong [evidence index](evidence/README.md). Tên thành viên và giảng viên đã được cập nhật theo người dùng. Nhóm cần đối chiếu rubric khi nhận được.

## 9. Thực nghiệm cải tiến A/B/C — 22-12-2026 UTC

Các kết quả ở mục 4–6 thuộc phép đo ngày 30-11. Phép đo mới sử dụng cùng Snort
3.10.0.0 và bổ sung cấu hình C (`snort-c.lua` + `C_selected.rules`). C dùng
Port Scan Inspector TCP one-to-one (GID 122), cửa sổ 60 s, ngưỡng thử 8 scan,
3 phản hồi âm, 6 lần đổi cổng và giới hạn đổi host dưới 2. Rule HTTP kiểm tra
query/body đã chuẩn hóa, mở rộng mẫu SQL comparison, UNION ALL SELECT và thuộc
tính sự kiện HTML. Các rule thay đổi tăng `rev`, rule mới dùng SID riêng.

### 9.1 Hiệu chỉnh và lựa chọn cấu hình

Tập calibration gồm 16 PCAP tự xây dựng (11 positive, 5 benign). Bốn cặp ngưỡng
ICMP/SYN được chạy bằng Snort thật trên cùng tập, mỗi ngưỡng trong 10 giây.
Thứ tự chọn đã khai báo là F1 cao nhất, FPR thấp nhất, Recall cao nhất, rồi thứ tự
tên config khi hòa. Kết quả:

| ICMP / SYN | TP | FP | TN | FN | F1 |
|---|---:|---:|---:|---:|---:|
| 20 / 20 | 11 | 2 | 3 | 0 | 91.7% |
| 30 / 30 | 11 | 0 | 5 | 0 | 100.0% |
| 30 / 35 | 11 | 0 | 5 | 0 | 100.0% |
| 40 / 40 | 10 | 0 | 5 | 1 | 95.2% |

C 30/30 được chọn theo quy tắc hòa và lưu SHA-256 trong [selection](evidence/abc/selection.json)
trước khi sinh/chạy holdout cuối. Lần chạy phát triển ban đầu bật inspector với
`nets=1`, không sinh alert port scan; kiểm tra điều kiện so sánh `u_ip_count < nets`
trong source Snort 3.10.0.0 dẫn tới sửa `nets=2`. Phiên kết quả cuối có các biến thể
holdout mới so với lần phát triển; các họ kịch bản vẫn được xây dựng theo phương
pháp giống nhau. Timestamps trong PCAP là thời gian tổng hợp cố định phục vụ tái lập.

### 9.2 Kết quả holdout

24 PCAP được gán nhãn trước (12 positive, 12 benign), 72 dòng kết quả A/B/C.
Một trial positive nếu có ít nhất một alert thuộc GID/SID attack khai báo trong
report, ánh xạ theo source IP riêng của mỗi trial. SID marker và các event nội
bộ không liên quan không tính vào quyết định. Các bộ rule chạy offline, Docker
`--network none`, trên cùng input.

| Cấu hình | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Alert tổng |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A | 12 | 12 | 0 | 0 | 50.0% | 100.0% | 66.7% | 100.0% | 359 |
| B | 5 | 4 | 8 | 7 | 55.6% | 41.7% | 47.6% | 33.3% | 151 |
| C | 12 | 3 | 9 | 0 | 80.0% | 100.0% | 88.9% | 25.0% | 98 |

C nhận đủ 12 positive trong bộ nhỏ này, kể cả slow scan, POST body và các mẫu
SQLi/XSS bổ sung. Ba FP của C là HTTP burst hợp lệ, authorized scan và tìm kiếm
đoạn mã HTML. Điều này phản ánh giới hạn của rate/signature và vai trò của bối
cảnh. Không suy rộng tỷ lệ này sang traffic độc lập thực địa. Tập holdout khác
recipe/tham số calibration nhưng do cùng nhóm xây dựng; không phải benchmark
production hoặc kết luận thống kê tổng quát.

Thời gian từ frame đầu đến alert attack đầu tiên đối với những trial TP:

| Config | Số TP | Trung vị (s) | Min (s) | Max (s) |
|---|---:|---:|---:|---:|
| A | 12 | 0 | 0 | 0 |
| B | 5 | 1.6 | 0.003 | 2.8 |
| C | 12 | 0.7765 | 0.003 | 13 |

Giá trị dựa trên timestamp trong PCAP, bao gồm thời gian tích lũy dấu hiệu của
rule; không phải latency CPU/network. Tập TP khác nhau nên chỉ mô tả từng cấu hình.

### 9.3 Đối chiếu packet và trình diễn

Mở dataset `benchmark-abc` sau `make load-evidence`, chọn Cảnh báo, tìm `122:1`,
mở chi tiết rồi “Xem gói tin liên quan”. API dùng fingerprint raw event để tìm PCAP
đã lưu hoặc PCAP do người vận hành đăng ký. Candidate phải khớp tuple và thời
gian ±20 ms; trạng thái khớp frame yêu cầu thêm số gói, timestamp ±1 µs và `pkt_gen=raw`.
Trong `holdout-017` alert GID 122 khớp frame 11, cửa sổ quanh alert có 7 lượt SYN
đến 7 cổng, 0 handshake hoàn tất và 7 RST trước hoàn tất. Phạm vi thống kê là 60 s
trước và 5 s sau alert; các attempt chưa thấy kết nối hoàn tất có thể do capture
thiếu dữ liệu. PCAP classic Ethernet/IPv4 được phân tích, frame khác được bỏ qua
nhưng vẫn giữ số thứ tự. Không chạy shell từ browser.

Dữ liệu máy đọc: [report.json](evidence/abc/report.json), [trials.csv](evidence/abc/trials.csv),
[selection.json](evidence/abc/selection.json), [holdout manifest](evidence/abc/holdout/manifest.json).
Chạy `make verify-evidence` để kiểm hash, số packet, selection, prediction, metric
và thời gian theo từng trial. Hình thật: [A/B/C desktop](evidence/ui/desktop-abc-evaluation.png),
[PCAP desktop](evidence/ui/desktop-packet-evidence.png), [PCAP mobile](evidence/ui/mobile-packet-evidence.png).

## 10. Mixed-live và đo tài nguyên — 22-12-2026 UTC

### 10.1 Thiết lập và phương pháp

Một bridge Docker internal `172.30.87.0/24`, không publish port, gồm target
HTTP lành tính và 13 client IP riêng. Manifest gán nhãn trước khi khởi động:
6 benign (HTTP thường/burst, ping, scan được phép, tìm kiếm mã, marker) và 7
positive (ICMP/SYN rate, slow scan, SQLi/XSS query/body). Client chờ barrier
đồng thời; giới hạn đích cố định, số request/gói và tốc độ (không vượt 20 pps
trên mỗi luồng raw). Snort C giữ nguyên rule đã chọn khi đo ABC. Capture chỉ
giữ frame IPv4 giữa target và 13 IP đã khai báo, bỏ frame phụ trợ/multicast.

Đã xác minh đủ các thao tác đã khai báo theo source trong PCAP; 990 frame,
socket capture báo 0 drop, 990 frame có timestamp kernel. Có 13 workload chồng
lấn tại một thời điểm. Snort C chạy trên interface; B và C replay offline đúng
PCAP đã giữ với cùng checksum mode `-k none` (offload trong môi trường lab).
Việc phân loại theo source workload và GID/SID attack đã định trước; loại marker
và cảnh báo hệ thống phụ trợ khỏi quyết định. C live giữ 49 alert nguyên bản:
48 alert liên quan nguồn lab, 1 alert IP multicast ngoài capture đã lọc.

### 10.2 Kết quả

| Cấu hình | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Alert nguồn lab |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B replay | 3 | 2 | 4 | 4 | 60.0% | 42.9% | 50.0% | 33.3% | 69 |
| C live | 6 | 2 | 4 | 1 | 75.0% | 85.7% | 80.0% | 33.3% | 48 |
| C replay | 6 | 2 | 4 | 1 | 75.0% | 85.7% | 80.0% | 33.3% | 48 |

C cải thiện Recall và F1 trên PCAP lưu so với B. Hai FP chung là HTTP burst và
tìm kiếm mã HTML; C bỏ sót slow port scan. C live và C replay cho cùng quyết
định trên cả 13 workload. FPR hai cấu hình bằng nhau trong lần đo này. Không gộp
với 44 trial A/B hoặc 24 trial holdout A/B/C.

### 10.3 Tài nguyên tiến trình Snort C

| Phép đo | Giá trị |
|---|---:|
| Thời gian workload | 12.104 s |
| Khoảng capture (timestamp frame đầu/cuối) | 11.002727 s |
| Frame capture / s | 89.978 |
| Số mẫu / khoảng mẫu bao quanh workload | 51 / 12.527 s |
| CPU process time | 0.22 s |
| CPU trung bình quy về một lõi | 1.756% |
| RSS đỉnh đã lấy mẫu | 49.238 MiB |

CPU lấy từ utime+stime trong `/proc/<pid>/stat`, tính delta trên khoảng sample
bao quanh workload; RSS từ `/proc/<pid>/status`. Chỉ tiến trình Snort trong
container giới hạn 1 CPU, không bao gồm target/capture/browser. Frame rate là
tốc độ traffic đã thu, không phải throughput cực đại hoặc phép đo stress.

### 10.4 Chẩn đoán false negative từ cùng capture

Nguồn `mixed-08` gửi đủ 11 SYN tới các cổng khác nhau và nhận 11 RST. Replay
tập con 22 frame giữ nguyên timestamp/payload, với nguyên cấu hình C, sinh đúng
1 alert port scan. Replay hỗn hợp C không sinh alert cho nguồn đó. Kết quả cho
thấy inspector phụ thuộc bối cảnh các nguồn cùng target; one-to-one tracker
có giới hạn host changes, nên cần thử thêm cấu hình dành cho tải trộn nếu mở
rộng nghiên cứu. Phép chẩn đoán nằm ngoài confusion matrix, không retune C trên
mixed-live và không sửa nhãn sau khi thấy kết quả.

Artifact: [manifest](evidence/mixed/manifest.json), [report](evidence/mixed/report.json),
[PCAP](evidence/mixed/mixed-capture.pcap), [CSV](evidence/mixed/trials.csv),
[CPU/RSS samples](evidence/mixed/resource-samples.json), [diagnostic PCAP](evidence/mixed/diagnostic-slow-scan.pcap).
Ảnh: [dashboard desktop](evidence/ui/desktop-mixed-evaluation.png),
[dashboard mobile](evidence/ui/mobile-mixed-evaluation.png),
[PCAP view](evidence/ui/desktop-mixed-packet.png).

Lần lặp độc lập cùng recipe và rule C giữ tại [mixed-repeat/report.json](evidence/mixed-repeat/report.json):
989 frame, 13 nguồn chồng lấn, 1.629% CPU một lõi và 49.555 MiB RSS đỉnh; CSV
quyết định của 39 lượt giống từng byte với lần đầu, bao gồm 1 FN và 2 FP của C.
Replay chẩn đoán riêng cũng sinh 1 alert. Tài nguyên có biến thiên giữa lần chạy;
dashboard và phụ lục hai trang dùng số đo lần đầu để trình bày nhất quán.

## 11. Mở rộng thử nghiệm ML offline

Xem [ML_EXPERIMENT](ML_EXPERIMENT.md). RF train 218.162 flow từ thứ Hai–thứ Năm
CICIDS2017 Improved, test 547.262 flow thứ Sáu, F1 98,82%. Trên ABC holdout,
Snort C F1 88,9%, RF 57,1%, Hybrid OR 82,8%. Trên mixed-live, C 80%, RF 40%,
Hybrid OR 82,4%; Hybrid phát hiện thêm slow scan nhưng tăng FP từ 2 lên 3.
Mốc ML dùng đơn vị và nguồn dữ liệu riêng, không cộng vào metric Snort trước đó.

## ML feature engineering và Hybrid hiệu chỉnh (22-12-2026)

Thực nghiệm tiếp nối dùng train Mon–Wed, validation Thu, test Fri; 9 cấu hình
và 26 feature. XGBoost được chọn qua validation F1 94,85%; test F1 98,78%,
FPR 0,35%. LightGBM finalist Friday F1 99,26% nhưng validation thấp hơn.
PCAP holdout tổng hợp mới 20 lượt: C F1 76,19%, Hybrid OR 80%, Hybrid hiệu
chỉnh 81,82% (TP 9, FP 3, TN 7, FN 1). Trên ABC cũ Hybrid hiệu chỉnh còn
thấp hơn C (85,71% so với 88,89%). Chi tiết, giới hạn và bằng chứng tại
[ML_ENHANCED.md](ML_ENHANCED.md).

## Thích nghi ML và ablation (22-12-2026)

Tạo 192 workload tổng hợp trong 12 capture, chia 96/48/48 train/validation/holdout
theo session. Model lab XGB14 chọn qua validation F1 78,57%, holdout F1 81,48%
so với public 43,90%. Fine-tune +20 cây holdout F1 77,42%.
Snort C 77,27%, TCP gate-only 82,93%, Hybrid OR 83,64%,
Hybrid gate+ML 88,46% (TP23 FP5 TN19 FN1).
Trên mixed-live cũ Hybrid 70,59% thấp hơn gate-only 85,71%;
phản ánh giới hạn chuyển miền. TreeSHAP giải thích raw margin trên 48 workload.
Xem [ML_ADAPTATION](ML_ADAPTATION.md).
