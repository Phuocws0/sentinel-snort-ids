# Kết quả kiểm chứng

**Môi trường:** Ubuntu host, Python 3.14 trong virtualenv, Node.js 22+, Docker,
Snort image Talos `ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f`.
Lần kiểm chứng chốt: **2026-12-01 Asia/Ho_Chi_Minh**. Thời điểm mỗi phép chạy
được ghi nguyên văn bằng UTC trong JSON evidence.

## 1. Phần mềm và giao diện

- `make check`: repo contracts/skills/task graph PASS; artifact hash, PCAP, trial
  và metrics PASS; **29 Python tests PASS**.
- `npm test`: **7 DOM/API workflow tests PASS**.
- `npx playwright test`: **2 Chromium E2E tests PASS**, desktop 1440 px và mobile
  390 px. Kiểm tra filter/date-range/CSV, import, audit lỗi nhập, review persistence,
  evidence download, sensor label, auto-refresh, benchmark, dialog Escape và
  không có browser console/page errors.
- Browser phát hiện link CSV không giữ date range sau khi lọc. Đã sửa `updateTable`
  cập nhật URL export mỗi lần range/dataset đổi; assertion E2E bắt regression này.
- Mobile navigation được chuyển sang hai hàng để đủ năm mục hiện trên màn hình.
  Các bảng rộng giữ scroll ngang bên trong vùng bảng.
- Ảnh từ Chromium thật: [UI evidence](evidence/README.md#browser-screenshots).

Có một warning deprecation từ `Starlette TestClient/httpx` trong Python test;
29 tests vẫn pass. Node có warning môi trường `NO_COLOR`/`FORCE_COLOR`; không có
browser console errors.

## 2. Snort offline smoke

- Snort++ **3.10.0.0**, DAQ **3.0.23**; cấu hình `-T` PASS, 5 rule local được nạp.
- PCAP tổng hợp: **94 gói**. Kết quả: **25 alerts**, xuất hiện SID 1000001–1000005;
  request HTTP bình thường trong fixture không alert.
- JSONL nhập vào dataset riêng: 25 accepted, 0 rejected.
- PCAP SHA-256 `c09b504f991b915f362971003fb98ec71212399d2fb6c428ac40cc891f314ea9`.
- JSONL SHA-256 `fabab430b4b319f419f74e774694828132b795ef9b26d94d4c9ba908b3496740`.

Artifact smoke gốc và version: [evidence](evidence/snort-offline-verification.json).
`make sensor-smoke` có thể tái tạo bộ output trong `output/sensor-smoke/`.

## 3. Controlled-live lab

Chạy Snort thật trên traffic HTTP, ICMP và TCP SYN được tạo trong Docker bridge
internal `172.30.86.0/24`. Không publish port; target/client nằm trong mạng lab.
Snort chạy thụ động và capture 264 gói; sinh **31 alerts** với đủ năm SID
1000001–1000005. JSONL nhập thành công 31 dòng, 0 lỗi. PCAP và JSONL hash được
kiểm tra lại bằng `make verify-evidence`.

Trong container lab, Snort dùng `-k none`: capture trên virtual Ethernet có thể
báo checksum trước khi offload hoàn tất. Client tạo TCP/ICMP checksum hợp lệ;
tùy chọn chỉ tắt bước Snort kiểm tra checksum cho phép thử này. Đây không phải
đo hiệu năng interface vật lý.

Script dừng/xóa container và bridge sau khi chạy; PCAP/log được giữ. Kết quả đo
là traffic lab do dự án kiểm soát, **không** chứng minh khai thác thành công,
không kiểm tra IDS trên Internet và không ước lượng khả năng phát hiện thực địa.

## 4. So sánh baseline / rule local

Hai cấu hình Snort chạy trên cùng **44 PCAP có nhãn**, mỗi cấu hình gồm 22 recipe
được lặp lại hai lần. Label được đặt trước khi chạy Snort; 44 lượt này không phải
44 mẫu độc lập ngoài thực tế. SID 1000005 là marker lành tính và bị loại khỏi
quyết định phát hiện tấn công.

| Bộ rule | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A · baseline rộng, cố ý ồn | 26 | 18 | 0 | 0 | 59.1% | 100.0% | 74.3% | 100.0% |
| B · rule local, ngưỡng lab | 20 | 2 | 16 | 6 | 90.9% | 76.9% | 83.3% | 11.1% |

Baseline bắt hết positive trong bộ nhỏ nhưng alert cả 18 lượt benign. Rule local
giảm false positive còn 2, song bỏ lỡ 6 lượt: hai lượt `slow-scan`, hai
`sqli-other-pattern`, hai `xss-other-pattern`. Hai false positive local là
`legitimate-http-burst`. Đây là trade-off từ rule signature và ngưỡng được cấu
hình trước; không khẳng định bộ B tốt hơn trên mọi môi trường.

Baseline cố ý rộng cho mục đích dạy tuning, không đại diện ruleset production.
Runtime trong report tính cả thời gian khởi tạo container nên không phải benchmark
throughput/latency của Snort.

## 5. Phạm vi còn lại

- Chưa kiểm tra trên traffic production, tập chuẩn công khai hoặc đủ lớn/độc lập.
- Rule HTTP chỉ kiểm tra URI rõ; không giải mã TLS, không tổng quát mọi SQLi/XSS,
  POST body hay encoding.
- Đánh giá dựa trên PCAP constructed lặp lại; không suy rộng tỉ lệ sang mạng thật.
- Browser checks xác minh app ở hai viewport, không phải chứng nhận accessibility
  đầy đủ. Các bảng có vùng cuộn ngang trên mobile.
- CI workflow có trong repo nhưng chưa chạy qua GitHub vì chưa có remote/push.
- Tên thành viên, rubric chấm điểm và deadline cần nhóm tự điền theo thông tin lớp.

Lệnh xác minh artifact đã lưu, không cần Docker:

```bash
make verify-evidence
```

## DOC-06 English course report — 1 December 2026 local time

- `make check`: retained LIVE and A/B evidence PASS; repository validator PASS; 29 Python tests PASS; frontend syntax PASS. One upstream FastAPI/TestClient deprecation warning remains, without test failure.
- `npx playwright test`: 2 Chromium full-workflow cases PASS, desktop and mobile (7.7 s).
- `node tmp/report-reference/capture.cjs` and `node tmp/report-reference/capture-raw.cjs`: additional read-only local application views captured (reusable equivalent retained as docs/report/capture_evidence.cjs); raw JSON expanded before dedicated dialog screenshot. No new live/A-B sensor measurement was made.
- `.venv/bin/python docs/report/build_report.py`: 47-page final PDF, 14 figures (8 authentic UI screenshots), 14 tables, 14 verified web references. Exact team/instructor, no obsolete cover names, text bounds, 70 active PDF links and full-page PNG rendering checked. All rendered pages reviewed in contact sheets; cover, contents, diagrams, raw dialog, tables and code examined at page scale.
- PDF: [English report](report/Sentinel_Information_System_Security_Report_EN.pdf). SHA-256 and screenshot index: [manifest](report/manifest.json).

## Rà soát trước bàn giao — 22 December 2026

- `make check`: PASS, 29 Python tests, repo validator, frontend syntax và đối
  chiếu lại artifact LIVE/A-B đã lưu. Không chạy lại phép đo Snort.
- `npm test`: 7 tests PASS. Các test cần socket localhost được chạy với quyền
  phù hợp sau khi môi trường sandbox từ chối mở socket.
- `npx playwright test`: không khởi động được vì thiếu Chromium của Playwright.
  `SENTINEL_CHROMIUM_PATH=/usr/bin/google-chrome npx playwright test`: 2 desktop/mobile tests PASS (8.8 s), không tải thêm browser.
- Rà soát parser CSV phát hiện `A,1` và `A ,1` qua bước kiểm tra trùng nhưng
  thành cùng một khóa sau chuẩn hóa; CSV thiếu trường văn bản còn gây
  `AttributeError`. Đã tái hiện trực tiếp với `parse_evaluation`; chưa sửa.
- ZIP trong `dist/` ngày 1 December 2026 chưa chứa slide và báo cáo mới.
  `scripts/package.py` cũng chưa loại `tmp/`. Repo chưa có commit hoặc remote.

## Bản cải tiến ngày 22 December 2026

- `make check`: 39 Python tests, frontend syntax, repo validator và hashes/counts
  LIVE, A/B, A/B/C PASS. CSV regression kiểm thiếu trường, trùng sau trim, quoting
  sai, header lặp, BOM từ CSV export; migration v3 giữ dữ liệu cũ.
- `npm test`: 7 tests PASS. `SENTINEL_CHROMIUM_PATH=/usr/bin/google-chrome npx playwright test`:
  2 desktop/mobile workflow PASS, phân trang 50/48, lọc GID 122, PCAP dialog,
  metric A/B/C, review và export. 4 ảnh mới giữ ở `docs/evidence/ui/`.
- `.venv/bin/python scripts/benchmark_abc.py --output docs/evidence/abc --no-import`:
  Snort 3.10.0.0 `-T` PASS các ứng viên và A/B/C; 16 calibration, 24 holdout
  trial/config. C: TP12 FP3 TN9 FN0, F1 88.9%. Chạy lại `--output output/abc-repro-02`
  cho calibration CSV, holdout CSV và C selected rule giống từng byte (cmp PASS).
- `make load-evidence`: 31 live alert, 88 A/B rows, 72 A/B/C rows và 98 C alerts;
  không có rejected. API runtime xác nhận 3 alert GID122:1, PCAP holdout-017 frame
  11 khớp số/tuple/time, cặp IP có 7 SYN đến 7 cổng, 7 RST và 0 handshake hoàn tất.
- Gói `make package` được kiểm bằng allowlist, loại `tmp/`, runtime DB/cache/secrets,
  giữ evidence A/B/C và tài liệu trước đó. CI chỉ mới kiểm chứng tương đương local;
  chưa có remote/push GitHub.

## Mixed-live C — 22 December 2026

- `.venv/bin/python scripts/mixed_live.py --output docs/evidence/mixed --no-import`:
  Snort C live thật, 13 client nguồn riêng chồng lấn, 990 frame được giữ, đủ
  operation count từng source, AF_PACKET báo 0 drop và 990 timestamp kernel.
  Cleanup xác minh 14 container và bridge đã xóa. Lần thử đầu thiếu DAC_OVERRIDE
  khi chạy binary trong image; đã sửa theo runner live cũ, output thử giữ riêng.
- B/C replay offline trên cùng PCAP, `-T` PASS; B TP3 FP2 TN4 FN4; C live và
  C replay TP6 FP2 TN4 FN1. CPU/RSS Snort đo 51 mẫu trong 12.527 s: 1.756% một lõi,
  49.238 MiB RSS đỉnh. Capture frame rate 89.978 frame/s thuộc workload đã đo.
- Chẩn đoán C replay 22 frame slow-scan tách byte-identical từ mixed capture:
  1 alert, trong replay hỗn hợp 0 cho source đó. Không đưa vào confusion matrix.
- `make verify-evidence`: recompute mixed PCAP/labels/receipts/cleanup/resource
  samples/diagnostic hashes, B/C metrics PASS. `make check` 40 Python tests PASS,
  `npm test` 7 PASS, Chrome E2E 2 PASS desktop/mobile gồm tài nguyên và packet view.
- `make load-evidence` nhập 39 dòng quyết định + 49 alert C live, 0 rejected;
  runtime API trả F1 .8, CPU/RSS và related POST frame. 4 screenshot thật lưu UI evidence.
- Phụ lục Word/PDF tiếng Anh dựng từ JSON và ảnh dashboard thật, render cả hai trang
  bằng runtime LibreOffice, kiểm bảng/chữ/ảnh và text extraction chính xác. Script
  presentation bổ sung phần demo sau slide 20; giữ deck 20 slide lịch sử.
- Lặp `.venv/bin/python scripts/mixed_live.py --output output/mixed-repeat-02 --no-import`:
  PASS, 989 frame, 13 client chồng lấn, CPU 1.629%, RSS 49.555 MiB, diagnostic
  1 alert; `cmp` CSV hai lần PASS (byte-identical). Retain riêng `docs/evidence/mixed-repeat`.

## ML experiment — 22 December 2026

- `make ml-download` nhận diện archive chính thức đã tải, 343.549.013 byte,
  SHA-256 khớp release đã ghim và CRC tất cả 5 CSV PASS. `.venv/bin/python
  scripts/train_ml.py --output docs/evidence/ml`: fit 218.162 flow Mon–Thu;
  547.262 flow Friday test; TP258063, FP5224, TN283027, FN948, F1 .988183.
- Huấn luyện lặp `--output output/ml-repro --model data/ml/random_forest-repro.joblib`:
  SHA-256 model và prediction hash giống lần đầu; `cmp` public-counts.csv PASS.
- `.venv/bin/python scripts/evaluate_ml_lab.py`: ABC 24 lượt và hai mixed-live 13
  lượt/capture, model giữ cố định. Hybrid mixed F1 .824 vs C .800, FN 0 vs 1,
  FP 3 vs 2; Hybrid ABC F1 .828 vs C .889. `score_ml.py` trên mixed PCAP ghi 132
  flow, 68 positive. `make verify-evidence` tái tính feature, score (model local),
  quyết định và metric; bản ZIP dùng evidence không cần scikit-learn.
- `make check`: 42 Python tests PASS, syntax/state/artifact PASS; `npm test` 7
  PASS; `SENTINEL_CHROMIUM_PATH=/usr/bin/google-chrome npx playwright test` 2 PASS,
  1440/390px, ML dataset selector/refresh, quay lại màn hình alert và không có
  console error. Ảnh `desktop-ml-lab.png`, `mobile-ml-lab.png` đã xem trực quan.
- Botnet thật 0/736 phát hiện, public F1 không phản ánh hiệu quả mọi nhãn. Lab
  RF bỏ sót dấu hiệu HTTP query/body, Hybrid tăng FP. Module được giữ ở thử
  nghiệm offline, không thay rule Snort C đang dùng.

## Enhanced ML — 22 December 2026

- `scripts/train_ml_enhanced.py --output docs/evidence/ml-enhanced` hoàn thành
  train 131.025, validation 361.795, test 547.262. XGB_d4 ngưỡng 0,3,
  F1 validation 0,9485, F1 test 0,9878, TP 253769 FP 1019 TN 287232 FN 5242.
  Chuẩn hóa NaN tham số missing thành chuỗi JSON "NaN" cho API; giữ model/score.
- `scripts/prepare_ml_fusion.py` chạy Snort thật trên 34 workload tổng hợp
  trong 2 PCAP mới; giữ PCAP, manifest, -T, output, rules hash và CSV.
  `scripts/evaluate_ml_enhanced.py` chọn gate + 0,5 trên calibration (F1 0,889)
  và kiểm thử holdout F1 0,818. `score_ml.py --enhanced` cho 237 flow,
  162 positive ở ngưỡng public 0,3 trên capture holdout.
- `scripts/verify_ml_enhanced.py` kiểm tra lại hash, features, selection,
  confusion matrix và inference local. `make check` 45 tests PASS,
  `npm test` 7 PASS, Chromium desktop/mobile 2 PASS. Ảnh trong evidence/ui.

## Lab ML adaptation — 22 December 2026

- `prepare_ml_adaptation.py --output docs/evidence/ml-adaptation-pcaps` 12
  session, 192 workload, 9.703 frame; Snort C thật -T và offline replay từng
  session. Rerun generator 12 PCAP/manifest byte-identical.
- `train_ml_adaptation.py --pcaps docs/evidence/ml-adaptation-pcaps --output
  docs/evidence/ml-adaptation --models data/ml/adaptation` fit lab14/26,
  transfer20/40, aggregate26. Freeze lab14 (validation F1 .7857) và gate .6
  (validation F1 .8302); holdout lab14 .8148, C .7727, gate .8293, Hybrid .8846.
  Rerun riêng cho model hashes, prediction/decisions, metrics và SHAP giống nhau.
- `verify_ml_adaptation.py` tái tính hash, features, selection, confusion,
  TreeSHAP additivity và local inference. `score_ml_adapted.py` capture
  session-09 source 192.168.56.174: 6 flow score .0656 ở ngưỡng .2.
- `make check` 47 Python tests PASS + kiểm chứng evidence/contract/syntax;
  `npm test` 7 PASS; Chromium desktop/mobile 2 PASS, selector dataset và
  SHAP case đã kiểm tra. Hai ảnh trong evidence/ui đã xem trực quan.
