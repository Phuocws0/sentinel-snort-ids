# Handoff cho Codex và agent khác

## Quyết định đã chốt

- Đề tài môn Bảo mật và An toàn hệ thống thông tin: phân tích network attacks
  bằng Snort IDS.
- Người dùng muốn hoàn thiện các tính năng core của app/repo; không triển khai
  MITRE, ML/LLM, risk scoring, multi-source correlation, IPS hay auto-block.
- App chạy local; không đưa website lên Internet. Máy làm hiện là Ubuntu 16 GB RAM.
- Controlled-live thử nghiệm dùng Docker internal bridge; VM riêng không bắt buộc.
- Thành viên: Trần Văn Phước (23IT217), Phạm Anh Quyền (23IT.B181), Nguyễn Trần Hà Tĩnh (23IT.B225). Giảng viên: TS. Đặng Quang Hiển. Chưa nhận rubric hay deadline chính thức.

## Hiện trạng đã kiểm chứng

- FastAPI + SQLite v2, parser/import, dashboard, review/audit, evaluation, export.
- 5 rule Snort, offline smoke **94 packets/25 alerts**, controlled-live
  **264 packets/31 alerts**, đủ 5 SID.
- A/B trên 44 PCAP/config, baseline và local rules chạy bằng Snort thật.
- `make check`: 29 Python tests và kiểm tra hash/PCAP/metrics PASS.
- `npm test`: 7 DOM/API tests PASS.
- `npx playwright test`: 2 Chromium E2E desktop/mobile PASS; screenshots lưu repo.
- File watcher tích hợp thật: partial line, resume, rotation, heartbeat stopped
  đã được test trong pytest.
- Artifact gốc và báo cáo: [EXPERIMENT_REPORT](EXPERIMENT_REPORT.md),
  [VERIFICATION](VERIFICATION.md), [evidence index](evidence/README.md).
- English slide deck, 20 pages for a 10-minute, three-speaker talk:
  [Canva](https://www.canva.com/d/pQoQJof8UGrM01e),
  [PowerPoint](presentation/Sentinel_Snort_10min.pptx),
  [speaking script](PRESENTATION_SCRIPT.md). Actual dashboard screenshots appear
  on slides 6, 10, 11, 13, 15, and 19; four new read-only captures show Rule & Lab,
  live alerts, case review, and a raw alert event from the imported live-lab dataset.
- Task state canonical: `docs/project-state.json`; xem `STATUS.md`.

## Lệnh cơ bản

```bash
python3 scripts/status.py
make check
npm ci && npm test && npx playwright test
make run
make sensor-smoke
make live-lab                 # app phải đang chạy, Docker cần hoạt động
make benchmark                # app phải đang chạy, Docker cần hoạt động
make package
```

Lần chạy mới dùng output directory mới để giữ evidence cũ. `make verify-evidence`
kiểm hash/runs đã commit mà không cần Docker.

## Ranh giới cần giữ

- Không diễn giải alerts thành exploit đã thành công.
- Không lấy số demo làm measurement hoặc khái quát 44 PCAP constructed sang mạng
  thật.
- Hash không chứng minh danh tính nguồn; sensor heartbeat là khai báo của agent.
- User logs coi là input không tin cậy; dataset `demo` giữ synthetic.
- Không đổi scope sang tính năng mở rộng nếu chưa được yêu cầu.

## Việc cần làm khi tiếp tục

1. Đọc `AGENTS.md`, `STATUS.md`, file skill liên quan trong `.agents/skills/`.
2. Dùng task state; không sửa `STATUS.md` bằng tay.
3. Báo cáo tiếng Anh đã có tên nhóm/giảng viên; chỉ điều chỉnh thêm khi user cung cấp rubric hoặc yêu cầu mới.
4. Nếu sửa code, chạy test phù hợp và cập nhật docs/evidence/state trước khi kết luận.

## Phiên DOC-06 — English report matching the supplied PDF

- Hoàn tất báo cáo [PDF tiếng Anh 47 trang](report/Sentinel_Information_System_Security_Report_EN.pdf): hai bìa dùng khung/logo và university/faculty text gốc, trang trắng/nhận xét/cảm ơn, mục lục, danh mục hình/từ viết tắt/bảng, Introduction + 3 chapters + Conclusion + References.
- A4, Times New Roman 13 pt, leading 22.45 pt và lề theo PDF mẫu. Đã điền đúng ba thành viên và Dr. Đặng Quang Hiển; không đoán lớp của cả nhóm.
- 14 figures gồm 8 ảnh UI thật; 14 bảng; 14 nguồn web chính thức đã mở kiểm tra. Raw JSON được mở thật trong dialog trước khi chụp, không tạo ảnh giả.
- Evidence giữ nguồn 30-11-2026 UTC. Phiên này reverify/capture lại UI, không chạy lại live lab hoặc A/B và không giả làm lần đo mới.
- Kiểm chứng: make check PASS (29 Python tests); npx playwright test PASS (2 Chromium desktop/mobile workflows); PDF 47 pages render/visual QA, exact names, obsolete-name exclusion, text bounds và 70 active links PASS.
- Builder và manifest: docs/report/build_report.py, docs/report/manifest.json; hướng dẫn: docs/report/README.md.
- Giới hạn: bản nộp hiện là PDF; nguồn sinh là Python, không phải DOCX. Rubric/deadline chưa có.
- Phiên bổ sung (DOC-07): đã tạo bộ báo cáo đầy đủ **cả PDF và Word DOCX** theo đúng cấu trúc 5 phần / 3 chương chính, bìa khung kép + logo VKU, 18 sơ đồ UML/kiến trúc, 12 ảnh chụp giao diện & terminal thật và 20 tài liệu tham khảo web xác thực: [Sentinel_Snort_IDS_Report.pdf](report/Sentinel_Snort_IDS_Report.pdf), [Sentinel_Snort_IDS_Report.docx](report/Sentinel_Snort_IDS_Report.docx).
- Không còn task core TODO. TASK-ID kế tiếp chỉ tạo khi có yêu cầu sửa cụ thể/rubric; lệnh kế tiếp để kiểm tra repo: python3 scripts/status.py validate.

## Rà soát ngày 22-12-2026

- Kiểm chứng lại: `make check` 29 tests PASS, `npm test` 7 tests PASS,
  `SENTINEL_CHROMIUM_PATH=/usr/bin/google-chrome npx playwright test` 2 tests PASS.
  Hash và metric của evidence lưu trước đây khớp; không có phép đo Snort mới.
- Đề xuất trước khi nộp: sửa kiểm tra CSV thiếu trường và chuẩn hóa khóa trước
  khi dedup; thống nhất PDF/DOCX cuối, cập nhật chỉ dẫn, lọc `tmp/` khỏi ZIP và
  tạo lại gói bàn giao. Chưa sửa code hoặc tạo lại ZIP trong phiên đánh giá.
- Nếu có thời gian, bổ sung bộ PCAP kiểm tra độc lập với recipe hiện tại và
  phân tích FP/FN theo kịch bản để củng cố kết quả nghiên cứu. Repo chưa có
  commit/remote; có thể lưu mốc local sau khi rà soát file đưa vào Git.
- TASK-ID tiếp theo chỉ tạo khi người dùng giao triển khai cải tiến cụ thể.

- Định hướng kỹ thuật đề xuất: giữ A/B làm mốc, thêm cấu hình C có rule revision
  rõ ràng; kiểm tra port scan bằng inspector Snort tương thích phiên bản hiện có,
  bổ sung HTTP request buffer/rule có điều kiện và thử ngưỡng trên tập hiệu chỉnh
  riêng trước khi đánh giá tập giữ lại. Đối chiếu JSONL B_tuned xác nhận cả hai
  trial `legitimate-http-burst` đều có 5 alert SID 1000002; các trial FN thuộc
  ba recipe đã biết đều không có alert. Chưa triển khai C hoặc chạy phép đo mới.

## Phiên triển khai cải tiến 22-12-2026

- Hoàn tất CORE-05, LAB-05, CORE-06 và QA-04. C dùng inspector `port_scan` Snort
  3.10.0.0 và signature HTTP query/body; calibration 16 PCAP chọn ngưỡng 30/30
  trong 10 s, holdout 24 PCAP/config: C 12 TP, 3 FP, 9 TN, 0 FN, F1 88.9%.
  Mốc B trên cùng holdout F1 47.6%. Phép đo mới tách khỏi A/B 44 trial cũ.
- Backend v3 hỗ trợ PCAP classic Ethernet/IPv4, CLI register_capture, đối chiếu
  fingerprint/tuple/time/frame; UI có packet context, handshake, timeline và
  metric theo kịch bản. Trang alert dùng API pagination, SQL index, CSV validation.
- Thử lại Snort ở `output/abc-repro-02`: CSV calibration, holdout và rule đã chọn
  byte-identical với evidence. Kiểm chứng `make check` 39 tests, `npm test` 7 tests,
  Playwright desktop/mobile 2 tests. Ảnh và data xác minh tại docs/evidence/abc và ui.
- Dữ liệu đã nhập runtime bằng `make load-evidence`: `live-evidence`, `benchmark-ab`,
  `benchmark-abc`. Trình diễn: `make run` rồi chọn benchmark-abc, Đánh giá hoặc lọc
  alert `122:1` → Xem gói tin liên quan. CI workflow đã cập nhật, repo vẫn chưa có
  remote/commit. Phân tích PCAP có giới hạn 8 MiB/100.000 frame và IPv4; đánh giá
  holdout là constructed, còn 3 FP. Report kỹ thuật Markdown mục 9 đã cập nhật;
  PDF/Word/slides cũ chứa snapshot A/B trước đó, khi dùng số mới tham chiếu mục 9.
- Bản bàn giao `dist/sentinel-snort-lab.zip`, TASK-ID kế tiếp chỉ tạo nếu có yêu
  cầu/rubric mới. Lệnh kiểm tra lần sau: `make check`.

## Phiên mixed-live 22-12-2026

- LAB-06: Snort C live thật trong bridge 172.30.87.0/24, 13 client chồng lấn,
  990 frame IPv4 có timestamp kernel, đủ operation count, 0 socket drop;
  dọn 14 container và bridge. B/C replay cùng PCAP: B F1 50%, C live/replay
  F1 80%, Recall 85.7%, FPR 33.3%. 2 FP (HTTP burst/code search), 1 FN slow scan.
- Đo Snort process 51 mẫu: CPU trung bình 1.756% một lõi, RSS đỉnh 49.238 MiB
  trong workload 12.104 s, capture ~90 frame/s. Diagnostic giữ 22 frame của quét
  chậm, replay riêng C sinh alert còn mixed replay bỏ sót; không tính vào metric.
- CORE-07: dataset `mixed-live` đã load 39 trial + 49 alert, 0 rejected; dashboard
  có resource/diagnostic và đối chiếu POST/PCAP, raw ngoài cặp lab không được gắn
  capture. `make mixed-live` tái lập vào dataset `mixed-live-run`, `make load-evidence`
  nhập mốc giữ trong repo. `make verify-evidence` tái tính metric/hash/samples.
- QA-05: 40 Python tests, 7 DOM tests, 2 browser desktop/mobile PASS. Gói và
  tài liệu bổ sung: [PDF](report/Sentinel_Experiment_Update_EN.pdf),
  [Word](report/Sentinel_Experiment_Update_EN.docx) 2 trang đã render/QA, báo cáo
  thực nghiệm mục 10, screenshot mixed-live. Deck gốc 20 slide giữ mốc cũ; script
  có narration bổ sung sau slide 20. Repo local, chưa có commit/remote.
- Lần chạy lặp độc lập recipe giữ trong `docs/evidence/mixed-repeat`: 989 frame,
  CPU 1.629%, RSS 49.555 MiB; CSV quyết định 39 dòng byte-identical và chẩn đoán
  1 alert riêng. Verify cả hai lần; không gộp kết quả thành các trial mới độc lập.
- Phiên bản hiện có đủ evidence cho phạm vi đồ án. TASK-ID kế tiếp chỉ tạo nếu có
  yêu cầu/rubric mới; lệnh kiểm tra lần sau `make check`.

## Phiên ML thử nghiệm 22-12-2026

- Theo yêu cầu mới của người dùng, bổ sung RF/Hybrid OR offline (ML-01..03).
  Archive CICIDS2017 Improved 328 MiB và model RF 1,5 MB trong `data/ml/` ignored;
  train Mon–Thu reservoir 218.162 flow, test toàn Friday TCP/UDP/ICMP hợp lệ
  547.262 flow, F1 98,82%, Accuracy 98,87%. Rerun cho model/prediction hash trùng.
- `ml/features.py` trích xuất 14 feature subset từ PCAP; `evaluate_ml_lab.py` so
  sánh Snort C/Random Forest/Hybrid OR cùng trial trên ABC holdout và hai capture
  mixed. Hybrid cứu slow scan mixed (F1 82,4% so với C 80%) và tăng FP lên 3;
  ABC F1 Hybrid 82,8% thấp hơn C 88,9%. RF public Botnet bỏ sót 736/736 flow thật.
- ML Lab là trang read-only kết quả thực nghiệm, `GET /api/ml-experiment` đọc
  artifact. CLI `score_ml.py` chạy inference thực; core backend không cần sklearn.
- Kiểm chứng `make check` 42 Python tests, `npm test` 7, browser 2 PASS. Ảnh
  dashboard, báo cáo và model provenance trong docs/evidence/ml và ui. Chi tiết
  [ML_EXPERIMENT](ML_EXPERIMENT.md). Dataset/model runtime không đưa vào ZIP, có
  `make ml-setup ml-download ml-train ml-evaluate` để tái lập trên bản mới.
- Bản nộp PDF/Word/slides cũ vẫn là mốc Snort trước ML; kết quả ML mới nằm trong
  báo cáo thực nghiệm Markdown mục 11 và module thử nghiệm. Task kế tiếp chỉ
  tạo khi người dùng yêu cầu. Lệnh tiếp theo `make check`.

## Phiên cải tiến ML 22-12-2026 (ML-04..06)

- Dataset cũ không tải lại. `train_ml_enhanced.py` fit 9 cấu hình, 26 feature,
  chọn XGB_d4 tại validation F1 94,85%, Friday F1 98,78%, FPR 0,35%;
  LightGBM Friday F1 99,26% là finalist đã chốt, không dùng để chọn lại.
  RF14/26 cùng split F1 53,75%/91,07% Friday. Model enhanced.joblib local.
- `prepare_ml_fusion.py` tạo PCAP calibration 14 và holdout 20 workload
  tổng hợp đồng thời, replay bằng Snort C. `evaluate_ml_enhanced.py` chọn
  gate SYN handshake hoàn tất + ML 0,5 trên calibration.
  Holdout mới F1 81,82% so với C 76,19%, OR 80%; FP giảm 5→3 so với OR,
  FN 0→1. Mixed cũ F1 85,71% so với C 80%; ABC lại giảm so với C.
- Dashboard ML Lab có bảng public + validation và selector fusion,
  API `/api/ml-enhanced`; `score_ml.py --enhanced` chạy inference trên PCAP.
  `make ml-train-enhanced ml-prepare-fusion ml-evaluate-enhanced` chạy
  bản mới. Tài liệu phương pháp, tái lập và giới hạn ở [ML_ENHANCED](ML_ENHANCED.md).
- `make check` xác minh lại counts, features, hash, model local và 45 Python
  tests, `npm test` 7, Chromium desktop/mobile 2. Biểu diễn tham số mặc định
  XGBoost missing sentinel NaN thành chuỗi JSON "NaN" để API đọc được; hash
  liên kết report cập nhật tương ứng, model/prediction giữ nguyên.
- Snort C giữ vai trò sensor chính. ML/Hybrid là nghiên cứu offline. Không
  cập nhật PDF/Word/slides cũ (là mốc trước ML). Lệnh kế tiếp `make check`;
  không còn task mở trong phạm vi đã yêu cầu.

## Phiên ML thích nghi 22-12-2026 (ML-07..09)

- `prepare_ml_adaptation.py` sinh 192 workload trong 12 capture tổng hợp,
  9.703 frame, labels/split trước replay Snort C thật. Train 96, validation 48,
  holdout 48 theo session. Rerun generator byte-identical PCAP và manifest.
- `train_ml_adaptation.py` thử XGB14/26 lab, warm start public +20/+40 cây và
  aggregate mean/max 26 feature. Chọn lab14 ngưỡng 0,2 trên validation F1 78,57%.
  Holdout public F1 43,90%, lab14 81,48%, lab26 84,62%, fine-tune +20 77,42%.
  Rerun model/hash/scores/metrics/SHAP giống nhau.
- Fusion gate+ML 0,6 chọn validation F1 83,02%; holdout C 77,27%, gate-only
  82,93%, OR 83,64%, Hybrid 88,46%. Hybrid TP23 FP5 TN19 FN1; gate-only
  TP17 FP0 TN24 FN7. Trên mixed-live cũ Hybrid 70,59% so với gate-only 85,71%.
  Giữ rõ giới hạn chuyển miền; Snort C vẫn là sensor chính.
- Native TreeSHAP 48 workload holdout kiểm tra additivity raw margin, score và
  local inference. CLI `score_ml_adapted.py` score cặp IP; ML Lab hiển thị
  ablation và từng giải thích qua `GET /api/ml-adaptation`.
- `make check` 47 Python tests PASS, `npm test` 7 PASS, Chromium desktop/mobile 2 PASS.
  [ML_ADAPTATION](ML_ADAPTATION.md) gồm kết quả và lệnh tái lập. PDF/Word/slides
  trước đây giữ mốc Snort; research mới trong báo cáo Markdown và dashboard.
- Model runtime không đóng gói. Lệnh kiểm tra tiếp theo `make check`; tất cả
  task trong phạm vi yêu cầu đã nghiệm thu.

## Phiên hiệu chỉnh xác suất & chấm điểm PCAP trên Dashboard (22-12-2026)

- Bổ sung `ml/calibration.py`, `scripts/train_ml_calibration.py`,
  `scripts/verify_ml_calibration.py` (hook vào `verify_evidence.py`) và target
  `make ml-train-calibration`.
- Chạy leave-one-session-out OOF trên 6 phiên train (không rò rỉ holdout), khảo
  sát 24 tổ hợp (`lab14`/`lab26` × `max`/`top2_mean`/`top3_mean`/`q75` ×
  `raw`/`platt`/`isotonic`), chọn trên 3 phiên validation với ràng buộc
  `Hybrid FPR ≤ 30%`: **`lab14 + q75 + platt`** (TCP gate bật, ngưỡng Hybrid
  0,6, ngưỡng ML 0,2).
- Kết quả thực đo lưu tại `docs/evidence/ml-calibration/`: Brier score cải thiện
  trên cả 5 tập (Validation `0,1954 → 0,1945`, Holdout `0,1505 → 0,1487`,
  ABC holdout `0,2106 → 0,2064` với ECE `0,1306 → 0,0944`, Mixed-live
  `0,4384 → 0,4371` và Hybrid F1 tăng `70,59% → 73,68%`, Mixed-repeat
  `0,4453 → 0,4442`).
- Bổ sung API an toàn `GET /api/ml-calibration`, `GET /api/ml-captures`,
  `POST /api/ml-score-capture` (chỉ chấm điểm PCAP đã đăng ký trong SQLite hoặc
  allowlist PCAP thực nghiệm cố định; từ chối đường dẫn tùy ý) và 2 bảng mới
  trên tab **ML Lab** (`frontend/app.js`).
- Kiểm chứng: `verify_evidence.py` (9/9 suite PASS), `check_repo.py` PASS,
  `pytest -q` (49 passed), `node --check frontend/app.js` PASS, `npm test` (7/7 PASS).
- Đồng bộ báo cáo & slide:
  - Báo cáo chính [Sentinel_Snort_IDS_Report.docx](report/Sentinel_Snort_IDS_Report.docx)
    và [Sentinel_Snort_IDS_Report.pdf](report/Sentinel_Snort_IDS_Report.pdf) đã bổ sung
    mục `3.6` + cập nhật `CONCLUSION` với toàn bộ số liệu A/B/C, Mixed-live + CPU/RSS,
    và 4 giai đoạn Hybrid ML (CICIDS2017, TCP gate, thích nghi 192 workload + TreeSHAP,
    hiệu chỉnh OOF Platt + chấm điểm PCAP trực tiếp).
  - Addendum [Sentinel_Experiment_Update_EN.docx](report/Sentinel_Experiment_Update_EN.docx)
    và [Sentinel_Experiment_Update_EN.pdf](report/Sentinel_Experiment_Update_EN.pdf) tái sinh
    từ JSON evidence thật.
  - Slide [Sentinel_Snort_10min.pptx](presentation/Sentinel_Snort_10min.pptx) (23 trang)
    và [PRESENTATION_SCRIPT.md](PRESENTATION_SCRIPT.md) đã đồng bộ 3 slide mới (20–22)
    cùng theme dark-navy, đã render PDF/PNG kiểm tra trực quan không tràn chữ.
- Bổ sung **Attack Category & Khoảng tin cậy 95% (CI)** (theo phản hồi reviewer):
  - `backend/analysis.py`: `classify_scenario` (explicit map + kiểm tra `scan`/`probe`
    trước `syn`/`icmp` để không xếp nhầm `syn-scan` vào DoS), `wilson_ci`,
    `bootstrap_f1_ci`, `cluster_bootstrap_f1_ci` (theo capture session khi có ≥2 phiên),
    `evaluation_confidence_intervals` (cache `lru_cache` theo signature chuẩn hóa),
    và `category_metrics` (giữ nguyên cấu trúc `evaluation()` để tương thích ngược).
  - `scripts/build_category_ci.py` sinh [category-ci-report.json](evidence/analysis/category-ci-report.json)
    cho 6 tập thực nghiệm; `verify_evidence.py` tái tính toàn bộ report để đối chiếu
    khớp tuyệt đối (`saved == recomputed`).
  - API `GET /api/evaluation` trả thêm `categories` & `confidence_intervals`;
    API mới `GET /api/category-ci` trả báo cáo tổng hợp 6 tập (kèm cluster CI 3 phiên
    trên holdout và lưu ý trung thực rằng trên `mixed-live`, `Snort_Gate` đạt FPR
    `16,7%`, F1 `85,7%` cân bằng hơn `Baseline_Hybrid` FPR `66,7%` và
    `Calibrated_Hybrid` FPR `83,3%` do `normal-http`/`benign-marker`/`authorized-scan`
    có score flow cao).
  - Dashboard **Đánh giá** và **ML Lab** hiển thị bảng Attack Category, CI 95% và
    cluster CI; `tests/dashboard.test.cjs` có test riêng kiểm tra cả hai bảng.
- Lệnh kiểm tra lần sau: `make check` (với `node` trong `PATH`).
