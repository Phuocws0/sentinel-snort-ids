# Tiến độ Sentinel

<!-- GENERATED: python3 scripts/status.py render -->

Cập nhật UTC: **2026-12-22T07:08:16+00:00**. Phạm vi: **core-only-local**.

**36/36 task hoàn tất** — đây là số task có nghiệm thu, không phải phần trăm chất lượng.

| Task | Công việc | Trạng thái | Owner |
|---|---|---|---|
| GOV-01 | Repo governance và hợp đồng | DONE | codex |
| GOV-02 | Bộ skill cho AI agent | DONE | codex |
| BE-01 | Parser, SQLite và nhập dữ liệu | DONE | codex |
| BE-02 | Phân tích, API và đánh giá | DONE | codex |
| UI-01 | Dashboard cốt lõi | DONE | codex |
| LAB-01 | Rule và cấu hình Snort | DONE | codex |
| LAB-02 | Kiểm chứng Snort offline và tích hợp | DONE | codex |
| QA-01 | Kiểm thử toàn luồng | DONE | codex |
| QA-02 | Kiểm tra trực quan desktop/mobile | DONE | codex |
| DOC-01 | Tài liệu và gói bàn giao | DONE | codex |
| CORE-03 | Bổ sung lọc thời gian, lịch sử nhập và audit review | DONE | codex |
| CORE-04 | Theo dõi nguồn sensor và trạng thái heartbeat | DONE | codex |
| LAB-03 | Lab mạng live cô lập, capture PCAP và Snort thật | DONE | codex |
| LAB-04 | Thử nghiệm A/B có ground truth và chỉ số từ Snort | DONE | codex |
| QA-03 | Browser E2E desktop/mobile và thực nghiệm toàn luồng | DONE | codex |
| DOC-02 | Báo cáo thực nghiệm và gói bàn giao hoàn chỉnh | DONE | codex |
| DOC-03 | Slide Canva và kịch bản thuyết trình 10 phút | DONE | codex |
| DOC-04 | Chuyển slide và kịch bản thuyết trình sang tiếng Anh | DONE | codex |
| DOC-05 | Bổ sung ảnh minh chứng thật cho bộ slide tiếng Anh | DONE | codex |
| DOC-06 | English course report matching supplied PDF template with authentic screenshots | DONE | codex |
| CORE-05 | Sửa validation CSV và kết quả đánh giá theo kịch bản | DONE | codex |
| LAB-05 | Cấu hình C và thực nghiệm A/B/C trên tập hiệu chỉnh/kiểm thử | DONE | codex |
| CORE-06 | Phân tích PCAP và đối chiếu cảnh báo trên dashboard | DONE | codex |
| QA-04 | Kiểm chứng và đóng gói bản cải tiến | DONE | codex |
| LAB-06 | Mixed live Snort C, B/C replay và CPU/RAM sampling | DONE | codex |
| CORE-07 | Hiển thị mixed-live metrics, PCAP và đo tài nguyên | DONE | codex |
| QA-05 | Kiểm chứng và đóng gói mixed-live | DONE | codex |
| ML-01 | Thực nghiệm Random Forest trên CICIDS2017 Improved | DONE | codex |
| ML-02 | Trích xuất flow từ PCAP và so sánh Snort/ML/Hybrid | DONE | codex |
| ML-03 | Dashboard ML thử nghiệm và bằng chứng bàn giao | DONE | codex |
| ML-04 | Feature engineering và lựa chọn model/threshold trên validation | DONE | codex |
| ML-05 | Hybrid có kiểm tra TCP và thử nghiệm PCAP mới | DONE | codex |
| ML-06 | Tích hợp kết quả ML cải tiến và kiểm chứng bàn giao | DONE | codex |
| ML-07 | Dataset PCAP 192 workload theo phiên và baseline Snort C | DONE | codex |
| ML-08 | Thích nghi XGBoost trên lab, ablation và TreeSHAP | DONE | codex |
| ML-09 | Dashboard nghiên cứu, kiểm chứng và bàn giao ML thích nghi | DONE | codex |

## Bằng chứng và blocker

- **GOV-01**: python3 scripts/check_repo.py: PASS; 13 entrypoint/contracts, valid task graph; scope core-only and adapters present.
- **GOV-02**: quick_validate.py: all 5 repository skills PASS; scripts/check_repo.py validates names/catalog.
- **BE-01**: .venv/bin/python -m pytest -q: 22 passed; parser, invalid rows, IPv6, dedup, SQLite dataset isolation verified.
- **BE-02**: .venv/bin/python -m pytest -q: 22 passed; snapshot/review/export/evidence hash, trial metrics and API contracts verified.
- **UI-01**: npm test: 7 passing Node tests, including 6 DOM/API workflow checks: navigation/filter, review persistence, import/XSS escaping, evaluation and rules. Visual browser QA is separate QA-02.
- **LAB-01**: bash scripts/sensor-smoke.sh: Snort++ 3.10.0.0 -T passed with all 5 local rules; output/sensor-smoke/config-check.log.
- **LAB-02**: Snort++ 3.10.0.0 on 94 synthetic packets: 25 alerts, SIDs 1000001–1000005, no alert on normal HTTP; JSONL imported to snort-offline dataset; output/sensor-smoke/verification.json.
- **QA-01**: 22 Python tests PASS; 7 Node/jsdom tests PASS; node --check PASS; real Snort smoke and watcher dedup verified. Browser access host unavailable, explicitly tracked as QA-02 and docs/VERIFICATION.md.
- **QA-02**: npx playwright test: Chromium desktop 1440px and mobile 390px PASS; screenshots in docs/evidence/ui; date-range CSV, native dialogs/download, responsive navigation and console checked.
- **DOC-01**: README, lab runbook, API/architecture, report/demo outline, sources and handoff present; check_repo validates local links; make package creates a tested ZIP excluding .venv/node_modules/database/secrets, with 73 source/artifact files.
- **CORE-03**: Schema v2 preserves original rows; UTC date range and filtered CSV, persistent import errors/time assumptions, review audit/export implemented. Extended API tests and actual Chromium workflows verified; CSV test assertion corrected to parse rows.
- **CORE-04**: make check: file-watcher integration test passes real temporary API; partial newline held, resume imported once, rotation recovered, idle poll did not resend, fresh stopped heartbeat shown.
- **LAB-03**: make verify-evidence: retained live capture hash/packet count verified; 264 packets, 31 Snort alerts, SIDs 1000001–1000005, 31 accepted; Docker container/network cleanup confirmed.
- **LAB-04**: make verify-evidence recomputed all 44 PCAP hashes/counts per config, Snort JSONL alerts, trial predictions and TP/FP/TN/FN/Precision/Recall/F1/FPR from retained A/B artifacts.
- **QA-03**: npx playwright test: 2 Chromium E2E cases PASS, dashboard imported retained live JSONL and A/B CSV; verified review/audit, raw alert, date-filtered CSV, refresh/heartbeat and exports.
- **DOC-02**: make package: ZIP integrity PASS, 150 files/1,529,458 bytes including 66 evidence files; required report/live PCAP/A-B CSV/mobile screenshots present; venv/node_modules/database/secrets/runtime output excluded. make check and both UI suites PASS.
- **DOC-03**: Canva deck 12 slides: https://www.canva.com/d/m0zNDs20wBgFfAL; Canva text review verified Snort thresholds and A/B metrics; all 12 rendered slide thumbnails visually reviewed, actual dashboard evidence images embedded on slides 7 and 9. Speaker script: docs/PRESENTATION_SCRIPT.md (3 speakers, 10:00 including transitions); editable PowerPoint: docs/presentation/Sentinel_Snort_10min.pptx.
- **DOC-04**: Canva 20-slide English deck: https://www.canva.com/d/0qRpvUqXcYAS3az. Canva metadata/read review: 20 pages, exact Snort thresholds/SIDs and A/B metrics; all 20 thumbnails downloaded and visually reviewed, then corrected and rechecked slide 8 title overflow. PowerPoint content check: 20 slides; script: 1,115 words, 3:15 + 3:30 + 3:00 speaking plus 0:15 handoffs = 10:00. scripts/check_repo.py: OK; git diff --check: clean.
- **DOC-05**: Canva final 20-slide English deck: https://www.canva.com/d/pQoQJof8UGrM01e; added four actual dashboard screenshots (Rule & Lab, alerts, case review, raw event) on slides 6, 10, 13, 19; retained screenshots on slides 11 and 15. All 20 Canva thumbnails downloaded and visually reviewed; shortened slide 3 title after visual QA. PPTX verified: 20 slides and six screenshot pages. scripts/check_repo.py and status validate PASS; git diff --check clean.
- **DOC-06**: make check PASS (29 Python tests and retained LIVE/A-B hash/metrics validation); npx playwright test PASS (2 Chromium workflows); report/build_report.py generated 47-page English PDF matching source covers/geometry, exact team/instructor, 14 figures/14 tables/14 verified web references; all pages rendered/visually reviewed, text bounds and 70 active links PASS.
- **CORE-05**: pytest tests/test_core.py: 25 passed; malformed/duplicate CSV 422 and scenario totals verified; node --check frontend/app.js PASS
- **LAB-05**: Snort 3.10.0.0 -T PASS on 4 calibration candidates and A/B/C; 16 calibration + 24 holdout PCAPs; C TP12 FP3 TN9 FN0 F1 .889; make verify-evidence PASS; rerun output/abc-repro-02 calibration and holdout CSV + selected rule byte-identical
- **CORE-06**: 37 Python tests, 7 DOM tests, 2 Chromium desktop/mobile PASS; API matched GID122 frame 11; dataset-scoped registration, CSV error handling, SQL pagination and UI next/previous verified; screenshots docs/evidence/ui
- **QA-04**: make check 39 Python tests PASS including evidence hashes; npm test 7 PASS; Playwright desktop/mobile 2 PASS; make load-evidence imported 31+98 alerts and 88+72 trial rows; make package 273 files; extracted ZIP verify_evidence and check_repo PASS; updated experiment report/API/runbook/handoff
- **LAB-06**: Snort C live on internal 172.30.87.0/24: 13 concurrent clients, 990 captured frames, zero AF_PACKET drops, all 13 operation counts verified, 14 containers/bridge removed. B/C replay -T PASS; C live/replay TP6 FP2 TN4 FN1 F1 .800; B replay F1 .500; 51 CPU/RSS samples, 1.756% one-core mean and 49.238 MiB peak; make verify-evidence PASS
- **CORE-07**: make check 40 Python tests, npm test 7, Chrome E2E desktop/mobile 2 PASS; mixed-live import 39 trial rows and 49 alerts, 0 rejected; runtime API reports resources, 22-frame diagnostic and related POST candidates; 4 actual screenshots retained
- **QA-05**: make check: 40 Python tests PASS; npm test 7 PASS; Playwright 2 PASS; mixed repeat 989 frames, same trial CSV byte-by-byte, resource/diagnostic verified; 2-page English DOCX/PDF rendered and visually checked; ZIP 406 files extracted evidence and repo checks PASS; app dataset mixed-live loaded and available
- **ML-01**: Official corrected CICIDS2017 ZIP 343,549,013 bytes CRC verified; SHA256 97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883; RandomForest fit 218,162 sampled Mon-Thu flows; Fri 547,262 valid heldout: TP258063 FP5224 TN283027 FN948 F1 .988183; model stored data/ml
- **ML-02**: Frozen RF on 24 ABC PCAPs and two mixed live captures, same trial labels as Snort C; mixed RF F1 .400, Snort C .800, Hybrid OR .824; ABC Hybrid F1 .828 vs Snort .889. 132 mixed flows scored via CLI; feature extraction and model inference reverified by make verify-evidence; training rerun model and prediction hashes byte-identical.
- **ML-03**: make check 42 Python tests, npm test 7, Chrome desktop/mobile 2 PASS; ML Lab selector/refresh and return to core tested; 2 screenshots visually checked. API live 8765 responds with measured results; docs/ML_EXPERIMENT.md and handoff updated; ZIP 428 files extracted verify_evidence/check_repo PASS, public data/model excluded.
- **ML-04**: scripts/train_ml_enhanced.py exit 0; 131025 train, 361795 validation, 547262 test flow; 9 candidates; XGB_d4 frozen by Thursday F1 0.9485; Friday F1 0.9878; RF14 controlled F1 0.5375; retained public-report.json and selection.json
- **ML-05**: prepare_ml_fusion.py real Snort C -T and offline replay 14 calibration + 20 independent constructed holdout workloads; evaluate_ml_enhanced.py exit 0, calibration selected gate + 0.5; holdout F1 0.818 vs C 0.762 and OR 0.800; mixed existing 0.857 vs C 0.8; verify_ml_enhanced.py PASS exact features, decisions, hashes and local model inference
- **ML-06**: make check PASS 45 Python tests, evidence and contracts; npm test 7 PASS; Chromium desktop/mobile 2 PASS and screenshots visual check; /api/ml-enhanced localhost:8765 returns XGB_d4 + gate 0.5, docs/ML_ENHANCED.md and evidence retained
- **ML-07**: prepare_ml_adaptation.py exit 0; 12 sessions x 16 labelled workloads = 192; predeclared 6 train/3 validation/3 holdout; real Snort C -T and offline replay per session, manifest/PCAP/rule/alert hashes retained
- **ML-08**: train_ml_adaptation.py exit 0: lab14 chosen on validation F1 .7857, gate+0.6; new 48 holdout public .439, lab14 .815, C .773, gate-only .829, hybrid .885; mixed historical hybrid .706 vs gate .857. Native TreeSHAP additive margins; rerun exact model hashes/scores/decisions/SHAP; verify_ml_adaptation.py PASS
- **ML-09**: make check PASS 47 Python tests; npm test 7 PASS; Chromium desktop/mobile 2 PASS including selector and TreeSHAP, screenshots verified and retained. Generator rerun 12 PCAP + manifest byte-identical. API local 8765 available lab14 48 SHAP cases. CLI score .0656, docs/ML_ADAPTATION.md and handoff completed.

Task definitions: [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).
Tiếp tục: [docs/HANDOFF.md](docs/HANDOFF.md).
Nguồn trạng thái: [docs/project-state.json](docs/project-state.json).
