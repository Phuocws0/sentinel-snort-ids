# Thực nghiệm Hybrid IDS với Random Forest

Ngày đo 22-12-2026. Module ML được bổ sung theo yêu cầu để khảo sát khả năng
phối hợp với Snort C. Dùng offline, model chạy qua CLI và dashboard hiển thị
kết quả đã lưu. Hệ thống Snort passive/core tiếp tục chạy độc lập.

## Dataset và phương pháp

- Nguồn [CICIDS2017 Improved của KU Leuven](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html), [archive](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip).
- Archive 343.549.013 byte, SHA-256 `97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883`.
- Thứ Hai đến thứ Năm dùng huấn luyện, thứ Sáu giữ làm test. Đọc ZIP trực tiếp,
  reservoir theo từng ngày và nhãn gốc: tối đa 40.000 flow benign và 15.000
  flow mỗi nhãn attack/ngày. Seed 42, không lấy mẫu test; loại protocol ngoài
  TCP/UDP/ICMP và dòng feature không hợp lệ. Audit đầy đủ nằm trong report.
- Nhãn `BENIGN` là 0; nhãn khác (bao gồm `Attempted`) là 1 theo định nghĩa
  dấu hiệu tấn công. Train 160.000 benign và 58.162 positive; test 288.251 benign
  và 259.011 positive. 295 dòng test thuộc protocol ngoài phạm vi bị loại.
- Random Forest 80 cây, max depth 14, min leaf 4, balanced_subsample, max_samples
  0,7, 2 jobs; cutoff 0,5 cố định. 14 đặc trưng số gồm protocol, thời lượng flow
  (µs), số packet và byte payload hai chiều, độ dài payload lớn nhất hai chiều,
  số FIN/SYN/RST/PSH/ACK và ICMP Type. Không dùng IP, port, timestamp hay ID làm
  feature. Phiên bản Python/scikit-learn/numpy và hash model được lưu.

## Public holdout theo flow

| Flow test | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Accuracy |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 547.262 | 258.063 | 5.224 | 283.027 | 948 | 98,02% | 99,63% | 98,82% | 1,81% | 98,87% |

Tỷ lệ positive dự đoán theo nhãn gốc phân tích ở [public-counts.csv](evidence/ml/public-counts.csv).
Đặc biệt, 736 flow Botnet đều bị bỏ sót, trong khi 4.056/4.067 Botnet Attempted
được phát hiện. DDoS và Portscan chiếm đa số positive nên chỉ số tổng hợp cao.
Kết quả chia theo ngày có lệch họ tấn công, và dataset public là dữ liệu lab đã
gán nhãn. Không suy rộng kết quả này thành accuracy của Sentinel trên mạng thật.
Model fit 5,379 s, tổng thời gian predict trên batch test 1,197 s, không tính
đọc CSV; thời gian phụ thuộc máy. Lần huấn luyện lặp độc lập có cùng hash model,
hash chuỗi prediction và CSV đếm theo nhãn.

## So sánh trên PCAP Sentinel

Extractor `ml/features.py` dùng cùng 14 feature, bidirectional 5-tuple từ
classic Ethernet/IPv4 PCAP, timeout 120 giây và tách lại TCP sau đóng kết nối.
Đây là phiên bản subset tự triển khai, không phải toàn bộ CICFlowMeter; xử lý
retransmission, phân luồng ICMP, timeout và capture khác nhau có thể làm lệch
phân phối. Release model không được tune lại trên các PCAP Sentinel.

Một lượt thử là PCAP có nhãn (ABC holdout) hoặc workload source IP riêng trong
mixed-live. ML dự đoán positive nếu ít nhất một flow có score lớp attack ≥0,5.
Snort C sử dụng quyết định đã đo bằng cùng PCAP, Hybrid OR = Snort C OR ML.
Flow score chưa hiệu chỉnh xác suất. Không đưa điểm ML vào bảng alert Snort.

| Tập | Phương pháp | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ABC holdout (24) | Snort C | 12 | 3 | 9 | 0 | 80,0% | 100% | 88,9% | 25,0% |
| ABC holdout (24) | Random Forest | 6 | 3 | 9 | 6 | 66,7% | 50,0% | 57,1% | 25,0% |
| ABC holdout (24) | Hybrid OR | 12 | 5 | 7 | 0 | 70,6% | 100% | 82,8% | 41,7% |
| Mixed-live (13) | Snort C | 6 | 2 | 4 | 1 | 75,0% | 85,7% | 80,0% | 33,3% |
| Mixed-live (13) | Random Forest | 2 | 1 | 5 | 5 | 66,7% | 28,6% | 40,0% | 16,7% |
| Mixed-live (13) | Hybrid OR | 7 | 3 | 3 | 0 | 70,0% | 100% | 82,4% | 50,0% |

Mixed-live lặp cho cùng quyết định từng lượt và confusion matrix; giữ riêng.
ML nhận ra slow-port-scan bị Snort bỏ sót, nhưng cũng báo nhầm authorized scan.
Các mẫu SQLi/XSS query/body trong set này bị RF bỏ sót do feature chỉ mô tả
thống kê flow. Hybrid tăng Recall mixed-live, tăng FPR và giảm F1 ở ABC holdout.
Do đó Snort C vẫn là cấu hình vận hành của đồ án, Hybrid là phép so sánh offline.

## Tái lập và sử dụng

Môi trường ML đã kiểm chứng CPython 3.14.4, scikit-learn 1.10.0. Dependencies
core không thay đổi. Trên bản giải nén mới, sau `make setup`:

```bash
make ml-setup
make ml-download
make ml-train
make ml-evaluate
```

Lệnh huấn luyện mặc định ghi `output/ml-public/` và model `data/ml/random_forest.joblib`.
Nếu model hoặc output đã tồn tại, chạy lần mới bằng đường dẫn riêng, ví dụ:

```bash
.venv/bin/python scripts/train_ml.py --output output/ml-run-03 --model data/ml/model-run-03.joblib
.venv/bin/python scripts/evaluate_ml_lab.py --output output/ml-run-03 --public-report output/ml-run-03/public-report.json --model data/ml/model-run-03.joblib
.venv/bin/python scripts/score_ml.py docs/evidence/mixed/mixed-capture.pcap --output output/score-run-03.json --public-report output/ml-run-03/public-report.json --model data/ml/model-run-03.joblib
make verify-evidence
make run
```

`score_ml.py` mặc định dùng model/report đã đo, giới hạn PCAP 8 MiB/100.000 frame,
kiểm hash model đã tạo local. Không nạp model tùy ý từ browser. `make run` mở
dashboard tại localhost:8765, chọn **ML Lab** để xem public test, feature
importance, so sánh và bảng quyết định từng kịch bản. Dashboard đọc report đã
lưu qua GET API, không cần tải 328 MB dataset hoặc cài ML để trình diễn. Bản ZIP
không chứa archive/model runtime; `make verify-evidence` xác minh hash, số đếm,
feature và quyết định từ artifact, chạy lại inference nếu model/sklearn có sẵn.

Evidence: [public report](evidence/ml/public-report.json), [lab report](evidence/ml/lab-report.json),
[flow predictions](evidence/ml/flow-predictions.json), [desktop](evidence/ui/desktop-ml-lab.png),
[mobile](evidence/ui/mobile-ml-lab.png).

## Nguồn tham khảo

- Engelen, Rimmer, Joosen, *Error Prevalence in NIDS datasets*, IEEE CNS 2022.
  [Project and corrected dataset](https://intrusion-detection.distrinet-research.be/CNS2022/index.html).
- Sharafaldin, Lashkari, Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018.
  [CICIDS2017 source](https://www.unb.ca/cic/datasets/ids-2017.html).
- [Corrected CICFlowMeter source](https://github.com/GintsEngelen/CICFlowMeter).

Phiên cải tiến so sánh 5 cấu hình cuối và Hybrid hiệu chỉnh tại
[ML_ENHANCED.md](ML_ENHANCED.md).
