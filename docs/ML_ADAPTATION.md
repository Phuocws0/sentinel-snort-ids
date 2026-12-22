# Thích nghi ML với workload Sentinel và ablation

Ngày đo 22-12-2026. Nối tiếp [ML_ENHANCED](ML_ENHANCED.md). Mục tiêu là
đo khả năng chuyển miền, đóng góp riêng của ML và bước xác minh handshake.

## Dataset lab mới

Tạo **192 workload có nhãn trong 12 capture** Ethernet/IPv4 tổng hợp,
9.703 frame offline. Mỗi phiên có 16 nguồn (8 benign, 8 attack), chạy xen kẽ.
Seed riêng từ 20261222; thứ tự workload, số lượt, khoảng cách packet,
TCP sequence, HTTP response size và payload placeholder biến thiên theo phiên.
Nguồn IP riêng, chỉ dùng cho nhóm flow và đối chiếu Snort. Kịch bản lành tính
gồm HTTP thường/burst, form, ping, authorized scan/probe, code search.
Kịch bản attack gồm ICMP/SYN rate, scan chậm/nhanh và SQL/XSS query/body.
Một số hành vi có nhãn khác nhau nhưng thống kê mạng gần giống nhau có chủ ý.

| Tập | Phiên | Workload | Flow |
|---|---:|---:|---:|
| Train | 6 | 96 | 1.259 |
| Validation | 3 | 48 | 655 |
| Holdout | 3 | 48 | 650 |

Toàn bộ nhãn, seed, split và hash PCAP được cố định trong
[dataset.json](evidence/ml-adaptation-pcaps/dataset.json) cùng manifest mỗi phiên
trước replay. Replay **Snort C thật**, cùng rule/Lua đã dùng trong nghiên cứu trước,
`-T` và container `--network none` cho từng phiên. Mỗi workload là một kết luận
nhị phân. Capture mới được sinh tổng hợp; alert log là output Snort thật trên
capture đó. Các phiên holdout chưa dùng để train hoặc chọn ngưỡng nhưng chia sẻ
họ recipe; nghiên cứu sử dụng 3 phiên holdout và chưa đủ cho kết luận production.

## Thích nghi và ablation đặc trưng

So sánh XGBoost public 26 feature, XGBoost lab 14/26 feature từ đầu (80 cây,
depth 3, learning rate 0,08 cùng tham số), tiếp tục huấn luyện booster public
thêm 20/40 cây (fine-tune), và XGBoost workload aggregate (mean/max của 26 feature,
52 đầu vào). Model flow học từ nhãn workload gán cho mỗi flow (weak label),
mỗi workload có cùng tổng sample weight. Model aggregate học trực tiếp từ
96 nhãn workload. Score workload là max score trên các flow, riêng aggregate
dùng score của một vector đại diện workload. IP, cổng, timestamp trực tiếp,
nhãn scenario và kết luận Snort không nằm trong feature đầu vào model.

Chọn ngưỡng mỗi candidate trên validation trong tập
0,2/0,3/0,4/0,5/0,6/0,7/0,8/0,9/0,95/0,99; ưu tiên F1 cao, FPR thấp,
Recall cao, ngưỡng cao khi hòa. Chọn model thích nghi qua validation;
model public giữ nguyên làm baseline, có hàng ngưỡng cũ và hàng ngưỡng validation.
Model/threshold/SHA-256 ghi lại trong [selection.json](evidence/ml-adaptation/selection.json)
trước khi tính holdout. Không chọn lại candidate theo holdout.

| Candidate | Ngưỡng | Validation F1 | Holdout F1 | Holdout FPR |
|---|---:|---:|---:|---:|
| Public frozen | 0,3 | 45,00% | 43,90% | 33,33% |
| Public, tune ngưỡng | 0,4 | 46,15% | 43,90% | 33,33% |
| Lab XGB 14 (được chọn) | 0,2 | 78,57% | 81,48% | 33,33% |
| Lab XGB 26 | 0,5 | 76,36% | 84,62% | 25,00% |
| Public XGB +20 cây | 0,3 | 76,67% | 77,42% | 58,33% |
| Public XGB +40 cây | 0,2 | 76,67% | 74,19% | 62,50% |
| Lab XGB aggregate 26 | 0,4 | 74,07% | 78,57% | 41,67% |

Fine-tune +20 cây cứu tất cả 24 positive holdout nhưng báo nhầm 14/24 benign.
So sánh 14/26 feature cùng cấu hình cho kết quả khác nhau: validation 14 ưu thế,
holdout 26 ưu thế. Vì model 14 có validation F1 cao nhất, model này được
chốt để ghép Hybrid. Kết quả thể hiện lợi ích của dữ liệu đích trong các
recipe tổng hợp này và sự bất định khi chuyển miền. Các model tiếp tục huấn
luyện cây không được coi là đã hiệu chỉnh xác suất.

## Ablation Hybrid theo cùng workload

Gate chỉ hạ kết luận Snort khi attack SID duy nhất là 1000002 và tất cả
SYN handshake cặp IP quan sát được hoàn tất. Thử gate bật/tắt và cùng grid
ngưỡng ML, có thêm 1,01 để tắt ML. Chọn qua validation F1 83,02%,
gate bật và ngưỡng ML = 0,6. Các hàng OR và gate+ML bên dưới sử dụng score
và ngưỡng **giống hệt** nhau, gate-only dùng riêng TCP handshake.

| Holdout 48 workload | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Snort C | 17 | 3 | 21 | 7 | 85,00% | 70,83% | 77,27% |
| Snort + TCP gate | 17 | 0 | 24 | 7 | 100% | 70,83% | 82,93% |
| Public frozen | 9 | 8 | 16 | 15 | 52,94% | 37,50% | 43,90% |
| Lab model 14 | 22 | 8 | 16 | 2 | 73,33% | 91,67% | 81,48% |
| Snort OR ML | 23 | 8 | 16 | 1 | 74,19% | 95,83% | 83,64% |
| Hybrid gate + ML (được chọn) | 23 | 5 | 19 | 1 | 82,14% | 95,83% | 88,46% |

So với gate-only, nhánh ML cứu 6/7 false negative và thêm 5 false positive;
so với OR, gate giảm 3 false positive với Recall giữ 95,83%.
So với C, tăng 11,19 điểm phần trăm F1 và 25 điểm phần trăm Recall;
FPR tăng từ 12,50% lên 20,83%. Hybrid bỏ sót một SYN-rate;
báo nhầm 3 authorized scan, một benign ping và một normal post.
Authorized scan có thể tương tự scan trái phép ở cấp flow.

### Kiểm tra chuyển miền hồi cứu

| Capture đã lưu | Snort C F1 | Gate-only F1 | Hybrid F1 |
|---|---:|---:|---:|
| ABC holdout (24 constructed workload) | 88,89% | 92,31% | 92,31% |
| Mixed-live (13 workload) | 80,00% | 85,71% | 70,59% |
| Mixed-repeat-live (13 workload) | 80,00% | 85,71% | 70,59% |

Hai lần mixed cho cùng confusion matrix Hybrid, không gộp như các mẫu độc lập.
ML không đóng góp thêm trên ABC và làm tăng false positive trên mixed-live.
Việc học lại từ recipe tổng hợp cải thiện trong cùng miền recipe nhưng chưa
đảm bảo chuyển sang capture thực tế. Do đó Snort C vẫn là sensor vận hành,
phần gate và ML ở chế độ phân tích offline. Các chỉ số phụ thuộc ngưỡng,
định nghĩa nhãn intention và số phiên; không đo thành công khai thác.

## TreeSHAP

Dùng `Booster.predict(pred_contribs=True)` native XGBoost, tương ứng TreeSHAP
trên raw margin lớp attack. Với model flow, giải thích flow có score cao nhất
trong từng workload holdout; nếu model aggregate được chọn sẽ giải thích vector
workload. 48 lời giải thích đã lưu và kiểm tra base value + tổng đóng góp
khớp raw margin; sigmoid margin khớp score.

| Feature của model lab 14 | Mean absolute SHAP |
|---|---:|
| Total Length of Fwd Packet | 1,336 |
| Flow Duration | 0,582 |
| Total Fwd Packet | 0,520 |
| Total Bwd packets | 0,294 |
| Fwd Packet Length Max | 0,270 |
| Total Length of Bwd Packet | 0,117 |

Đóng góp dương tăng log-odds attack, âm giảm. Đây là giải thích đầu ra model,
không xác nhận nguyên nhân tấn công. Dữ liệu ở [shap.json](evidence/ml-adaptation/shap.json);
ML Lab có chọn workload để xem từng vector đóng góp.

## Tái lập

Trong bản giải nén mới đã có image Snort local:

```bash
make setup
make ml-setup
make ml-download
make ml-train-enhanced
make ml-prepare-adaptation
make ml-train-adaptation
make check
make run
```

`make ml-train-adaptation` sử dụng model public được tạo trong
`data/ml/enhanced.joblib` và report tương ứng `output/ml-enhanced/public-report.json`.
Nếu dùng model retained đã train local, chạy
`scripts/train_ml_adaptation.py --public-report docs/evidence/ml-enhanced/public-report.json`
với `.venv/bin/python`; chọn path mới cho `--output`, `--models` nếu đã tồn tại.
Chạy lặp trên cùng PCAP và model public cho hash model, score, quyết định,
metric và TreeSHAP giống nhau.

Inference một workload local theo cặp địa chỉ (model đã train local):

```bash
.venv/bin/python scripts/score_ml_adapted.py docs/evidence/ml-adaptation-pcaps/session-09/cases/mixed.pcap --source 192.168.56.174 --target 192.168.56.20 --output output/adapted-workload.json
```

Nếu dùng lần train mới, thêm `--report output/ml-adaptation/report.json`.
Dashboard **ML Lab** đọc evidence đã lưu qua `GET /api/ml-adaptation`.
`make verify-evidence` tái tính hash, số đếm, selection, feature hash,
quyết định và TreeSHAP additivity; có model local thì inference/SHAP chạy lại.
Dataset public và model runtime không nằm trong ZIP.

Bằng chứng: [kết quả](evidence/ml-adaptation/report.json),
[selection](evidence/ml-adaptation/selection.json),
[dataset](evidence/ml-adaptation-pcaps/dataset.json),
[TreeSHAP](evidence/ml-adaptation/shap.json).

## Hiệu chỉnh xác suất, gộp điểm và chấm điểm PCAP trên Dashboard

Để giảm độ nhạy với một flow nhiễu đơn lẻ và hiệu chỉnh xác suất mà không rò rỉ
holdout, `scripts/train_ml_calibration.py` chạy leave-one-session-out OOF trên
6 phiên train (`session-00..05`), khảo sát 24 tổ hợp gồm 2 model (`lab14`,
`lab26`), 4 cách gộp điểm workload (`max`, `top2_mean`, `top3_mean`, `q75`) và
3 chế độ hiệu chỉnh (`raw`, `platt`, `isotonic`), rồi chọn trên 3 phiên
validation với ràng buộc `Hybrid FPR ≤ 30%`.

- Chính sách được chọn trên validation: **`lab14 + q75 + platt`** (TCP gate bật,
  ngưỡng Hybrid `0,6`, ngưỡng ML `0,2`).
- **Brier score cải thiện trên cả 5 tập kiểm thử:** Validation `0,1954 → 0,1945`,
  Holdout 48 workload `0,1505 → 0,1487` (Hybrid F1 giữ `88,46%`), ABC holdout
  `0,2106 → 0,2064` (ECE `0,1306 → 0,0944`), Mixed-live `0,4384 → 0,4371`
  (Hybrid F1 tăng `70,59% → 73,68%`, FN `1 → 0`), Mixed-repeat `0,4453 → 0,4442`.
- Dashboard **ML Lab** hỗ trợ chấm điểm trực tiếp qua `GET /api/ml-captures` và
  `POST /api/ml-score-capture` **chỉ trên PCAP đã đăng ký trong SQLite hoặc danh
  sách PCAP thực nghiệm cố định** (từ chối đường dẫn tùy ý từ trình duyệt), trả về
  xác suất đã hiệu chỉnh và top TreeSHAP từng workload.

Bằng chứng hiệu chỉnh: [report](evidence/ml-calibration/report.json),
[selection](evidence/ml-calibration/selection.json).

Ảnh giao diện đã kiểm tra: [desktop](evidence/ui/desktop-ml-adaptation.png),
[mobile](evidence/ui/mobile-ml-adaptation.png).
