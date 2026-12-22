# Cải tiến ML và Hybrid IDS (offline)

Thực nghiệm ngày 22-12-2026. Phiên này nối tiếp [Random Forest 14 feature](ML_EXPERIMENT.md).

## Feature engineering và chọn model

Dùng cùng archive CICIDS2017 Improved có SHA-256 đã công bố ở phiên trước.
Tách theo ngày: thứ Hai–Tư train 131.025 flow (90.000 benign, 41.025 attack);
thứ Năm validation toàn bộ 361.795 flow; thứ Sáu test toàn bộ 547.262 flow.
Train lấy ngẫu nhiên tối đa 30.000 benign và 15.000 mỗi nhãn attack/ngày (seed 42).
Không chia ngẫu nhiên trộn các ngày. Thứ Sáu là tập đã dùng trong nghiên cứu
trước đó, vì vậy kết quả chỉ là so sánh hồi cứu với bản cũ.

26 feature gồm 14 feature gốc, IAT Std/Max, packets/s, payload trung bình,
tỷ lệ backward/SYN/RST, IAT trung bình và 4 feature cửa sổ 10/60 giây
(số flow và số cổng đích phân biệt theo cặp nguồn/đích/protocol).
Cửa sổ được tính theo thời điểm kết thúc flow trước sampling; reset mỗi ngày;
có tính flow hiện tại. IP, cổng và timestamp chỉ dùng để xác định ngữ cảnh.
PCAP dùng thời điểm frame cuối và được xử lý đầy đủ trong chế độ offline.
Các giá trị có thể khác CICFlowMeter do phân luồng, payload và xử lý
retransmission khác nhau.

So sánh 9 cấu hình (80 cây mỗi cấu hình, CPU 2 jobs), 5 ngưỡng từ 0,3 đến 0,95.
Chọn mỗi họ model và model chuyển sang PCAP trên validation, ưu tiên FPR ≤ 5%,
sau đó F1 cao nhất, Recall cao nhất và FPR thấp nhất.
Model, ngưỡng và hash lưu ở [selection.json](evidence/ml-enhanced/selection.json)
trước khi đọc test thứ Sáu.

| Finalist | Feature | Validation F1 | Validation FPR | Friday F1 | Friday Recall | Friday FPR |
|---|---:|---:|---:|---:|---:|---:|
| RF14 d14 | 14 | 59,47% | 0,23% | 53,75% | 36,82% | 0,17% |
| RF26 d18 | 26 | 85,49% | 0,59% | 91,07% | 83,71% | 0,11% |
| Extra Trees d12 | 26 | 91,85% | 0,96% | 98,36% | 97,69% | 0,86% |
| XGBoost d4 (được chọn) | 26 | 94,85% | 1,08% | 98,78% | 97,98% | 0,35% |
| LightGBM l15 | 26 | 90,77% | 0,88% | 99,26% | 98,62% | 0,09% |

Tất cả finalist có ngưỡng 0,3. XGBoost model lưu 35.117 byte, TP 253.769,
FP 1.019, TN 287.232, FN 5.242. RF26 cải thiện F1 đáng kể so với RF14
trên cùng split train nhỏ hơn và cùng quy trình lựa chọn; phiên RF14 cũ
train cả thứ Năm đạt F1 98,82%, FPR 1,81%.
XGBoost không vượt F1 phiên RF14 cũ nhưng giảm FPR trên Friday. LightGBM
có F1 Friday cao nhất trong bảng, còn XGBoost được chọn theo validation đã
chốt. Không dùng Friday để thay model chuyển miền. Các họ tấn công và tỷ lệ
nhãn thay đổi theo ngày. Điểm ML chưa được hiệu chỉnh thành xác suất.

## Fusion với Snort C

Tạo hai PCAP Ethernet/IPv4 mới với workload theo nguồn chạy xen kẽ,
14 lượt calibration (8 attack, 6 benign) và 20 lượt holdout (10/10).
Nhãn/byte/hash đều cố định trước replay Snort thật bằng C; đo thêm
3 tập PCAP cũ hồi cứu, gồm ABC holdout và hai lần mixed-live.
Các PCAP mới là gói tin tổng hợp; output alert là Snort thật chạy offline.
Có HTTP burst hợp lệ, authorized scan, SYN/ICMP rate, scan và pattern SQL/XSS.

- ML: max score của flow thuộc workload ≥ ngưỡng public (0,3).
- Hybrid OR: kết hợp kết luận Snort và ML theo phép OR.
- Hybrid hiệu chỉnh: chỉ hạ quyết định Snort nếu SID 1000002 là loại attack
  alert duy nhất và quan sát đủ mọi TCP handshake của nguồn–đích hoàn tất.
  Các alert loại khác giữ nguyên. OR với ML ở ngưỡng được chọn trên calibration.

Thử gate bật/tắt và ngưỡng 0,3/0,5/0,7/0,85/0,95/0,99/1,01
(1,01 tắt ML); rank F1, FPR thấp, Recall, ngưỡng cao.
Chính sách được chọn gate + ngưỡng 0,5, calibration F1 88,89%;
[freeze](evidence/ml-enhanced/fusion-selection.json) trước khi tính ML holdout.

| Tập | Phương pháp | TP | FP | TN | FN | F1 |
|---|---|---:|---:|---:|---:|---:|
| Holdout mới | Snort C | 8 | 3 | 7 | 2 | 76,19% |
| | ML XGBoost | 4 | 4 | 6 | 6 | 44,44% |
| | Hybrid OR | 10 | 5 | 5 | 0 | 80,00% |
| | Hybrid hiệu chỉnh | 9 | 3 | 7 | 1 | 81,82% |
| ABC holdout (cũ) | Snort C | 12 | 3 | 9 | 0 | 88,89% |
| | Hybrid hiệu chỉnh | 12 | 4 | 8 | 0 | 85,71% |
| Mixed-live (cũ) | Snort C | 6 | 2 | 4 | 1 | 80,00% |
| | Hybrid hiệu chỉnh | 6 | 1 | 5 | 1 | 85,71% |

Mixed-repeat cho cùng confusion matrix; giữ riêng. Holdout mới tăng Recall
từ 80% lên 90% so với C, cùng FPR 30%; so với OR giảm 2 FP đổi lại 1 FN.
Trên ABC cũ Hybrid vẫn thấp hơn C, còn XGBoost đơn lẻ trên mixed-live chỉ
F1 25%. Cần lưu ý chuyển miền; SQL/XSS phụ thuộc payload, authorized scan
có thể giống scan trái phép ở cấp flow. Handshake hoàn tất cũng có thể là
kết nối tấn công thật, nên gate chỉ dùng cho kết luận thử nghiệm trên capture
đã hoàn thành. Snort C tiếp tục là sensor thụ động; alert gốc được giữ.
Không suy rộng chỉ số public theo flow thành chỉ số theo workload.

## Tái lập và sử dụng

Sau `make setup`, dùng `make ml-setup` và `make ml-download` nếu chưa có archive.
Các target mới trên bản giải nén mới:

```bash
make ml-train-enhanced
make ml-prepare-fusion
make ml-evaluate-enhanced
.venv/bin/python scripts/score_ml.py --enhanced docs/evidence/ml-fusion-pcaps/fusion-holdout/cases/mixed.pcap --output output/example-score.json
make check
make run
```

Training mặc định ghi vào `output/ml-enhanced`, model `data/ml/enhanced.joblib`.
Để score model vừa tạo với report tương ứng, truyền
`--public-report output/ml-enhanced/public-report.json`. Không ghi đè model
hoặc thư mục evidence cũ; chọn path mới bằng flags. PCAP replay yêu cầu image
Snort local đã có (xem lab trước).
Dashboard **ML Lab** đọc report public/fusion qua `GET /api/ml-enhanced`;
không cần train khi trình diễn. ZIP bàn giao chứa evidence và code, không
chứa archive/data hay joblib. `make verify-evidence` xác minh hash,
công thức, feature, rule, lựa chọn validation/calibration và quyết định;
nếu model/dependencies local có đủ thì chạy inference để đối chiếu.

Bằng chứng: [public report](evidence/ml-enhanced/public-report.json),
[fusion report](evidence/ml-enhanced/fusion-report.json),
[flow scores](evidence/ml-enhanced/fusion-flow-scores.json),
[calibration manifest](evidence/ml-fusion-pcaps/fusion-calibration/manifest.json),
[holdout manifest](evidence/ml-fusion-pcaps/fusion-holdout/manifest.json).

Ảnh trình duyệt: [desktop](evidence/ui/desktop-ml-enhanced.png),
[mobile](evidence/ui/mobile-ml-enhanced.png).

Phiên tiếp nối với 192 workload, fine-tune, ablation và giải thích TreeSHAP:
[ML_ADAPTATION.md](ML_ADAPTATION.md).
