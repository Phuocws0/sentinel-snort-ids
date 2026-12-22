# Nguồn mẫu

`snort-alerts.jsonl` được viết tay để kiểm tra parser, không phải output cảm biến.
`evaluation-template.csv` là ví dụ công thức với 4 lượt giả định, không phải kết
quả thực nghiệm. Khi nhập, chọn dataset như `sample` để tách với lab thật.

`lab/generate_pcap.py` sinh gói tin tổng hợp; output Snort từ PCAP đó là kết quả
chạy engine thật trên input tổng hợp, không phải capture tấn công ngoài mạng.
