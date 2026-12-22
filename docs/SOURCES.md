# Nguồn và giới hạn áp dụng

## Tài liệu môn học

Theo Cybersecurity Essentials 3.0 do người học cung cấp qua skill tutor:

- Module 3, slide 20/30: ICMP và TCP SYN flood.
- Module 6, slide 20–21: IDS/IPS, signatures và lựa chọn triển khai.
- Module 19, slide 21–22: HTTPS và khó khăn giám sát payload.
- Module 20, slide 4–5/9: cảnh báo Snort và full packet capture.
- Module 21, slide 8/14/23: phân loại cảnh báo, Snort và cấu trúc rule.
- Module 27, slide 9: toàn vẹn bằng chứng và chain of custody.

Repo không sao chép toàn bộ slide và không phụ thuộc đường dẫn cá nhân của máy
tác giả. Cài Snort, dashboard, code và cách tổ chức repo là phần triển khai bổ sung.

## Tài liệu chính thức đã đối chiếu

- [Snort 3](https://www.snort.org/snort3): nền tảng và nguồn công cụ.
- [Cấu trúc rule](https://docs.snort.org/rules/).
- [Đọc PCAP và passive/inline](https://docs.snort.org/start/inspection).
- [Cấu hình](https://docs.snort.org/start/configuration).
- [Alert JSON](https://docs.snort.org/start/alert_logging).
- [Detection filter](https://docs.snort.org/rules/options/post/detection_filter).
- [HTTP URI buffers](https://docs.snort.org/rules/options/payload/http/uri).
- [Talos training container](https://hub.docker.com/r/ciscotalos/snort3).
- [FastAPI static files](https://fastapi.tiangolo.com/tutorial/static-files/).

Ngày đối chiếu: 2026-11-30. Phiên bản đã chạy trong artifact có giá trị hơn giả
định về phiên bản mới nhất. Container được ghim digest để tránh tag thay đổi.

Bổ sung ngày 2026-12-22: [HTTP request body](https://docs.snort.org/rules/options/payload/http/body),
[PCRE](https://docs.snort.org/rules/options/payload/pcre), [Port Scan Inspector](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/snort3-inspectors/snort-3-inspector-reference/inspectors.html)
và [source inspector Snort 3.10.0.0](https://github.com/snort3/snort3/blob/3.10.0.0/src/network_inspectors/port_scan/ps_detect.cc).
Các thông số inspector được kiểm tra lại bằng `snort --help-module port_scan`
và cấu hình thực bằng `-T` trên đúng image đã ghim.
