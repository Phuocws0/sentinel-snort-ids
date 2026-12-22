"""Local rule metadata, not a claim that a successful intrusion occurred."""

RULES = {
    1000001: {"category": "icmp", "title": "ICMP Echo vượt ngưỡng", "severity": "low",
              "explanation": "Nhiều Echo Request từ một nguồn. Có thể là kiểm tra kết nối hợp lệ; cần xem tần suất và ngữ cảnh."},
    1000002: {"category": "scan", "title": "TCP SYN tăng bất thường", "severity": "medium",
              "explanation": "Rule đếm gói SYN, chưa phân biệt dò quét với kết nối hợp lệ hoặc flood. Cần xem số cổng đích và phản hồi TCP."},
    1000003: {"category": "sqli", "title": "HTTP mang mẫu SQL Injection", "severity": "high",
              "explanation": "URI khớp mẫu UNION SELECT. Đây là dấu hiệu của yêu cầu; chưa xác nhận ứng dụng có lỗ hổng hay đã bị khai thác."},
    1000004: {"category": "xss", "title": "HTTP mang mẫu XSS", "severity": "high",
              "explanation": "URI khớp thẻ script. Cần xác minh phản hồi và cách ứng dụng xử lý; chưa chứng minh script đã thực thi."},
    1000005: {"category": "http_probe", "title": "Truy cập đường dẫn thử nghiệm", "severity": "low",
              "explanation": "Rule kiểm tra đường truyền cảnh báo bằng đường dẫn /lab-marker. Đây là marker lành tính, không phải bằng chứng tấn công."},
}


IMPROVED_RULES={
    1000010:{'category':'sqli','title':'HTTP mang mẫu so sánh SQL','severity':'high','explanation':'Query khớp biểu thức so sánh kiểu SQL. Cần đối chiếu dữ liệu và ngữ cảnh ứng dụng.'},
    1000011:{'category':'xss','title':'HTTP mang thuộc tính sự kiện HTML','severity':'high','explanation':'Query có thẻ HTML và thuộc tính sự kiện. Nội dung tài liệu/kỹ thuật hợp lệ cũng có thể khớp.'},
    1000012:{'category':'sqli','title':'HTTP body mang mẫu UNION SELECT','severity':'high','explanation':'Request body đã chuẩn hóa khớp mẫu UNION SELECT; cần rà soát ứng dụng.'},
    1000013:{'category':'sqli','title':'HTTP body mang mẫu so sánh SQL','severity':'high','explanation':'Request body khớp biểu thức so sánh kiểu SQL; đây là dấu hiệu mẫu.'},
    1000014:{'category':'xss','title':'HTTP body mang thẻ script','severity':'high','explanation':'Request body khớp thẻ script; cần đối chiếu cách ứng dụng xử lý dữ liệu.'},
    1000015:{'category':'xss','title':'HTTP body mang thuộc tính sự kiện HTML','severity':'high','explanation':'Request body có mẫu thuộc tính sự kiện; cần đối chiếu dữ liệu hợp lệ.'},
}


def describe_rule(sid: int, message: str, priority: int = 3, rule: str = '') -> dict:
    if rule.startswith(('122:1:','122:5:')):
        return {'category':'scan','title':'Snort Port Scan Inspector','severity':'medium',
                'explanation':'Inspector theo dõi nhiều kết nối/cổng và phản hồi âm. Quét được phép cũng có thể khớp; kiểm tra PCAP và bối cảnh.'}
    if rule.startswith('1:1000003:2'):
        return dict(RULES[1000003],explanation='Query đã chuẩn hóa khớp UNION SELECT hoặc UNION ALL SELECT. Kiểm tra ngữ cảnh ứng dụng.')
    return dict((RULES.get(sid) or IMPROVED_RULES.get(sid)) or {"category": "other", "title": message,
                "severity": "high" if priority == 1 else "medium" if priority == 2 else "low",
                "explanation": "Rule ngoài catalog. Đối chiếu SID với tài liệu bộ rule trước khi kết luận."})
