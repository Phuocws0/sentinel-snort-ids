import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timezone, timedelta


def canonical_ip(value):
    return str(ipaddress.ip_address(str(value)))


def parse_timestamp(value, year=2026, offset="+07:00"):
    if not re.fullmatch(r"[+-](?:0\d|1[0-3]):[0-5]\d|[+-]14:00", offset):
        raise ValueError("Múi giờ phải có dạng +07:00 (tối đa ±14:00)")
    sign = 1 if offset[0] == "+" else -1
    tz = timezone(sign * timedelta(hours=int(offset[1:3]), minutes=int(offset[4:6])))
    value = str(value).strip()
    if re.match(r"^\d{2}/\d{2}-", value):
        value = f"{year}/{value}"
        fmt = "%Y/%m/%d-%H:%M:%S.%f" if "." in value else "%Y/%m/%d-%H:%M:%S"
        result = datetime.strptime(value, fmt).replace(tzinfo=tz)
    else:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            result = result.replace(tzinfo=tz)
    return result.astimezone(timezone.utc).isoformat(timespec="microseconds")


def endpoint(row, side):
    addr = row.get(f"{side}_addr") or row.get(f"{side}_ip")
    port = row.get(f"{side}_port", 0)
    if addr is None:
        value = row.get(f"{side}_ap")
        if not isinstance(value, str):
            raise ValueError(f"Thiếu {side}_addr hoặc {side}_ap")
        if value.startswith("["):
            match = re.fullmatch(r"\[([^]]+)\](?::(\d+))?", value)
            if not match:
                raise ValueError("Endpoint IPv6 không hợp lệ")
            addr, port = match.group(1), match.group(2) or 0
        else:
            try:
                addr = canonical_ip(value)
            except ValueError:
                addr, port = value.rsplit(":", 1)
    port = int(port)
    if not 0 <= port <= 65535:
        raise ValueError("Cổng ngoài khoảng 0–65535")
    return canonical_ip(addr), port


def parse_line(line, kind, year, offset):
    row = json.loads(line)
    if not isinstance(row, dict):
        raise ValueError("Mỗi dòng phải là một JSON object")
    timestamp = parse_timestamp(row.get("timestamp") or row.get("time_iso8601") or "", year, offset)
    if kind == "snort":
        src, sport = endpoint(row, "src")
        dst, dport = endpoint(row, "dst")
        rule = str(row.get("rule", ""))
        match = re.fullmatch(r"(\d+):(\d+):(\d+)", rule)
        if not match:
            raise ValueError("rule phải có dạng GID:SID:REV")
        proto = str(row.get("proto", "IP")).upper()
        if proto not in {"TCP", "UDP", "ICMP", "ICMPV6", "IP"}:
            raise ValueError("Giao thức không hợp lệ")
        priority = int(row.get("priority", 3))
        if not 1 <= priority <= 4:
            raise ValueError("priority phải từ 1 đến 4")
        return {"kind": kind, "timestamp": timestamp, "src_ip": src, "src_port": sport,
                "dst_ip": dst, "dst_port": dport, "proto": proto, "rule": rule,
                "sid": int(match.group(2)), "message": str(row.get("msg", f"Snort {rule}"))[:500],
                "priority": priority, "action": str(row.get("action", "alert"))[:40],
                "raw": row}
    raise ValueError("Bản core chỉ hỗ trợ Snort JSONL và CSV đánh giá riêng.")


def parse_jsonl(text, kind, year=2026, offset="+07:00"):
    rows, errors = [], []
    lines = text.splitlines()
    if len(lines) > 10000:
        raise ValueError("Tối đa 10.000 dòng mỗi lần nhập")
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            if len(line) > 64000:
                raise ValueError("Dòng dài quá 64 KB")
            rows.append(parse_line(line, kind, year, offset))
        except (ValueError, KeyError, TypeError, OverflowError) as exc:
            errors.append({"line": number, "message": str(exc)[:160]})
    return rows, errors


def parse_evaluation(text):
    reader = csv.DictReader(io.StringIO(text.lstrip('\ufeff')),strict=True)
    needed = {"config", "run_id", "scenario", "label", "predicted"}
    rows, keys = [], set()
    try:
        header=reader.fieldnames or []
        if not needed.issubset(set(header)) or len(header)!=len(set(header)):
            raise ValueError("Dòng 1: CSV cần các cột duy nhất config,run_id,scenario,label,predicted")
        for row in reader:
            number=reader.line_num
            if len(rows)>=10000:
                raise ValueError("Tối đa 10.000 lượt thử")
            if row["label"] not in {"0", "1"} or row["predicted"] not in {"0", "1"}:
                raise ValueError(f"Dòng {number}: label và predicted phải là 0 hoặc 1")
            fields = ("config", "run_id", "scenario")
            if any(not isinstance(row.get(k), str) or not row[k].strip() or len(row[k].strip()) > 120 for k in fields):
                raise ValueError(f"Dòng {number}: tên cấu hình, lượt thử hoặc kịch bản không hợp lệ")
            if None in row:
                raise ValueError(f"Dòng {number}: thừa trường CSV")
            normalized = {k: row[k].strip() for k in fields}
            key = (normalized["config"], normalized["run_id"])
            if key in keys:
                raise ValueError(f"Dòng {number}: lượt thử trùng trong CSV: {key}")
            keys.add(key)
            rows.append(dict(normalized, label=int(row["label"]), predicted=int(row["predicted"])))
    except csv.Error as exc:
        raise ValueError(f"Dòng {max(1,reader.line_num)}: CSV không hợp lệ ({exc})") from exc
    if not rows:
        raise ValueError("CSV không có lượt thử")
    return rows
