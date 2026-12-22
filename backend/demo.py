"""Deterministic synthetic UI fixtures; never presented as sensor observations."""
import json
from datetime import datetime, timedelta, timezone
from .parsers import parse_line
from .store import fingerprint


def seed(store):
    if store.events("demo"):
        return {"inserted":0,"message":"Dữ liệu demo đã có; không tạo bản trùng."}
    base = datetime.now(timezone.utc).replace(second=0,microsecond=0)-timedelta(minutes=29)
    rows = []
    scenarios = [
        (1000002,"192.168.56.21",[22,80,443,3306,8080],7,9),
        (1000003,"192.168.56.22",[8080],16,11),
        (1000004,"192.168.56.23",[8080],12,16),
        (1000001,"192.168.56.24",[0],9,5),
        (1000005,"192.168.56.10",[8080],3,23),
        (1000002,"192.168.56.25",[8080],22,26),
    ]
    messages={1000001:"LAB ICMP rate exceeded",1000002:"LAB TCP SYN rate exceeded",1000003:"LAB HTTP SQLi pattern",1000004:"LAB HTTP XSS pattern",1000005:"LAB benign marker"}
    for sid,source,ports,count,minute in scenarios:
        for n in range(count):
            t=base+timedelta(minutes=minute,seconds=n)
            port=ports[n%len(ports)]
            row={"timestamp":t.isoformat(),"src_addr":source,"src_port":40000+n,
                 "dst_addr":"192.168.56.20","dst_port":port,"proto":"ICMP" if sid==1000001 else "TCP",
                 "rule":f"1:{sid}:1","msg":messages[sid],"action":"alert","pkt_num":len(rows)+1}
            rows.append(parse_line(json.dumps(row),"snort",2026,"+07:00"))
    added=store.insert_events("demo","synthetic",rows,fingerprint({"fixture":"demo-v1"}))
    cases=[]
    for config in ["A · Rule ban đầu","B · Rule tinh chỉnh"]:
        for n in range(64):
            label=int(n>=36)
            predicted=int((label and n not in ([36,37,38,39,40] if config.startswith("A") else [36,37,38])) or
                          (not label and n in ([0,1,2,3,4] if config.startswith("A") else [0,1])))
            cases.append({"config":config,"run_id":f"demo-{n:03}","scenario":"suspicious" if label else "benign",
                          "label":label,"predicted":predicted})
    store.insert_cases("demo",cases)
    return {"inserted":added,"message":"Đã tạo fixture mô phỏng; không phải kết quả chạy Snort."}
