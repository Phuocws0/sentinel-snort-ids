import hashlib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import median
from .catalog import describe_rule


def epoch(timestamp):
    return datetime.fromisoformat(timestamp).timestamp()


def enrich(event):
    if event["kind"] != "snort":
        return event
    return dict(event, **describe_rule(event["sid"], event["message"], event["priority"],event['rule']))


def correlate(events, reviews=None, window=60):
    """Basic grouping in fixed UTC windows, not multi-source correlation."""
    reviews = reviews or {}
    alerts = [enrich(e) for e in events if e["kind"] == "snort"]
    groups = defaultdict(list)
    for alert in alerts:
        key = (alert["src_ip"], alert["dst_ip"], alert["category"], int(epoch(alert["timestamp"]) // window))
        groups[key].append(alert)
    incidents = []
    order = {"high": 3, "medium": 2, "low": 1}
    for key, rows in groups.items():
        rows.sort(key=lambda r: r["timestamp"])
        incident_id = hashlib.sha256(repr(key).encode()).hexdigest()[:16]
        severity = max((r["severity"] for r in rows), key=order.get)
        ports = sorted({r["dst_port"] for r in rows})
        review = reviews.get(incident_id, {})
        incidents.append({"id": incident_id, "title": rows[0]["title"],
                          "category": rows[0]["category"], "src_ip": key[0], "dst_ip": key[1], "ports": ports,
                          "first_seen": rows[0]["timestamp"], "last_seen": rows[-1]["timestamp"],
                          "alert_count": len(rows), "severity": severity,
                          "explanation": rows[0]["explanation"], "alerts": rows,
                          "evidence_level": "Dấu hiệu từ IDS; cần đối chiếu PCAP",
                          "status": review.get("status", "new"), "note": review.get("note", ""),
                          "window_seconds": window})
    return sorted(incidents, key=lambda r:(order[r["severity"]],r["last_seen"]), reverse=True)


def snapshot(events, reviews=None):
    alerts = [enrich(e) for e in events if e["kind"] == "snort"]
    incidents = correlate(events, reviews)
    timeline = Counter(datetime.fromisoformat(e["timestamp"]).replace(second=0, microsecond=0).isoformat() for e in alerts)
    return {"stats": {"alerts": len(alerts), "incidents": len(incidents),
                       "high": sum(i["severity"] == "high" for i in incidents),
                       "sources": len({a["src_ip"] for a in alerts}),
                       "reviewed": sum(i["status"] != "new" for i in incidents)},
            "alerts": sorted(alerts,key=lambda r:r["timestamp"],reverse=True), "incidents": incidents,
            "timeline": [{"timestamp":t,"count":c} for t,c in sorted(timeline.items())],
            "categories": [{"category":k,"count":v} for k,v in Counter(a["category"] for a in alerts).most_common()],
            "top_sources": [{"ip":k,"count":v} for k,v in Counter(a["src_ip"] for a in alerts).most_common(5)]}


def evaluation(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["config"]].append(row)
    result = []
    for config, cases in sorted(groups.items()):
        tp = sum(r["label"] == 1 and r["predicted"] == 1 for r in cases)
        fp = sum(r["label"] == 0 and r["predicted"] == 1 for r in cases)
        tn = sum(r["label"] == 0 and r["predicted"] == 0 for r in cases)
        fn = sum(r["label"] == 1 and r["predicted"] == 0 for r in cases)
        ratio = lambda a,b: a/b if b else None
        result.append({"config": config, "n":len(cases), "tp":tp,"fp":fp,"tn":tn,"fn":fn,
                       "precision":ratio(tp,tp+fp),"recall":ratio(tp,tp+fn),"fpr":ratio(fp,fp+tn),
                       "f1":ratio(2*tp,2*tp+fp+fn), "run_ids":[r["run_id"] for r in cases]})
    comparable = len(result)>1 and all(set(r["run_ids"])==set(result[0]["run_ids"]) for r in result)
    labels=defaultdict(set)
    for row in rows:labels[row["run_id"]].add(row["label"])
    labels_consistent = all(len(values)==1 for values in labels.values())
    return {"configs":result,"comparable":comparable and labels_consistent,
            "unit":"Một lượt thử có nhãn; không đếm mỗi alert thành một TP.",
            "warning":None if comparable and labels_consistent else "Chỉ so sánh trực tiếp khi các cấu hình dùng cùng run_id và cùng nhãn."}


def scenario_metrics(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row['scenario']].append(row)
    return [{'scenario': scenario, **{key: value for key, value in metric.items() if key != 'run_ids'}}
            for scenario, cases in sorted(groups.items())
            for metric in evaluation(cases)['configs']]


def detection_latency(rows, details):
    positive={(row['config'],row['run_id']) for row in rows if row['label']==row['predicted']==1}
    groups=defaultdict(list)
    for item in details:
        if (item['config'],item['run_id']) in positive and item['seconds_from_first_packet'] is not None:
            groups[item['config']].append(item['seconds_from_first_packet'])
    return [{'config':config,'detected_positives':len(values),'median_seconds':round(median(values),6) if values else None,
             'min_seconds':min(values) if values else None,'max_seconds':max(values) if values else None}
            for config in sorted({r['config'] for r in rows}) for values in [groups[config]]]
