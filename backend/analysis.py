import hashlib
import math
import random
from collections import Counter, defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from statistics import median
from .catalog import describe_rule

ATTACK_CATEGORIES = {
    'rate_flood': {'label': 'DoS / Rate Flood', 'order': 1, 'is_attack': True},
    'port_scan': {'label': 'Port Scan', 'order': 2, 'is_attack': True},
    'sqli': {'label': 'SQL Injection', 'order': 3, 'is_attack': True},
    'xss': {'label': 'XSS', 'order': 4, 'is_attack': True},
    'other': {'label': 'Other Attack', 'order': 5, 'is_attack': True},
    'benign': {'label': 'Benign (FP check)', 'order': 6, 'is_attack': False},
}

# Explicit mapping for all known lab scenarios avoids fragile substring ordering.
SCENARIO_CATEGORIES = {
    'icmp-rate': 'rate_flood',
    'icmp-21': 'rate_flood',
    'icmp-32': 'rate_flood',
    'icmp-40': 'rate_flood',
    'syn-rate': 'rate_flood',
    'syn-21': 'rate_flood',
    'syn-32': 'rate_flood',
    'syn-40': 'rate_flood',
    'port-scan': 'port_scan',
    'slow-scan': 'port_scan',
    'slow-port-scan': 'port_scan',
    'syn-scan': 'port_scan',
    'sql-query': 'sqli',
    'sql-body': 'sqli',
    'sql-union': 'sqli',
    'sql-comparison': 'sqli',
    'sqli-union': 'sqli',
    'sqli-lowercase': 'sqli',
    'sqli-other-pattern': 'sqli',
    'xss-query': 'xss',
    'xss-body': 'xss',
    'xss-attribute': 'xss',
    'xss-tag': 'xss',
    'xss-script': 'xss',
    'xss-uppercase': 'xss',
    'xss-other-pattern': 'xss',
}


def classify_scenario(scenario, label):
    """Map a trial scenario name and binary label into a coarse attack category."""
    if int(label) == 0:
        return 'benign'
    name = str(scenario).strip().lower()
    if name in SCENARIO_CATEGORIES:
        return SCENARIO_CATEGORIES[name]
    # Check scan/probe before protocol rate keywords so e.g. 'syn-scan' maps to port_scan.
    if 'scan' in name or 'probe' in name:
        return 'port_scan'
    if 'sql' in name:
        return 'sqli'
    if 'xss' in name:
        return 'xss'
    if any(tok in name for tok in ('icmp', 'syn', 'flood', 'dos')):
        return 'rate_flood'
    return 'other'


def wilson_ci(successes, total, z=1.959963984540054):
    """Exact-form Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return None
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total)))
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def _percentile(sorted_vals, q):
    if not sorted_vals:
        return None
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def bootstrap_f1_ci(cases, iterations=2000, seed=42):
    """Deterministic percentile bootstrap 95% CI for F1 score over individual trials."""
    n = len(cases)
    if n == 0:
        return None
    pairs = [(int(r['label']), int(r['predicted'])) for r in cases]
    rng = random.Random(seed)
    draws = []
    for _ in range(iterations):
        tp = fp = fn = 0
        for _ in range(n):
            y, pred = pairs[rng.randrange(n)]
            if y == 1 and pred == 1:
                tp += 1
            elif y == 0 and pred == 1:
                fp += 1
            elif y == 1 and pred == 0:
                fn += 1
        denom = 2 * tp + fp + fn
        if denom > 0:
            draws.append(2.0 * tp / denom)
    if not draws:
        return None
    draws.sort()
    return [round(_percentile(draws, 0.025), 4), round(_percentile(draws, 0.975), 4)]


def cluster_bootstrap_f1_ci(cases, cluster_key='session', iterations=2000, seed=42):
    """Session-level cluster bootstrap 95% CI for F1 (resamples whole capture sessions)."""
    clusters = defaultdict(lambda: [0, 0, 0])  # [tp, fp, fn]
    for r in cases:
        cid = r.get(cluster_key)
        if not cid:
            return None, 0
        y, pred = int(r['label']), int(r['predicted'])
        bucket = clusters[cid]
        if y == 1 and pred == 1:
            bucket[0] += 1
        elif y == 0 and pred == 1:
            bucket[1] += 1
        elif y == 1 and pred == 0:
            bucket[2] += 1
    k = len(clusters)
    if k < 2:
        return None, k
    counts = [clusters[cid] for cid in sorted(clusters)]
    rng = random.Random(seed)
    draws = []
    for _ in range(iterations):
        tp = fp = fn = 0
        for _ in range(k):
            c_tp, c_fp, c_fn = counts[rng.randrange(k)]
            tp += c_tp
            fp += c_fp
            fn += c_fn
        denom = 2 * tp + fp + fn
        if denom > 0:
            draws.append(2.0 * tp / denom)
    if not draws:
        return None, k
    draws.sort()
    return [round(_percentile(draws, 0.025), 4), round(_percentile(draws, 0.975), 4)], k


@lru_cache(maxsize=64)
def _cached_confidence_intervals(signature, iterations, seed):
    """Cache bootstrap CI results by canonical row signature to avoid recomputing per API poll."""
    groups = defaultdict(list)
    for config, run_id, scenario, label, predicted, session in signature:
        groups[config].append({
            'config': config,
            'run_id': run_id,
            'scenario': scenario,
            'label': label,
            'predicted': predicted,
            'session': session,
        })
    result = []
    for config, cases in sorted(groups.items()):
        tp = sum(r['label'] == 1 and r['predicted'] == 1 for r in cases)
        fp = sum(r['label'] == 0 and r['predicted'] == 1 for r in cases)
        tn = sum(r['label'] == 0 and r['predicted'] == 0 for r in cases)
        fn = sum(r['label'] == 1 and r['predicted'] == 0 for r in cases)
        cluster_ci, cluster_count = cluster_bootstrap_f1_ci(cases, 'session', iterations=iterations, seed=seed)
        method = (
            f'Wilson 95% (P/R/FPR); Bootstrap 95% ({iterations} draws, seed {seed}) for F1'
            + (f'; session cluster bootstrap across {cluster_count} capture sessions' if cluster_count >= 2 else '')
        )
        result.append({
            'config': config,
            'n': len(cases),
            'precision_ci': tuple(wilson_ci(tp, tp + fp)) if tp + fp else None,
            'recall_ci': tuple(wilson_ci(tp, tp + fn)) if tp + fn else None,
            'fpr_ci': tuple(wilson_ci(fp, fp + tn)) if fp + tn else None,
            'f1_ci': tuple(bootstrap_f1_ci(cases, iterations=iterations, seed=seed)) if (tp + fp + fn) else None,
            'f1_cluster_ci': tuple(cluster_ci) if cluster_ci is not None else None,
            'cluster_count': cluster_count,
            'method': method,
        })
    return tuple(
        tuple((k, v) for k, v in item.items())
        for item in result
    )


def evaluation_confidence_intervals(rows, iterations=2000, seed=42):
    """Compute Wilson 95% CI (P/R/FPR) and workload + session-cluster bootstrap 95% CI (F1)."""
    signature = tuple(sorted(
        (
            str(r['config']),
            str(r['run_id']),
            str(r['scenario']),
            int(r['label']),
            int(r['predicted']),
            str(r.get('session') or ''),
        )
        for r in rows
    ))
    cached = _cached_confidence_intervals(signature, iterations, seed)
    out = []
    for pairs in cached:
        item = dict(pairs)
        for key in ('precision_ci', 'recall_ci', 'fpr_ci', 'f1_ci', 'f1_cluster_ci'):
            if item[key] is not None:
                item[key] = list(item[key])
        out.append(item)
    return out


def category_metrics(rows):
    """Group trial rows into coarse attack categories (plus Benign) per configuration."""
    groups = defaultdict(list)
    for row in rows:
        cat = classify_scenario(row['scenario'], row['label'])
        groups[cat].append(row)
    ordered = sorted(groups.keys(), key=lambda c: ATTACK_CATEGORIES.get(c, {'order': 99})['order'])
    output = []
    for cat in ordered:
        meta = ATTACK_CATEGORIES.get(cat, {'label': cat, 'is_attack': True})
        cat_rows = groups[cat]
        scenarios = sorted({r['scenario'] for r in cat_rows})
        by_cfg = defaultdict(list)
        for r in cat_rows:
            by_cfg[r['config']].append(r)
        for config, cases in sorted(by_cfg.items()):
            tp = sum(r['label'] == 1 and r['predicted'] == 1 for r in cases)
            fp = sum(r['label'] == 0 and r['predicted'] == 1 for r in cases)
            tn = sum(r['label'] == 0 and r['predicted'] == 0 for r in cases)
            fn = sum(r['label'] == 1 and r['predicted'] == 0 for r in cases)
            is_attack = meta['is_attack']
            detected = tp if is_attack else fp
            total = (tp + fn) if is_attack else (fp + tn)
            output.append({
                'category': cat,
                'category_label': meta['label'],
                'is_attack': is_attack,
                'scenarios': scenarios,
                'config': config,
                'n': len(cases),
                'tp': tp,
                'fp': fp,
                'tn': tn,
                'fn': fn,
                'detected': detected,
                'total': total,
                'recall': (tp / (tp + fn)) if (tp + fn) else None,
                'recall_ci': wilson_ci(tp, tp + fn) if (tp + fn) else None,
                'fpr': (fp / (fp + tn)) if (fp + tn) else None,
                'fpr_ci': wilson_ci(fp, fp + tn) if (fp + tn) else None,
                'rate_ci': wilson_ci(detected, total),
            })
    return output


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
