#!/usr/bin/env python3
"""Recompute hashes, packet/trial counts, and Snort metrics for retained experiments."""
import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from backend.analysis import evaluation
from backend.parsers import parse_evaluation


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pcap_count(path):
    data=path.read_bytes()
    if len(data)<24 or data[:4] not in {b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d'}:
        raise ValueError(f'PCAP header không hợp lệ: {path}')
    little=data[:4] in {b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1'}
    offset=24;count=0
    while offset<len(data):
        if offset+16>len(data):raise ValueError(f'PCAP packet header thiếu: {path}')
        captured=int.from_bytes(data[offset+8:offset+12],'little' if little else 'big')
        offset+=16+captured
        if offset>len(data):raise ValueError(f'PCAP packet payload thiếu: {path}')
        count+=1
    return count


def verify_live():
    base=ROOT/'docs/evidence/live';report=json.loads((base/'verification.json').read_text())
    assert digest(base/'live-capture.pcap')==report['pcap_sha256']
    assert digest(base/'alert_json.txt')==report['alerts_sha256']
    assert report['import_result']['sha256']==report['alerts_sha256']
    assert pcap_count(base/'live-capture.pcap')==report['capture_packets']
    alerts=[json.loads(line) for line in (base/'alert_json.txt').read_text().splitlines() if line.strip()]
    sids=sorted({int(row['rule'].split(':')[1]) for row in alerts})
    assert len(alerts)==report['alerts']==report['import_result']['accepted']
    assert sids==report['observed_sids']
    summary=json.loads((base/'capture-summary.json').read_text())
    assert summary['packets']==report['capture_packets']
    print(f"LIVE PASS · {report['capture_packets']} packets · {len(alerts)} alerts · SIDs {sids}")


def verify_benchmark():
    base=ROOT/'docs/evidence/benchmark';report=json.loads((base/'report.json').read_text())
    manifest=json.loads((base/'trial-manifest.json').read_text());cases=manifest['cases']
    assert len(cases)==report['trials_per_config']==44
    for case in cases:
        pcap=base/'cases'/case['pcap_file']
        assert digest(pcap)==case['pcap_sha256']
        assert pcap_count(pcap)==case['packets']
    expected={case['source_ip']:case for case in cases}
    parsed_csv=parse_evaluation((base/'trials.csv').read_text())
    assert digest(base/'trials.csv')==report['trial_csv_sha256']
    assert len(parsed_csv)==len(cases)*2
    detected_by_config={}
    for config in report['configs']:
        path=base/config['config']/'alert_json.txt';raw=path.read_bytes()
        assert digest(ROOT/config['rules'])==config['rule_sha256']
        assert digest(path)==config['alert_sha256']
        alerts=[json.loads(line) for line in raw.decode().splitlines() if line.strip()]
        assert len(alerts)==config['alert_count']
        detected={row['src_addr'] for row in alerts if int(row['rule'].split(':')[1]) in {1000001,1000002,1000003,1000004}}
        assert detected<=set(expected)
        detected_by_config[config['config']]=detected
    expected_rows=[]
    for config,detected in detected_by_config.items():
        for case in cases:
            expected_rows.append({'config':config,'run_id':case['run_id'],'scenario':case['scenario'],
                                  'label':case['label'],'predicted':int(case['source_ip'] in detected)})
    assert parsed_csv==expected_rows
    metrics=evaluation(parsed_csv)
    assert metrics==report['metrics']
    assert report['import_result']['accepted']==len(parsed_csv)
    print('A/B PASS · 44 trials/config · '+ '; '.join(
        f"{m['config']}: TP {m['tp']}, FP {m['fp']}, TN {m['tn']}, FN {m['fn']}, P {m['precision']:.3f}, R {m['recall']:.3f}"
        for m in metrics['configs']))


def verify_abc():
    from benchmark_abc import predictions, detection_details, ATTACK_RULES
    from backend.analysis import scenario_metrics, detection_latency

    base=ROOT/'docs/evidence/abc'
    report=json.loads((base/'report.json').read_text())
    selection=json.loads((base/'selection.json').read_text())
    assert digest(base/'selection.json')==report['selection_sha256']
    assert digest(ROOT/'sensor/snort.lua')==report['base_lua_sha256']
    assert report['attack_rules']==sorted(ATTACK_RULES)
    manifests={}
    for split in ('calibration','holdout'):
        manifest=json.loads((base/split/'manifest.json').read_text())
        assert manifest['split']==split and manifest['labels_fixed_before_detection']
        manifests[split]=manifest['cases']
        for c in manifest['cases']:
            pcap=base/split/'cases'/c['pcap_file']
            assert digest(pcap)==c['pcap_sha256'] and pcap_count(pcap)==c['packets']
    assert len(manifests['calibration'])==report['calibration_trials']
    assert len(manifests['holdout'])==report['trials_per_config']
    assert not ({c['pcap_sha256'] for c in manifests['calibration']} & {c['pcap_sha256'] for c in manifests['holdout']})

    def verify_split(split, configs, csv_path, expected_hash):
        rows=[]
        for config in configs:
            rules=base/config['rules'] if config['rules'].startswith('rules/') else ROOT/config['rules']
            assert digest(rules)==config['rule_sha256']
            assert digest(ROOT/'sensor'/config['lua'])==config['lua_sha256']
            dest=base/split/config['config']
            alertfile=dest/'alert_json.txt'
            assert digest(alertfile)==config['alert_sha256']
            alerts=[json.loads(line) for line in alertfile.read_text().splitlines() if line.strip()]
            assert len(alerts)==config['alert_count']
            rows+=predictions(config['config'],manifests[split],alerts)
            assert detection_details(config['config'],manifests[split],alerts)==json.loads((dest/'detections.json').read_text())
        assert digest(csv_path)==expected_hash
        assert parse_evaluation(csv_path.read_text())==rows
        return rows

    calibration=verify_split('calibration',selection['calibration_configs'],base/'calibration/trials.csv',selection['calibration_csv_sha256'])
    metrics=evaluation(calibration)['configs']
    assert metrics==selection['calibration_metrics']
    best=max(metrics,key=lambda m:(m['f1'] or 0,-(m['fpr'] if m['fpr'] is not None else 1),m['recall'] or 0))
    assert best['config']==selection['selected']==report['selected']
    assert digest(base/'rules/C_selected.rules')==digest(base/'rules'/f"{best['config']}.rules")==selection['selected_rule_sha256']
    holdout=verify_split('holdout',report['configs'],base/'trials.csv',report['trial_csv_sha256'])
    assert evaluation(holdout)==report['metrics'] and scenario_metrics(holdout)==report['scenarios']
    details=[item for c in report['configs'] for item in json.loads((base/'holdout'/c['config']/'detections.json').read_text())]
    assert detection_latency(holdout,details)==report['detection_latency']
    print('A/B/C PASS · '+str(len(manifests['holdout']))+' holdout trials/config · '+ '; '.join(
        f"{m['config']}: TP {m['tp']}, FP {m['fp']}, TN {m['tn']}, FN {m['fn']}, F1 {m['f1']:.3f}" for m in report['metrics']['configs']))


def verify_mixed(base):
    from mixed_live import alerts, decisions, captured_operations, workload_summary, subset_pcap, ATTACK_RULES
    from backend.analysis import scenario_metrics
    from datetime import datetime

    report=json.loads((base/'report.json').read_text())
    manifest=json.loads((base/'manifest.json').read_text());planned=manifest['cases']
    assert manifest['labels_fixed_before_execution'] and len(planned)==13
    assert len({c['source_ip'] for c in planned})==len(planned)
    assert report['attack_rules']==sorted(ATTACK_RULES)
    for file,key in [('manifest.json','manifest_sha256'),('mixed-capture.pcap','pcap_sha256'),('trials.csv','trial_csv_sha256'),
                     ('resource-samples.json','resources_sha256'),('cleanup.json','cleanup_sha256'),('start.json','start_sha256'),
                     ('capture-summary.json','capture_summary_sha256'),('snort-live.log','live_log_sha256')]:
        assert digest(base/file)==report[key]
    barrier=json.loads((base/'start.json').read_text())
    assert datetime.fromisoformat(manifest['declared_utc'])<datetime.fromisoformat(barrier['issued_utc'])
    receipts=[]
    for case in planned:
        path=base/f"{case['run_id']}.json";assert digest(path)==report['receipt_hashes'][case['run_id']]
        receipt=json.loads(path.read_text());assert receipt['run_id']==case['run_id'] and receipt['source_ip']==case['source_ip']
        assert receipt['target']==case['target'] and receipt['completed']==case['count']
        assert datetime.fromisoformat(receipt['started_utc']).timestamp()>=barrier['epoch']-.05
        assert datetime.fromisoformat(receipt['finished_utc'])>=datetime.fromisoformat(receipt['started_utc'])
        if case['kind'] not in ('icmp','scan','syn'):assert receipt['http_statuses']==[200]*case['count']
        receipts.append(receipt)
    coverage=captured_operations((base/'mixed-capture.pcap').read_bytes(),planned)
    assert coverage==report['coverage']
    summary=json.loads((base/'capture-summary.json').read_text())
    assert coverage['packets']==summary['packets'] and summary['snort_exit']==0 and summary['socket_drops'] in (0,None)
    cleanup=json.loads((base/'cleanup.json').read_text());assert cleanup['containers_removed'] and cleanup['network_removed']
    assert cleanup['created_containers']==len(planned)+1
    assert workload_summary(receipts,json.loads((base/'resource-samples.json').read_text()))==report['resources']
    sources={c['source_ip'] for c in planned};rows=[]
    for config in report['configs']:
        assert digest(ROOT/'sensor'/config['lua'])==config['lua_sha256']
        assert digest(ROOT/'sensor'/config['rules'])==config['rules_sha256']
        path=base/config['alerts_file'];assert digest(path)==config['alert_sha256']
        events=alerts(path);assert len(events)==config['alert_count']
        assert sum(a.get('src_addr') in sources and a.get('dst_addr')==manifest['target'] for a in events)==config['planned_alert_count']
        predicted,excluded=decisions(config['config'],planned,events);assert excluded==config['excluded_attack_alerts'];rows+=predicted
    assert rows==parse_evaluation((base/'trials.csv').read_text())
    assert evaluation(rows)==report['metrics'] and scenario_metrics(rows)==report['scenarios']
    diagnostic=report['diagnostic'];case=next(c for c in planned if c['run_id']==diagnostic['run_id'])
    subset=base/diagnostic['pcap_file']
    assert digest(subset)==diagnostic['pcap_sha256'] and pcap_count(subset)==diagnostic['packets']
    assert subset.read_bytes()==subset_pcap((base/'mixed-capture.pcap').read_bytes(),case['source_ip'],case['target'])
    path=base/diagnostic['alerts_file'];events=alerts(path)
    assert digest(path)==diagnostic['alert_sha256'] and len(events)==diagnostic['alert_count']
    isolated,_=decisions('C_isolated_scan',[case],events)
    assert isolated[0]['predicted']==diagnostic['isolated_replay_detected']
    assert next(r['predicted'] for r in rows if r['config']=='C_replay' and r['run_id']==case['run_id'])==diagnostic['mixed_replay_detected']
    print(f"MIXED LIVE PASS ({base.name}) · {coverage['packets']} packets · {len(planned)} labelled live workloads · "
          f"peak concurrent {report['resources']['max_concurrent_clients']} · "+'; '.join(
          f"{m['config']}: TP {m['tp']}, FP {m['fp']}, TN {m['tn']}, FN {m['fn']}, F1 {m['f1']:.3f}" for m in report['metrics']['configs']))


def verify_ml():
    import math
    from ml.data import TRAIN_DAYS, TEST_DAYS, BENIGN_CAP, ATTACK_LABEL_CAP, binary_label, DATASET_URL
    from ml.features import FEATURES, extract_flows
    from ml.metrics import public_metrics
    from ml.lab_evaluation import inputs, compare_trials

    base=ROOT/'docs/evidence/ml'
    public=json.loads((base/'public-report.json').read_text())
    lab=json.loads((base/'lab-report.json').read_text())
    assert public['source_url']==DATASET_URL and public['features']==list(FEATURES)
    split=public['split']
    assert split['train']==list(TRAIN_DAYS) and split['test']==list(TEST_DAYS)
    assert not set(split['train']) & set(split['test'])
    labels={'0':0,'1':0}
    for audit in split['train_audit']:
        assert audit['rows']==sum(audit['valid_by_label'].values())+audit['invalid']+audit['unsupported_protocol']
        for label,n in audit['sampled_by_label'].items():
            cap=ATTACK_LABEL_CAP if binary_label(label) else BENIGN_CAP
            assert n==min(audit['valid_by_label'][label],cap)
            labels[str(binary_label(label))]+=n
    assert labels==split['train_labels']
    path=base/'public-counts.csv';assert digest(path)==public['counts_sha256']
    with path.open(newline='') as handle:
        counts=[dict(day=r['day'],label=r['label'],actual=int(r['actual']),predicted_benign=int(r['predicted_benign']),predicted_attack=int(r['predicted_attack'])) for r in csv.DictReader(handle)]
    assert counts==public['per_label'] and public_metrics(counts)==public['metrics']
    for audit in split['test_audit']:
        assert audit['rows']==sum(audit['valid_by_label'].values())+audit['invalid']+audit['unsupported_protocol']
        assert {r['label']:r['predicted_benign']+r['predicted_attack'] for r in counts if r['day']==audit['day']}==audit['valid_by_label']
    assert all(r['actual']==binary_label(r['label']) for r in counts)
    assert {m['feature'] for m in public['importance']}==set(FEATURES) and math.isclose(sum(m['importance'] for m in public['importance']),1)
    assert lab['public_report_sha256']==digest(base/'public-report.json') and lab['model_sha256']==public['model']['sha256']
    assert lab['threshold']==public['model']['threshold']==.5
    archive=ROOT/'data/ml/CICIDS2017_improved.zip';model=ROOT/'data/ml/random_forest.joblib'
    # Distributed ZIP intentionally excludes these runtime files; verify if the local experiment has them.
    bundle=None
    if archive.exists():
        from scripts.train_ml import digest as stream_digest
        assert archive.stat().st_size==public['archive_bytes'] and stream_digest(archive)==public['archive_sha256']
    if model.exists():
        assert digest(model)==public['model']['sha256']
        import importlib.util
        if importlib.util.find_spec('sklearn'):
            from ml.inference import load_local_model, score_capture
            bundle=load_local_model(model,public['model']['sha256'])
    path=base/'flow-predictions.json';assert digest(path)==lab['flow_predictions_sha256']
    saved=json.loads(path.read_text());recomputed=[]
    for spec in inputs(ROOT):
        group=next(s for s in saved if s['dataset']==spec['dataset'])
        assert len(group['captures'])==len(spec['captures'])
        for expected,capture in zip(spec['captures'],group['captures']):
            assert all(capture[k]==v for k,v in expected.items())
            pcap=ROOT/capture['path'];assert digest(pcap)==capture['sha256']
            data=pcap.read_bytes();actual=extract_flows(data)
            assert actual['packet_count']==capture['packet_count'] and actual['decoded_ipv4_packets']==capture['decoded_ipv4_packets']
            assert actual['flows']==[{k:v for k,v in f.items() if k not in ('ml_score','ml_predicted')} for f in capture['flows']]
            assert all(0<=f['ml_score']<=1 and f['ml_predicted']==int(f['ml_score']>=lab['threshold']) for f in capture['flows'])
            if bundle:
                predictions=score_capture(data,bundle)['flows']
                assert all(math.isclose(a['ml_score'],b['ml_score'],abs_tol=1e-12) and a['ml_predicted']==b['ml_predicted'] for a,b in zip(predictions,capture['flows']))
        result,rows=compare_trials(spec,group['captures']);recomputed.append(result)
        csv_file=base/f"{spec['dataset']}-trials.csv"
        assert digest(csv_file)==lab['trial_csv_sha256'][spec['dataset']] and parse_evaluation(csv_file.read_text())==rows
    assert recomputed==lab['datasets']
    live=next(d for d in recomputed if d['dataset']=='mixed-live')
    print(f"ML PASS · {public['metrics']['n']:,} public held-out flows F1 {public['metrics']['f1']:.4f} · mixed-live "+'; '.join(f"{m['config']} F1 {m['f1']:.3f}" for m in live['metrics']['configs']))


def verify_category_ci():
    path=ROOT/'docs/evidence/analysis/category-ci-report.json'
    if not path.is_file():
        return
    report=json.loads(path.read_text())
    assert len(report['datasets'])==6
    for ds in report['datasets']:
        src=ROOT/ds['source_file']
        assert digest(src)==ds['source_sha256']
        assert ds['configs'] and ds['categories']
        for c in ds['configs']:
            for key in ('precision_ci','recall_ci','fpr_ci','f1_ci'):
                ci=c[key]
                if ci is not None:
                    assert len(ci)==2 and 0.0<=ci[0]<=ci[1]<=1.0
    print(f"CATEGORY & CI PASS · {len(report['datasets'])} datasets verified")


if __name__=='__main__':
    verify_live();verify_benchmark();verify_abc();verify_mixed(ROOT/'docs/evidence/mixed');verify_mixed(ROOT/'docs/evidence/mixed-repeat');verify_ml()
    from verify_ml_enhanced import verify as verify_enhanced
    verify_enhanced()
    from verify_ml_adaptation import verify as verify_adaptation
    verify_adaptation()
    from verify_ml_calibration import verify as verify_calibration
    verify_calibration()
    verify_category_ci()
