"""Recompute enhanced report decisions, feature windows and all confusion metrics."""
import importlib.util
import json
import math
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ml.data import binary_label,DATASET_URL
from ml.enhanced_data import TRAIN,VALIDATION,TEST,CAP_BENIGN,CAP_ATTACK
from ml.enhanced_features import ENHANCED,score_features
from ml.fusion import fresh_input,historical_inputs,trial_facts,calibrate,compare,ATTACK_RULES
from ml.metrics import public_metrics
from scripts.train_ml_enhanced import rank,digest,THRESHOLDS
from backend.packets import read_pcap


def read(path):
    return json.loads(path.read_text())


def verify_counts(entry,audit):
    counts=entry['per_label']
    assert entry['metrics']==public_metrics(counts)
    assert all(row['actual']==binary_label(row['label']) and row['day']==audit['day'] for row in counts)
    assert {row['label']:row['predicted_attack']+row['predicted_benign'] for row in counts}==audit['valid_by_label']


def verify():
    base=ROOT/'docs/evidence/ml-enhanced';pcaps=ROOT/'docs/evidence/ml-fusion-pcaps'
    p=read(base/'public-report.json');s=read(base/'selection.json');f=read(base/'fusion-report.json');fs=read(base/'fusion-selection.json')
    assert p['selection_sha256']==digest(base/'selection.json')
    assert p['source_url']==DATASET_URL and p['split']['train']==list(TRAIN)
    split=p['split'];assert split['validation']==VALIDATION and split['test']==TEST
    assert len(set([*TRAIN,VALIDATION,TEST]))==5
    train={'0':0,'1':0}
    for audit in [*split['train_audit'],split['validation_audit'],split['test_audit']]:
        assert audit['rows']==sum(audit['valid_by_label'].values())+audit['invalid']+audit['unsupported_protocol']
        for label,n in audit.get('sampled_by_label',{}).items():
            assert n==min(audit['valid_by_label'][label],CAP_ATTACK if binary_label(label) else CAP_BENIGN)
            train[str(binary_label(label))]+=n
    assert train==split['train_labels']
    grid=s['validation_grid'];assert len(grid)==9*len(THRESHOLDS)
    for g in grid:verify_counts(g,split['validation_audit'])
    for finalist in s['finalists']:
        choices=[g for g in grid if g['family']==finalist['family']]
        assert finalist['validation']==max(choices,key=rank)
        assert finalist['candidate']==finalist['validation']['candidate']
        test=next(r for r in p['results'] if r['candidate']==finalist['candidate'])
        assert test['threshold']==finalist['validation']['threshold']
        verify_counts(test,split['test_audit'])
    best=max(s['finalists'],key=lambda c:rank(c['validation']))
    assert p['selected']==s['selected']==best['candidate']
    assert p['threshold']==s['threshold']==best['validation']['threshold']
    assert p['features']==s['features']==best['features']
    assert p['model_sha256']==s['model_sha256']==f['model_sha256']==fs['model_sha256']
    assert {i['feature'] for i in p['importance']}==set(p['features'])
    assert math.isclose(sum(i['importance'] for i in p['importance']),1,rel_tol=1e-6)
    archive=ROOT/'data/ml/CICIDS2017_improved.zip';model=ROOT/'data/ml/enhanced.joblib'
    bundle=None
    if archive.exists():assert digest(archive)==p['archive_sha256']
    if model.exists():
        assert digest(model)==p['model_sha256'] and model.stat().st_size==p['model_bytes']
        if all(importlib.util.find_spec(m) for m in ('numpy','joblib','xgboost','lightgbm','sklearn')):
            from ml.enhanced_inference import load_model,score
            bundle=load_model(model,p)
    assert f['public_report_sha256']==digest(base/'public-report.json')
    assert f['selection_sha256']==digest(base/'fusion-selection.json')
    assert f['flow_scores_sha256']==digest(base/'fusion-flow-scores.json')
    assert fs['calibration_manifest_sha256']==digest(pcaps/'fusion-calibration/manifest.json')
    assert f['public_threshold']==p['threshold'] and f['policy']==fs['policy']
    groups=read(base/'fusion-flow-scores.json');results=[]
    from scripts.benchmark_abc import predictions,detection_details,ATTACK_RULES as SENSOR_ATTACK_RULES
    assert SENSOR_ATTACK_RULES==ATTACK_RULES
    from backend.parsers import parse_evaluation
    for split_name in ('fusion-calibration','fusion-holdout'):
        spec= fresh_input(ROOT,split_name,pcaps)
        directory=pcaps/split_name;manifest=read(directory/'manifest.json');config=read(directory/'snort-config.json')
        assert manifest['labels_fixed_before_detection'] and manifest['origin']=='constructed-concurrent-pcap'
        capture=ROOT/spec['captures'][0]['path'];assert digest(capture)==manifest['pcap_sha256']
        assert read_pcap(capture.read_bytes())[0]==manifest['packets']==sum(c['packets'] for c in spec['cases'])
        assert digest(ROOT/config['rules'])==config['rule_sha256']
        assert digest(ROOT/'sensor'/config['lua'])==config['lua_sha256']
        assert digest(spec['alerts'])==config['alert_sha256']
        alerts=[json.loads(line) for line in spec['alerts'].read_text().splitlines() if line.strip()]
        assert len(alerts)==config['alert_count']
        assert predictions('Snort_C',spec['cases'],alerts)==parse_evaluation((directory/'snort-trials.csv').read_text())
        assert detection_details('Snort_C',spec['cases'],alerts)==read(directory/'Snort_C/detections.json')
    for spec in (fresh_input(ROOT,'fusion-calibration',pcaps),fresh_input(ROOT,'fusion-holdout',pcaps),*historical_inputs(ROOT)):
        group=next(g for g in groups if g['dataset']==spec['dataset'])
        assert len(group['captures'])==len(spec['captures'])
        for expected,c in zip(spec['captures'],group['captures']):
            assert all(c[k]==v for k,v in expected.items())
            path=ROOT/c['path'];assert digest(path)==c['sha256']
            data=path.read_bytes();actual=score_features(data)
            assert actual['flows']==[{k:v for k,v in flow.items() if k!='ml_score'} for flow in c['flows']]
            assert c['packet_count']==actual['packet_count'] and c['decoded_ipv4_packets']==actual['decoded_ipv4_packets']
            assert all(0<=flow['ml_score']<=1 for flow in c['flows'])
            if bundle:
                inferred=score(data,bundle)['flows']
                assert all(math.isclose(a['ml_score'],b['ml_score'],abs_tol=1e-7) for a,b in zip(inferred,c['flows']))
        facts=trial_facts(ROOT,spec,group['captures'])
        if spec['dataset']=='fusion-calibration':
            policy,grid=calibrate(facts,p['threshold']);assert policy==fs['policy'] and grid==fs['grid']
        results.append(dict(dataset=spec['dataset'],unit=spec['unit'],**compare(facts,p['threshold'],fs['policy'])))
    assert results==f['datasets']
    test=next(r for r in p['results'] if r['candidate']==p['selected'])
    holdout=next(r for r in results if r['dataset']=='fusion-holdout')
    print(f"ML ENHANCED PASS · {p['selected']} test F1 {test['metrics']['f1']:.4f} · new holdout "+
          '; '.join(f"{m['config']} F1 {m['f1']:.3f}" for m in holdout['metrics']['configs']))


if __name__=='__main__':verify()
