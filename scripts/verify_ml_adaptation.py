"""Verify retained lab-adaptation data, selection, confusion matrices and TreeSHAP."""
import importlib.util
import json
import math
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'lab')]
from backend.packets import read_pcap
from backend.parsers import parse_evaluation
from ml.adaptation import (session_rows,workload_rows,threshold_grid,choose_fusion,compare,rank,THRESHOLDS)
from ml.fusion import historical_inputs,ATTACK_RULES
from ml.lab_evaluation import digest
from scripts.benchmark_abc import predictions,detection_details,ATTACK_RULES as SENSOR_ATTACK_RULES
from ml_adaptation_trials import SESSION_SPLIT,SCENARIOS,SEED


def read(path):return json.loads(path.read_text())


def verify():
    base=ROOT/'docs/evidence/ml-adaptation';pcaps=ROOT/'docs/evidence/ml-adaptation-pcaps'
    data=read(pcaps/'dataset.json');report=read(base/'report.json');selection=read(base/'selection.json');shap=read(base/'shap.json')
    assert data['seed']==SEED and len(data['sessions'])==len(SESSION_SPLIT)
    assert report['dataset_sha256']==selection['dataset_sha256']==digest(pcaps/'dataset.json')
    assert report['selection_sha256']==digest(base/'selection.json') and report['shap_sha256']==digest(base/'shap.json')
    old_public=ROOT/'docs/evidence/ml-enhanced/public-report.json'
    public=read(old_public)
    assert selection['public_report_sha256']==digest(old_public)
    assert selection['public_model_sha256']==public['model_sha256']
    assert report['public_threshold']==selection['public_threshold']==public['threshold']
    assert SENSOR_ATTACK_RULES==ATTACK_RULES
    seen=set();sources=set();counts={}
    for i,item in enumerate(data['sessions']):
        assert item['split']==SESSION_SPLIT[i] and item['session']==f'session-{i:02d}'
        directory=pcaps/item['session'];manifest=read(directory/'manifest.json')
        assert digest(directory/'manifest.json')==item['manifest_sha256']
        assert manifest['seed']==SEED+i and manifest['split']==item['split'] and manifest['session']==item['session']
        assert manifest['labels_fixed_before_detection'] and manifest['origin']=='constructed-concurrent-pcap'
        assert sorted((c['scenario'],c['label']) for c in manifest['cases'])==sorted(SCENARIOS)
        path=directory/manifest['pcap_file'];total,packets=read_pcap(path.read_bytes())
        assert digest(path)==manifest['pcap_sha256'] and total==manifest['packets']==sum(c['packets'] for c in manifest['cases'])
        for case in manifest['cases']:
            assert case['run_id'] not in seen and case['source_ip'] not in sources
            seen.add(case['run_id']);sources.add(case['source_ip'])
            pair=[p for p in packets if (p['src_ip'],p['dst_ip']) in ((case['source_ip'],case['target']),(case['target'],case['source_ip']))]
            assert len(pair)==case['packets']
        config=read(directory/'snort-config.json');alertsfile=directory/'Snort_C/alert_json.txt'
        assert digest(ROOT/config['rules'])==config['rule_sha256'] and digest(ROOT/'sensor'/config['lua'])==config['lua_sha256']
        assert digest(alertsfile)==config['alert_sha256']
        alerts=[json.loads(line) for line in alertsfile.read_text().splitlines() if line.strip()]
        assert len(alerts)==config['alert_count']
        assert predictions('Snort_C',manifest['cases'],alerts)==parse_evaluation((directory/'snort-trials.csv').read_text())
        assert detection_details('Snort_C',manifest['cases'],alerts)==read(directory/'Snort_C/detections.json')
        counts[item['split']]=counts.get(item['split'],0)+len(manifest['cases'])
    assert counts=={'train':report['train_workloads'],'validation':report['validation_workloads'],'holdout':report['holdout_workloads']}
    train=session_rows(ROOT,pcaps,'train');val=session_rows(ROOT,pcaps,'validation');hold=session_rows(ROOT,pcaps,'holdout')
    assert selection['train_ids']==[r['run_id'] for r in train] and selection['validation_ids']==[r['run_id'] for r in val]
    names=[m['name'] for m in selection['models']]
    assert len(names)==len(set(names))==6 and report['models']==selection['models']
    assert names[0]=='public' and selection['models'][0]['model_sha256']==public['model_sha256']
    for m in selection['models'][1:]:
        assert m['train_examples']==(len(train) if m['aggregate'] else sum(r['flow_count'] for r in train))
    assert all(m['trees']==m['rounds']+(80 if m['warm_start'] else 0) for m in selection['models'][1:])
    val_saved=report['datasets'][0];assert val_saved['dataset']=='validation'
    scores={name:[r['scores'][name] for r in val_saved['cases']] for name in names}
    grid=[]
    for model in selection['models']:
        choices=threshold_grid(val,model['name'],scores[model['name']]);grid.extend(choices)
        best=max(choices,key=rank)
        assert model['threshold']==best['threshold'] and model['validation']==best['metrics']
    assert grid==selection['threshold_grid']
    best=max(selection['models'][1:],key=lambda m:rank(dict(metrics=m['validation'],threshold=m['threshold'])))
    assert selection['selected']==report['selected']==best['name']
    policy,policy_grid=choose_fusion(val,scores[best['name']])
    assert policy==selection['policy']==report['policy'] and policy_grid==selection['policy_grid']
    bundles={};modeldir=ROOT/'data/ml/adaptation';public_model=ROOT/'data/ml/enhanced.joblib'
    can_infer=all(importlib.util.find_spec(m) for m in ('numpy','xgboost','joblib','sklearn'))
    if public_model.exists():
        assert digest(public_model)==public['model_sha256']
        if can_infer:
            from ml.enhanced_inference import load_model
            bundles['public']=load_model(public_model,public)['model']
    for meta in selection['models'][1:]:
        path=modeldir/f"{meta['name']}.joblib"
        if path.exists():
            assert digest(path)==meta['model_sha256']
            if can_infer:
                import joblib
                bundles[meta['name']]=joblib.load(path)
    splits=[('validation',val),('holdout',hold),*((spec['dataset'],workload_rows(ROOT,spec)) for spec in historical_inputs(ROOT))]
    assert len(splits)==len(report['datasets'])
    for (dataset,rows),saved in zip(splits,report['datasets']):
        assert saved['dataset']==dataset and len(saved['cases'])==len(rows)
        scores={name:[r['scores'][name] for r in saved['cases']] for name in names}
        assert all(0<=s<=1 for values in scores.values() for s in values)
        for meta in selection['models']:
            if meta['name'] in bundles:
                from ml.adaptation import model_scores
                computed,_=model_scores(rows,bundles[meta['name']],meta['features'],meta['aggregate'])
                assert all(math.isclose(a,b,abs_tol=1e-7) for a,b in zip(computed,scores[meta['name']]))
        assert saved==dict(dataset=dataset,**compare(rows,scores,selection['models'],policy,best['name'],public['threshold']))
    # Verify raw margin additivity and probability mapping without optional ML.
    assert shap['features']==best['features'];assert len(shap['cases'])==len(hold)
    hold_saved=report['datasets'][1]['cases']
    for row,case,saved in zip(hold,shap['cases'],hold_saved):
        assert row['run_id']==case['run_id']==saved['run_id']
        assert len(case['contributions'])==len(case['values'])==len(shap['features'])
        assert math.isclose(sum(case['contributions'])+case['base_value'],case['margin'],abs_tol=1e-4)
        assert math.isclose(1/(1+math.exp(-case['margin'])),saved['scores'][best['name']],abs_tol=1e-6)
        if not best['aggregate']:
            expected=row['features'][case['input_index']]
            assert all(math.isclose(v,expected[f],rel_tol=1e-6,abs_tol=1e-6) for f,v in zip(best['features'],case['values']))
    for item in shap['importance']:
        i=shap['features'].index(item['feature'])
        mean=sum(abs(c['contributions'][i]) for c in shap['cases'])/len(shap['cases'])
        assert math.isclose(mean,item['mean_abs'],rel_tol=1e-6,abs_tol=1e-6)
    if best['name'] in bundles:
        from ml.adaptation import explain
        assert explain(hold,bundles[best['name']],best['features'],best['aggregate'])==shap
    hold_metrics=report['datasets'][1]['metrics']['configs']
    print(f"ML ADAPTATION PASS · {len(seen)} workloads, {len(hold)} holdout · "+'; '.join(
        f"{m['config']} F1 {m['f1']:.3f}" for m in hold_metrics if m['config'] in ('Public_Frozen','Snort_C','Snort_Gate','Hybrid_Selected',best['name'])))


if __name__=='__main__':verify()
