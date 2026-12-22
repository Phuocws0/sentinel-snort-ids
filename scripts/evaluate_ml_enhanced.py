#!/usr/bin/env python3
"""Freeze the fusion policy on calibration, then evaluate new and historical PCAPs."""
import argparse,json,sys
from datetime import datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ml.fusion import fresh_input,historical_inputs,trial_facts,calibrate,compare
from ml.enhanced_inference import load_model,score
from ml.lab_evaluation import digest


def write(path,data):
    path.write_text(json.dumps(data,indent=2)+'\n')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--public-report',default='output/ml-enhanced/public-report.json')
    p.add_argument('--model',default='data/ml/enhanced.joblib')
    p.add_argument('--pcaps',default='output/ml-fusion-pcaps')
    p.add_argument('--output',default='output/ml-enhanced')
    a=p.parse_args();pub=ROOT/a.public_report;out=ROOT/a.output;pcaps=ROOT/a.pcaps
    if (out/'fusion-report.json').exists() or (out/'fusion-selection.json').exists():p.error('Choose an unused output directory.')
    out.mkdir(parents=True,exist_ok=True)
    public=json.loads(pub.read_text());bundle=load_model(ROOT/a.model,public);groups=[];results=[]
    def evaluate(spec):
        captures=[]
        for c in spec['captures']:
            path=ROOT/c['path']
            if digest(path)!=c['sha256']:raise ValueError(f'PCAP mismatch: {path}')
            captures.append(dict(c,**score(path.read_bytes(),bundle)))
        groups.append(dict(dataset=spec['dataset'],captures=captures))
        return trial_facts(ROOT,spec,captures)
    spec=fresh_input(ROOT,'fusion-calibration',pcaps);facts=evaluate(spec)
    policy,grid=calibrate(facts,public['threshold'])
    selection=dict(policy=policy,grid=grid,objective='Max F1, min FPR, max recall, higher threshold, prefer gate on ties',
                   calibration_manifest_sha256=digest(pcaps/'fusion-calibration/manifest.json'),
                   model_sha256=public['model_sha256'],frozen_utc=datetime.now(timezone.utc).isoformat())
    write(out/'fusion-selection.json',selection)
    print('Frozen fusion:',policy['threshold'],policy['gate'],policy['metrics']['f1'])
    results.append(dict(dataset=spec['dataset'],unit=spec['unit'],**compare(facts,public['threshold'],policy)))
    for spec in (fresh_input(ROOT,'fusion-holdout',pcaps),*historical_inputs(ROOT)):
        results.append(dict(dataset=spec['dataset'],unit=spec['unit'],**compare(evaluate(spec),public['threshold'],policy)))
    write(out/'fusion-flow-scores.json',groups)
    report=dict(origin='offline-fusion-experiment',public_report_sha256=digest(pub),model_sha256=public['model_sha256'],
                selection_sha256=digest(out/'fusion-selection.json'),flow_scores_sha256=digest(out/'fusion-flow-scores.json'),
                policy=policy,public_threshold=public['threshold'],datasets=results,
                limitations='Full capture and handshake information used offline. Constructed new holdout is small; historical datasets are retrospective. Scores are not calibrated probabilities.')
    write(out/'fusion-report.json',report)
    for dataset in results:
        print(dataset['dataset'],[(m['config'],round(m['f1'] or 0,3),m['fp'],m['fn']) for m in dataset['metrics']['configs']])


if __name__=='__main__':main()
