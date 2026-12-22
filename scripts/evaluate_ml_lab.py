#!/usr/bin/env python3
"""Compare scored PCAP flows, Snort C and Hybrid OR on the same lab trials."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from benchmark_abc import write_csv
from ml.inference import load_local_model, score_capture
from ml.lab_evaluation import inputs, compare_trials, digest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model',default='data/ml/random_forest.joblib')
    parser.add_argument('--public-report',default='docs/evidence/ml/public-report.json')
    parser.add_argument('--output',default='docs/evidence/ml')
    args=parser.parse_args()
    public_path=(ROOT/args.public_report).resolve();public=json.loads(public_path.read_text())
    out=(ROOT/args.output).resolve();out.mkdir(parents=True,exist_ok=True)
    if (out/'lab-report.json').exists():parser.error('Lab report exists; choose another output.')
    bundle=load_local_model((ROOT/args.model).resolve(),public['model']['sha256'])
    datasets=[];scored=[];csv_hashes={}
    for spec in inputs(ROOT):
        captures=[]
        for capture in spec['captures']:
            path=ROOT/capture['path']
            if digest(path)!=capture['sha256']:raise ValueError(f'Input capture changed: {capture["path"]}')
            analyzed=dict(capture,**score_capture(path.read_bytes(),bundle))
            captures.append(analyzed)
        result,rows=compare_trials(spec,captures)
        csv_file=out/f"{spec['dataset']}-trials.csv";write_csv(csv_file,rows)
        csv_hashes[spec['dataset']]=digest(csv_file)
        scored.append(dict(dataset=spec['dataset'],captures=captures));datasets.append(result)
    scores=out/'flow-predictions.json';scores.write_text(json.dumps(scored,indent=2)+'\n')
    report=dict(origin='frozen-public-rf-on-retained-lab-pcaps',measured_utc=datetime.now(timezone.utc).isoformat(),
                public_report_sha256=digest(public_path),model_sha256=public['model']['sha256'],threshold=bundle['threshold'],
                datasets=datasets,flow_predictions_sha256=digest(scores),trial_csv_sha256=csv_hashes,
                decision_policy='ML predicts positive if any supported flow score >= 0.5; Hybrid OR is Snort_C positive or ML_RF positive.',
                limitations='Flow feature subset extracted locally, not full CICFlowMeter. Public labels and lab labels have different units and distributions. No tuning on lab data. OR may increase false positives. Mixed-repeat repeats recipes; do not pool as independent samples.')
    (out/'lab-report.json').write_text(json.dumps(report,indent=2)+'\n')
    for dataset in datasets:
        print(dataset['dataset'],[{k:v for k,v in m.items() if k!='run_ids'} for m in dataset['metrics']['configs']])


if __name__=='__main__':main()
