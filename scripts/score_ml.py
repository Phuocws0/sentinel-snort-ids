#!/usr/bin/env python3
"""Use a locally trained, hash-checked flow classifier on a bounded PCAP."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ml.inference import load_local_model, score_capture
from backend.packets import MAX_CAPTURE, sha256


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pcap',type=Path)
    parser.add_argument('--enhanced',action='store_true')
    parser.add_argument('--model')
    parser.add_argument('--public-report')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.pcap.stat().st_size>MAX_CAPTURE:parser.error('PCAP exceeds 8 MiB.')
    model=args.model or ('data/ml/enhanced.joblib' if args.enhanced else 'data/ml/random_forest.joblib')
    report=args.public_report or ('docs/evidence/ml-enhanced/public-report.json' if args.enhanced else 'docs/evidence/ml/public-report.json')
    public=json.loads((ROOT/report).read_text());data=args.pcap.read_bytes()
    if args.enhanced:
        from ml.enhanced_inference import load_model,score
        bundle=load_model(ROOT/model,public);predictions=score(data,bundle);model_hash=public['model_sha256']
        for flow in predictions['flows']:flow['ml_predicted']=int(flow['ml_score']>=bundle['threshold'])
    else:
        model_hash=public['model']['sha256']
        bundle=load_local_model(ROOT/model,model_hash);predictions=score_capture(data,bundle)
    result=dict(predictions,pcap_sha256=sha256(data),model_sha256=model_hash,threshold=bundle['threshold'])
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x') as handle:json.dump(result,handle,indent=2)
    print(f"Scored {len(result['flows'])} flows; {sum(flow['ml_predicted'] for flow in result['flows'])} positive at threshold {result['threshold']}.")


if __name__=='__main__':main()
