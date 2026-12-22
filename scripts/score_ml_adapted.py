#!/usr/bin/env python3
"""Score a source/target workload in a local PCAP with the frozen adapted model."""
import argparse
import ipaddress
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ml.adaptation import model_scores,explain
from ml.enhanced_features import score_features
from ml.features import flow_for_source
from ml.lab_evaluation import digest
from backend.packets import MAX_CAPTURE


def main():
    import joblib
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('pcap',type=Path)
    p.add_argument('--source',type=ipaddress.IPv4Address,required=True)
    p.add_argument('--target',type=ipaddress.IPv4Address,required=True)
    p.add_argument('--report',default='docs/evidence/ml-adaptation/report.json')
    p.add_argument('--models',default='data/ml/adaptation')
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.source==a.target:p.error('Source and target must differ.')
    if a.pcap.stat().st_size>MAX_CAPTURE:p.error('PCAP exceeds 8 MiB.')
    report=json.loads((ROOT/a.report).read_text());meta=next(m for m in report['models'] if m['name']==report['selected'])
    path=ROOT/a.models/f"{meta['name']}.joblib"
    if digest(path)!=meta['model_sha256']:p.error('Model SHA-256 mismatch.')
    model=joblib.load(path)
    flows=[f for f in score_features(a.pcap.read_bytes())['flows'] if flow_for_source(f,str(a.source),str(a.target))]
    if not flows:p.error('No supported flows for this address pair.')
    row=dict(run_id='local-workload',features=[f['features'] for f in flows])
    scores,_=model_scores([row],model,meta['features'],meta['aggregate'])
    output=dict(origin='offline-local-workload',pcap_sha256=digest(a.pcap),source=str(a.source),target=str(a.target),
                model=meta['name'],model_sha256=meta['model_sha256'],flow_count=len(flows),score=scores[0],
                threshold=meta['threshold'],predicted=int(scores[0]>=meta['threshold']),
                shap=explain([row],model,meta['features'],meta['aggregate']))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:json.dump(output,f,indent=2,allow_nan=False)
    print(f"Scored {len(flows)} flows: {scores[0]:.4f} at threshold {meta['threshold']}")


if __name__=='__main__':main()
