#!/usr/bin/env python3
"""Create all session manifests, then run the real Snort C offline per session."""
import argparse
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'lab')]
from ml_adaptation_trials import build_session,SESSION_SPLIT,SEED
from benchmark_abc import run_config,write_csv,digest


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',default='output/ml-adaptation-pcaps')
    args=p.parse_args();out=(ROOT/args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    manifests=[build_session(out,i) for i in range(len(SESSION_SPLIT))]
    dataset=dict(origin='constructed-session-separated-pcaps',seed=SEED,sessions=[
        dict(session=m['session'],split=m['split'],workloads=len(m['cases']),
             manifest_sha256=digest(out/m['session']/'manifest.json')) for m in manifests])
    (out/'dataset.json').write_text(json.dumps(dataset,indent=2)+'\n')
    for m in manifests:
        session=m['session'];rows,config=run_config(out,session,'Snort_C',ROOT/'sensor/improved.rules','snort-c.lua',m['cases'],validate=True)
        write_csv(out/session/'snort-trials.csv',rows)
        (out/session/'snort-config.json').write_text(json.dumps(config,indent=2)+'\n')
        print(session,m['split'],m['packets'],'frames',len(rows),'workloads',flush=True)


if __name__=='__main__':main()
