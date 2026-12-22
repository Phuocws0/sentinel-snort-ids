#!/usr/bin/env python3
"""Pre-register mixed calibration/holdout captures, then measure Snort C offline."""
import argparse,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'lab')]
from ml_trials import build
from benchmark_abc import run_config,write_csv


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',default='output/ml-fusion-pcaps');args=p.parse_args()
    out=(ROOT/args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    manifests={split:build(out,split) for split in ('fusion-calibration','fusion-holdout')}
    # Holdout labels and exact bytes are established before either sensor run.
    for split,manifest in manifests.items():
        rows,config=run_config(out,split,'Snort_C',ROOT/'sensor/improved.rules','snort-c.lua',manifest['cases'],validate=True)
        write_csv(out/split/'snort-trials.csv',rows)
        (out/split/'snort-config.json').write_text(json.dumps(config,indent=2)+'\n')
        print(split,manifest['packets'],'frames',len(rows),'trials')


if __name__=='__main__':main()
