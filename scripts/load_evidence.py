#!/usr/bin/env python3
"""Load retained lab and benchmark evidence into dedicated local datasets."""
import argparse
import json
from pathlib import Path
from import_log import send

ROOT=Path(__file__).resolve().parents[1]/'docs/evidence'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url',default='http://127.0.0.1:8765')
    args=parser.parse_args()
    sources=[('live-evidence','snort','live/alert_json.txt'),
             ('benchmark-ab','evaluation','benchmark/trials.csv'),
             ('benchmark-abc','evaluation','abc/trials.csv'),
             ('benchmark-abc','snort','abc/holdout/C_improved/alert_json.txt')]
    mixed=ROOT/'mixed/report.json'
    if mixed.exists():sources += [('mixed-live','evaluation','mixed/trials.csv'),('mixed-live','snort','mixed/alert_json.txt')]
    for dataset,kind,path in sources:
        year=json.loads(mixed.read_text())['capture_year'] if dataset=='mixed-live' else 2026
        result=send((ROOT/path).read_text(),kind,dataset,year,'+00:00',args.url)
        print(json.dumps(dict(dataset=dataset,kind=kind,**result),ensure_ascii=False))
        if result['rejected']:
            raise SystemExit(2)


if __name__=='__main__':main()
