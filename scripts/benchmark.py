#!/usr/bin/env python3
"""Run two actual Snort configurations on identical pre-labelled PCAP trials."""
import argparse
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import time
from datetime import datetime,timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'lab'))
from trials import build
from backend.analysis import evaluation
from live_lab import IMAGE,post


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',default='output/benchmark')
    p.add_argument('--url',default='http://127.0.0.1:8765');p.add_argument('--dataset',default='benchmark');p.add_argument('--no-import',action='store_true');args=p.parse_args()
    out=(ROOT/args.output).resolve();out.mkdir(parents=True,exist_ok=True)
    if (out/'report.json').exists():raise SystemExit('Completed run exists; use another output directory to preserve evidence.')
    manifest=build(out/'cases');by_source={c['source_ip']:c for c in manifest['cases']};rows=[];configs=[]
    for config,rules in [('A_baseline','sensor/baseline.rules'),('B_tuned','sensor/local.rules')]:
        dest=out/config;dest.mkdir(exist_ok=True)
        alertfile=dest/'alert_json.txt'
        if alertfile.exists():alertfile.unlink()
        command=['docker','run','--rm','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','--user',f'{os.getuid()}:{os.getgid()}',
                 '--memory','768m','--cpus','1','--entrypoint','/home/snorty/snort3/bin/snort','-e','SNORT_LUA_PATH=/home/snorty/snort3/etc/snort',
                 '-v',f'{ROOT}:/work:ro','-v',f'{out}:/results','-w','/work',IMAGE,'-c','/work/sensor/snort.lua','-R',f'/work/{rules}',
                 '--pcap-dir','/results/cases','--pcap-filter','*.pcap','-A','alert_json','-l',f'/results/{config}','-U']
        start=time.perf_counter();result=subprocess.run(command,capture_output=True,text=True,timeout=90);elapsed=time.perf_counter()-start
        (dest/'snort.log').write_text(result.stdout+result.stderr)
        if result.returncode:raise RuntimeError(f'Snort failed for {config}; inspect {dest}/snort.log')
        alerts=[json.loads(line) for line in alertfile.read_text().splitlines() if line.strip()] if alertfile.exists() else []
        detected={r.get('src_addr') for r in alerts if int(r['rule'].split(':')[1]) in {1000001,1000002,1000003,1000004}}
        assert all(s in by_source for s in detected),'Unexpected source in experiment output'
        for case in manifest['cases']:rows.append(dict(config=config,run_id=case['run_id'],scenario=case['scenario'],label=case['label'],predicted=int(case['source_ip'] in detected)))
        configs.append(dict(config=config,rules=rules,rule_sha256=hashlib.sha256((ROOT/rules).read_bytes()).hexdigest(),alert_count=len(alerts),elapsed_seconds=round(elapsed,4),
                            alert_sha256=hashlib.sha256(alertfile.read_bytes()).hexdigest() if alertfile.exists() else None))
    text=io.StringIO(newline='');writer=csv.DictWriter(text,fieldnames=['config','run_id','scenario','label','predicted']);writer.writeheader();writer.writerows(rows)
    (out/'trials.csv').write_text(text.getvalue())
    report={'verified_utc':datetime.now(timezone.utc).isoformat(),'origin':'real-snort-on-constructed-labelled-trials','trials_per_config':len(manifest['cases']),
            'image':IMAGE,'configs':configs,'metrics':evaluation(rows),'trial_csv_sha256':hashlib.sha256((out/'trials.csv').read_bytes()).hexdigest(),
            'exclusions':'SID 1000005 is benign pipeline marker and excluded from attack detection decision.',
            'limitations':manifest['limitations']+' Baseline is intentionally broad for teaching; not a comparison to a production ruleset. Runtime includes container startup.'}
    if not args.no_import:report['import_result']=post(args.url,'/api/import',dict(dataset=args.dataset,kind='evaluation',text=text.getvalue()))
    (out/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
    print(json.dumps({k:v for k,v in report.items() if k!='metrics'},ensure_ascii=False,indent=2))
    for metric in report['metrics']['configs']:print(json.dumps({k:v for k,v in metric.items() if k!='run_ids'}))


if __name__=='__main__':main()
