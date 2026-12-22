#!/usr/bin/env python3
"""Tune C on calibration PCAPs, freeze it, then compare A/B/C on holdout PCAPs."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/'lab')]
from abc_trials import build_split
from backend.analysis import evaluation, scenario_metrics, detection_latency
from backend.parsers import parse_timestamp
from live_lab import IMAGE, post

ATTACK_RULES = {'1:1000001', '1:1000002', '1:1000003', '1:1000004',
                '1:1000010', '1:1000011', '1:1000012', '1:1000013', '1:1000014', '1:1000015',
                '122:1', '122:5'}
CANDIDATES = [(20,20), (30,30), (30,35), (40,40)]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def predictions(name, cases, alerts):
    sources = {case['source_ip'] for case in cases}
    detected = {row.get('src_addr') for row in alerts if row['rule'].rsplit(':',1)[0] in ATTACK_RULES}
    if not detected <= sources:
        raise ValueError(f'Unexpected attack alert source: {detected-sources}')
    return [dict(config=name, run_id=c['run_id'], scenario=c['scenario'], label=c['label'],
                 predicted=int(c['source_ip'] in detected)) for c in cases]


def detection_details(name, cases, alerts):
    details=[]
    for case in cases:
        matches=[row for row in alerts if row.get('src_addr')==case['source_ip'] and row['rule'].rsplit(':',1)[0] in ATTACK_RULES]
        first=min((parse_timestamp(row['timestamp'],2026,'+00:00') for row in matches),default=None)
        elapsed=(datetime.fromisoformat(first)-datetime.fromisoformat(case['first_packet_utc'])).total_seconds() if first else None
        if elapsed is not None and elapsed<0:
            raise ValueError(f'Alert precedes trial: {case["run_id"]}')
        details.append(dict(config=name,run_id=case['run_id'],first_alert_utc=first,seconds_from_first_packet=elapsed,
                            matching_alerts=len(matches),rules=sorted({row['rule'] for row in matches})))
    return details


def write_csv(path, rows):
    with path.open('w',newline='') as handle:
        writer=csv.DictWriter(handle,fieldnames=['config','run_id','scenario','label','predicted'])
        writer.writeheader()
        writer.writerows(rows)


def run_config(out, split, name, rules, lua, cases, validate=False):
    dest = out/split/name
    dest.mkdir()
    # Mount a single immutable rule file; never pass paths sourced from HTTP.
    cmd = ['docker','run','--rm','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges',
           '--user',f'{os.getuid()}:{os.getgid()}','--memory','768m','--cpus','1',
           '--entrypoint','/home/snorty/snort3/bin/snort','-e','SNORT_LUA_PATH=/home/snorty/snort3/etc/snort',
           '-v',f'{ROOT}:/work:ro','-v',f'{out}:/results','-v',f'{rules}:/experiment.rules:ro','-w','/work',IMAGE,
           '-c',f'/work/sensor/{lua}','-R','/experiment.rules']
    if validate:
        check = subprocess.run(cmd+['-T'],capture_output=True,text=True,timeout=90)
        (dest/'config-check.log').write_text(check.stdout+check.stderr)
        check.check_returncode()
    result = subprocess.run(cmd+['--pcap-dir',f'/results/{split}/cases','--pcap-filter','*.pcap',
                                '-A','alert_json','-l',f'/results/{split}/{name}','-U'],
                            capture_output=True,text=True,timeout=90)
    (dest/'snort.log').write_text(result.stdout+result.stderr)
    if result.returncode:
        raise RuntimeError(f'Snort failed: {dest}/snort.log')
    alertfile=dest/'alert_json.txt'
    if not alertfile.exists():
        alertfile.touch()
    alerts=[json.loads(line) for line in alertfile.read_text().splitlines() if line.strip()]
    rows=predictions(name,cases,alerts)
    (dest/'detections.json').write_text(json.dumps(detection_details(name,cases,alerts),indent=2)+'\n')
    meta=dict(config=name, rules=rules.relative_to(out).as_posix() if rules.is_relative_to(out) else rules.relative_to(ROOT).as_posix(),
              rule_sha256=digest(rules),lua=lua,lua_sha256=digest(ROOT/'sensor'/lua),alert_sha256=digest(alertfile),alert_count=len(alerts))
    return rows,meta


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',default='output/benchmark-abc')
    parser.add_argument('--url',default='http://127.0.0.1:8765')
    parser.add_argument('--dataset',default='benchmark-abc')
    parser.add_argument('--no-import',action='store_true')
    args=parser.parse_args()
    out=(ROOT/args.output).resolve()
    out.mkdir(parents=True,exist_ok=False)
    rules_dir=out/'rules';rules_dir.mkdir()
    template=(ROOT/'sensor/improved.rules').read_text()
    calibration=build_split(out/'calibration/cases','calibration')['cases']
    calibration_rows=[];calibration_configs=[]
    for icmp,syn in CANDIDATES:
        name=f'C_icmp{icmp}_syn{syn}'
        rules=rules_dir/f'{name}.rules'
        text=template
        for sid,count in ((1000001,icmp),(1000002,syn)):
            pattern=rf'(detection_filter:track by_src,count )\d+(,seconds 10; sid:{sid};)'
            text,changed=re.subn(pattern,lambda m:f'{m[1]}{count}{m[2]}',text)
            if changed!=1:
                raise ValueError(f'Expected one rate rule for SID {sid}')
        rules.write_text(text)
        rows,meta=run_config(out,'calibration',name,rules,'snort-c.lua',calibration,validate=True)
        calibration_rows+=rows;calibration_configs.append(meta)
    write_csv(out/'calibration/trials.csv',calibration_rows)
    calibration_metrics=evaluation(calibration_rows)['configs']
    best=max(calibration_metrics,key=lambda m:(m['f1'] or 0,-(m['fpr'] if m['fpr'] is not None else 1),m['recall'] or 0))
    selected=rules_dir/'C_selected.rules'
    selected.write_bytes((rules_dir/f"{best['config']}.rules").read_bytes())
    selection=dict(selected=best['config'], objective='max F1, then min FPR, then max recall; lexical config order breaks ties',
                   selected_rule_sha256=digest(selected), calibration_metrics=calibration_metrics,
                   calibration_configs=calibration_configs, calibration_csv_sha256=digest(out/'calibration/trials.csv'),
                   frozen_utc=datetime.now(timezone.utc).isoformat())
    (out/'selection.json').write_text(json.dumps(selection,indent=2)+'\n')
    print('Selected on calibration:',best['config'],flush=True)

    holdout=build_split(out/'holdout/cases','holdout')['cases']
    rows=[];configs=[]
    for name,rules,lua in [('A_baseline',ROOT/'sensor/baseline.rules','snort.lua'),
                           ('B_tuned',ROOT/'sensor/local.rules','snort.lua'),('C_improved',selected,'snort-c.lua')]:
        trials,meta=run_config(out,'holdout',name,rules,lua,holdout,validate=True)
        rows+=trials;configs.append(meta)
    path=out/'trials.csv';write_csv(path,rows)
    report=dict(verified_utc=datetime.now(timezone.utc).isoformat(),origin='real-snort-on-constructed-labelled-trials',image=IMAGE,
                calibration_trials=len(calibration),trials_per_config=len(holdout),selected=best['config'],
                selection_sha256=digest(out/'selection.json'),base_lua_sha256=digest(ROOT/'sensor/snort.lua'),
                attack_rules=sorted(ATTACK_RULES),configs=configs,metrics=evaluation(rows),scenarios=scenario_metrics(rows),
                trial_csv_sha256=digest(path),limitations='Separate constructed recipes; no independent real-world traffic. A is a deliberately broad educational baseline. Benign authorized scan and code search may match signatures.')
    details=[item for c in configs for item in json.loads((out/'holdout'/c['config']/'detections.json').read_text())]
    report['detection_latency']=detection_latency(rows,details)
    if not args.no_import:
        report['import_result']=post(args.url,'/api/import',dict(dataset=args.dataset,kind='evaluation',text=path.read_text()))
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    for m in report['metrics']['configs']:
        print({k:v for k,v in m.items() if k!='run_ids'})


if __name__=='__main__':main()
