#!/usr/bin/env python3
"""Create owned internal Docker lab, run real traffic/capture/Snort, then clean up."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request
from datetime import datetime,timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
IMAGE='ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f'


def docker(*args,check=True):
    result=subprocess.run(['docker',*map(str,args)],capture_output=True,text=True,timeout=45)
    if check and result.returncode:raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return (result.stdout+result.stderr if args and args[0]=='logs' else result.stdout).strip()


def post(url,path,body):
    data=json.dumps(body).encode();request=urllib.request.Request(url.rstrip('/')+path,data=data,headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(request,timeout=15) as response:return json.load(response)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',default='output/live-lab')
    p.add_argument('--url',default='http://127.0.0.1:8765');p.add_argument('--dataset',default='live-lab')
    p.add_argument('--no-import',action='store_true');args=p.parse_args()
    out=(ROOT/args.output).resolve();out.mkdir(parents=True,exist_ok=True);out.chmod(0o770)
    if (out/'verification.json').exists():raise SystemExit('Output already contains a run; choose a new --output to preserve evidence.')
    name=f'sentinel-lab-{os.getpid()}';target=name+'-target';network_created=False;target_created=False
    def heartbeat(state,message):
        if args.no_import:return
        post(args.url,'/api/sensors/heartbeat',dict(sensor_id='snort-live',dataset=args.dataset,reported_state=state,mode='live',version='Snort++ 3.10.0.0',message=message))
    try:
        docker('network','create','--internal','--subnet','172.30.86.0/24','--label','sentinel.owner='+name,name);network_created=True
        docker('run','-d','--name',target,'--network',name,'--ip','172.30.86.20','--user',f'0:{os.getgid()}','--cap-drop','ALL','--cap-add','NET_RAW','--cap-add','DAC_OVERRIDE',
               '--security-opt','no-new-privileges','--memory','512m','--cpus','1','-e','SENTINEL_HOME_NET=172.30.86.0/24',
               '-v',f'{ROOT}:/work:ro','-v',f'{out}:/results','--entrypoint','/usr/bin/python3',IMAGE,'/work/lab/live_target.py');target_created=True
        for _ in range(100):
            if (out/'ready.json').exists():break
            if docker('inspect','--format','{{.State.Running}}',target)!='true':raise RuntimeError(docker('logs',target))
            time.sleep(.1)
        else:raise RuntimeError('Sensor readiness timed out')
        heartbeat('running','Snort process alive in owned isolated container; packet capture active on eth0.')
        client=docker('run','--rm','--network',name,'--ip','172.30.86.21','--user',f'0:{os.getgid()}','--cap-drop','ALL','--cap-add','NET_RAW',
                      '--security-opt','no-new-privileges','--memory','128m','--cpus','0.5','-v',f'{ROOT}:/work:ro','-v',f'{out}:/results',
                      '--entrypoint','/usr/bin/python3',IMAGE,'/work/lab/live_client.py')
        (out/'client-output.log').write_text(client)
        time.sleep(1)
        heartbeat('running','Bounded HTTP/ICMP/SYN traffic completed; flushing capture and alerts.')
        docker('stop','--time','12',target)
        rows=[json.loads(line) for line in (out/'alert_json.txt').read_text().splitlines() if line.strip()]
        observed={int(r['rule'].split(':')[1]) for r in rows};expected={1000001,1000002,1000003,1000004,1000005}
        assert expected<=observed, f'Missing live signatures: {expected-observed}'
        capture=json.loads((out/'capture-summary.json').read_text());assert capture['packets']>0
        report={'verified_utc':datetime.now(timezone.utc).isoformat(),'origin':'controlled-live-network',
                'network':'internal Docker bridge 172.30.86.0/24','published_ports':[],
                'sensor_version':'Snort++ 3.10.0.0','capture_packets':capture['packets'],'alerts':len(rows),
                'observed_sids':sorted(observed),'pcap_sha256':hashlib.sha256((out/'live-capture.pcap').read_bytes()).hexdigest(),
                'alerts_sha256':hashlib.sha256((out/'alert_json.txt').read_bytes()).hexdigest(),
                'checksum_mode':'none, capture offload in lab container','limitations':'Controlled live lab, not public network or evidence of exploitation success.'}
        if not args.no_import:
            text=(out/'alert_json.txt').read_text()
            report['import_result']=post(args.url,'/api/import',dict(dataset=args.dataset,kind='snort',text=text,year=datetime.now(timezone.utc).year,offset='+00:00'))
        (out/'verification.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
        print(json.dumps(report,ensure_ascii=False,indent=2))
    finally:
        if target_created:
            (out/'container.log').write_text(docker('logs',target,check=False))
            docker('rm','-f',target,check=False)
        if network_created:docker('network','rm',name,check=False)
        if not args.no_import:
            try:heartbeat('stopped','Owned lab stopped and cleaned up; retained PCAP/alerts on disk.')
            except Exception as exc:print('Heartbeat cleanup:',exc,file=sys.stderr)


if __name__=='__main__':main()
