#!/usr/bin/env python3
"""Run concurrent labelled live streams, Snort C and B/C replay on one retained PCAP."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'lab')]
from mixed_workload import cases, NETWORK, TARGET, utc_now
from backend.analysis import evaluation, scenario_metrics
from backend.packets import read_pcap
from benchmark_abc import ATTACK_RULES, write_csv
from live_lab import IMAGE, docker, post


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path,value):path.write_text(json.dumps(value,indent=2)+'\n')


def alerts(path):return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def decisions(config,planned,events):
    sources={case['source_ip'] for case in planned}
    attacks=[row for row in events if row['rule'].rsplit(':',1)[0] in ATTACK_RULES]
    matching=[row for row in attacks if row.get('src_addr') in sources and row.get('dst_addr')==TARGET]
    detected={row['src_addr'] for row in matching}
    rows=[dict(config=config,run_id=case['run_id'],scenario=case['scenario'],label=case['label'],predicted=int(case['source_ip'] in detected)) for case in planned]
    return rows,len(attacks)-len(matching)


def captured_operations(data,planned):
    total,packets=read_pcap(data)
    observed=[]
    for case in planned:
        outgoing=[p for p in packets if p['src_ip']==case['source_ip'] and p['dst_ip']==TARGET]
        if case['kind']=='icmp':count=sum(p.get('icmp_type')==8 for p in outgoing)
        elif case['kind'] in ('syn','scan'):
            count=len({(p['src_port'],p['dst_port']) for p in outgoing if 'SYN' in p['flags'] and 'ACK' not in p['flags']})
        else:count=sum((p['http_line'] or '').startswith(('GET ','POST ')) for p in outgoing)
        if count<case['count']:raise ValueError(f"Incomplete capture for {case['run_id']}: {count}/{case['count']}")
        observed.append(dict(run_id=case['run_id'],planned=case['count'],observed=count,pair_outgoing_packets=len(outgoing)))
    interval=max(p['epoch'] for p in packets)-min(p['epoch'] for p in packets)
    return dict(packets=total,decoded_ipv4_packets=len(packets),capture_span_seconds=round(interval,6),
                captured_frames_per_second=round(total/interval,3),operations=observed)


def workload_summary(receipts,samples):
    starts=[datetime.fromisoformat(r['started_utc']).timestamp() for r in receipts]
    ends=[datetime.fromisoformat(r['finished_utc']).timestamp() for r in receipts]
    start,end=min(starts),max(ends)
    # Bracket entire client-observed workload with Snort process samples.
    before=[s for s in samples if s['epoch']<=start];after=[s for s in samples if s['epoch']>=end]
    if not before or not after:raise ValueError('CPU/RSS samples do not bracket the workload.')
    first,last=before[-1],after[0]
    window=[s for s in samples if first['epoch']<=s['epoch']<=last['epoch']]
    duration=last['epoch']-first['epoch'];cpu=last['cpu_seconds']-first['cpu_seconds']
    if duration<=0 or cpu<0:raise ValueError('Invalid process samples.')
    max_concurrent=max(sum(a<=t<b for a,b in zip(starts,ends)) for t in starts)
    if max_concurrent<2:raise ValueError('No overlapping client workloads.')
    return dict(workload_seconds=round(end-start,3),max_concurrent_clients=max_concurrent,
                sampled_seconds=round(duration,3),sample_count=len(window),cpu_seconds=round(cpu,3),
                mean_cpu_percent_one_core=round(cpu/duration*100,3),peak_rss_mib=round(max(s['rss_kib'] for s in window)/1024,3),
                first_sample_utc=first['utc'],last_sample_utc=last['utc'])


def wait_ready(path,name,timeout=30):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        if path.is_file():return
        if docker('inspect','--format','{{.State.Running}}',name)!='true':raise RuntimeError(docker('logs',name))
        time.sleep(.1)
    raise TimeoutError(f'Readiness timed out: {name}')


def replay(out,name,lua,rules,pcap_file='mixed-capture.pcap'):
    dest=out/name;dest.mkdir()
    cmd=['docker','run','--rm','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges',
         '--user',f'{os.getuid()}:{os.getgid()}','--memory','768m','--cpus','1',
         '--entrypoint','/home/snorty/snort3/bin/snort','-e','SNORT_LUA_PATH=/home/snorty/snort3/etc/snort',
         '-e',f'SENTINEL_HOME_NET={NETWORK}','-v',f'{ROOT}:/work:ro','-v',f'{out}:/results','-w','/work',IMAGE,
         '-c',f'/work/sensor/{lua}','-R',f'/work/sensor/{rules}']
    check=subprocess.run(cmd+['-T'],capture_output=True,text=True,timeout=60)
    (dest/'config-check.log').write_text(check.stdout+check.stderr);check.check_returncode()
    result=subprocess.run(cmd+['-r',f'/results/{pcap_file}','-k','none','-A','alert_json','-l',f'/results/{name}','-U'],
                          capture_output=True,text=True,timeout=60)
    (dest/'snort.log').write_text(result.stdout+result.stderr);result.check_returncode()
    path=dest/'alert_json.txt'
    if not path.exists():path.touch()
    return path


def subset_pcap(data,source,target):
    """Keep byte-identical PCAP records for a single pair, including both directions."""
    _,packets=read_pcap(data)
    numbers={p['number'] for p in packets if (p['src_ip'],p['dst_ip']) in ((source,target),(target,source))}
    endian='<' if data[:4] in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
    result=bytearray(data[:24]);offset=24;number=0
    while offset<len(data):
        captured=struct.unpack_from(endian+'I',data,offset+8)[0]
        end=offset+16+captured;number+=1
        if number in numbers:result.extend(data[offset:end])
        offset=end
    return bytes(result)


def diagnose_scan(out,planned,rows):
    case=next(c for c in planned if c['scenario']=='slow-port-scan')
    subset=out/'diagnostic-slow-scan.pcap'
    subset.write_bytes(subset_pcap((out/'mixed-capture.pcap').read_bytes(),case['source_ip'],case['target']))
    path=replay(out,'C_isolated_scan','snort-c.lua','improved.rules',subset.name)
    events=alerts(path);isolated,_=decisions('C_isolated_scan',[case],events)
    mixed=next(r for r in rows if r['config']=='C_replay' and r['run_id']==case['run_id'])
    return dict(run_id=case['run_id'],purpose='Diagnostic replay of a subset; excluded from all mixed evaluation metrics.',
                pcap_file=subset.name,pcap_sha256=digest(subset),packets=read_pcap(subset.read_bytes())[0],
                alerts_file=path.relative_to(out).as_posix(),alert_sha256=digest(path),alert_count=len(events),
                mixed_replay_detected=mixed['predicted'],isolated_replay_detected=isolated[0]['predicted'])


def run(out):
    out.mkdir(parents=True,exist_ok=False);out.chmod(0o770)
    planned=cases()
    manifest=dict(origin='controlled-live-mixed-lab',network=NETWORK,target=TARGET,declared_utc=utc_now(),
                  labels_fixed_before_execution=True,cases=planned)
    write_json(out/'manifest.json',manifest)
    name=f'sentinel-mixed-{os.getpid()}';target=name+'-target';created=[];network_created=False
    # No port publishing, no host network, no privileged containers.
    try:
        docker('network','create','--internal','--subnet',NETWORK,'--label','sentinel.owner='+name,name);network_created=True
        common=['--network',name,'--user',f'0:{os.getgid()}','--cap-drop','ALL','--cap-add','NET_RAW',
                '--security-opt','no-new-privileges','-v',f'{ROOT}:/work:ro','-v',f'{out}:/results','-w','/work',
                '-e',f'SENTINEL_HOME_NET={NETWORK}','--entrypoint','/usr/bin/python3']
        docker('run','-d','--name',target,'--ip',TARGET,'--memory','512m','--cpus','1','--cap-add','DAC_OVERRIDE',
               *common,IMAGE,'/work/lab/mixed_target.py');created.append(target)
        wait_ready(out/'ready.json',target)
        for case in planned:
            client=name+'-'+case['run_id']
            docker('run','-d','--name',client,'--ip',case['source_ip'],'--memory','96m','--cpus','0.5',*common,IMAGE,'/work/lab/mixed_client.py',case['run_id'])
            created.append(client)
        for case,client in zip(planned,created[1:]):wait_ready(out/f"{case['run_id']}.ready",client)
        pending=out/'start.tmp';write_json(pending,dict(epoch=time.time()+.75,issued_utc=utc_now()));pending.rename(out/'start.json')
        deadline=time.monotonic()+40
        while not all((out/f"{case['run_id']}.json").is_file() for case in planned):
            if time.monotonic()>deadline:raise TimeoutError('Mixed client workload timed out.')
            time.sleep(.2)
        for client in created[1:]:
            if docker('wait',client)!='0':raise RuntimeError(docker('logs',client))
        time.sleep(1)
        docker('stop','--time','12',target)
        if docker('wait',target)!='0':raise RuntimeError(docker('logs',target))
    finally:
        for container in reversed(created):
            (out/f'{container[len(name)+1:]}.log').write_text(docker('logs',container,check=False))
            docker('rm','-f',container,check=False)
        if network_created:docker('network','rm',name,check=False)
        checks=[subprocess.run(['docker','container','inspect',c],capture_output=True).returncode!=0 for c in created]
        removed=subprocess.run(['docker','network','inspect',name],capture_output=True).returncode!=0 if network_created else True
        write_json(out/'cleanup.json',dict(containers_removed=all(checks),network_removed=removed,created_containers=len(created)))
        if not all(checks) or not removed:raise RuntimeError('Lab cleanup incomplete.')
    receipts=[json.loads((out/f"{c['run_id']}.json").read_text()) for c in planned]
    for case,receipt in zip(planned,receipts):
        if receipt['source_ip']!=case['source_ip'] or receipt['completed']!=case['count'] or receipt['target']!=TARGET:
            raise ValueError(f'Invalid receipt for {case["run_id"]}')
    summary=json.loads((out/'capture-summary.json').read_text())
    if summary.get('error') or summary['snort_exit']!=0 or summary['socket_drops'] not in (0,None):raise RuntimeError(f'Capture failed: {summary}')
    pcap=out/'mixed-capture.pcap';coverage=captured_operations(pcap.read_bytes(),planned)
    if coverage['packets']!=summary['packets']:raise ValueError('Capture packet count mismatch.')
    resources=workload_summary(receipts,json.loads((out/'resource-samples.json').read_text()))
    # Same captured traffic, same checksum handling; no traffic replay onto the network.
    paths=[('C_live','snort-c.lua','improved.rules',out/'alert_json.txt'),
           ('B_replay','snort.lua','local.rules',replay(out,'B_replay','snort.lua','local.rules')),
           ('C_replay','snort-c.lua','improved.rules',replay(out,'C_replay','snort-c.lua','improved.rules'))]
    rows=[];configs=[]
    sources={c['source_ip'] for c in planned}
    for config,lua,rules,path in paths:
        data=alerts(path);config_rows,excluded=decisions(config,planned,data);rows+=config_rows
        configs.append(dict(config=config,alerts_file=path.relative_to(out).as_posix(),alert_count=len(data),
                            alert_sha256=digest(path),excluded_attack_alerts=excluded,lua=lua,lua_sha256=digest(ROOT/'sensor'/lua),
                            rules=rules,rules_sha256=digest(ROOT/'sensor'/rules),
                            planned_alert_count=sum(a.get('src_addr') in sources and a.get('dst_addr')==TARGET for a in data)))
    write_csv(out/'trials.csv',rows)
    report=dict(origin=manifest['origin'],verified_utc=utc_now(),capture_year=datetime.now(timezone.utc).year,image=IMAGE,network=NETWORK,target=TARGET,
                manifest_sha256=digest(out/'manifest.json'),pcap_sha256=digest(pcap),trial_csv_sha256=digest(out/'trials.csv'),
                resources_sha256=digest(out/'resource-samples.json'),receipt_hashes={c['run_id']:digest(out/f"{c['run_id']}.json") for c in planned},
                cleanup_sha256=digest(out/'cleanup.json'),start_sha256=digest(out/'start.json'),configs=configs,attack_rules=sorted(ATTACK_RULES),
                capture_summary_sha256=digest(out/'capture-summary.json'),live_log_sha256=digest(out/'snort-live.log'),
                coverage=coverage,resources=resources,metrics=evaluation(rows),scenarios=scenario_metrics(rows),
                limitations='Label per owned source/workload, mixed controlled traffic only. CPU/RSS sampled for Snort C process; frame rate describes offered capture, not maximum throughput. B/C replay offline on the filtered capture; live C sees the interface. No rule retuning on these cases.')
    report['diagnostic']=diagnose_scan(out,planned,rows)
    write_json(out/'report.json',report)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',default='output/mixed-live')
    parser.add_argument('--url',default='http://127.0.0.1:8765');parser.add_argument('--dataset',default='mixed-live-run');parser.add_argument('--no-import',action='store_true')
    args=parser.parse_args();out=(ROOT/args.output).resolve();report=run(out)
    if not args.no_import:
        for kind,path in [('evaluation','trials.csv'),('snort','alert_json.txt')]:
            result=post(args.url,'/api/import',dict(dataset=args.dataset,kind=kind,text=(out/path).read_text(),year=report['capture_year'],offset='+00:00'))
            if result['rejected']:raise RuntimeError(f'Import errors: {result}')
    print(json.dumps(dict(resources=report['resources'],coverage=report['coverage']['packets'],
                          metrics=[{k:v for k,v in m.items() if k!='run_ids'} for m in report['metrics']['configs']]),indent=2))


if __name__=='__main__':main()
