#!/usr/bin/env python3
"""Generate one bounded, labelled client stream against the fixed internal target."""
import argparse
import json
from pathlib import Path
import socket
import struct
import time
import urllib.request
from urllib.parse import quote

from generate_pcap import checksum
from mixed_workload import cases, TARGET, utc_now

OUT=Path('/results')


def http(case):
    # All these strings are harmless test markers delivered only to the lab's reflecting target.
    kind=case['kind']
    suffix={'http':'/search?q=hotel','code':'/search?q='+quote('<script>sample</script>'),
            'marker':'/lab-marker','sqli':'/search?q='+quote("' OR '7'='7"),
            'xss':'/search?q='+quote('<script>lab</script>'),'sql-body':'/submit','xss-body':'/submit'}[kind]
    body={'sql-body':('q='+quote('union select lab')).encode(),
          'xss-body':('q='+quote('<svg onload=lab>')).encode()}.get(kind)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    statuses=[]
    for _ in range(case['count']):
        with opener.open(urllib.request.Request(f'http://{TARGET}:8080{suffix}',data=body),timeout=5) as response:
            data=response.read(16_384)
            if response.status!=200 or b'<script>lab</script>' in data or b'<svg onload=lab>' in data:
                raise RuntimeError('Unexpected unsafe or failed HTTP response.')
            statuses.append(response.status)
        time.sleep(case['spacing_seconds'])
    return statuses


def icmp(case):
    with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP) as sock:
        for n in range(case['count']):
            payload=struct.pack('!BBHHH',8,0,0,271,n)+b'SENTINEL-MIXED-LAB'
            payload=payload[:2]+struct.pack('!H',checksum(payload))+payload[4:]
            sock.sendto(payload,(TARGET,0));time.sleep(case['spacing_seconds'])


def syn(case):
    a,b=socket.inet_aton(case['source_ip']),socket.inet_aton(TARGET)
    with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW) as sock:
        sock.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,1)
        for n in range(case['count']):
            port=21000+n if case['kind']=='scan' else 21000
            tcp=struct.pack('!HHLLBBHHH',45000+n,port,100,0,5<<4,2,8192,0,0)
            pseudo=a+b+struct.pack('!BBH',0,6,len(tcp))
            tcp=tcp[:16]+struct.pack('!H',checksum(pseudo+tcp))+tcp[18:]
            header=struct.pack('!BBHHHBBH4s4s',0x45,0,40,n+1,0,64,6,0,a,b)
            header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
            sock.sendto(header+tcp,(TARGET,0));time.sleep(case['spacing_seconds'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run_id',choices=[c['run_id'] for c in cases()]);args=parser.parse_args()
    case=next(c for c in cases() if c['run_id']==args.run_id)
    # UDP connect establishes a route without sending a packet. Enforce assigned lab IP.
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as route:
        route.connect((TARGET,8080))
        if route.getsockname()[0]!=case['source_ip']:
            raise RuntimeError('Unexpected lab source IP.')
    (OUT/f"{case['run_id']}.ready").write_text(utc_now())
    deadline=time.monotonic()+90
    while not (OUT/'start.json').is_file():
        if time.monotonic()>deadline:raise TimeoutError('Barrier was never released.')
        time.sleep(.05)
    start=json.loads((OUT/'start.json').read_text())['epoch']
    time.sleep(max(0,start-time.time()))
    started=utc_now();statuses=[]
    if case['kind']=='icmp':icmp(case)
    elif case['kind'] in ('syn','scan'):syn(case)
    else:statuses=http(case)
    receipt=dict(run_id=case['run_id'],source_ip=case['source_ip'],target=TARGET,completed=case['count'],
                 started_utc=started,finished_utc=utc_now(),http_statuses=statuses)
    (OUT/f"{case['run_id']}.json").write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(receipt),flush=True)


if __name__=='__main__':main()
