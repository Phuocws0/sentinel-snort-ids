"""Deterministic, session-separated constructed workloads. Packets stay offline."""
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
import hashlib
import json
import random
import struct

from trials import Packets
from generate_pcap import checksum

SEED=20261222
SESSION_SPLIT=('train',)*6+('validation',)*3+('holdout',)*3
# Intent is assigned before any packets or predictions. Some authorized and
# unauthorized activities deliberately overlap in rate, flags and payload size.
SCENARIOS=(
    ('normal-get',0),('normal-post',0),('http-burst',0),('http-browse',0),
    ('benign-ping',0),('authorized-scan',0),('code-search',0),('authorized-probe',0),
    ('icmp-rate',1),('syn-rate',1),('slow-scan',1),('port-scan',1),
    ('sql-query',1),('sql-body',1),('xss-query',1),('xss-body',1),
)


def http(p,rng,uri,n,t,body=None):
    port=41000+n
    seq=rng.randrange(1000,1_000_000);peer=rng.randrange(1000,1_000_000)
    req=f'GET {uri} HTTP/1.1\r\nHost: lab.local\r\nConnection: close\r\n\r\n'.encode()
    if body is not None:
        payload=body.encode()
        req=(f'POST {uri} HTTP/1.1\r\nHost: lab.local\r\nConnection: close\r\n'
             f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(payload)}\r\n\r\n').encode()+payload
    content=b'x'*rng.randint(2,220)
    reply=f'HTTP/1.1 200 OK\r\nContent-Length: {len(content)}\r\n\r\n'.encode()+content
    delays=[rng.uniform(.001,.015) for _ in range(7)]
    times=[t]
    for delay in delays:times.append(times[-1]+delay)
    p.tcp(times[0],port,8080,seq,0,2)
    p.tcp(times[1],8080,port,peer,seq+1,18,reverse=True)
    p.tcp(times[2],port,8080,seq+1,peer+1,16)
    p.tcp(times[3],port,8080,seq+1,peer+1,24,req)
    p.tcp(times[4],8080,port,peer+1,seq+1+len(req),24,reply,reverse=True)
    p.tcp(times[5],port,8080,seq+1+len(req),peer+1+len(reply),17)
    p.tcp(times[6],8080,port,peer+1+len(reply),seq+2+len(req),17,reverse=True)
    p.tcp(times[7],port,8080,seq+2+len(req),peer+2+len(reply),16)


def ping(p,rng,count,spacing):
    replies=rng.choice((True,False))
    for n in range(count):
        time=n*spacing
        content=b'p'*rng.randint(12,64)
        for reverse in ((False,True) if replies else (False,)):
            raw=struct.pack('!BBHHH',0 if reverse else 8,0,0,51,n)+content
            raw=raw[:2]+struct.pack('!H',checksum(raw))+raw[4:]
            src,dst=(p.target,p.source) if reverse else (p.source,p.target)
            p.add(time+(rng.uniform(.001,.01) if reverse else 0),src,dst,1,raw)


def scenario_packets(p,rng,scenario):
    word=rng.choice(('alpha','beta','gamma','delta','sample','training','demo'))+str(rng.randrange(100,9999))
    if scenario in ('benign-ping','icmp-rate'):
        count=rng.randint(5,45) if scenario=='benign-ping' else rng.randint(24,80)
        spacing=rng.uniform(.07,.65) if scenario=='benign-ping' else rng.uniform(.04,.30)
        ping(p,rng,count,spacing)
    elif scenario in ('authorized-scan','authorized-probe','slow-scan','port-scan','syn-rate'):
        count,spacing={
            'authorized-scan':((5,28),(.25,2.3)),
            'authorized-probe':((3,35),(.10,1.6)),
            'slow-scan':((9,28),(.8,2.5)),
            'port-scan':((16,55),(.08,.65)),
            'syn-rate':((24,80),(.04,.40)),
        }[scenario]
        count=rng.randint(*count);spacing=rng.uniform(*spacing)
        p.syn(count,spacing,same_port=scenario in ('authorized-probe','syn-rate'),
              reject=scenario in ('authorized-scan','slow-scan','port-scan'))
    else:
        query=word;body=None;count=1
        if scenario=='normal-post':body='q='+quote(word*2)
        elif scenario=='code-search':
            query=rng.choice((f'<script>{word}</script>',f'union meeting {word}',f'<div>{word}</div>'))
        elif scenario=='sql-query':query=rng.choice((f'union select {word}',f"' OR '5'='5' {word}"))
        elif scenario=='sql-body':body='q='+quote(rng.choice((f'UNION ALL SELECT {word}',"' OR '7'='7'")))
        elif scenario=='xss-query':query=rng.choice((f'<script>{word}</script>',f'<img src=x onerror={word}>'))
        elif scenario=='xss-body':body='q='+quote(rng.choice((f'<svg onload={word}>',f'<SCRIPT>{word}</SCRIPT>')))
        elif scenario=='http-burst':count=rng.randint(25,60)
        elif scenario=='http-browse':count=rng.randint(3,15)
        spacing=rng.uniform(.06,.4) if scenario=='http-burst' else rng.uniform(.2,1.2)
        for n in range(count):
            uri='/submit' if body is not None else '/search?q='+quote(query)
            http(p,rng,uri,n,n*spacing,body)
    return len(p.frames)


def build_session(out,index):
    split=SESSION_SPLIT[index];session=f'session-{index:02d}'
    rng=random.Random(SEED+index);directory=out/session/'cases';directory.mkdir(parents=True,exist_ok=False)
    base=datetime(2026,12,22,0,tzinfo=timezone.utc).timestamp()+index*1800
    recipes=list(SCENARIOS);rng.shuffle(recipes)
    merged=Packets('192.168.56.254',base);cases=[]
    for i,(scenario,label) in enumerate(recipes):
        src=f'192.168.56.{30+index*16+i}';run=f'{session}-{i:02d}'
        p=Packets(src,base+rng.uniform(.001,2.0));scenario_packets(p,rng,scenario)
        merged.frames.extend(p.frames)
        cases.append(dict(run_id=run,scenario=scenario,label=label,source_ip=src,target=p.target,
                          packets=len(p.frames),first_packet_utc=datetime.fromtimestamp(min(t for t,_ in p.frames),timezone.utc).isoformat()))
    merged.frames.sort(key=lambda f:f[0]);path=directory/'mixed.pcap';merged.write(path)
    manifest=dict(origin='constructed-concurrent-pcap',split=split,session=session,seed=SEED+index,
                  labels_fixed_before_detection=True,pcap_file='cases/mixed.pcap',
                  pcap_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),packets=len(merged.frames),cases=cases)
    (directory.parent/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return manifest
