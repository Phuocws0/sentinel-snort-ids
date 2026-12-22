"""Labelled, constructed packet-level trials; labels specify scenario intent before detection."""
import hashlib
import json
import socket
import struct
from datetime import datetime,timezone
from pathlib import Path
from urllib.parse import quote
from generate_pcap import checksum


class Packets:
    def __init__(self,source,base):self.source=source;self.target='192.168.56.20';self.base=base;self.frames=[]
    def add(self,t,src,dst,proto,payload):
        a,b=socket.inet_aton(src),socket.inet_aton(dst)
        head=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),len(self.frames)+1,0,64,proto,0,a,b)
        head=head[:10]+struct.pack('!H',checksum(head))+head[12:]
        self.frames.append((self.base+t,bytes.fromhex('0200000000200200000000210800')+head+payload))
    def tcp(self,t,sport,dport,seq,ack,flags,data=b'',reverse=False):
        src,dst=(self.target,self.source) if reverse else (self.source,self.target)
        head=struct.pack('!HHLLBBHHH',sport,dport,seq,ack,5<<4,flags,8192,0,0)
        pseudo=socket.inet_aton(src)+socket.inet_aton(dst)+struct.pack('!BBH',0,6,len(head)+len(data))
        head=head[:16]+struct.pack('!H',checksum(pseudo+head+data))+head[18:]
        self.add(t,src,dst,6,head+data)
    def http(self,uri,n=0,t=0,body=None):
        port=41000+n;req=f'GET {uri} HTTP/1.1\r\nHost: lab.local\r\nConnection: close\r\n\r\n'.encode()
        if body is not None:
            payload=body.encode()
            req=(f'POST {uri} HTTP/1.1\r\nHost: lab.local\r\nConnection: close\r\n'
                 f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(payload)}\r\n\r\n').encode()+payload
        reply=b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK'
        self.tcp(t,port,8080,100,0,2)
        self.tcp(t+.001,8080,port,900,101,18,reverse=True)
        self.tcp(t+.002,port,8080,101,901,16)
        self.tcp(t+.003,port,8080,101,901,24,req)
        self.tcp(t+.004,8080,port,901,101+len(req),24,reply,reverse=True)
        self.tcp(t+.005,port,8080,101+len(req),901+len(reply),17)
        self.tcp(t+.006,8080,port,901+len(reply),102+len(req),17,reverse=True)
        self.tcp(t+.007,port,8080,102+len(req),902+len(reply),16)
    def icmp(self,count,spacing=.1):
        for n in range(count):
            p=struct.pack('!BBHHH',8,0,0,51,n)+b'SENTINEL-TRIAL'
            p=p[:2]+struct.pack('!H',checksum(p))+p[4:];self.add(n*spacing,self.source,self.target,1,p)
    def syn(self,count,spacing=.1,same_port=False,reject=False):
        for n in range(count):
            sport,dport=45000+n,20000 if same_port else 20000+n
            self.tcp(n*spacing,sport,dport,100,0,2)
            if reject:self.tcp(n*spacing+.001,dport,sport,0,101,20,reverse=True)
    def write(self,path):
        with Path(path).open('wb') as f:
            f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
            for t,frame in self.frames:
                sec=int(t);f.write(struct.pack('<IIII',sec,round((t-sec)*1e6),len(frame),len(frame))+frame)


def build(directory):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True)
    specs=[
        ('normal-home',0,'http','/'),('normal-search',0,'http','/search?q=hotel'),
        ('normal-union-word',0,'http','/search?q=union%20meeting'),('normal-encoded-text',0,'http','/search?q=%3Cb%3Ehotel%3C/b%3E'),
        ('benign-marker',0,'http','/lab-marker'),('benign-ping-1',0,'icmp',1),('benign-ping-5',0,'icmp',5),('benign-ping-10',0,'icmp',10),
        ('legitimate-http-burst',0,'burst',25),
        ('sqli-union',1,'http','/search?q='+quote('1 UNION SELECT test')),('sqli-lowercase',1,'http','/search?q='+quote('union select test')),
        ('xss-script',1,'http','/search?q='+quote('<script>lab</script>')),('xss-uppercase',1,'http','/search?q='+quote('<SCRIPT>lab</SCRIPT>')),
        ('syn-21',1,'syn',21),('syn-32',1,'syn',32),('syn-40',1,'syn',40),
        ('icmp-21',1,'icmp',21),('icmp-32',1,'icmp',32),('icmp-40',1,'icmp',40),
        ('slow-scan',1,'slow-syn',10),('sqli-other-pattern',1,'http','/search?q='+quote("' OR '1'='1")),
        ('xss-other-pattern',1,'http','/search?q='+quote('<img src=x onerror=lab>')),
    ]
    cases=[];base=datetime(2026,11,30,3,tzinfo=timezone.utc).timestamp()
    for repeat in range(2):
        for scenario,label,kind,value in specs:
            idx=len(cases);source=f'192.168.56.{30+idx}';p=Packets(source,base+idx*120)
            if kind=='http':p.http(value)
            elif kind=='burst':
                for n in range(value):p.http('/',n=n,t=n*.04)
            elif kind=='icmp':p.icmp(value)
            else:p.syn(value,2 if kind=='slow-syn' else .1)
            run=f'trial-{idx:03}';path=directory/f'{run}.pcap';p.write(path)
            cases.append(dict(run_id=run,scenario=scenario,label=label,source_ip=source,repeat=repeat,
                              packets=len(p.frames),pcap_file=path.name,pcap_sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    manifest={'origin':'constructed-labelled-pcaps','labels_fixed_before_detection':True,'cases':cases,
              'limitations':'Small constructed lab; repeated recipes are not independent real-world samples. Thresholds are fixed presets, not optimized on this test set.'}
    (directory.parent/'trial-manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2));return manifest
