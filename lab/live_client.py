#!/usr/bin/env python3
"""Bounded traffic generator; destination is a fixed, internal lab address only."""
import ipaddress
import json
import socket
import struct
import time
import urllib.request
from datetime import datetime,timezone
from pathlib import Path
from urllib.parse import quote
from generate_pcap import checksum

target='172.30.86.20';source='172.30.86.21'
assert ipaddress.ip_address(target) in ipaddress.ip_network('172.30.86.0/24')
records=[]
for name,uri in [('normal-http','/'),('benign-marker','/lab-marker'),('sqli-pattern','/search?q='+quote('1 UNION SELECT test')),('xss-pattern','/search?q='+quote('<script>lab</script>'))]:
    start=datetime.now(timezone.utc).isoformat()
    with urllib.request.urlopen(f'http://{target}:8080{uri}',timeout=5) as response:
        body=response.read(100000).decode();status=response.status
    assert '<script>lab</script>' not in body
    records.append({'scenario':name,'started_at':start,'uri':uri,'http_status':status,'target':target,'safe_target':True})
    time.sleep(.15)
with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP) as sock:
    for n in range(32):
        payload=struct.pack('!BBHHH',8,0,0,319,n)+b'SENTINEL-ISOLATED-LIVE'
        payload=payload[:2]+struct.pack('!H',checksum(payload))+payload[4:]
        sock.sendto(payload,(target,0));time.sleep(.05)
records.append({'scenario':'icmp-rate','packets_sent':32,'max_rate_pps':20,'target':target})
with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW) as sock:
    sock.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,1)
    a,b=socket.inet_aton(source),socket.inet_aton(target)
    for n in range(32):
        tcp=struct.pack('!HHLLBBHHH',45000+n,20000+n,100,0,5<<4,2,8192,0,0)
        pseudo=a+b+struct.pack('!BBH',0,6,len(tcp));cs=checksum(pseudo+tcp)
        tcp=tcp[:16]+struct.pack('!H',cs)+tcp[18:]
        header=struct.pack('!BBHHHBBH4s4s',0x45,0,40,n+1,0,64,6,0,a,b)
        header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
        sock.sendto(header+tcp,(target,0));time.sleep(.05)
records.append({'scenario':'syn-rate','packets_sent':32,'max_rate_pps':20,'target':target})
Path('/results/client-trials.json').write_text(json.dumps({'origin':'controlled-live-lab','trials':records},ensure_ascii=False,indent=2))
print(json.dumps(records,ensure_ascii=False))
