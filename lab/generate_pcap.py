#!/usr/bin/env python3
"""Create checksummed Ethernet/IPv4/TCP/ICMP fixtures OFFLINE; sends no packets."""
import hashlib
import ipaddress
import json
import struct
from datetime import datetime, timezone
from pathlib import Path


def checksum(data):
    if len(data)%2:data+=b'\0'
    total=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535


def generate(output):
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    base=datetime(2026,11,30,3,tzinfo=timezone.utc).timestamp()
    frames=[];scenarios=[]
    srcmac=bytes.fromhex('020000000021');dstmac=bytes.fromhex('020000000020')
    def ip_packet(src,dst,proto,payload):
        a,b=ipaddress.ip_address(src).packed,ipaddress.ip_address(dst).packed
        header=struct.pack('!BBHHHBBH4s4s',0x45,0,len(payload)+20,len(frames)+1,0,64,proto,0,a,b)
        header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
        return dstmac+srcmac+b'\x08\x00'+header+payload
    def tcp(t,src,dst,sport,dport,seq,ack,flags,data=b''):
        head=struct.pack('!HHLLBBHHH',sport,dport,seq,ack,5<<4,flags,65535,0,0)
        pseudo=ipaddress.ip_address(src).packed+ipaddress.ip_address(dst).packed+struct.pack('!BBH',0,6,len(head)+len(data))
        cs=checksum(pseudo+head+data)
        head=head[:16]+struct.pack('!H',cs)+head[18:]
        frames.append((base+t,ip_packet(src,dst,6,head+data)))
    def http(t,uri,source,sport):
        target='192.168.56.20';request=f'GET {uri} HTTP/1.1\r\nHost: lab.local\r\nConnection: close\r\n\r\n'.encode()
        reply=b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK'
        tcp(t,source,target,sport,8080,100,0,2)
        tcp(t+.01,target,source,8080,sport,900,101,18)
        tcp(t+.02,source,target,sport,8080,101,901,16)
        tcp(t+.03,source,target,sport,8080,101,901,24,request)
        tcp(t+.04,target,source,8080,sport,901,101+len(request),24,reply)
        tcp(t+.05,source,target,sport,8080,101+len(request),901+len(reply),17)
        tcp(t+.06,target,source,8080,sport,901+len(reply),102+len(request),17)
        tcp(t+.07,source,target,sport,8080,102+len(request),902+len(reply),16)
    for n,(name,uri,sid) in enumerate([('normal-http','/',None),('benign-marker','/lab-marker',1000005),('sqli-pattern','/search?q=1%20UNION%20SELECT%20test',1000003),('xss-pattern','/search?q=%3Cscript%3Elab%3C/script%3E',1000004)]):
        start=len(frames)+1;http(n*3,uri,'192.168.56.21',41000+n)
        scenarios.append({'scenario':name,'first_packet':start,'last_packet':len(frames),'expected_sid':sid,'ground_truth_note':'benign-marker là kiểm tra signature lành tính; không coi marker là tấn công'})
    start=len(frames)+1
    for n in range(31):
        data=struct.pack('!BBHHH',8,0,0,123,n)+b'SENTINEL-OFFLINE-LAB'
        data=data[:2]+struct.pack('!H',checksum(data))+data[4:]
        frames.append((base+20+n*.1,ip_packet('192.168.56.22','192.168.56.20',1,data)))
    scenarios.append({'scenario':'icmp-rate','first_packet':start,'last_packet':len(frames),'expected_sid':1000001})
    start=len(frames)+1
    for n in range(31):tcp(30+n*.1,'192.168.56.23','192.168.56.20',43000+n,22+n,100,0,2)
    scenarios.append({'scenario':'syn-rate','first_packet':start,'last_packet':len(frames),'expected_sid':1000002})
    path=output/'lab-fixtures.pcap'
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for t,data in frames:
            sec=int(t);usec=round((t-sec)*1e6)
            f.write(struct.pack('<IIII',sec,usec,len(data),len(data))+data)
    manifest={'origin':'synthetic-pcap','sends_packets':False,'packets':len(frames),'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'scenarios':scenarios}
    (output/'pcap-manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2))
    print(json.dumps(manifest,ensure_ascii=False))
    return manifest


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--output',default='output/sensor-smoke');generate(p.parse_args().output)
