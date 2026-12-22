"""Bounded classic Ethernet PCAP inspection for Sentinel's local lab evidence."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import struct

from .parsers import parse_jsonl
from .store import fingerprint

MAX_CAPTURE = 8 * 1024 * 1024
MAX_PACKETS = 100_000
FLAGS = ((1,'FIN'),(2,'SYN'),(4,'RST'),(8,'PSH'),(16,'ACK'),(32,'URG'),(64,'ECE'),(128,'CWR'))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def decode_frame(frame, number, epoch, wire_length):
    if len(frame)<14:
        return None
    ethernet_type=int.from_bytes(frame[12:14],'big')
    offset=14
    while ethernet_type in (0x8100,0x88a8) and len(frame)>=offset+4:
        ethernet_type=int.from_bytes(frame[offset+2:offset+4],'big');offset+=4
    # IPv4 is the lab format. Keep packet numbering even for unsupported frames.
    if ethernet_type!=0x0800 or len(frame)<offset+20 or frame[offset]>>4!=4:
        return None
    ihl=(frame[offset]&15)*4
    total=int.from_bytes(frame[offset+2:offset+4],'big')
    fragments=int.from_bytes(frame[offset+6:offset+8],'big')
    if ihl<20 or total<ihl or len(frame)<offset+ihl or fragments&0x3fff:
        return None
    protocol=frame[offset+9]
    source=str(ipaddress.IPv4Address(frame[offset+12:offset+16]))
    destination=str(ipaddress.IPv4Address(frame[offset+16:offset+20]))
    payload=frame[offset+ihl:min(len(frame),offset+total)]
    packet=dict(number=number,epoch=epoch,timestamp=datetime.fromtimestamp(epoch,timezone.utc).isoformat(timespec='microseconds'),
                src_ip=source,dst_ip=destination,src_port=0,dst_port=0,wire_length=wire_length,
                protocol={6:'TCP',17:'UDP',1:'ICMP'}.get(protocol,'IP'),flags=[],http_line=None)
    if protocol==6 and len(payload)>=20:
        sport,dport,seq,ack=struct.unpack_from('!HHII',payload)
        header_size=(payload[12]>>4)*4
        if header_size<20 or header_size>len(payload):
            return None
        flags=payload[13]
        tcp_data=payload[header_size:]
        line=tcp_data.split(b'\r\n',1)[0][:300]
        http_line=line.decode('utf-8','replace') if line.startswith((b'GET ',b'POST ',b'PUT ',b'HEAD ',b'DELETE ',b'PATCH ',b'OPTIONS ',b'HTTP/')) else None
        packet.update(src_port=sport,dst_port=dport,seq=seq,ack=ack,flags=[name for bit,name in FLAGS if flags&bit],
                      payload_bytes=len(tcp_data),http_line=http_line)
    elif protocol==17 and len(payload)>=8:
        packet['src_port'],packet['dst_port']=struct.unpack_from('!HH',payload)
        udp_length=struct.unpack_from('!H',payload,4)[0]
        packet['payload_bytes']=max(0,min(udp_length,len(payload))-8)
    elif protocol==1 and len(payload)>=4:
        packet['icmp_type']=payload[0]
    elif protocol in (1,6,17):
        return None
    return packet


def read_pcap(data):
    formats={b'\xd4\xc3\xb2\xa1':('<',1_000_000),b'\xa1\xb2\xc3\xd4':('>',1_000_000),
             b'\x4d\x3c\xb2\xa1':('<',1_000_000_000),b'\xa1\xb2\x3c\x4d':('>',1_000_000_000)}
    if len(data)>MAX_CAPTURE or len(data)<24 or data[:4] not in formats:
        raise ValueError('PCAP classic không hợp lệ hoặc vượt 8 MiB.')
    endian,scale=formats[data[:4]]
    major,minor=struct.unpack_from(endian+'HH',data,4)
    if (major,minor)!=(2,4) or struct.unpack_from(endian+'I',data,20)[0]!=1:
        raise ValueError('Chỉ hỗ trợ PCAP classic Ethernet (2.4).')
    packets=[];offset=24;number=0
    while offset<len(data):
        if len(data)-offset<16 or number>=MAX_PACKETS:
            raise ValueError('PCAP thiếu header hoặc vượt 100.000 gói.')
        sec,fraction,captured,wire=struct.unpack_from(endian+'IIII',data,offset)
        offset+=16;number+=1
        if captured>wire or captured>len(data)-offset or fraction>=scale:
            raise ValueError('PCAP packet header hoặc độ dài không hợp lệ.')
        frame=decode_frame(data[offset:offset+captured],number,sec+fraction/scale,wire)
        if frame is not None:
            packets.append(frame)
        offset+=captured
    return number,packets


def handshake_summary(packets, source, destination):
    attempts={};active={}
    for packet in sorted(packets,key=lambda p:(p['epoch'],p['number'])):
        if packet['protocol']!='TCP':
            continue
        forward=packet['src_ip']==source and packet['dst_ip']==destination
        key=(packet['src_port'],packet['dst_port']) if forward else (packet['dst_port'],packet['src_port'])
        flags=set(packet['flags'])
        if forward and 'SYN' in flags and 'ACK' not in flags:
            identifier=(*key,packet['seq'])
            current=attempts.setdefault(identifier,dict(seq=packet['seq'],peer_seq=None,complete=False,reset=False))
            active[key]=current
        else:
            current=active.get(key)
            if current is None:
                continue
            if not forward and 'RST' in flags and not current['complete']:
                current['reset']=True
            elif not forward and {'SYN','ACK'}<=flags and packet['ack']==(current['seq']+1)%2**32:
                current['peer_seq']=packet['seq']
            elif forward and 'ACK' in flags and current['peer_seq'] is not None and packet['ack']==(current['peer_seq']+1)%2**32:
                current['complete']=True
    completed=sum(a['complete'] for a in attempts.values())
    reset=sum(a['reset'] and not a['complete'] for a in attempts.values())
    return dict(syn_attempts=len(attempts),completed_handshakes=completed,reset_attempts=reset,
                unresolved_attempts=len(attempts)-completed-reset,
                completion_ratio=completed/len(attempts) if attempts else None)


def analyze_capture(data, alert, capture_label, expected_hash):
    if sha256(data)!=expected_hash:
        raise ValueError('SHA-256 PCAP không khớp manifest đã lưu.')
    total,packets=read_pcap(data)
    timestamp=datetime.fromisoformat(alert['timestamp']).timestamp()
    source,destination=alert['src_ip'],alert['dst_ip']
    context=[p for p in packets if timestamp-60<=p['epoch']<=timestamp+5 and
             ((p['src_ip'],p['dst_ip']) in ((source,destination),(destination,source)))]
    outgoing=[p for p in context if p['src_ip']==source and p['dst_ip']==destination]
    flow=[p for p in context if p['protocol']==alert['proto'] and
          ((p['src_ip'],p['src_port'],p['dst_ip'],p['dst_port'])==
           (source,alert['src_port'],destination,alert['dst_port']) or
           (p['dst_ip'],p['dst_port'],p['src_ip'],p['src_port'])==
           (source,alert['src_port'],destination,alert['dst_port']))]
    candidates=[p for p in flow if p['src_ip']==source and abs(p['epoch']-timestamp)<=.020]
    candidates.sort(key=lambda p:(abs(p['epoch']-timestamp),p['number']))
    number=alert['raw'].get('pkt_num')
    strong=next((p for p in candidates if p['number']==number and abs(p['epoch']-timestamp)<=.000001 and alert['raw'].get('pkt_gen')=='raw'),None)
    if strong:
        candidates.remove(strong);candidates.insert(0,strong)
    # Retain both directions and the closest frames; expose packet index separately from Snort pkt_num.
    related=sorted(sorted(flow,key=lambda p:abs(p['epoch']-timestamp))[:40],key=lambda p:p['number'])
    buckets=Counter(math.floor(p['epoch']-timestamp) for p in outgoing if timestamp-10<=p['epoch']<=timestamp)
    stats=dict(pair_packets=len(context),outgoing_10s=sum(buckets.values()),
               distinct_destination_ports=len({p['dst_port'] for p in outgoing if p['protocol'] in ('TCP','UDP')}),
               icmp_echo_requests=sum(p.get('icmp_type')==8 for p in outgoing),
               **handshake_summary(context,source,destination))
    return dict(status='matched' if strong else 'candidates' if candidates else 'context_only',capture=capture_label,
                pcap_sha256=expected_hash,packet_count=total,decoded_ipv4_packets=len(packets),snort_packet_number=number,
                candidates=candidates[:8],related=related,related_total=len(flow),stats=stats,
                timeline=[dict(second=second,count=buckets[second]) for second in range(-10,1)],
                note='Đối chiếu tuple, timestamp ±20 ms và số gói khi có. Gói tái lắp ráp có thể khác số frame PCAP. Thống kê cặp IP từ 60 giây trước đến 5 giây sau alert; SYN chưa hoàn tất có thể do phạm vi capture.')


def retained_capture(root, alert):
    """Match the actual normalized raw event against retained, hash-checked evidence."""
    evidence=root/'docs/evidence'
    live=evidence/'live'
    report=json.loads((live/'verification.json').read_text())
    log=(live/'alert_json.txt').read_bytes()
    if sha256(log)==report['alerts_sha256']:
        rows,_=parse_jsonl(log.decode(),'snort',2026,'+00:00')
        if any(fingerprint(row)==alert['fingerprint'] for row in rows):
            return (live/'live-capture.pcap').read_bytes(),'Controlled-live 2026-11-30',report['pcap_sha256']
    mixed=evidence/'mixed'
    if (mixed/'report.json').is_file():
        report=json.loads((mixed/'report.json').read_text())
        manifest=json.loads((mixed/'manifest.json').read_text())
        case=next((c for c in manifest['cases'] if c['source_ip']==alert['src_ip'] and c['target']==alert['dst_ip']),None)
        if case:
            for config in report['configs']:
                log=(mixed/config['alerts_file']).read_bytes()
                if sha256(log)!=config['alert_sha256']:continue
                rows,_=parse_jsonl(log.decode(),'snort',report['capture_year'],'+00:00')
                if any(fingerprint(row)==alert['fingerprint'] for row in rows):
                    return ((mixed/'mixed-capture.pcap').read_bytes(),
                            f"Mixed-live · {config['config']} · {case['run_id']}",report['pcap_sha256'])
    abc=evidence/'abc'
    if not (abc/'report.json').is_file():
        return None
    report=json.loads((abc/'report.json').read_text())
    cases=json.loads((abc/'holdout/manifest.json').read_text())['cases']
    case=next((c for c in cases if c['source_ip']==alert['src_ip']),None)
    if case:
        for config in report['configs']:
            log=(abc/'holdout'/config['config']/'alert_json.txt').read_bytes()
            if sha256(log)!=config['alert_sha256']:
                continue
            rows,_=parse_jsonl(log.decode(),'snort',2026,'+00:00')
            if any(fingerprint(row)==alert['fingerprint'] for row in rows):
                return ((abc/'holdout/cases'/case['pcap_file']).read_bytes(),
                        f"A/B/C holdout · {config['config']} · {case['run_id']}",case['pcap_sha256'])
    return None
