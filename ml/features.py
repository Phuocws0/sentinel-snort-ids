"""Shared numeric feature contract for CICIDS2017 CSV and local Ethernet PCAP."""
from collections import Counter
from statistics import stdev

from backend.packets import read_pcap

FEATURES=('Protocol','Flow Duration','Total Fwd Packet','Total Bwd packets',
          'Total Length of Fwd Packet','Total Length of Bwd Packet','Fwd Packet Length Max','Bwd Packet Length Max',
          'FIN Flag Count','SYN Flag Count','RST Flag Count','PSH Flag Count','ACK Flag Count','ICMP Type')
PROTOCOLS={'TCP':6,'UDP':17,'ICMP':1}
TIMEOUT_SECONDS=120


def endpoint(packet,source):
    prefix='src' if source else 'dst'
    return (packet[f'{prefix}_ip'],packet[f'{prefix}_port'])


def summarize(flow,number,extended=False):
    packets=flow['packets'];source=flow['source'];destination=flow['destination']
    forward=[p for p in packets if endpoint(p,True)==source];backward=[p for p in packets if endpoint(p,True)!=source]
    fwd=[p.get('payload_bytes',0) for p in forward];bwd=[p.get('payload_bytes',0) for p in backward]
    flags=Counter(flag for p in packets for flag in p['flags'])
    values=[PROTOCOLS[flow['proto']],max(0,round((packets[-1]['epoch']-packets[0]['epoch'])*1_000_000)),
            len(forward),len(backward),sum(fwd),sum(bwd),max(fwd,default=0),max(bwd,default=0),
            *(flags[f] for f in ('FIN','SYN','RST','PSH','ACK')),packets[0].get('icmp_type',-1)]
    result=dict(flow_id=f'flow-{number:05}',src_ip=source[0],src_port=source[1],dst_ip=destination[0],dst_port=destination[1],
                first_frame=packets[0]['number'],last_frame=packets[-1]['number'],features=dict(zip(FEATURES,values)))
    if extended:
        times=[round(p['epoch']*1_000_000) for p in packets]
        intervals=[b-a for a,b in zip(times,times[1:])]
        result['end_us']=times[-1]
        result['features'].update({'Flow IAT Std':stdev(intervals) if len(intervals)>1 else 0.,
                                   'Flow IAT Max':max(intervals,default=0)})
    return result


def extract_flows(data,extended=False):
    """Bounded bidirectional 5-tuple flow subset, not the full CICFlowMeter engine."""
    total,packets=read_pcap(data)
    active={};completed=[]
    for p in sorted(packets,key=lambda p:(p['epoch'],p['number'])):
        proto=p['protocol']
        if proto not in PROTOCOLS:continue
        source,destination=endpoint(p,True),endpoint(p,False)
        key=(proto,tuple(sorted((source,destination))))
        flags=set(p['flags']);flow=active.get(key)
        initial_syn=proto=='TCP' and 'SYN' in flags and 'ACK' not in flags
        if flow and (p['epoch']-flow['packets'][0]['epoch']>TIMEOUT_SECONDS or (initial_syn and flow['closed'])):
            completed.append(flow);flow=None
        if flow is None:
            if proto=='TCP' and {'SYN','ACK'}<=flags:source,destination=destination,source
            flow=dict(proto=proto,source=source,destination=destination,packets=[],fin_senders=set(),closed=False)
            active[key]=flow
        flow['packets'].append(p)
        if 'RST' in flags:flow['closed']=True
        if 'FIN' in flags:flow['fin_senders'].add(endpoint(p,True))
        if len(flow['fin_senders'])==2 and 'ACK' in flags and 'FIN' not in flags:flow['closed']=True
    completed.extend(active.values())
    completed.sort(key=lambda f:(f['packets'][0]['epoch'],f['packets'][0]['number']))
    return dict(packet_count=total,decoded_ipv4_packets=len(packets),flows=[summarize(f,i,extended) for i,f in enumerate(completed)])


def flow_for_source(flow,source,target=None):
    ends=(flow['src_ip'],flow['dst_ip'])
    if target is None:return source in ends
    return ends in ((source,target),(target,source))
