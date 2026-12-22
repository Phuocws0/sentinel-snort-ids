"""Extended flow features plus causal, per-pair completed-flow windows."""
from collections import Counter, deque
from .features import FEATURES, extract_flows

RAW_FEATURES=FEATURES+('Flow IAT Std','Flow IAT Max')
DERIVED=('Packets per second','Mean payload bytes','Backward packet fraction','SYN fraction','RST fraction','Mean IAT us')
CONTEXT=('Pair flows 10s','Pair distinct ports 10s','Pair flows 60s','Pair distinct ports 60s')
ENHANCED=RAW_FEATURES+DERIVED+CONTEXT
WINDOWS=(10_000_000,60_000_000)


def derived_values(values):
    _,duration,fwd,bwd,fbytes,bbytes,*_=values
    n=fwd+bwd
    return (n*1_000_000/max(duration,1), (fbytes+bbytes)/max(n,1), bwd/max(n,1),
            values[9]/max(n,1),values[10]/max(n,1),duration/max(n-1,1))


class CompletedWindows:
    def __init__(self):
        self.groups={}

    def observe(self,pair,end_us,port):
        windows=self.groups.setdefault(pair,[(deque(),Counter()) for _ in WINDOWS])
        counts=[]
        for span,(queue,ports) in zip(WINDOWS,windows):
            while queue and queue[0][0]<end_us-span:
                _,old=queue.popleft();ports[old]-=1
                if not ports[old]:del ports[old]
            queue.append((end_us,port));ports[port]+=1
            counts.extend((len(queue),len(ports)-int(0 in ports)))
        return tuple(counts)


def score_features(data):
    result=extract_flows(data,extended=True)
    flows=result['flows'];windows=CompletedWindows()
    for flow in sorted(flows,key=lambda f:(f['end_us'],f['flow_id'])):
        features=flow['features'];values=tuple(features[k] for k in RAW_FEATURES)
        key=(flow['src_ip'],flow['dst_ip'],features['Protocol'])
        context=windows.observe(key,flow['end_us'],flow['dst_port'])
        features.update(zip(DERIVED+CONTEXT,derived_values(values)+context))
    return result
