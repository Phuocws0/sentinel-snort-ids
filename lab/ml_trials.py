"""Fixed constructed mixed-flow PCAPs for fusion calibration and evaluation."""
from datetime import datetime,timezone
import hashlib,json
from pathlib import Path
from urllib.parse import quote
from trials import Packets

# The two sets intentionally include indistinguishable authorized/unauthorized
# wire-level behaviours as well as legitimate completed HTTP connection bursts.
SPECS={
    'fusion-calibration':[
        ('normal-http',0,'http',8,.4),('http-burst',0,'http',34,.12),('benign-ping',0,'icmp',12,.25),
        ('authorized-scan',0,'scan',7,1.1),('code-search',0,'get','/search?q='+quote('<script>example</script>'),0),
        ('benign-form',0,'post','q=example',0),('icmp-rate',1,'icmp',43,.10),('syn-rate',1,'syn',48,.09),
        ('slow-scan',1,'scan',14,1.65),('port-scan',1,'scan',18,.24),
        ('sql-query',1,'get','/search?q='+quote('union select demo'),0),('sql-body',1,'post','q='+quote("' OR '4'='4"),0),
        ('xss-query',1,'get','/search?q='+quote('<script>sample</script>'),0),('xss-body',1,'post','q='+quote('<svg onload=demo>'),0),
    ],
    'fusion-holdout':[
        ('normal-http',0,'http',10,.31),('normal-http',0,'http',5,.72),('http-burst',0,'http',36,.17),
        ('http-burst',0,'http',31,.21),('benign-ping',0,'icmp',19,.31),('authorized-scan',0,'scan',12,1.85),
        ('authorized-scan',0,'scan',6,.36),('code-search',0,'get','/search?q='+quote('<script>document</script>'),0),
        ('benign-form',0,'post','q='+quote('union membership'),0),('normal-marker',0,'get','/lab-marker',0),
        ('icmp-rate',1,'icmp',46,.09),('icmp-rate',1,'icmp',61,.06),('syn-rate',1,'syn',55,.11),
        ('syn-rate',1,'syn',39,.18),('slow-scan',1,'scan',13,1.90),('port-scan',1,'scan',20,.29),
        ('sql-query',1,'get','/search?q='+quote("' OR '2'='2"),0),('sql-body',1,'post','q='+quote('UNION ALL SELECT data'),0),
        ('xss-query',1,'get','/search?q='+quote('<img src=x onerror=demo>'),0),('xss-body',1,'post','q='+quote('<SCRIPT>sample</SCRIPT>'),0),
    ],
}


def build(out,split):
    directory=out/split/'cases';directory.mkdir(parents=True,exist_ok=False)
    base=datetime(2026,12,21,1 if split=='fusion-calibration' else 2,tzinfo=timezone.utc).timestamp()
    merged=Packets('192.168.56.254',base);cases=[]
    for i,(scenario,label,kind,value,spacing) in enumerate(SPECS[split]):
        source=f'192.168.56.{(50 if split=="fusion-calibration" else 100)+i}'
        p=Packets(source,base+i*.05)
        if kind=='http':
            for n in range(value):p.http('/home',n=n,t=n*spacing)
        elif kind=='get':p.http(value)
        elif kind=='post':p.http('/submit',body=value)
        elif kind=='icmp':p.icmp(value,spacing)
        else:p.syn(value,spacing,same_port=kind=='syn',reject=kind=='scan')
        merged.frames.extend(p.frames)
        cases.append(dict(run_id=f'{split}-{i:02}',scenario=scenario,label=label,source_ip=source,target=p.target,
                          packets=len(p.frames),first_packet_utc=datetime.fromtimestamp(p.frames[0][0],timezone.utc).isoformat()))
    merged.frames.sort(key=lambda f:f[0]);path=directory/'mixed.pcap';merged.write(path)
    manifest=dict(origin='constructed-concurrent-pcap',split=split,labels_fixed_before_detection=True,
                  pcap_file='cases/mixed.pcap',pcap_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),packets=len(merged.frames),cases=cases)
    (directory.parent/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return manifest
