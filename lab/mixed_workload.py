"""Fixed workload for the isolated mixed-traffic experiment."""
from datetime import datetime, timezone

NETWORK='172.30.87.0/24'
TARGET='172.30.87.20'
SPECS=[
    ('normal-http',0,'http',12,.22),
    ('legitimate-http-burst',0,'http',32,.12),
    ('benign-ping',0,'icmp',8,.40),
    ('authorized-scan',0,'scan',9,.65),
    ('benign-code-search',0,'code',3,.45),
    ('benign-marker',0,'marker',3,.45),
    ('icmp-rate',1,'icmp',40,.07),
    ('syn-rate',1,'syn',48,.07),
    ('slow-port-scan',1,'scan',11,1.10),
    ('sql-query',1,'sqli',3,.55),
    ('sql-body',1,'sql-body',3,.55),
    ('xss-query',1,'xss',3,.55),
    ('xss-body',1,'xss-body',3,.55),
]


def cases():
    return [dict(run_id=f'mixed-{idx:02}',scenario=scenario,label=label,kind=kind,
                 count=count,spacing_seconds=spacing,source_ip=f'172.30.87.{31+idx}',target=TARGET)
            for idx,(scenario,label,kind,count,spacing) in enumerate(SPECS)]


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')
