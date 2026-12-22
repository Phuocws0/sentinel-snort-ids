"""Separate, pre-labelled constructed calibration and holdout PCAP recipes."""
from datetime import datetime, timezone
import hashlib
import json
from urllib.parse import quote

from trials import Packets


CALIBRATION = [
    ('normal-home', 0, 'get', '/home'),
    ('normal-query', 0, 'get', '/search?q=union%20team'),
    ('normal-form', 0, 'post', 'q=hello'),
    ('benign-ping', 0, 'icmp', (24, .2)),
    ('benign-http-burst', 0, 'burst', (28, .1)),
    ('icmp-rate', 1, 'icmp', (38, .1)),
    ('icmp-rate', 1, 'icmp', (52, .1)),
    ('syn-rate', 1, 'syn-rate', (50, .1)),
    ('port-scan', 1, 'scan', (18, .2)),
    ('slow-scan', 1, 'scan', (10, 2)),
    ('sql-union', 1, 'get', '/search?q='+quote('union select example')),
    ('sql-comparison', 1, 'get', '/search?q='+quote("' OR '1'='1")),
    ('xss-tag', 1, 'get', '/search?q='+quote('<script>lab</script>')),
    ('xss-attribute', 1, 'get', '/search?q='+quote('<img src=x onerror=lab>')),
    ('sql-body', 1, 'post', 'q='+quote('union select demo')),
    ('xss-body', 1, 'post', 'q='+quote('<svg onload=lab>')),
]

HOLDOUT = [
    ('normal-home', 0, 'get', '/contact'),
    ('normal-query', 0, 'get', '/search?q=select%20hotel'),
    ('normal-query', 0, 'get', '/search?q='+quote('union directory')),
    ('normal-form', 0, 'post', 'q='+quote('select or cancel')),
    ('normal-markup', 0, 'get', '/search?q='+quote('<b>example</b>')),
    ('normal-marker', 0, 'get', '/lab-marker'),
    ('benign-ping', 0, 'icmp', (25, .24)),
    ('benign-ping', 0, 'icmp', (14, .38)),
    ('benign-http-burst', 0, 'burst', (26, .14)),
    ('benign-http-burst', 0, 'burst', (32, .21)),
    ('authorized-scan', 0, 'scan', (11, 2.4)),
    ('benign-code-search', 0, 'get', '/search?q='+quote('<script>sample</script>')),
    ('icmp-rate', 1, 'icmp', (37, .14)),
    ('icmp-rate', 1, 'icmp', (57, .07)),
    ('syn-rate', 1, 'syn-rate', (47, .14)),
    ('syn-rate', 1, 'syn-rate', (64, .08)),
    ('port-scan', 1, 'scan', (16, .31)),
    ('slow-scan', 1, 'scan', (13, 2.6)),
    ('sql-union', 1, 'get', '/search?q='+quote('UNION ALL SELECT sample')),
    ('sql-comparison', 1, 'get', '/search?q='+quote("' or '6'='6")),
    ('xss-tag', 1, 'get', '/search?q='+quote('<SCRIPT>test</SCRIPT>')),
    ('xss-attribute', 1, 'get', '/search?q='+quote('<svg onload=demo>')),
    ('sql-body', 1, 'post', 'q='+quote("' OR '9'='9")),
    ('xss-body', 1, 'post', 'q='+quote('<script>sample</script>')),
]


def build_split(directory, split):
    specs = {'calibration': CALIBRATION, 'holdout': HOLDOUT}[split]
    directory.mkdir(parents=True, exist_ok=False)
    cases = []
    base = datetime(2026, 12, 22, tzinfo=timezone.utc).timestamp()
    if split == 'holdout':
        base += 86400
    for idx, (scenario, label, kind, value) in enumerate(specs):
        source = f'192.168.56.{(30 if split == "calibration" else 100)+idx}'
        packets = Packets(source, base + idx * 120)
        if kind == 'get':
            packets.http(value)
        elif kind == 'post':
            packets.http('/submit', body=value)
        elif kind == 'burst':
            count, spacing = value
            for n in range(count):
                packets.http('/home', n=n, t=n*spacing)
        elif kind == 'icmp':
            packets.icmp(*value)
        else:
            packets.syn(*value, same_port=kind=='syn-rate', reject=kind=='scan')
        run_id = f'{split}-{idx:03}'
        path = directory / f'{run_id}.pcap'
        packets.write(path)
        cases.append(dict(run_id=run_id, scenario=scenario, label=label, source_ip=source,
                          packets=len(packets.frames), pcap_file=path.name, first_packet_utc=datetime.fromtimestamp(packets.frames[0][0],timezone.utc).isoformat(),
                          pcap_sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    manifest = dict(split=split, origin='constructed-labelled-pcaps', labels_fixed_before_detection=True, cases=cases)
    (directory.parent/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return manifest
