#!/usr/bin/env python3
import hashlib
import json
import sys
from datetime import datetime,timezone
from pathlib import Path

out=Path(sys.argv[1]);alert_file=out/'alert_json.txt'
rows=[json.loads(line) for line in alert_file.read_text().splitlines() if line.strip()]
sids={int(row['rule'].split(':')[1]) for row in rows}
expected={1000001,1000002,1000003,1000004,1000005}
missing=expected-sids
manifest=json.loads((out/'pcap-manifest.json').read_text())
assert hashlib.sha256((out/'lab-fixtures.pcap').read_bytes()).hexdigest()==manifest['sha256']
normal=next(s for s in manifest['scenarios'] if s['scenario']=='normal-http')
normal_alerts=[r for r in rows if normal['first_packet']<=int(r['pkt_num'])<=normal['last_packet']]
report={'verified_utc':datetime.now(timezone.utc).isoformat(),'engine_output':'real-snort-on-synthetic-pcap','alert_count':len(rows),'observed_sids':sorted(sids),'missing_sids':sorted(missing),'normal_http_alerts':len(normal_alerts),'pcap_sha256':manifest['sha256'],'alerts_sha256':hashlib.sha256(alert_file.read_bytes()).hexdigest(),'note':'Smoke test chữ ký; không phải ước lượng precision/recall hay hiệu năng mạng thực.'}
(out/'verification.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
print(json.dumps(report,ensure_ascii=False,indent=2))
if missing or normal_alerts:raise SystemExit(1)
