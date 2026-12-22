import json
from pathlib import Path
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from backend.packets import read_pcap

ROOT=Path(__file__).resolve().parents[1]
LIVE=ROOT/'docs/evidence/live'
ABC=ROOT/'docs/evidence/abc'
MIXED=ROOT/'docs/evidence/mixed'


def import_snort(client,dataset,text,year=2026):
    response=client.post('/api/import',json=dict(dataset=dataset,kind='snort',text=text,year=year,offset='+00:00'))
    assert response.status_code==200,response.text


def evidence(client,dataset,event_id):
    return client.get(f'/api/alerts/{event_id}/packets',params={'dataset':dataset})


def test_live_alert_shows_flow_and_epistemic_status(tmp_path):
    with TestClient(create_app(tmp_path/'db',with_demo=True)) as client:
        import_snort(client,'live',(LIVE/'alert_json.txt').read_text())
        alerts=client.get('/api/snapshot?dataset=live').json()['alerts']
        alert=next(a for a in alerts if a['sid']==1000003)
        response=evidence(client,'live',alert['id'])
        assert response.status_code==200,response.text
        packet=response.json()
        assert packet['status']=='candidates' and packet['packet_count']==264
        assert packet['origin']=='retained_evidence'
        assert any('UNION' in (p['http_line'] or '') for p in packet['related'])
        assert packet['stats']['syn_attempts']>=1 and packet['stats']['completed_handshakes']>=1
        assert evidence(client,'other',alert['id']).status_code==404
        demo=client.get('/api/snapshot?dataset=demo').json()['alerts'][0]
        assert evidence(client,'demo',demo['id']).json()['status']=='unavailable'
        altered=dict(alert['raw'],msg='changed log content')
        import_snort(client,'other',json.dumps(altered))
        other=client.get('/api/snapshot?dataset=other').json()['alerts'][0]
        assert evidence(client,'other',other['id']).json()['status']=='unavailable'


def test_abc_metrics_and_real_portscan_frame(tmp_path):
    with TestClient(create_app(tmp_path/'db',with_demo=False)) as client:
        response=client.post('/api/import',json=dict(dataset='abc',kind='evaluation',text=(ABC/'trials.csv').read_text()))
        assert response.json()['accepted']==72
        result=client.get('/api/evaluation?dataset=abc').json()
        measured=next(c for c in result['configs'] if c['config']=='C_improved')
        assert (measured['tp'],measured['fp'],measured['tn'],measured['fn'])==(12,3,9,0)
        assert result['experiment']['selected']=='C_icmp30_syn30'
        import_snort(client,'abc',(ABC/'holdout/C_improved/alert_json.txt').read_text())
        alert=next(a for a in client.get('/api/snapshot?dataset=abc').json()['alerts'] if a['rule'].startswith('122:1:'))
        assert alert['category']=='scan'
        result=evidence(client,'abc',alert['id']).json()
        assert result['status']=='matched'
        assert result['candidates'][0]['number']==alert['raw']['pkt_num']
        assert result['stats']['distinct_destination_ports']>1
        assert result['stats']['completed_handshakes']==0


def test_registered_pcap_link_is_dataset_scoped(tmp_path):
    db=tmp_path/'db'
    raw=json.loads((LIVE/'alert_json.txt').read_text().splitlines()[1])
    raw['msg']='operator registered'
    alerts=tmp_path/'alerts.jsonl';alerts.write_text(json.dumps(raw)+'\n')
    with TestClient(create_app(db,with_demo=False)) as client:
        for dataset in ('registered','unregistered'):
            import_snort(client,dataset,alerts.read_text())
        command=[sys.executable,'scripts/register_capture.py',str(LIVE/'live-capture.pcap'),str(alerts),
                 '--dataset','registered','--year','2026','--offset','+00:00','--db',str(db)]
        for _ in range(2):
            result=subprocess.run(command,cwd=ROOT,capture_output=True,text=True,check=True)
            assert json.loads(result.stdout)['alert_links']==1
        for dataset,status in [('registered','candidates'),('unregistered','unavailable')]:
            event=client.get('/api/snapshot',params={'dataset':dataset}).json()['alerts'][0]
            result=evidence(client,dataset,event['id']).json()
            assert result['status']==status
            if dataset=='registered':assert result['origin']=='operator_registered'


def test_pcap_rejects_truncated_input():
    data=(LIVE/'live-capture.pcap').read_bytes()
    assert read_pcap(data)[0]==264
    with pytest.raises(ValueError):read_pcap(data[:-1])
    with pytest.raises(ValueError):read_pcap(b'not pcap')


def test_mixed_live_resource_metrics_and_packet_provenance(tmp_path):
    report=json.loads((MIXED/'report.json').read_text())
    with TestClient(create_app(tmp_path/'db',with_demo=False)) as client:
        response=client.post('/api/import',json=dict(dataset='mixed',kind='evaluation',text=(MIXED/'trials.csv').read_text()))
        assert response.json()['accepted']==39
        result=client.get('/api/evaluation?dataset=mixed').json()
        live=next(c for c in result['configs'] if c['config']=='C_live')
        assert (live['tp'],live['fp'],live['tn'],live['fn'])==(6,2,4,1)
        assert result['mixed_experiment']['resources']==report['resources']
        assert result['mixed_experiment']['diagnostic']['mixed_replay_detected']==0
        assert result['mixed_experiment']['diagnostic']['isolated_replay_detected']==1
        import_snort(client,'mixed',(MIXED/'alert_json.txt').read_text(),report['capture_year'])
        events=client.get('/api/snapshot?dataset=mixed').json()['alerts']
        event=next(a for a in events if a['sid']==1000012)
        packet=evidence(client,'mixed',event['id']).json()
        assert packet['status'] in ('matched','candidates')
        assert packet['packet_count']==report['coverage']['packets']
        assert packet['capture'].startswith('Mixed-live · C_live')
        assert any((p['http_line'] or '').startswith('POST /submit') for p in packet['related'])
        ambient=next(a for a in events if a['rule'].startswith('116:'))
        assert evidence(client,'mixed',ambient['id']).json()['status']=='unavailable'
