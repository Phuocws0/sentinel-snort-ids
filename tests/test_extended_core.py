import csv
import io
import json
import sqlite3
import sys
from datetime import datetime,timedelta,timezone
from pathlib import Path
from fastapi.testclient import TestClient
from backend.main import create_app
from backend.store import Store


def event(t='2026-11-30T10:00:00+07:00'):
    return dict(timestamp=t,src_addr='192.168.56.21',src_port=40000,dst_addr='192.168.56.20',dst_port=8080,rule='1:1000003:1',proto='TCP')


def test_time_filters_export_and_bad_ranges(tmp_path):
    with TestClient(create_app(tmp_path/'db',with_demo=False)) as client:
        client.post('/api/import',json=dict(kind='snort',text='\n'.join(json.dumps(event(t)) for t in ['2026-11-30T10:00:00+07:00','2026-11-30T11:00:00+07:00'])))
        result=client.get('/api/snapshot',params=dict(dataset='lab',start='2026-11-30T10:30:00+07:00')).json()
        assert result['stats']['alerts']==1
        assert result['range']['start']=='2026-11-30T03:30:00.000000+00:00'
        text=client.get('/api/export.csv',params=dict(dataset='lab',end='2026-11-30T10:30:00+07:00')).text
        rows=list(csv.DictReader(io.StringIO(text.lstrip('\ufeff'))))
        assert len(rows)==1 and rows[0]['timestamp']=='2026-11-30T03:00:00.000000+00:00'
        assert client.get('/api/snapshot',params=dict(start='2026-12-01T00:00:00Z',end='2026-11-01T00:00:00Z')).status_code==422
        assert client.get('/api/snapshot',params=dict(start='2026-12-01T00:00:00')).status_code==422


def test_server_alert_pagination_and_filters(tmp_path):
    with TestClient(create_app(tmp_path/'db',with_demo=False)) as client:
        rows=[event(f'2026-11-30T10:00:{n:02}+07:00') for n in range(60)]
        response=client.post('/api/import',json=dict(kind='snort',text='\n'.join(json.dumps(r) for r in rows)))
        assert response.json()['accepted']==60
        first=client.get('/api/alerts?dataset=lab&limit=50').json()
        second=client.get('/api/alerts?dataset=lab&limit=50&offset=50&search=1000003&severity=high').json()
        assert first['total']==second['total']==60
        assert len(first['alerts'])==50 and len(second['alerts'])==10
        assert first['alerts'][-1]['timestamp']>second['alerts'][0]['timestamp']
        assert client.get('/api/alerts?dataset=lab&search=nonsense').json()['total']==0
        assert client.get('/api/alerts?dataset=demo').json()['total']==0
        assert 'alerts' not in client.get('/api/snapshot?dataset=lab&metadata_only=true').json()


def test_import_errors_and_time_assumptions_persist(tmp_path):
    with TestClient(create_app(tmp_path/'db',with_demo=False)) as client:
        client.post('/api/import',json=dict(kind='snort',text='broken',year=2025,offset='+08:00'))
        history=client.get('/api/snapshot?dataset=lab').json()['imports']
        assert history[0]['rejected']==1 and history[0]['kind']=='snort'
        details=json.loads(history[0]['details']);assert details['year']==2025 and details['offset']=='+08:00' and details['errors'][0]['line']==1


def test_schema_upgrade_keeps_old_import_rows(tmp_path):
    path=tmp_path/'old.sqlite3'
    with sqlite3.connect(path) as con:
        con.execute('CREATE TABLE imports(id INTEGER PRIMARY KEY,dataset TEXT NOT NULL,kind TEXT NOT NULL,sha256 TEXT NOT NULL,accepted INTEGER NOT NULL,duplicates INTEGER NOT NULL,rejected INTEGER NOT NULL,imported_at TEXT NOT NULL)')
        con.execute("INSERT INTO imports VALUES(1,'old','snort','abc',2,0,0,'2026-01-01')")
    store=Store(path)
    assert store.import_history('old')[0]['accepted']==2
    assert store.import_history('old')[0]['details']=='{}'
    with store.connection() as con:assert con.execute('PRAGMA user_version').fetchone()[0]==3


def test_review_audit_and_export_preserves_previous_status(tmp_path):
    with TestClient(create_app(tmp_path/'db',with_demo=False)) as client:
        client.post('/api/import',json=dict(kind='snort',text=json.dumps(event())))
        case=client.get('/api/snapshot?dataset=lab').json()['incidents'][0]
        for state in ['investigating','false_positive']:
            assert client.patch('/api/incidents/'+case['id'],json=dict(dataset='lab',status=state,note='test')).status_code==200
        audit=client.get('/api/evidence/'+case['id']+'?dataset=lab').json()['review_history']
        assert len(audit)==2 and audit[0]['previous_status']=='investigating' and audit[0]['status']=='false_positive'


def test_heartbeat_fresh_stale_and_stopped_are_separate(tmp_path):
    app=create_app(tmp_path/'db',with_demo=False)
    with TestClient(app) as client:
        data=dict(sensor_id='test-sensor',dataset='lab',mode='live',reported_state='running',version='test')
        assert client.post('/api/sensors/heartbeat',json=data).status_code==200
        result=client.get('/api/snapshot?dataset=lab').json()['sensors'][0]
        assert result['fresh'] is True and result['reported_state']=='running'
        with app.state.store.connection() as con:con.execute('UPDATE sensors SET received_at=?',((datetime.now(timezone.utc)-timedelta(seconds=30)).isoformat(),))
        assert client.get('/api/snapshot?dataset=lab').json()['sensors'][0]['fresh'] is False
        data['reported_state']='stopped';client.post('/api/sensors/heartbeat',json=data)
        result=client.get('/api/snapshot?dataset=lab').json()['sensors'][0]
        assert result['fresh'] and result['reported_state']=='stopped'
        data['dataset']='demo';assert client.post('/api/sensors/heartbeat',json=data).status_code==400


def test_raw_trials_export_and_import_history(tmp_path):
    with TestClient(create_app(tmp_path/'db',with_demo=False)) as client:
        client.post('/api/import',json=dict(kind='evaluation',text='config,run_id,scenario,label,predicted\nA,1,normal,0,0\n'))
        assert client.get('/api/evaluation?dataset=lab').json()['trials'][0]['run_id']=='1'
        assert 'A,1,normal,0,0' in client.get('/api/evaluation.csv?dataset=lab').text
        assert client.get('/api/snapshot?dataset=lab').json()['imports'][0]['kind']=='evaluation'
