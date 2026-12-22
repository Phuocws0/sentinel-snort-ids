import hashlib
import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from backend.main import create_app
from backend.parsers import parse_jsonl, parse_timestamp, parse_evaluation
from backend.analysis import evaluation


ROOT=Path(__file__).resolve().parents[1]


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path/'test.sqlite3',with_demo=True)) as c:yield c


def row(**updates):
    value={'timestamp':'11/30-10:00:01.000001','src_addr':'192.168.56.21','src_port':40000,
           'dst_addr':'192.168.56.20','dst_port':8080,'rule':'1:1000003:1','proto':'TCP','msg':'LAB SQLi'}
    value.update(updates);return value


def ingest(client,rows,dataset='lab'):
    return client.post('/api/import',json={'dataset':dataset,'kind':'snort','text':'\n'.join(json.dumps(x) for x in rows)})


def test_timestamp_has_explicit_year_and_offset():
    assert parse_timestamp('11/30-10:00:01.000001',2026,'+07:00')=='2026-11-30T03:00:01.000001+00:00'
    assert parse_timestamp('2026-11-30T10:00:00+07:00')=='2026-11-30T03:00:00.000000+00:00'


@pytest.mark.parametrize('offset',['garbage','+25:00','+14:01','+00:99'])
def test_invalid_offset(offset):
    with pytest.raises(ValueError):parse_timestamp('11/30-10:00:00',2026,offset)


def test_endpoint_ipv6_and_partial_errors():
    value=row();del value['src_addr'];del value['dst_addr']
    value.update(src_ap='[2001:db8::1]:3456',dst_ap='[2001:db8::2]:80')
    parsed,errors=parse_jsonl(json.dumps(value)+'\nnot json\n','snort')
    assert parsed[0]['src_ip']=='2001:db8::1' and parsed[0]['src_port']==3456
    assert len(errors)==1 and errors[0]['line']==2


def test_bad_ip_port_rule_rejected():
    for updates in [{'src_addr':'not-ip'},{'dst_port':70000},{'rule':'bad'}]:
        rows,errors=parse_jsonl(json.dumps(row(**updates)),'snort');assert not rows and errors


def test_dedup_and_dataset_isolation(client):
    assert ingest(client,[row()]).json()['accepted']==1
    assert ingest(client,[row()]).json()['duplicates']==1
    assert ingest(client,[row()],'experiment2').json()['accepted']==1
    assert client.get('/api/snapshot?dataset=lab').json()['stats']['alerts']==1
    assert client.get('/api/snapshot?dataset=experiment2').json()['stats']['alerts']==1
    assert client.get('/api/snapshot?dataset=demo').json()['synthetic'] is True
    assert ingest(client,[row()],'demo').status_code==400


def test_rejected_lines_reported_but_good_ones_saved(client):
    response=client.post('/api/import',json={'kind':'snort','text':json.dumps(row())+'\n{broken'})
    result=response.json();assert result['accepted']==1 and result['rejected']==1
    assert result['errors'][0]['line']==2


def test_all_invalid_import_does_not_create_events(client):
    assert client.post('/api/import',json={'kind':'snort','text':'invalid'}).status_code==422
    assert client.get('/api/snapshot?dataset=lab').json()['stats']['alerts']==0


def test_review_is_durable_and_dataset_scoped(client):
    ingest(client,[row()]);snapshot=client.get('/api/snapshot?dataset=lab').json()
    case=snapshot['incidents'][0]
    assert client.patch('/api/incidents/'+case['id'],json={'dataset':'empty','status':'closed','note':'x'}).status_code==404
    response=client.patch('/api/incidents/'+case['id'],json={'dataset':'lab','status':'investigating','note':'Kiểm tra PCAP'})
    assert response.status_code==200
    saved=client.get('/api/snapshot?dataset=lab').json()['incidents'][0]
    assert saved['note']=='Kiểm tra PCAP' and saved['status']=='investigating'


def test_grouping_window_boundary_documented(client):
    ingest(client,[row(timestamp='11/30-10:00:59.000001'),row(timestamp='11/30-10:01:00.000001')])
    assert client.get('/api/snapshot?dataset=lab').json()['stats']['incidents']==2


def test_metrics_use_trials_and_undefined_is_null():
    rows=parse_evaluation((ROOT/'samples/evaluation-template.csv').read_text())
    config=evaluation(rows)['configs'][0]
    assert (config['tp'],config['fp'],config['tn'],config['fn'])==(1,1,1,1)
    assert config['precision']==.5 and config['recall']==.5 and config['fpr']==.5
    only_negative=evaluation([dict(config='test',run_id='1',scenario='normal',label=0,predicted=0)])['configs'][0]
    assert only_negative['precision'] is None and only_negative['recall'] is None and only_negative['f1'] is None


def test_evaluation_rejects_duplicate_ids_and_nonbinary():
    for text in ['config,run_id,scenario,label,predicted\na,1,test,0,1\na,1,test,0,1',
                 'config,run_id,scenario,label,predicted\na,1,test,yes,1']:
        with pytest.raises(ValueError):parse_evaluation(text)


@pytest.mark.parametrize('text',[
    'config,run_id,scenario,label,predicted\na,1,test,0,1\na ,1,test,1,1',
    'label,predicted,config,run_id,scenario\n1,1,A,1',
    'config,run_id,scenario,label,predicted\nA,1,test,1,1,extra',
    'config,run_id,scenario,label,predicted\nA,1,"unterminated,1,1',
    'config,run_id,scenario,label,predicted,predicted\nA,1,test,1,1,0',
])
def test_malformed_evaluation_returns_422_without_partial_import(client,text):
    response=client.post('/api/import',json={'kind':'evaluation','dataset':'bad','text':text})
    assert response.status_code==422
    assert 'Dòng' in response.json()['detail']
    assert client.get('/api/evaluation?dataset=bad').json()['trials']==[]


def test_evaluation_import_upserts(client):
    text=(ROOT/'samples/evaluation-template.csv').read_text()
    for _ in range(2):assert client.post('/api/import',json={'kind':'evaluation','text':text}).status_code==200
    result=client.get('/api/evaluation?dataset=lab').json()
    assert result['configs'][0]['n']==4
    assert sum(row['n'] for row in result['scenarios'] if row['config']==result['configs'][0]['config'])==4
    exported=client.get('/api/evaluation.csv?dataset=lab').text
    assert client.post('/api/import',json={'kind':'evaluation','dataset':'reimport','text':exported}).status_code==200


def test_noncomparable_runs_and_inconsistent_labels():
    rows=[dict(config='a',run_id='1',scenario='x',label=1,predicted=1),dict(config='b',run_id='2',scenario='x',label=1,predicted=1)]
    assert not evaluation(rows)['comparable']
    rows[1].update(run_id='1',label=0)
    assert not evaluation(rows)['comparable']


def test_export_prevents_formula_injection(client):
    ingest(client,[row(rule='1:9999999:1',msg='=HYPERLINK("bad")')])
    response=client.get('/api/export.csv?dataset=lab')
    assert response.status_code==200 and "'=HYPERLINK" in response.text


def test_evidence_hash_and_provenance(client):
    ingest(client,[row()]);case=client.get('/api/snapshot?dataset=lab').json()['incidents'][0]
    response=client.get('/api/evidence/'+case['id']+'?dataset=lab')
    assert hashlib.sha256(response.content).hexdigest()==response.headers['x-evidence-sha256']
    assert response.json()['synthetic'] is False
    assert response.json()['incident']['alerts'][0]['origin']=='imported'


def test_seed_is_idempotent(client):
    before=client.get('/api/snapshot').json()['stats']['alerts']
    assert client.post('/api/demo').json()['inserted']==0
    assert client.get('/api/snapshot').json()['stats']['alerts']==before


def test_local_host_and_origin_guards(client):
    assert client.get('/api/health',headers={'host':'attacker.example'}).status_code==403
    assert client.post('/api/demo',headers={'origin':'https://attacker.example'}).status_code==403
    assert client.get('/api/health').status_code==200


def test_app_static_and_rules_contract(client):
    assert client.get('/').status_code==200
    assert client.get('/static/app.js').status_code==200
    assert len(client.get('/api/rules').json()['rules'])==5
    assert '/api/import' in client.get('/openapi.json').json()['paths']


def test_unsupported_extension_is_not_public_api(client):
    assert client.post('/api/import',json={'kind':'access','text':'{}'}).status_code==422
    case=client.get('/api/snapshot').json()['incidents'][0]
    assert 'score' not in case and 'mitre' not in case and 'access_logs' not in case
