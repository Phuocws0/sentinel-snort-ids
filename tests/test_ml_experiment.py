import csv
import io
import json
from pathlib import Path
import zipfile

from fastapi.testclient import TestClient

from backend.main import create_app
from ml.data import rows, binary_label
from ml.features import FEATURES, extract_flows


ROOT=Path(__file__).resolve().parents[1]


def test_csv_features_and_attempted_label(tmp_path):
    path=tmp_path/'tiny.zip'
    content=io.StringIO();writer=csv.writer(content)
    writer.writerow([*FEATURES,'Label','Src IP'])
    valid=[6,100,1,1,0,0,0,0,0,1,1,0,1,-1]
    writer.writerow([*valid,'Portscan - Attempted','10.0.0.1'])
    writer.writerow([*valid,'BENIGN','10.0.0.2'])
    writer.writerow([*valid[:1],'nan',*valid[2:],'BENIGN','10.0.0.3'])
    writer.writerow([99,*valid[1:],'BENIGN','10.0.0.4'])
    with zipfile.ZipFile(path,'w') as archive:archive.writestr('day.csv',content.getvalue())
    audit={}
    with zipfile.ZipFile(path) as archive: parsed=list(rows(archive,'day.csv',audit))
    assert [binary_label(label) for label,_ in parsed]==[1,0]
    assert parsed[0][1]==tuple(valid)
    assert audit['rows']==4 and audit['invalid']==1 and audit['unsupported_protocol']==1


def test_pcap_flow_features_and_ml_provenance(tmp_path):
    data=(ROOT/'docs/evidence/mixed/mixed-capture.pcap').read_bytes()
    result=extract_flows(data)
    assert result['packet_count']==990
    assert len(result['flows'])==132
    assert all(tuple(flow['features'])==FEATURES for flow in result['flows'])
    scan=[flow for flow in result['flows'] if flow['src_ip']=='172.30.87.39']
    assert len(scan)==11
    assert all(flow['features']['SYN Flag Count']==1 and flow['features']['RST Flag Count']==1 for flow in scan)
    with TestClient(create_app(tmp_path/'db',with_demo=False)) as client:
        before=client.get('/api/snapshot?dataset=lab').json()['stats']
        result=client.get('/api/ml-experiment').json()
        assert result['available'] and result['public']['metrics']['n']==547262
        assert result['public']['metrics']['fn']==948
        mixed=next(d for d in result['lab']['datasets'] if d['dataset']=='mixed-live')
        case=next(c for c in mixed['cases'] if c['scenario']=='slow-port-scan')
        assert (case['label'],case['snort'],case['ml'],case['hybrid'])==(1,0,1,1)
        assert client.get('/api/snapshot?dataset=lab').json()['stats']==before


def test_completed_windows_boundaries_and_isolation():
    from ml.enhanced_features import CompletedWindows
    w=CompletedWindows()
    assert w.observe(('a','b',6),0,443)==(1,1,1,1)
    assert w.observe(('a','b',6),10_000_000,80)==(2,2,2,2)
    assert w.observe(('a','b',6),10_000_001,80)==(2,1,3,2)
    assert w.observe(('c','b',6),10_000_001,443)==(1,1,1,1)
    assert w.observe(('a','b',6),60_000_001,0)==(1,0,3,1)


def test_handshake_gate_and_ml_override():
    from ml.fusion import gate_eligible,gated_decision
    complete={'syn_attempts':8,'completed_handshakes':8}
    assert gate_eligible(['1:1000002'],complete)
    assert not gate_eligible(['1:1000002','1:1000010'],complete)
    assert not gate_eligible(['1:1000002'],{'syn_attempts':8,'completed_handshakes':7})
    fact={'snort':1,'gate_eligible':True,'max_score':.4}
    assert gated_decision(fact,.5,True)==0
    assert gated_decision(fact,.5,False)==1
    assert gated_decision(fact,.3,True)==1


def test_enhanced_report_endpoint(tmp_path):
    with TestClient(create_app(tmp_path/'enhanced.sqlite3')) as client:
        response=client.get('/api/ml-enhanced')
        assert response.status_code==200
        data=response.json()
        assert data['available'] and len(data['finalists'])==5
        assert data['public']['selected']=='XGB_d4'
        holdout=next(d for d in data['fusion']['datasets'] if d['dataset']=='fusion-holdout')
        tuned=next(m for m in holdout['metrics']['configs'] if m['config']=='Hybrid_Tuned')
        assert (tuned['tp'],tuned['fp'],tuned['tn'],tuned['fn'])==(9,3,7,1)


def test_adapted_ablation_decisions():
    from ml.adaptation import compare
    row={'run_id':'trial','scenario':'http-burst','label':0,'snort':1,'gate_eligible':True,'features':[]}
    models=[{'name':'public','threshold':.3},{'name':'lab14','threshold':.4}]
    result=compare([row],{'public':[.1],'lab14':[.5]},models,{'threshold':.6,'gate':True},'lab14',.3)
    decisions=result['cases'][0]['decisions']
    assert decisions['Snort_C']==decisions['Hybrid_OR']==1
    assert decisions['Snort_Gate']==decisions['Hybrid_Gate_ML']==decisions['Hybrid_Selected']==0
    assert decisions['lab14']==1


def test_adaptation_report_endpoint(tmp_path):
    with TestClient(create_app(tmp_path/'adapted.sqlite3',with_demo=False)) as client:
        response=client.get('/api/ml-adaptation')
        assert response.status_code==200
        data=response.json()
        assert data['available'] and data['report']['selected']=='lab14'
        assert data['report']['train_workloads']==96 and data['report']['holdout_workloads']==48
        assert len(data['shap']['cases'])==48
        holdout=next(d for d in data['report']['datasets'] if d['dataset']=='holdout')
        selected=next(m for m in holdout['metrics']['configs'] if m['config']=='Hybrid_Selected')
        assert (selected['tp'],selected['fp'],selected['tn'],selected['fn'])==(23,5,19,1)


def test_calibration_helpers():
    import math
    from ml.calibration import aggregate_scores,apply_calibrator,brier_score,expected_calibration_error

    scores=[0.1,0.2,0.5,0.9]
    assert math.isclose(aggregate_scores(scores,'max'),0.9)
    assert math.isclose(aggregate_scores(scores,'top2_mean'),0.7)
    assert math.isclose(aggregate_scores(scores,'top3_mean'),(0.9+0.5+0.2)/3)
    assert math.isclose(aggregate_scores(scores,'q75'),0.6)
    assert math.isclose(brier_score([0,1],[0.0,1.0]),0.0)
    assert math.isclose(expected_calibration_error([0,1],[0.1,0.9],bins=5),0.1)
    assert apply_calibrator({'method':'raw'},[0.25,0.75])==[0.25,0.75]
    platt=apply_calibrator({'method':'platt','coef':1.0,'intercept':0.0},[0.2,0.8])
    assert all(math.isclose(a,b,abs_tol=1e-6) for a,b in zip(platt,[0.2,0.8]))
    iso=apply_calibrator({'method':'isotonic','x':[0.0,0.5,1.0],'y':[0.1,0.4,0.9]},[-0.1,0.25,1.2])
    assert all(math.isclose(a,b,abs_tol=1e-6) for a,b in zip(iso,[0.1,0.25,0.9]))


def test_calibration_and_safe_pcap_scoring_endpoints(tmp_path):
    import hashlib
    pcap_bytes=(ROOT/'docs/evidence/live/live-capture.pcap').read_bytes()
    pcap_sha=hashlib.sha256(pcap_bytes).hexdigest()
    app=create_app(tmp_path/'cal.sqlite3',with_demo=False)
    app.state.store.register_capture('lab',pcap_sha,'uploaded-live.pcap',pcap_bytes,'0'*64,[])
    with TestClient(app) as client:
        cal=client.get('/api/ml-calibration')
        assert cal.status_code==200
        cdata=cal.json()
        assert cdata['available'] and cdata['report']['selected']['calibrator']=='platt'
        assert len(cdata['grid'])==24
        caps=client.get('/api/ml-captures').json()
        ids={c['capture_id'] for c in caps['captures']}
        assert f'registered:lab:{pcap_sha}' in ids
        assert 'retained:live-capture' in ids
        # Path traversal and arbitrary paths must be rejected.
        assert client.post('/api/ml-score-capture',json={'capture_id':'../../etc/passwd'}).status_code==422
        assert client.post('/api/ml-score-capture',json={'capture_id':'retained:does-not-exist'}).status_code==404
        assert client.post('/api/ml-score-capture',json={'capture_id':'retained:live-capture','source_ip':'not-an-ip'}).status_code==422
        if caps['ml_ready']:
            scored=client.post('/api/ml-score-capture',json={'capture_id':f'registered:lab:{pcap_sha}'})
            assert scored.status_code==200
            body=scored.json()
            assert body['capture_origin']=='operator_registered'
            assert body['capture_sha256']==pcap_sha
            assert body['workload_count']>=1
            first=body['workloads'][0]
            assert 0.0<=first['calibrated_probability']<=1.0
            assert len(first['top_shap'])>=1
