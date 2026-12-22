import csv
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from datetime import datetime,timezone
from pathlib import Path
from typing import Literal
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .analysis import snapshot, evaluation, scenario_metrics, category_metrics, evaluation_confidence_intervals, enrich
from .catalog import RULES, IMPROVED_RULES
from .demo import seed
from .parsers import parse_jsonl, parse_evaluation
from .packets import analyze_capture, retained_capture
from .store import Store

ROOT=Path(__file__).resolve().parents[1]
DATASET_PATTERN=r"^[a-zA-Z0-9_-]{1,40}$"


class ImportRequest(BaseModel):
    dataset: str = Field(default="lab",pattern=DATASET_PATTERN)
    kind: Literal["snort","evaluation"]
    text: str = Field(min_length=1,max_length=5_000_000)
    year: int = Field(default=2026,ge=2000,le=2100)
    offset: str = Field(default="+07:00",max_length=6)


class ReviewRequest(BaseModel):
    dataset: str = Field(pattern=DATASET_PATTERN)
    status: Literal["new","investigating","confirmed","false_positive","closed"]
    note: str = Field(default="",max_length=2000)


class SensorRequest(BaseModel):
    sensor_id: str = Field(pattern=DATASET_PATTERN)
    dataset: str = Field(default='lab',pattern=DATASET_PATTERN)
    reported_state: Literal['running','watching','stopped','error']
    mode: Literal['live','offline','file-watcher']
    version: str = Field(default='',max_length=100)
    message: str = Field(default='',max_length=500)


class ScoreCaptureRequest(BaseModel):
    capture_id: str = Field(min_length=3,max_length=160)
    source_ip: str = Field(default='',max_length=45)


RETAINED_ML_CAPTURES={
    'mixed-capture':('Mixed-live · capture thật (990 frame)',ROOT/'docs/evidence/mixed/mixed-capture.pcap'),
    'live-capture':('Controlled-live · capture thật (264 frame)',ROOT/'docs/evidence/live/live-capture.pcap'),
    'adaptation-session-09':('ML Holdout · session-09 (16 workload)',ROOT/'docs/evidence/ml-adaptation-pcaps/session-09/cases/mixed.pcap'),
    'adaptation-session-10':('ML Holdout · session-10 (16 workload)',ROOT/'docs/evidence/ml-adaptation-pcaps/session-10/cases/mixed.pcap'),
    'adaptation-session-11':('ML Holdout · session-11 (16 workload)',ROOT/'docs/evidence/ml-adaptation-pcaps/session-11/cases/mixed.pcap'),
}


def bounds(start,end):
    if any(t is not None and t.tzinfo is None for t in (start,end)):
        raise HTTPException(422,'Thời gian lọc phải có múi giờ.')
    if start and end and start>end:raise HTTPException(422,'Thời điểm bắt đầu phải trước kết thúc.')
    return [t.astimezone(timezone.utc).isoformat(timespec='microseconds') if t else None for t in (start,end)]


def csv_safe(value):
    value=str(value)
    return "'"+value if value.startswith(("=","+","-","@","\t","\r","\n")) else value


def matched_experiment(base,rows):
    if not rows or not (base/'report.json').exists():return None
    report=json.loads((base/'report.json').read_text())
    csv_data=(base/'trials.csv').read_bytes()
    if hashlib.sha256(csv_data).hexdigest()!=report['trial_csv_sha256']:return None
    expected=parse_evaluation(csv_data.decode())
    key=lambda r:(r['config'],r['run_id'])
    imported=[{k:r[k] for k in ('config','run_id','scenario','label','predicted')} for r in rows]
    return report if sorted(imported,key=key)==sorted(expected,key=key) else None


def create_app(db_path=None,with_demo=True):
    app=FastAPI(title="Sentinel · Snort IDS Lab",version="0.1.0",description="Local academic MVP. Imported logs are not independently authenticated.")
    store=Store(db_path or os.environ.get("SENTINEL_DB",str(ROOT/"data/sentinel.sqlite3")))
    app.state.store=store
    if with_demo:seed(store)

    @app.middleware("http")
    async def local_boundary(request:Request,call_next):
        host=(request.headers.get("host") or "").split(":")[0].strip("[]")
        if host not in {"localhost","127.0.0.1","testserver",""}:
            return JSONResponse({"detail":"Local-only: dùng localhost hoặc 127.0.0.1."},status_code=403)
        origin=request.headers.get("origin")
        if request.method not in {"GET","HEAD","OPTIONS"} and origin and origin!=f"{request.url.scheme}://{request.headers.get('host')}":
            return JSONResponse({"detail":"Cross-origin write bị từ chối."},status_code=403)
        length=request.headers.get("content-length")
        if length and (not length.isdigit() or int(length)>6_000_000):
            return JSONResponse({"detail":"Request quá lớn; tối đa 6 MB."},status_code=413)
        response=await call_next(request)
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["Referrer-Policy"]="no-referrer"
        response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        return response

    @app.get("/api/health")
    def health():return {"status":"ok","version":"0.1.0","sensor":"external; app does not impersonate a Snort sensor"}

    @app.get("/api/datasets")
    def datasets():return {"datasets":store.datasets()}

    @app.get("/api/snapshot")
    def dashboard(dataset:str=Query("demo",pattern=DATASET_PATTERN),start:datetime|None=None,end:datetime|None=None,metadata_only:bool=False):
        first,last=bounds(start,end)
        result={} if metadata_only else snapshot(store.events(dataset,first,last),store.reviews(dataset))
        result.update({"dataset":dataset,"synthetic":dataset=="demo","imports":store.import_history(dataset),
                       'sensors':store.sensors(dataset),'review_history':store.review_history(dataset),'range':{'start':first,'end':last}})
        return result

    @app.get('/api/alerts')
    def alerts(dataset:str=Query('demo',pattern=DATASET_PATTERN),start:datetime|None=None,end:datetime|None=None,
               search:str=Query('',max_length=500),severity:Literal['all','high','medium','low']='all',
               category:str=Query('all',max_length=40),limit:int=Query(50,ge=1,le=200),offset:int=Query(0,ge=0,le=2**31-1)):
        first,last=bounds(start,end)
        if not search and severity=='all' and category=='all':
            total,events=store.event_page(dataset,first,last,limit,offset)
            rows=[enrich(event) for event in events]
        else:
            # Rule catalog enrichment determines titles/categories; filter these on the server before paging.
            term=search.lower()
            events=(enrich(event) for event in store.events(dataset,first,last))
            filtered=[e for e in events if (not term or any(term in str(e.get(k,'')).lower() for k in ('src_ip','dst_ip','title','message','rule','id')))
                      and (severity=='all' or e['severity']==severity) and (category=='all' or e['category']==category)]
            filtered.sort(key=lambda e:(e['timestamp'],e['id']),reverse=True)
            total=len(filtered);rows=filtered[offset:offset+limit]
        return dict(dataset=dataset,total=total,offset=offset,limit=limit,alerts=rows)

    @app.post("/api/import")
    def import_data(body:ImportRequest):
        if body.dataset=="demo":raise HTTPException(400,"demo dành riêng cho fixture; nhập log vào lab hoặc dataset mới.")
        try:
            if body.kind=="evaluation":
                rows=parse_evaluation(body.text)
                store.insert_cases(body.dataset,rows,hashlib.sha256(body.text.encode()).hexdigest())
                return {"accepted":len(rows),"duplicates":0,"rejected":0,"errors":[],"note":"Upsert theo config + run_id; nhãn do người nhập cung cấp."}
            rows,errors=parse_jsonl(body.text,body.kind,body.year,body.offset)
            digest=hashlib.sha256(body.text.encode()).hexdigest()
            added=store.insert_events(body.dataset,"imported",rows,digest,len(errors),{'kind':body.kind,'year':body.year,'offset':body.offset,'errors':errors[:30]})
            if not rows:raise HTTPException(422,{"message":"Không có dòng hợp lệ; không ghi event. Đã ghi lịch sử nhập lỗi.","errors":errors[:30]})
            return {"accepted":added,"duplicates":len(rows)-added,"rejected":len(errors),"errors":errors[:30],"sha256":digest}
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc

    @app.post("/api/demo")
    def demo():return seed(store)

    @app.patch("/api/incidents/{incident_id}")
    def review(incident_id:str,body:ReviewRequest):
        cases=snapshot(store.events(body.dataset))["incidents"]
        if not any(i["id"]==incident_id for i in cases):raise HTTPException(404,"Không tìm thấy hồ sơ trong dataset này.")
        store.review(body.dataset,incident_id,body.status,body.note)
        return {"saved":True}

    @app.get("/api/evaluation")
    def metrics(dataset:str=Query("demo",pattern=DATASET_PATTERN)):
        rows=store.cases(dataset)
        result=dict(
            evaluation(rows),
            synthetic=dataset=="demo",
            trials=rows,
            scenarios=scenario_metrics(rows),
            categories=category_metrics(rows),
            confidence_intervals=evaluation_confidence_intervals(rows),
        )
        if dataset!='demo':
            report=matched_experiment(ROOT/'docs/evidence/abc',rows)
            if report:
                result['experiment']={k:report[k] for k in ('origin','selected','calibration_trials','trials_per_config','detection_latency')}
            mixed=matched_experiment(ROOT/'docs/evidence/mixed',rows)
            if mixed:
                result['mixed_experiment']={k:mixed[k] for k in ('origin','verified_utc','coverage','resources','configs','diagnostic')}
        return result

    @app.get('/api/category-ci')
    def category_ci():
        path=ROOT/'docs/evidence/analysis/category-ci-report.json'
        if not path.is_file():
            return {'available':False}
        return {'available':True,**json.loads(path.read_text())}

    @app.get('/api/ml-experiment')
    def ml_experiment():
        base=ROOT/'docs/evidence/ml'
        public_path=base/'public-report.json';lab_path=base/'lab-report.json'
        if not public_path.is_file() or not lab_path.is_file():
            return {'available':False,'note':'Chưa có kết quả ML đã kiểm chứng. Xem docs/ML_EXPERIMENT.md để chạy offline.'}
        raw=public_path.read_bytes();public=json.loads(raw);lab=json.loads(lab_path.read_text())
        if lab['public_report_sha256']!=hashlib.sha256(raw).hexdigest() or lab['model_sha256']!=public['model']['sha256']:
            raise HTTPException(409,'Báo cáo ML và kết quả PCAP không cùng model.')
        return {'available':True,'public':public,'lab':lab}

    @app.get('/api/ml-enhanced')
    def ml_enhanced():
        base=ROOT/'docs/evidence/ml-enhanced'
        paths=[base/name for name in ('public-report.json','selection.json','fusion-report.json','fusion-selection.json')]
        if not all(path.is_file() for path in paths):
            return {'available':False}
        raw,selection_raw,fusion_raw,policy_raw=[path.read_bytes() for path in paths]
        public,selection,fusion,policy=[json.loads(data) for data in (raw,selection_raw,fusion_raw,policy_raw)]
        if (public['selection_sha256']!=hashlib.sha256(selection_raw).hexdigest() or
                fusion['public_report_sha256']!=hashlib.sha256(raw).hexdigest() or
                fusion['selection_sha256']!=hashlib.sha256(policy_raw).hexdigest() or
                fusion['model_sha256']!=public['model_sha256']):
            raise HTTPException(409,'Bằng chứng ML cải tiến không cùng phiên đo.')
        return {'available':True,'public':public,'finalists':selection['finalists'],'fusion':fusion}

    @app.get('/api/ml-adaptation')
    def ml_adaptation():
        base=ROOT/'docs/evidence/ml-adaptation'
        paths=[base/name for name in ('report.json','selection.json','shap.json')]
        if not all(path.is_file() for path in paths):
            return {'available':False}
        report_raw,selection_raw,shap_raw=[path.read_bytes() for path in paths]
        report=json.loads(report_raw)
        if (report['selection_sha256']!=hashlib.sha256(selection_raw).hexdigest() or
                report['shap_sha256']!=hashlib.sha256(shap_raw).hexdigest()):
            raise HTTPException(409,'Báo cáo thích nghi ML và SHAP không cùng phiên đo.')
        return {'available':True,'report':report,'shap':json.loads(shap_raw)}

    @app.get('/api/ml-calibration')
    def ml_calibration():
        base=ROOT/'docs/evidence/ml-calibration'
        paths=[base/'report.json',base/'selection.json']
        if not all(path.is_file() for path in paths):
            return {'available':False}
        report_raw,selection_raw=[path.read_bytes() for path in paths]
        report=json.loads(report_raw);selection=json.loads(selection_raw)
        if report['selection_sha256']!=hashlib.sha256(selection_raw).hexdigest():
            raise HTTPException(409,'Báo cáo hiệu chỉnh ML không khớp selection.')
        return {'available':True,'report':report,'grid':selection['grid']}

    def _ml_runtime_ready():
        sel_path=ROOT/'docs/evidence/ml-calibration/selection.json'
        if not sel_path.is_file():return False,None
        if not all(importlib.util.find_spec(m) for m in ('numpy','xgboost','joblib')):return False,None
        sel=json.loads(sel_path.read_text())
        model_name=sel['selected']['model']
        model_path=ROOT/'data/ml/adaptation'/f'{model_name}.joblib'
        if not model_path.is_file():return False,None
        expected=sel['models'][model_name]['sha256']
        if hashlib.sha256(model_path.read_bytes()).hexdigest()!=expected:return False,None
        return True,(sel,model_path,expected)

    @app.get('/api/ml-captures')
    def ml_captures():
        items=[]
        for row in store.list_captures():
            items.append(dict(
                capture_id=f"registered:{row['dataset']}:{row['sha256']}",
                label=f"{row['label']} (đăng ký · {row['dataset']})",
                origin='operator_registered',
                sha256=row['sha256'],
                bytes=row['bytes'],
            ))
        for key,(label,path) in RETAINED_ML_CAPTURES.items():
            if path.is_file():
                data=path.read_bytes()
                items.append(dict(
                    capture_id=f'retained:{key}',
                    label=label,
                    origin='retained_evidence',
                    sha256=hashlib.sha256(data).hexdigest(),
                    bytes=len(data),
                ))
        ready,_=_ml_runtime_ready()
        return {'ml_ready':ready,'captures':items}

    @app.post('/api/ml-score-capture')
    def ml_score_capture(body:ScoreCaptureRequest):
        source=body.source_ip.strip()
        if source:
            try:
                ip=ipaddress.ip_address(source)
                if ip.version!=4:raise ValueError
            except ValueError:
                raise HTTPException(422,'source_ip phải là địa chỉ IPv4 hợp lệ hoặc để trống.')
        cid=body.capture_id
        pcap=None;label='';sha='';origin=''
        if cid.startswith('registered:'):
            parts=cid.split(':')
            if len(parts)!=3 or not all(parts):raise HTTPException(422,'capture_id không hợp lệ.')
            found=store.capture_by_hash(parts[1],parts[2])
            if not found:raise HTTPException(404,'Không tìm thấy PCAP đã đăng ký.')
            pcap,label,sha=found;origin='operator_registered'
        elif cid.startswith('retained:'):
            key=cid.split(':',1)[1]
            if key not in RETAINED_ML_CAPTURES:raise HTTPException(404,'PCAP không thuộc danh sách được phép chấm điểm.')
            label,path=RETAINED_ML_CAPTURES[key]
            if not path.is_file():raise HTTPException(404,'File PCAP thực nghiệm chưa tồn tại.')
            pcap=path.read_bytes();sha=hashlib.sha256(pcap).hexdigest();origin='retained_evidence'
        else:
            raise HTTPException(422,'capture_id phải dùng định dạng registered: hoặc retained: (không nhận đường dẫn tùy ý).')
        ready,ctx=_ml_runtime_ready()
        if not ready:
            raise HTTPException(503,'Môi trường ML cục bộ (xgboost/joblib hoặc model đã kiểm chứng) chưa sẵn sàng. Cài requirements-ml.txt để chạy chấm điểm trực tiếp.')
        sel,model_path,model_sha=ctx
        import joblib
        from ml.calibration import score_pcap_workloads
        picked=sel['selected']
        model_info=sel['models'][picked['model']]
        model=joblib.load(model_path)
        try:
            scored=score_pcap_workloads(
                pcap,
                model,
                model_info['features'],
                picked['aggregation'],
                picked['calibrator_params'],
                picked['ml_threshold'],
                source_filter=source or None,
            )
        except ValueError as exc:
            raise HTTPException(422,f'Không thể giải mã PCAP: {exc}') from exc
        return dict(
            capture_id=cid,
            capture_label=label,
            capture_origin=origin,
            capture_sha256=sha,
            model=picked['model'],
            model_sha256=model_sha,
            aggregation=picked['aggregation'],
            calibrator=picked['calibrator'],
            threshold=picked['ml_threshold'],
            source_filter=source or None,
            note='Chấm điểm offline trên PCAP đã lưu/đăng ký; không đọc đường dẫn tùy ý và không thay thế alert Snort.',
            **scored,
        )

    @app.get('/api/alerts/{event_id}/packets')
    def packet_evidence(event_id:int,dataset:str=Query('lab',pattern=DATASET_PATTERN)):
        event=store.event(dataset,event_id)
        if not event:
            raise HTTPException(404,'Không tìm thấy cảnh báo trong dataset.')
        if dataset=='demo':
            return {'status':'unavailable','note':'Fixture demo không có PCAP thực nghiệm tương ứng.'}
        try:
            capture=store.capture_for_event(dataset,event['fingerprint'])
            origin='operator_registered' if capture else 'retained_evidence'
            if not capture:
                capture=retained_capture(ROOT,event)
            if not capture:
                return {'status':'unavailable','note':'Chưa có PCAP gắn với raw event này. Dùng scripts/register_capture.py để đăng ký PCAP và JSONL cùng lần chạy.'}
            return dict(analyze_capture(capture[0],event,capture[1],capture[2]),origin=origin)
        except (ValueError,OSError) as exc:
            raise HTTPException(422,f'Không thể đối chiếu PCAP: {exc}') from exc

    @app.post('/api/sensors/heartbeat')
    def heartbeat(body:SensorRequest):
        if body.dataset=='demo':raise HTTPException(400,'Không gắn cảm biến thật vào demo.')
        store.heartbeat(body.model_dump())
        return {'received':True,'note':'Trạng thái do agent khai báo; không xác thực độc lập tiến trình hoặc lưu lượng.'}

    @app.get('/api/evaluation.csv')
    def trial_export(dataset:str=Query('demo',pattern=DATASET_PATTERN)):
        out=io.StringIO(newline='');columns=['config','run_id','scenario','label','predicted']
        writer=csv.DictWriter(out,fieldnames=columns);writer.writeheader()
        for row in store.cases(dataset):writer.writerow({k:csv_safe(row[k]) for k in columns})
        return Response('\ufeff'+out.getvalue(),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':f'attachment; filename="trials-{dataset}.csv"'})

    @app.get("/api/rules")
    def rules():
        return {"rules":[dict(value,sid=sid) for sid,value in RULES.items()],"text":(ROOT/"sensor/local.rules").read_text(),
                'improved_rules':[dict(value,sid=sid) for sid,value in IMPROVED_RULES.items()],
                'improved_text':(ROOT/'docs/evidence/abc/rules/C_selected.rules').read_text(),
                'improved_config':(ROOT/'sensor/snort-c.lua').read_text()}

    @app.get("/api/export.csv")
    def export(dataset:str=Query("demo",pattern=DATASET_PATTERN),start:datetime|None=None,end:datetime|None=None):
        first,last=bounds(start,end)
        out=io.StringIO(newline="")
        columns=["dataset","origin","timestamp","src_ip","src_port","dst_ip","dst_port","rule","message","severity"]
        writer=csv.DictWriter(out,fieldnames=columns);writer.writeheader()
        for row in snapshot(store.events(dataset,first,last))["alerts"]:
            writer.writerow({key:csv_safe(dataset if key=="dataset" else row.get(key,"")) for key in columns})
        return Response("\ufeff"+out.getvalue(),media_type="text/csv; charset=utf-8",headers={"Content-Disposition":f'attachment; filename="sentinel-{dataset}.csv"'})

    @app.get("/api/evidence/{incident_id}")
    def evidence(incident_id:str,dataset:str=Query("demo",pattern=DATASET_PATTERN)):
        incidents=snapshot(store.events(dataset),store.reviews(dataset))["incidents"]
        case=next((i for i in incidents if i["id"]==incident_id),None)
        if not case:raise HTTPException(404,"Không tìm thấy hồ sơ")
        data=json.dumps({"dataset":dataset,"synthetic":dataset=="demo","note":"Bản xuất hỗ trợ điều tra. SHA-256 bảo vệ tính toàn vẹn, không tự chứng minh nguồn gốc hay chuỗi quản lý bằng chứng.","incident":case,'review_history':store.review_history(dataset,incident_id)},ensure_ascii=False,sort_keys=True,indent=2).encode()
        return Response(data,media_type="application/json",headers={"Content-Disposition":f'attachment; filename="incident-{incident_id}.json"',"X-Evidence-SHA256":hashlib.sha256(data).hexdigest()})

    @app.get("/")
    def index():return FileResponse(ROOT/"frontend/index.html")
    app.mount("/static",StaticFiles(directory=ROOT/"frontend"),name="static")
    app.mount("/samples",StaticFiles(directory=ROOT/"samples"),name="samples")
    return app


app=create_app(with_demo=os.environ.get("SENTINEL_DEMO","1")=="1")
