"""Session-separated trial data and metrics for adaptation and matched ablations."""
import hashlib
import json
from ml.enhanced_features import score_features,ENHANCED
from ml.features import flow_for_source,FEATURES
from ml.fusion import fresh_input,historical_inputs,trial_facts,gated_decision
from ml.lab_evaluation import digest
from backend.analysis import evaluation,scenario_metrics

THRESHOLDS=(.2,.3,.4,.5,.6,.7,.8,.9,.95,.99)
AGGREGATE=tuple(f'{op} {f}' for op in ('mean','max') for f in ENHANCED)


def workload_rows(root,spec):
    captures=[]
    for item in spec['captures']:
        path=root/item['path']
        if digest(path)!=item['sha256']:raise ValueError('PCAP hash mismatch')
        result=score_features(path.read_bytes())
        for flow in result['flows']:flow['ml_score']=0.
        captures.append(dict(item,**result))
    facts=trial_facts(root,spec,captures)
    result=[]
    for case,fact in zip(spec['cases'],facts):
        capture=next(c for c in captures if case['run_id'] in c['run_ids'])
        flows=[f for f in capture['flows'] if flow_for_source(f,case['source_ip'],case.get('target'))]
        values=[f['features'] for f in flows]
        fact.pop('max_score')
        result.append(dict(fact,features_sha256=hashlib.sha256(json.dumps(values,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
                           features=values))
    return result


def session_rows(root,base,split):
    dataset=json.loads((base/'dataset.json').read_text())
    output=[]
    for session in dataset['sessions']:
        if session['split']!=split:continue
        name=session['session']
        if digest(base/name/'manifest.json')!=session['manifest_sha256']:raise ValueError('Manifest mismatch')
        output.extend(dict(row,session=name) for row in workload_rows(root,fresh_input(root,name,base)))
    return output


def feature_matrix(row,features,aggregate=False):
    import numpy as np
    if aggregate:
        data=np.asarray([[f[k] for k in ENHANCED] for f in row['features']],dtype=np.float32)
        return np.concatenate((data.mean(axis=0),data.max(axis=0)))[None,:]
    return np.asarray([[f[k] for k in features] for f in row['features']],dtype=np.float32)


def fit_data(rows,features,aggregate=False):
    import numpy as np
    matrices=[feature_matrix(r,features,aggregate) for r in rows]
    x=np.concatenate(matrices)
    y=np.concatenate([np.full(len(a),r['label'],dtype=np.uint8) for a,r in zip(matrices,rows)])
    # Workload labels are weak labels for constituent flows. Give each
    # workload equal total training weight even if it contains many flows.
    w=np.concatenate([np.full(len(a),len(x)/(len(rows)*len(a))) for a in matrices])
    return x,y,w


def model_scores(rows,model,features,aggregate=False):
    import numpy as np
    matrices=[feature_matrix(r,features,aggregate) for r in rows]
    scores=model.predict_proba(np.concatenate(matrices))[:,1]
    offsets=np.cumsum([len(a) for a in matrices])
    pieces=np.split(scores,offsets[:-1])
    return [float(p.max()) for p in pieces], [int(p.argmax()) for p in pieces]


def config_metric(rows,name,decisions):
    return evaluation([dict(config=name,run_id=r['run_id'],scenario=r['scenario'],label=r['label'],predicted=int(d))
                       for r,d in zip(rows,decisions)])['configs'][0]


def threshold_grid(rows,name,scores,thresholds=THRESHOLDS):
    return [dict(candidate=name,threshold=t,metrics=config_metric(rows,name,[s>=t for s in scores]))
            for t in thresholds]


def rank(row):
    m=row['metrics'];return (m['f1'] or 0,-m['fpr'],m['recall'] or 0,row['threshold'])


def choose_fusion(rows,scores,thresholds=THRESHOLDS+(1.01,)):
    grid=[]
    for gate in (False,True):
        for threshold in thresholds:
            decisions=[gated_decision(dict(r,max_score=s),threshold,gate) for r,s in zip(rows,scores)]
            grid.append(dict(gate=gate,threshold=threshold,metrics=config_metric(rows,'policy',decisions)))
    best=max(grid,key=lambda r:(*rank(r),r['gate']))
    return best,grid


def compare(rows,scores,models,policy,selected,public_threshold):
    thresholds={m['name']:m['threshold'] for m in models}
    result=[];cases=[]
    for i,r in enumerate(rows):
        score={name:values[i] for name,values in scores.items()}
        snort=r['snort'];gated=int(bool(snort and not r['gate_eligible']))
        positive=score[selected]>=policy['threshold']
        decisions={'Snort_C':snort,'Snort_Gate':gated,
                   'Public_Frozen':int(score['public']>=public_threshold),
                   **{name:int(score[name]>=t) for name,t in thresholds.items()},
                   'Hybrid_OR':int(bool(snort or positive)),
                   'Hybrid_Gate_ML':int(bool(gated or positive)),
                   'Hybrid_Selected':int(bool((gated if policy['gate'] else snort) or positive))}
        cases.append(dict({k:v for k,v in r.items() if k!='features'},scores=score,decisions=decisions))
        result.extend(dict(config=k,run_id=r['run_id'],scenario=r['scenario'],label=r['label'],predicted=v)
                      for k,v in decisions.items())
    return dict(cases=cases,metrics=evaluation(result),scenarios=scenario_metrics(result))


def explain(rows,model,features,aggregate=False):
    """Native XGBoost TreeSHAP on the max-score flow or workload aggregate."""
    import numpy as np
    import xgboost as xgb
    _,indices=model_scores(rows,model,features,aggregate)
    matrix=np.asarray([feature_matrix(r,features,aggregate)[i] for r,i in zip(rows,indices)])
    dm=xgb.DMatrix(matrix)
    booster=model.get_booster()
    contributions=booster.predict(dm,pred_contribs=True)
    margins=booster.predict(dm,output_margin=True)
    if not np.allclose(contributions.sum(axis=1),margins,atol=1e-4):raise ValueError('TreeSHAP additivity mismatch')
    importance=sorted((dict(feature=f,mean_abs=float(v)) for f,v in zip(features,abs(contributions[:,:-1]).mean(axis=0))),
                      key=lambda x:x['mean_abs'],reverse=True)
    cases=[dict(run_id=r['run_id'],input_index=i,base_value=float(c[-1]),margin=float(m),
                values=[float(x) for x in v],contributions=[float(x) for x in c[:-1]])
           for r,i,c,m,v in zip(rows,indices,contributions,margins,matrix)]
    return dict(method='Native XGBoost TreeSHAP (raw log-odds)',features=list(features),importance=importance,cases=cases,
                unit='workload aggregate' if aggregate else 'maximum-score constituent flow')
