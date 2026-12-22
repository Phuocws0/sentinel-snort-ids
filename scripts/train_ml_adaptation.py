#!/usr/bin/env python3
"""Train on lab sessions only, freeze selection on validation, then evaluate holdout."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ml.adaptation import (session_rows,workload_rows,fit_data,model_scores,threshold_grid,rank,choose_fusion,compare,explain,AGGREGATE)
from ml.enhanced_inference import load_model
from ml.enhanced_features import ENHANCED
from ml.features import FEATURES
from ml.fusion import historical_inputs
from ml.lab_evaluation import digest


def write(path,data):
    path.write_text(json.dumps(data,indent=2,allow_nan=False)+'\n')


def main():
    import joblib,xgboost
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pcaps',default='output/ml-adaptation-pcaps')
    p.add_argument('--output',default='output/ml-adaptation')
    p.add_argument('--models',default='data/ml/adaptation')
    p.add_argument('--public-report',default='docs/evidence/ml-enhanced/public-report.json')
    p.add_argument('--public-model',default='data/ml/enhanced.joblib')
    a=p.parse_args();base=ROOT/a.pcaps;out=ROOT/a.output;modeldir=ROOT/a.models
    if out.exists() or modeldir.exists():p.error('Choose unused output and model directories.')
    out.mkdir(parents=True);modeldir.mkdir(parents=True)
    pubpath=ROOT/a.public_report;public=json.loads(pubpath.read_text());bundle=load_model(ROOT/a.public_model,public)
    if tuple(bundle['features'])!=ENHANCED:raise ValueError('Warm start expects 26 features')
    train=session_rows(ROOT,base,'train');val=session_rows(ROOT,base,'validation')
    # Same hyperparameters for lab-14 and lab-26 ablation. The aggregate model
    # uses true trial labels; flow models use weak labels and equal trial weight.
    candidates=[('lab14',FEATURES,False,80,False),('lab26',ENHANCED,False,80,False),
                ('transfer20',ENHANCED,False,20,True),('transfer40',ENHANCED,False,40,True),
                ('aggregate26',AGGREGATE,True,80,False)]
    models={'public':(bundle['model'],ENHANCED,False)}
    metadata=[];val_scores={};grid=[]
    public_scores,_=model_scores(val,*models['public'])
    public_grid=threshold_grid(val,'public',public_scores)
    best=max(public_grid,key=rank);grid.extend(public_grid);val_scores['public']=public_scores
    metadata.append(dict(name='public',features=list(ENHANCED),aggregate=False,threshold=best['threshold'],
                         validation=best['metrics'],model_sha256=public['model_sha256'],warm_start=False))
    for name,features,aggregate,rounds,warm in candidates:
        x,y,w=fit_data(train,features,aggregate)
        model=xgboost.XGBClassifier(n_estimators=rounds,max_depth=3,learning_rate=.08,n_jobs=2,
                                   random_state=42,tree_method='hist',subsample=.9,colsample_bytree=.9,
                                   min_child_weight=2,eval_metric='logloss')
        model.fit(x,y,sample_weight=w,**({'xgb_model':bundle['model'].get_booster()} if warm else {}))
        path=modeldir/f'{name}.joblib';joblib.dump(model,path,compress=3)
        models[name]=(model,features,aggregate)
        scores,_=model_scores(val,*models[name]);val_scores[name]=scores
        choices=threshold_grid(val,name,scores);best=max(choices,key=rank);grid.extend(choices)
        metadata.append(dict(name=name,features=list(features),aggregate=aggregate,threshold=best['threshold'],
                             validation=best['metrics'],model_sha256=digest(path),warm_start=warm,rounds=rounds,
                             train_examples=len(x),trees=model.get_booster().num_boosted_rounds()))
        print(name,'threshold',best['threshold'],'validation F1',round(best['metrics']['f1'],4),flush=True)
    # Public frozen/tuned is an independent reference; select among lab candidates.
    best=max(metadata[1:],key=lambda m:rank(dict(metrics=m['validation'],threshold=m['threshold'])))
    name=best['name'];policy,policy_grid=choose_fusion(val,val_scores[name])
    selection=dict(origin='lab-session-validation',dataset_sha256=digest(base/'dataset.json'),
                   public_report_sha256=digest(pubpath),public_model_sha256=public['model_sha256'],public_threshold=public['threshold'],selected=name,
                   models=metadata,threshold_grid=grid,policy_grid=policy_grid,policy=policy,
                   train_ids=[r['run_id'] for r in train],validation_ids=[r['run_id'] for r in val],
                   objective='max F1, min FPR, max recall, higher threshold; gate wins exact ties',
                   frozen_utc=datetime.now(timezone.utc).isoformat(),xgboost=xgboost.__version__)
    write(out/'selection.json',selection)
    print('Frozen',name,best['threshold'],'fusion',policy['threshold'],policy['gate'],flush=True)
    reports=[dict(dataset='validation',**compare(val,val_scores,metadata,policy,name,public['threshold']))]
    # Nothing from holdout is used for model fitting, candidate selection or threshold selection.
    holdout=session_rows(ROOT,base,'holdout')
    for dataset,rows in [('holdout',holdout),*((spec['dataset'],workload_rows(ROOT,spec)) for spec in historical_inputs(ROOT))]:
        scores={key:model_scores(rows,*model)[0] for key,model in models.items()}
        report=dict(dataset=dataset,**compare(rows,scores,metadata,policy,name,public['threshold']));reports.append(report)
        print(dataset,[(m['config'],round(m['f1'] or 0,3),m['fp'],m['fn']) for m in report['metrics']['configs']],flush=True)
    explanation=explain(holdout,*models[name]);write(out/'shap.json',explanation)
    report=dict(origin='constructed-lab-adaptation',selection_sha256=digest(out/'selection.json'),
                shap_sha256=digest(out/'shap.json'),dataset_sha256=selection['dataset_sha256'],
                selected=name,policy=policy,models=metadata,public_threshold=public['threshold'],train_workloads=len(train),
                validation_workloads=len(val),holdout_workloads=len(holdout),datasets=reports,
                limitations='Constructed recipes vary within sessions; holdout sessions disjoint but share scenario families. Flow labels inherit workload intent; scores uncalibrated. Historical live captures are retrospective. SHAP explains model outputs rather than causality.')
    write(out/'report.json',report)


if __name__=='__main__':main()
