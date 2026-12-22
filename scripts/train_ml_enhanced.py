#!/usr/bin/env python3
"""Compare tree classifiers on day-separated data using causal flow features."""
import argparse
import hashlib
import importlib.metadata
import json
import math
from pathlib import Path
import sys
import time
import zipfile
from datetime import datetime,timezone

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ml.data import binary_label,SEED,DATASET_URL
from ml.enhanced_data import TRAIN,VALIDATION,TEST,load_training,read_day,CAP_BENIGN,CAP_ATTACK
from ml.enhanced_features import ENHANCED
from ml.features import FEATURES
from ml.metrics import public_metrics

THRESHOLDS=(.30,.50,.70,.85,.95)
FPR_TARGET=.05


def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def counts_for(codes,names,scores,threshold,day):
    predicted=scores>=threshold
    counts=[]
    for i,name in enumerate(names):
        subset=predicted[codes==i];positive=int(subset.sum())
        counts.append(dict(day=day,label=name,actual=binary_label(name),predicted_benign=len(subset)-positive,predicted_attack=positive))
    return counts


def rank(candidate):
    m=candidate['metrics']
    feasible=m['fpr']<=FPR_TARGET
    return (feasible,m['f1'] if feasible else -m['fpr'],m['recall'],-m['fpr'],-candidate['threshold'])


def candidates():
    from sklearn.ensemble import RandomForestClassifier,ExtraTreesClassifier
    from xgboost import XGBClassifier
    from lightgbm import LGBMClassifier
    common=dict(n_estimators=80,n_jobs=2,random_state=SEED)
    for name,features,depth in [('RF14',FEATURES,14),('RF26',ENHANCED,12),('RF26',ENHANCED,18)]:
        params=dict(common,max_depth=depth,min_samples_leaf=4,class_weight='balanced_subsample',max_samples=.7)
        yield name,f'{name}_d{depth}',features,RandomForestClassifier(**params),False
    for depth in (12,18):
        params=dict(common,max_depth=depth,min_samples_leaf=4,class_weight='balanced')
        yield 'ExtraTrees',f'ET_d{depth}',ENHANCED,ExtraTreesClassifier(**params),False
    for depth in (4,7):
        params=dict(common,max_depth=depth,learning_rate=.10,tree_method='hist',subsample=.8,colsample_bytree=.8,eval_metric='logloss')
        yield 'XGBoost',f'XGB_d{depth}',ENHANCED,XGBClassifier(**params),True
    for leaves in (15,31):
        params=dict(common,num_leaves=leaves,learning_rate=.10,verbosity=-1,deterministic=True,force_col_wise=True)
        yield 'LightGBM',f'LGBM_l{leaves}',ENHANCED,LGBMClassifier(**params),True


def scores(model,x):
    import warnings
    with warnings.catch_warnings():
        warnings.filterwarnings('ignore',message='X does not have valid feature names')
        return model.predict_proba(x)[:,1]


def main():
    import numpy as np,joblib
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset',default='data/ml/CICIDS2017_improved.zip')
    parser.add_argument('--output',default='output/ml-enhanced')
    parser.add_argument('--model',default='data/ml/enhanced.joblib')
    args=parser.parse_args();archive_path=(ROOT/args.dataset).resolve();out=(ROOT/args.output).resolve();model_path=(ROOT/args.model).resolve()
    if model_path.exists():parser.error('Choose a new model path to preserve prior evidence.')
    out.mkdir(parents=True,exist_ok=False);model_path.parent.mkdir(parents=True,exist_ok=True)
    dataset_hash=digest(archive_path)
    with zipfile.ZipFile(archive_path) as archive:
        x,y,train_audit=load_training(archive)
        vx,vy,vc,vnames,validation_audit=read_day(archive,VALIDATION)
        print(f'Validation {len(vy):,} flows',flush=True)
        weights=np.where(y==1,len(y)/(2*int((y==1).sum())),len(y)/(2*int((y==0).sum())))
        grid=[];selected={}
        for family,name,features,model,weighted in candidates():
            n=len(features);started=time.perf_counter()
            model.fit(x[:,:n],y,**({'sample_weight':weights} if weighted else {}))
            fit=round(time.perf_counter()-started,3);vscore=scores(model,vx[:,:n])
            choices=[]
            for threshold in THRESHOLDS:
                counts=counts_for(vc,vnames,vscore,threshold,VALIDATION)
                choices.append(dict(family=family,candidate=name,threshold=threshold,metrics=public_metrics(counts),per_label=counts))
            winner=max(choices,key=rank);grid.extend(choices)
            meta=dict(family=family,candidate=name,features=list(features),parameters={k:('NaN' if isinstance(v,float) and math.isnan(v) else v) for k,v in model.get_params().items()},fit_seconds=fit,validation=winner)
            if family not in selected or rank(winner)>rank(selected[family][0]['validation']):selected[family]=(meta,model)
            print(f"{name}: validation F1 {winner['metrics']['f1']:.4f}, FPR {winner['metrics']['fpr']:.4f}, threshold {winner['threshold']}",flush=True)
        train_labels={str(i):int((y==i).sum()) for i in (0,1)}
        del x,y,vx,vy,vc,weights
        winners=[v[0] for v in selected.values()];best=max(winners,key=lambda m:rank(m['validation']))
        chosen=selected[best['family']][1];threshold=best['validation']['threshold']
        bundle=dict(model=chosen,features=tuple(best['features']),threshold=threshold,dataset_sha256=dataset_hash,name=best['candidate'])
        joblib.dump(bundle,model_path,compress=3)
        selection=dict(selected=best['candidate'],family=best['family'],threshold=threshold,model_sha256=digest(model_path),
                       features=best['features'],validation_grid=grid,finalists=winners,objective='FPR <= 5% then max F1, recall, min FPR; if none meet target min FPR',
                       frozen_utc=datetime.now(timezone.utc).isoformat())
        # Model choice, threshold and model bytes are committed before opening Friday.
        (out/'selection.json').write_text(json.dumps(selection,indent=2,default=str,allow_nan=False)+'\n')
        print('Frozen',selection['selected'],threshold,flush=True)
        tx,ty,tc,tnames,test_audit=read_day(archive,TEST)
        results=[]
        for meta,model in selected.values():
            start=time.perf_counter();p=scores(model,tx[:,:len(meta['features'])]);elapsed=round(time.perf_counter()-start,3)
            t=meta['validation']['threshold'];counts=counts_for(tc,tnames,p,t,TEST)
            results.append(dict(family=meta['family'],candidate=meta['candidate'],threshold=t,metrics=public_metrics(counts),per_label=counts,
                                predictions_sha256=hashlib.sha256((p>=t).astype(np.uint8).tobytes()).hexdigest(),inference_seconds=elapsed))
            print(meta['candidate'],results[-1]['metrics'],flush=True)
    importance=[dict(feature=f,importance=float(v)) for f,v in sorted(zip(best['features'],chosen.feature_importances_),key=lambda pair:pair[1],reverse=True)]
    report=dict(origin='enhanced-public-flow-experiment',source_url=DATASET_URL,archive_sha256=dataset_hash,
                measured_utc=datetime.now(timezone.utc).isoformat(),split=dict(train=list(TRAIN),validation=VALIDATION,test=TEST,
                train_audit=train_audit,train_labels=train_labels,validation_audit=validation_audit,test_audit=test_audit,seed=SEED,
                benign_cap=CAP_BENIGN,attack_cap=CAP_ATTACK),selection_sha256=digest(out/'selection.json'),
                selected=selection['selected'],family=best['family'],threshold=threshold,features=best['features'],model_sha256=selection['model_sha256'],
                model_bytes=model_path.stat().st_size,importance=importance,results=results,
                versions={m:importlib.metadata.version(m) for m in ('numpy','scikit-learn','scipy','joblib','xgboost-cpu','lightgbm')},
                limitations='Friday is retrospective from v1, not consulted for v2 selection. Thursday is selection-only. Time and endpoint metadata construct causal completion windows; identifiers are not features. Different day attack families and extraction implementations limit transfer.')
    (out/'public-report.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':main()
