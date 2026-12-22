#!/usr/bin/env python3
"""Train a bounded Random Forest on corrected CICIDS2017, evaluate held-out Friday."""
import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys
import time
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ml.data import DATASET_URL, TRAIN_DAYS, TEST_DAYS, BENIGN_CAP, ATTACK_LABEL_CAP, SEED, rows, training_sample, binary_label
from ml.features import FEATURES
from ml.metrics import public_metrics

THRESHOLD=.5
PARAMS=dict(n_estimators=80,max_depth=14,min_samples_leaf=4,class_weight='balanced_subsample',
            max_samples=.7,n_jobs=2,random_state=SEED)
BATCH_SIZE=20_000


def digest(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset',default='data/ml/CICIDS2017_improved.zip')
    parser.add_argument('--output',default='output/ml-public')
    parser.add_argument('--model',default='data/ml/random_forest.joblib')
    args=parser.parse_args()
    try:
        import joblib
        import numpy as np
        from sklearn.ensemble import RandomForestClassifier
    except ImportError as exc:
        parser.error(f'Cần .venv/bin/python -m pip install -r requirements-ml.txt ({exc})')
    archive_path=(ROOT/args.dataset).resolve();out=(ROOT/args.output).resolve();model_path=(ROOT/args.model).resolve()
    if model_path.exists():parser.error('Model đã tồn tại; chọn --model khác để giữ evidence cũ.')
    out.mkdir(parents=True,exist_ok=False);model_path.parent.mkdir(parents=True,exist_ok=True)
    dataset_hash=digest(archive_path)
    with zipfile.ZipFile(archive_path) as archive:
        if not set(TRAIN_DAYS+TEST_DAYS)<=set(archive.namelist()):raise ValueError('Expected five corrected CICIDS2017 day files.')
        print('Streaming training days...',flush=True)
        samples,training_audits=training_sample(archive)
        X=np.asarray([item[0] for item in samples],dtype=np.float32)
        y=np.asarray([item[1] for item in samples],dtype=np.uint8)
        del samples
        if set(y)!={0,1}:raise ValueError('Training requires both classes.')
        model=RandomForestClassifier(**PARAMS)
        started=time.perf_counter();model.fit(X,y);train_seconds=time.perf_counter()-started
        print(f'Fit {len(y):,} sampled flows in {train_seconds:.2f}s.',flush=True)
        train_labels={str(i):int((y==i).sum()) for i in (0,1)}
        del X,y
        count_map=defaultdict(lambda:[0,0]);test_audits=[];predictions_hash=hashlib.sha256();inference_seconds=0.0
        for day in TEST_DAYS:
            print('Evaluating',day,flush=True)
            audit={'day':day};features_batch=[];labels_batch=[]

            def evaluate_batch():
                nonlocal inference_seconds
                if not features_batch:return
                x=np.asarray(features_batch,dtype=np.float32)
                start=time.perf_counter();predicted=(model.predict_proba(x)[:,1]>=THRESHOLD).astype(np.uint8)
                inference_seconds+=time.perf_counter()-start
                predictions_hash.update(predicted.tobytes())
                for label,pred in zip(labels_batch,predicted):count_map[(day,label)][int(pred)]+=1
                features_batch.clear();labels_batch.clear()

            for label,features in rows(archive,day,audit):
                features_batch.append(features);labels_batch.append(label)
                if len(features_batch)>=BATCH_SIZE:evaluate_batch()
            evaluate_batch();test_audits.append(audit)
    counts=[dict(day=day,label=label,actual=binary_label(label),predicted_benign=counts[0],predicted_attack=counts[1])
            for (day,label),counts in sorted(count_map.items())]
    counts_path=out/'public-counts.csv'
    with counts_path.open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=['day','label','actual','predicted_benign','predicted_attack']);writer.writeheader();writer.writerows(counts)
    pending=model_path.with_suffix('.pending');joblib.dump(dict(model=model,features=FEATURES,threshold=THRESHOLD,dataset_sha256=dataset_hash),pending,compress=3)
    pending.replace(model_path)
    report=dict(origin='public-labelled-flow-csv',source_url=DATASET_URL,archive_sha256=dataset_hash,archive_bytes=archive_path.stat().st_size,
                measured_utc=datetime.now(timezone.utc).isoformat(),features=list(FEATURES),
                label_policy='BENIGN = 0, all other publisher labels (including Attempted) = 1. Intent indicator, not exploit success.',
                split=dict(train=list(TRAIN_DAYS),test=list(TEST_DAYS),sampling='deterministic reservoir per raw label/day',
                           benign_cap=BENIGN_CAP,attack_label_cap=ATTACK_LABEL_CAP,seed=SEED,train_audit=training_audits,test_audit=test_audits,
                           train_labels=train_labels),
                model=dict(name='Random Forest',parameters=PARAMS,threshold=THRESHOLD,sha256=digest(model_path),bytes=model_path.stat().st_size,
                           versions={m:importlib.metadata.version(m) for m in ('numpy','scikit-learn','scipy','joblib')},python=sys.version.split()[0]),
                metrics=public_metrics(counts),per_label=counts,counts_sha256=digest(counts_path),predictions_sha256=predictions_hash.hexdigest(),
                importance=[dict(feature=feature,importance=float(value)) for feature,value in sorted(zip(FEATURES,model.feature_importances_),key=lambda pair:pair[1],reverse=True)],
                fit_seconds=round(train_seconds,3),model_inference_seconds=round(inference_seconds,3),
                limitations='Chronological day split; Friday test is unsampled except rejected unsupported/invalid flows. Test attack families may differ from training. Identifiers/IP/ports/timestamps/labels excluded from features. Different traffic and extraction pipeline limit generalization.')
    (out/'public-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report['metrics'],indent=2))


if __name__=='__main__':main()
