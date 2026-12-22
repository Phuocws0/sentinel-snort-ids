"""Inference for locally trained artifacts; never load a browser-supplied model."""
import hashlib

from .features import FEATURES, extract_flows


def load_local_model(path,expected_hash):
    with path.open('rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest()!=expected_hash:
            raise ValueError('Model SHA-256 does not match the training report.')
    import joblib
    bundle=joblib.load(path)
    if tuple(bundle['features'])!=FEATURES or list(bundle['model'].classes_)!=[0,1] or bundle['threshold']!=.5:
        raise ValueError('Model feature or label contract mismatch.')
    return bundle


def score_capture(data,bundle):
    result=extract_flows(data)
    flows=result['flows']
    if flows:
        matrix=[[f['features'][name] for name in FEATURES] for f in flows]
        scores=bundle['model'].predict_proba(matrix)[:,1]
        for flow,score in zip(flows,scores):
            flow['ml_score']=float(score)
            flow['ml_predicted']=int(score>=bundle['threshold'])
    return result
