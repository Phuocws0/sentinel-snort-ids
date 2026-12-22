"""Hash-checked, locally trained enhanced flow model inference."""
from ml.enhanced_features import ENHANCED,score_features
from ml.features import FEATURES
from ml.lab_evaluation import digest


def load_model(path,report):
    if digest(path)!=report['model_sha256']:raise ValueError('Mismatched model SHA-256')
    import joblib
    bundle=joblib.load(path)
    if (list(bundle['features'])!=report['features'] or tuple(bundle['features']) not in (FEATURES,ENHANCED)
            or bundle['threshold']!=report['threshold'] or bundle['name']!=report['selected']
            or list(bundle['model'].classes_)!=[0,1]):
        raise ValueError('Mismatched model metadata')
    return bundle


def score(data,bundle):
    import numpy as np
    import warnings
    result=score_features(data)
    flows=result['flows']
    if flows:
        matrix=np.asarray([[f['features'][name] for name in bundle['features']] for f in flows],dtype=np.float32)
        with warnings.catch_warnings():
            warnings.filterwarnings('ignore',message='X does not have valid feature names')
            predictions=bundle['model'].predict_proba(matrix)[:,1]
        for flow,p in zip(flows,predictions):
            flow['ml_score']=float(p)
    return result
