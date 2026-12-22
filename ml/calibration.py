"""Leak-free probability calibration and robust workload aggregation for adapted ML."""
import math
from ml.adaptation import (
    THRESHOLDS,
    config_metric,
    explain,
    feature_matrix,
    fit_data,
    rank,
)
from ml.fusion import gated_decision
from backend.analysis import evaluation, scenario_metrics

AGGREGATIONS = ('max', 'top2_mean', 'top3_mean', 'q75')
CALIBRATORS = ('raw', 'platt', 'isotonic')


def aggregate_scores(flow_scores, mode='max'):
    """Aggregate per-flow scores into a single workload score in [0, 1]."""
    vals = sorted((float(s) for s in flow_scores), reverse=True)
    if not vals:
        return 0.0
    if mode == 'max':
        return vals[0]
    if mode == 'top2_mean':
        k = min(2, len(vals))
        return sum(vals[:k]) / k
    if mode == 'top3_mean':
        k = min(3, len(vals))
        return sum(vals[:k]) / k
    if mode == 'q75':
        asc = list(reversed(vals))
        pos = 0.75 * (len(asc) - 1)
        lo = int(math.floor(pos))
        hi = int(math.ceil(pos))
        frac = pos - lo
        return asc[lo] * (1.0 - frac) + asc[hi] * frac
    raise ValueError(f'Unsupported aggregation mode: {mode}')


def brier_score(labels, probs):
    if not labels:
        return 0.0
    return sum((float(p) - int(y)) ** 2 for y, p in zip(labels, probs)) / len(labels)


def expected_calibration_error(labels, probs, bins=5):
    if not labels:
        return 0.0
    n = len(labels)
    total = 0.0
    for i in range(bins):
        lo = i / bins
        hi = (i + 1) / bins
        bucket = [
            (int(y), float(p))
            for y, p in zip(labels, probs)
            if (lo <= p <= hi if i == bins - 1 else lo <= p < hi)
        ]
        if not bucket:
            continue
        avg_p = sum(p for _, p in bucket) / len(bucket)
        avg_y = sum(y for y, _ in bucket) / len(bucket)
        total += (len(bucket) / n) * abs(avg_p - avg_y)
    return total


def flow_score_lists(rows, model, features, aggregate=False):
    """Return raw per-flow probability lists for each workload row."""
    import numpy as np

    matrices = [feature_matrix(r, features, aggregate) for r in rows]
    scores = model.predict_proba(np.concatenate(matrices))[:, 1]
    offsets = np.cumsum([len(a) for a in matrices])
    pieces = np.split(scores, offsets[:-1])
    return [[float(v) for v in p] for p in pieces]


def oof_session_flow_scores(train_rows, features, rounds=80):
    """Leave-one-session-out OOF flow scores on the 6 training sessions (no leakage)."""
    import xgboost

    sessions = sorted({r['session'] for r in train_rows})
    oof = {}
    for held in sessions:
        fit_rows = [r for r in train_rows if r['session'] != held]
        val_rows = [r for r in train_rows if r['session'] == held]
        x, y, w = fit_data(fit_rows, features, aggregate=False)
        model = xgboost.XGBClassifier(
            n_estimators=rounds,
            max_depth=3,
            learning_rate=0.08,
            n_jobs=2,
            random_state=42,
            tree_method='hist',
            subsample=0.9,
            colsample_bytree=0.9,
            min_child_weight=2,
            eval_metric='logloss',
        )
        model.fit(x, y, sample_weight=w)
        for row, scores in zip(val_rows, flow_score_lists(val_rows, model, features)):
            oof[row['run_id']] = scores
    return [oof[r['run_id']] for r in train_rows]


def _logit(p):
    c = min(max(float(p), 1e-6), 1.0 - 1e-6)
    return math.log(c / (1.0 - c))


def fit_calibrator(method, scores, labels):
    """Fit a 1D probability calibrator on OOF training workload scores."""
    import numpy as np

    if method == 'raw':
        return {'method': 'raw'}
    y = np.asarray(labels, dtype=np.int32)
    if method == 'platt':
        from sklearn.linear_model import LogisticRegression

        x = np.asarray([[_logit(s)] for s in scores], dtype=np.float64)
        clf = LogisticRegression(solver='lbfgs')
        clf.fit(x, y)
        return {
            'method': 'platt',
            'coef': float(clf.coef_[0][0]),
            'intercept': float(clf.intercept_[0]),
        }
    if method == 'isotonic':
        from sklearn.isotonic import IsotonicRegression

        iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds='clip')
        iso.fit(np.asarray(scores, dtype=np.float64), y)
        return {
            'method': 'isotonic',
            'x': [float(v) for v in iso.X_thresholds_],
            'y': [float(v) for v in iso.y_thresholds_],
        }
    raise ValueError(f'Unsupported calibrator: {method}')


def apply_calibrator(calibrator, scores):
    """Apply a serialized calibrator dict without requiring scikit-learn at inference."""
    method = calibrator['method']
    if method == 'raw':
        return [float(s) for s in scores]
    if method == 'platt':
        coef = calibrator['coef']
        intercept = calibrator['intercept']
        out = []
        for s in scores:
            z = coef * _logit(s) + intercept
            z = max(min(z, 60.0), -60.0)
            out.append(1.0 / (1.0 + math.exp(-z)))
        return out
    if method == 'isotonic':
        xs = calibrator['x']
        ys = calibrator['y']
        out = []
        for s in scores:
            v = float(s)
            if v <= xs[0]:
                out.append(ys[0])
            elif v >= xs[-1]:
                out.append(ys[-1])
            else:
                lo, hi = 0, len(xs) - 1
                while hi - lo > 1:
                    mid = (lo + hi) // 2
                    if xs[mid] <= v:
                        lo = mid
                    else:
                        hi = mid
                span = xs[hi] - xs[lo]
                t = (v - xs[lo]) / span if span > 0 else 0.0
                out.append(ys[lo] * (1.0 - t) + ys[hi] * t)
        return out
    raise ValueError(f'Unsupported calibrator: {method}')


def calibration_summary(rows, probs, thresholds=THRESHOLDS):
    labels = [r['label'] for r in rows]
    grid = [
        dict(threshold=t, metrics=config_metric(rows, 'candidate', [p >= t for p in probs]))
        for t in thresholds
    ]
    best = max(grid, key=rank)
    return dict(
        brier=round(brier_score(labels, probs), 6),
        ece=round(expected_calibration_error(labels, probs), 6),
        threshold=best['threshold'],
        metrics=best['metrics'],
    )


def choose_calibrated_fusion(rows, probs, thresholds=THRESHOLDS + (1.01,)):
    grid = []
    for gate in (False, True):
        for t in thresholds:
            decisions = [gated_decision(dict(r, max_score=p), t, gate) for r, p in zip(rows, probs)]
            grid.append(dict(gate=gate, threshold=t, metrics=config_metric(rows, 'policy', decisions)))
    best = max(grid, key=lambda r: (*rank(r), r['gate']))
    return best, grid


def compare_calibrated(rows, baseline_scores, calibrated_scores, baseline_policy, cal_policy, cal_threshold):
    """Compare Snort C, Snort+Gate, baseline ML/Hybrid (max raw) vs calibrated aggregated ML/Hybrid."""
    labels = [r['label'] for r in rows]
    entries = []
    cases = []
    for r, base_s, cal_s in zip(rows, baseline_scores, calibrated_scores):
        snort = r['snort']
        gated = int(bool(snort and not r['gate_eligible']))
        base_ml = int(base_s >= baseline_policy['ml_threshold'])
        base_hybrid = gated_decision(dict(r, max_score=base_s), baseline_policy['threshold'], baseline_policy['gate'])
        cal_ml = int(cal_s >= cal_threshold)
        cal_hybrid = gated_decision(dict(r, max_score=cal_s), cal_policy['threshold'], cal_policy['gate'])
        decisions = {
            'Snort_C': snort,
            'Snort_Gate': gated,
            'Baseline_ML_Max': base_ml,
            'Baseline_Hybrid': base_hybrid,
            'Calibrated_ML': cal_ml,
            'Calibrated_Hybrid': cal_hybrid,
        }
        cases.append(dict(
            {k: v for k, v in r.items() if k != 'features'},
            baseline_score=round(base_s, 6),
            calibrated_score=round(cal_s, 6),
            decisions=decisions,
        ))
        entries.extend(
            dict(config=cfg, run_id=r['run_id'], scenario=r['scenario'], label=r['label'], predicted=pred)
            for cfg, pred in decisions.items()
        )
    return dict(
        cases=cases,
        metrics=evaluation(entries),
        scenarios=scenario_metrics(entries),
        calibration=dict(
            baseline_brier=round(brier_score(labels, baseline_scores), 6),
            baseline_ece=round(expected_calibration_error(labels, baseline_scores), 6),
            calibrated_brier=round(brier_score(labels, calibrated_scores), 6),
            calibrated_ece=round(expected_calibration_error(labels, calibrated_scores), 6),
        ),
    )


def score_pcap_workloads(pcap_bytes, model, features, aggregation, calibrator, threshold, source_filter=None):
    """Score all (or one) source/target workloads in a PCAP with TreeSHAP explanations."""
    from ml.enhanced_features import score_features

    extracted = score_features(pcap_bytes)
    flows = extracted['flows']
    groups = {}
    for flow in flows:
        src, dst = flow['src_ip'], flow['dst_ip']
        if source_filter and src != source_filter:
            continue
        groups.setdefault((src, dst), []).append(flow)
    workloads = []
    for (src, dst), group_flows in sorted(groups.items()):
        row = {
            'run_id': f'{src}->{dst}',
            'features': [f['features'] for f in group_flows],
        }
        per_flow = flow_score_lists([row], model, features)[0]
        raw_agg = aggregate_scores(per_flow, aggregation)
        cal_prob = apply_calibrator(calibrator, [raw_agg])[0]
        shap = explain([row], model, features, aggregate=False)
        case = shap['cases'][0]
        top_shap = sorted(
            [
                dict(feature=f, value=round(v, 4), contribution=round(c, 4))
                for f, v, c in zip(shap['features'], case['values'], case['contributions'])
            ],
            key=lambda item: abs(item['contribution']),
            reverse=True,
        )[:5]
        workloads.append(dict(
            source_ip=src,
            target_ip=dst,
            flow_count=len(group_flows),
            max_flow_score=round(max(per_flow), 6),
            aggregated_score=round(raw_agg, 6),
            calibrated_probability=round(cal_prob, 6),
            predicted=int(cal_prob >= threshold),
            top_shap=top_shap,
        ))
    workloads.sort(key=lambda w: (-w['calibrated_probability'], -w['flow_count'], w['source_ip']))
    return dict(
        packet_count=extracted['packet_count'],
        decoded_ipv4_packets=extracted['decoded_ipv4_packets'],
        total_flows=len(flows),
        workload_count=len(workloads),
        workloads=workloads,
    )
