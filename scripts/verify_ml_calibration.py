"""Verify retained ML probability calibration and aggregation evidence."""
import importlib.util
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ml.adaptation import session_rows, workload_rows
from ml.calibration import (
    aggregate_scores,
    apply_calibrator,
    brier_score,
    compare_calibrated,
    expected_calibration_error,
    flow_score_lists,
)
from ml.fusion import historical_inputs
from ml.lab_evaluation import digest


def read(path):
    return json.loads(path.read_text())


def verify():
    base = ROOT / 'docs/evidence/ml-calibration'
    pcaps = ROOT / 'docs/evidence/ml-adaptation-pcaps'
    adapt_path = ROOT / 'docs/evidence/ml-adaptation/report.json'
    selection = read(base / 'selection.json')
    report = read(base / 'report.json')
    adapt = read(adapt_path)

    assert report['selection_sha256'] == digest(base / 'selection.json')
    assert report['adaptation_report_sha256'] == selection['adaptation_report_sha256'] == digest(adapt_path)
    assert report['dataset_sha256'] == selection['dataset_sha256'] == adapt['dataset_sha256']
    assert report['selected'] == selection['selected']
    assert len(selection['grid']) == 2 * 4 * 3  # 2 models x 4 aggregations x 3 calibrators

    val = session_rows(ROOT, pcaps, 'validation')
    holdout = session_rows(ROOT, pcaps, 'holdout')
    splits = [('validation', val), ('holdout', holdout), *((s['dataset'], workload_rows(ROOT, s)) for s in historical_inputs(ROOT))]
    assert len(splits) == len(report['datasets'])

    sel = report['selected']
    base_cfg = report['baseline']
    can_infer = all(importlib.util.find_spec(m) for m in ('numpy', 'xgboost', 'joblib'))
    models = {}
    if can_infer:
        import joblib

        for name, info in selection['models'].items():
            path = ROOT / 'data/ml/adaptation' / f'{name}.joblib'
            if path.exists():
                assert digest(path) == info['sha256']
                models[name] = (joblib.load(path), info['features'])

    for (name, rows), saved in zip(splits, report['datasets']):
        assert saved['dataset'] == name and len(saved['cases']) == len(rows)
        base_scores = [c['baseline_score'] for c in saved['cases']]
        cal_scores = [c['calibrated_score'] for c in saved['cases']]
        labels = [r['label'] for r in rows]
        assert all(0.0 <= s <= 1.0 for s in base_scores + cal_scores)
        assert math.isclose(brier_score(labels, base_scores), saved['calibration']['baseline_brier'], abs_tol=1e-5)
        assert math.isclose(brier_score(labels, cal_scores), saved['calibration']['calibrated_brier'], abs_tol=1e-5)
        assert math.isclose(expected_calibration_error(labels, base_scores), saved['calibration']['baseline_ece'], abs_tol=1e-5)
        assert math.isclose(expected_calibration_error(labels, cal_scores), saved['calibration']['calibrated_ece'], abs_tol=1e-5)
        if base_cfg['model'] in models and sel['model'] in models:
            bm, bf = models[base_cfg['model']]
            sm, sf = models[sel['model']]
            recomp_base = [aggregate_scores(fs, 'max') for fs in flow_score_lists(rows, bm, bf)]
            recomp_raw = [aggregate_scores(fs, sel['aggregation']) for fs in flow_score_lists(rows, sm, sf)]
            recomp_cal = apply_calibrator(sel['calibrator_params'], recomp_raw)
            assert all(math.isclose(a, b, abs_tol=1e-5) for a, b in zip(recomp_base, base_scores))
            assert all(math.isclose(a, b, abs_tol=1e-5) for a, b in zip(recomp_cal, cal_scores))
        recomputed = compare_calibrated(
            rows,
            base_scores,
            cal_scores,
            base_cfg['policy'],
            sel['fusion_policy'],
            sel['ml_threshold'],
        )
        assert recomputed['metrics'] == saved['metrics']
        assert recomputed['scenarios'] == saved['scenarios']

    hold = report['datasets'][1]
    hyb = next(m for m in hold['metrics']['configs'] if m['config'] == 'Calibrated_Hybrid')
    print(
        f"ML CALIBRATION PASS · {sel['model']}+{sel['aggregation']}+{sel['calibrator']} · "
        f"holdout Brier {hold['calibration']['baseline_brier']:.4f}->{hold['calibration']['calibrated_brier']:.4f} · "
        f"Hybrid F1 {hyb['f1']:.3f}"
    )


if __name__ == '__main__':
    verify()
