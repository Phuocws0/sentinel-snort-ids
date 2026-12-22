#!/usr/bin/env python3
"""Run leak-free OOF probability calibration and robust aggregation ablation."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ml.adaptation import session_rows, workload_rows
from ml.calibration import (
    AGGREGATIONS,
    CALIBRATORS,
    aggregate_scores,
    apply_calibrator,
    calibration_summary,
    choose_calibrated_fusion,
    compare_calibrated,
    fit_calibrator,
    flow_score_lists,
    oof_session_flow_scores,
)
from ml.enhanced_features import ENHANCED
from ml.features import FEATURES
from ml.fusion import historical_inputs
from ml.lab_evaluation import digest


def write(path, data):
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + '\n')


def main():
    import joblib

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pcaps', default='docs/evidence/ml-adaptation-pcaps')
    p.add_argument('--adaptation', default='docs/evidence/ml-adaptation/report.json')
    p.add_argument('--models', default='data/ml/adaptation')
    p.add_argument('--output', default='docs/evidence/ml-calibration')
    a = p.parse_args()

    pcaps = ROOT / a.pcaps
    out = ROOT / a.output
    out.mkdir(parents=True, exist_ok=True)

    adapt_path = ROOT / a.adaptation
    adapt = json.loads(adapt_path.read_text())
    model_meta = {m['name']: m for m in adapt['models']}

    train = session_rows(ROOT, pcaps, 'train')
    val = session_rows(ROOT, pcaps, 'validation')
    holdout = session_rows(ROOT, pcaps, 'holdout')
    historical = [(spec['dataset'], workload_rows(ROOT, spec)) for spec in historical_inputs(ROOT)]

    candidates_spec = [('lab14', FEATURES), ('lab26', ENHANCED)]
    loaded = {}
    oof_flows = {}
    val_flows = {}
    for name, features in candidates_spec:
        path = ROOT / a.models / f'{name}.joblib'
        if digest(path) != model_meta[name]['model_sha256']:
            raise ValueError(f'Model SHA-256 mismatch for {name}')
        loaded[name] = (joblib.load(path), features, model_meta[name]['model_sha256'])
        oof_flows[name] = oof_session_flow_scores(train, features)
        val_flows[name] = flow_score_lists(val, loaded[name][0], features)

    train_labels = [r['label'] for r in train]
    grid = []
    for name, _ in candidates_spec:
        for agg in AGGREGATIONS:
            train_agg = [aggregate_scores(fs, agg) for fs in oof_flows[name]]
            val_agg = [aggregate_scores(fs, agg) for fs in val_flows[name]]
            for cal_name in CALIBRATORS:
                cal = fit_calibrator(cal_name, train_agg, train_labels)
                val_probs = apply_calibrator(cal, val_agg)
                summary = calibration_summary(val, val_probs)
                fusion_policy, _ = choose_calibrated_fusion(val, val_probs)
                grid.append(dict(
                    model=name,
                    aggregation=agg,
                    calibrator=cal_name,
                    calibrator_params=cal,
                    ml_validation=summary,
                    fusion_policy=fusion_policy,
                ))

    # Select strictly on validation: enforce FPR <= 0.30 feasibility (avoid trading
    # away false positives), then maximize Hybrid F1, minimize Hybrid FPR,
    # minimize Brier score (better calibration), maximize Recall, higher threshold.
    def select_key(item):
        fm = item['fusion_policy']['metrics']
        return (
            fm['fpr'] <= 0.30,
            fm['f1'] or 0.0,
            -fm['fpr'],
            -item['ml_validation']['brier'],
            fm['recall'] or 0.0,
            item['fusion_policy']['threshold'],
            item['fusion_policy']['gate'],
        )

    best = max(grid, key=select_key)
    selected_name = best['model']
    selected_agg = best['aggregation']
    selected_cal = best['calibrator_params']
    selected_policy = best['fusion_policy']
    selected_ml_threshold = best['ml_validation']['threshold']

    print(
        f"Selected on validation: {selected_name} + {selected_agg} + {best['calibrator']} "
        f"(Val Hybrid F1={selected_policy['metrics']['f1']:.4f}, FPR={selected_policy['metrics']['fpr']:.4f}, "
        f"Brier={best['ml_validation']['brier']:.4f}, ECE={best['ml_validation']['ece']:.4f}, "
        f"gate={selected_policy['gate']}, th={selected_policy['threshold']})",
        flush=True,
    )

    selection = dict(
        origin='oof-session-calibration-validation',
        adaptation_report_sha256=digest(adapt_path),
        dataset_sha256=adapt['dataset_sha256'],
        models={name: {'sha256': loaded[name][2], 'features': list(loaded[name][1])} for name, _ in candidates_spec},
        selected=dict(
            model=selected_name,
            aggregation=selected_agg,
            calibrator=best['calibrator'],
            calibrator_params=selected_cal,
            ml_threshold=selected_ml_threshold,
            fusion_policy=selected_policy,
            ml_validation=best['ml_validation'],
        ),
        grid=[
            dict(
                model=g['model'],
                aggregation=g['aggregation'],
                calibrator=g['calibrator'],
                val_brier=g['ml_validation']['brier'],
                val_ece=g['ml_validation']['ece'],
                val_ml_f1=g['ml_validation']['metrics']['f1'],
                val_ml_fpr=g['ml_validation']['metrics']['fpr'],
                val_hybrid_f1=g['fusion_policy']['metrics']['f1'],
                val_hybrid_fpr=g['fusion_policy']['metrics']['fpr'],
                fusion_gate=g['fusion_policy']['gate'],
                fusion_threshold=g['fusion_policy']['threshold'],
            )
            for g in grid
        ],
        objective='prefer validation Hybrid FPR <= 0.30, then max Hybrid F1, min Hybrid FPR, min Brier score, max Recall, higher threshold',
        frozen_utc=datetime.now(timezone.utc).isoformat(),
    )
    write(out / 'selection.json', selection)

    # Baseline reference from ML-08 (lab14 + max + raw).
    base_name = adapt['selected']
    base_model, base_features, _ = loaded[base_name]
    base_policy = dict(
        gate=adapt['policy']['gate'],
        threshold=adapt['policy']['threshold'],
        ml_threshold=model_meta[base_name]['threshold'],
    )

    sel_model, sel_features, _ = loaded[selected_name]
    datasets = []
    for ds_name, rows in [('validation', val), ('holdout', holdout), *historical]:
        base_scores = [aggregate_scores(fs, 'max') for fs in flow_score_lists(rows, base_model, base_features)]
        sel_raw = [aggregate_scores(fs, selected_agg) for fs in flow_score_lists(rows, sel_model, sel_features)]
        sel_cal = apply_calibrator(selected_cal, sel_raw)
        comp = compare_calibrated(rows, base_scores, sel_cal, base_policy, selected_policy, selected_ml_threshold)
        datasets.append(dict(dataset=ds_name, **comp))
        summary = [(m['config'], round(m['f1'] or 0.0, 3), m['fp'], m['fn']) for m in comp['metrics']['configs']]
        print(
            f"{ds_name}: Brier {comp['calibration']['baseline_brier']:.4f} -> {comp['calibration']['calibrated_brier']:.4f} | "
            f"ECE {comp['calibration']['baseline_ece']:.4f} -> {comp['calibration']['calibrated_ece']:.4f} | {summary}",
            flush=True,
        )

    report = dict(
        origin='calibrated-workload-adaptation',
        selection_sha256=digest(out / 'selection.json'),
        adaptation_report_sha256=digest(adapt_path),
        dataset_sha256=adapt['dataset_sha256'],
        baseline=dict(model=base_name, aggregation='max', calibrator='raw', policy=base_policy),
        selected=selection['selected'],
        datasets=datasets,
        limitations=(
            'Calibrators are fitted strictly on 6-fold leave-one-session-out OOF scores from the 6 training sessions '
            'and selected on the 3 validation sessions; holdout (3 sessions) is untouched. '
            'Historical live captures are retrospective domain-shift checks.'
        ),
    )
    write(out / 'report.json', report)


if __name__ == '__main__':
    main()
