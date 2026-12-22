#!/usr/bin/env python3
"""Compute verified Attack Category breakdowns and 95% confidence intervals for all retained datasets."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.analysis import category_metrics, evaluation, evaluation_confidence_intervals
from backend.parsers import parse_evaluation


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rows_from_cases(cases, config_keys):
    rows = []
    for c in cases:
        for cfg in config_keys:
            rows.append({
                'config': cfg,
                'run_id': c['run_id'],
                'scenario': c['scenario'],
                'label': int(c['label']),
                'predicted': int(c['decisions'][cfg]),
            })
    return rows


def summarize_dataset(key, title, rows, source_path):
    ev = evaluation(rows)
    cis = {item['config']: item for item in evaluation_confidence_intervals(rows)}
    configs = []
    for m in ev['configs']:
        ci = cis[m['config']]
        configs.append({
            'config': m['config'],
            'n': m['n'],
            'tp': m['tp'],
            'fp': m['fp'],
            'tn': m['tn'],
            'fn': m['fn'],
            'precision': m['precision'],
            'precision_ci': ci['precision_ci'],
            'recall': m['recall'],
            'recall_ci': ci['recall_ci'],
            'fpr': m['fpr'],
            'fpr_ci': ci['fpr_ci'],
            'f1': m['f1'],
            'f1_ci': ci['f1_ci'],
        })
    return {
        'dataset': key,
        'title': title,
        'source_file': str(source_path.relative_to(ROOT)),
        'source_sha256': sha256(source_path),
        'configs': configs,
        'categories': category_metrics(rows),
    }


def main():
    out_dir = ROOT / 'docs/evidence/analysis'
    out_dir.mkdir(parents=True, exist_ok=True)

    datasets = []

    # 1. Initial A/B benchmark (44 constructed trials/config)
    ab_csv = ROOT / 'docs/evidence/benchmark/trials.csv'
    datasets.append(summarize_dataset(
        'benchmark-ab',
        'A/B Baseline Benchmark (44 constructed trials/config)',
        parse_evaluation(ab_csv.read_text()),
        ab_csv,
    ))

    # 2. Calibrated A/B/C holdout (24 constructed trials/config)
    abc_csv = ROOT / 'docs/evidence/abc/trials.csv'
    datasets.append(summarize_dataset(
        'abc-holdout',
        'A/B/C Calibrated Holdout (24 constructed trials/config)',
        parse_evaluation(abc_csv.read_text()),
        abc_csv,
    ))

    # 3. Concurrent Mixed-Live (13 real Docker bridge workloads/config)
    mixed_csv = ROOT / 'docs/evidence/mixed/trials.csv'
    datasets.append(summarize_dataset(
        'mixed-live',
        'Mixed-Live Docker Lab (13 concurrent workloads/config)',
        parse_evaluation(mixed_csv.read_text()),
        mixed_csv,
    ))

    # 4. ML Adaptation 48-workload holdout (Snort C vs Gate vs Lab ML vs Hybrid)
    adapt_path = ROOT / 'docs/evidence/ml-adaptation/report.json'
    adapt_data = json.loads(adapt_path.read_text())
    adapt_hold = next(d for d in adapt_data['datasets'] if d['dataset'] == 'holdout')
    adapt_configs = ['Snort_C', 'Snort_Gate', 'Public_Frozen', adapt_data['selected'], 'Hybrid_OR', 'Hybrid_Selected']
    datasets.append(summarize_dataset(
        'ml-adaptation-holdout',
        'ML Adaptation Holdout (48 session-separated workloads)',
        rows_from_cases(adapt_hold['cases'], adapt_configs),
        adapt_path,
    ))

    # 5. ML Calibration 48-workload holdout & mixed-live (raw max vs q75 + Platt)
    cal_path = ROOT / 'docs/evidence/ml-calibration/report.json'
    cal_data = json.loads(cal_path.read_text())
    cal_configs = ['Snort_C', 'Snort_Gate', 'Baseline_ML_Max', 'Calibrated_ML', 'Baseline_Hybrid', 'Calibrated_Hybrid']
    for ds_name, title in [
        ('holdout', 'ML Calibration Holdout (48 workloads · q75 + Platt)'),
        ('mixed-live', 'ML Calibration Mixed-Live (13 workloads · q75 + Platt)'),
    ]:
        ds = next(d for d in cal_data['datasets'] if d['dataset'] == ds_name)
        datasets.append(summarize_dataset(
            f'ml-calibration-{ds_name}',
            title,
            rows_from_cases(ds['cases'], cal_configs),
            cal_path,
        ))

    report = {
        'origin': 'verified-category-and-ci-analysis',
        'ci_method': 'Wilson 95% score interval for Precision, Recall, FPR; deterministic percentile bootstrap 95% (2000 draws, seed 42) for F1.',
        'note': 'Small sample sizes (n=13 to n=48) yield wide confidence intervals; report point estimates together with 95% CI.',
        'datasets': datasets,
    }
    target = out_dir / 'category-ci-report.json'
    target.write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + '\n')
    print(f'Wrote {target} ({len(datasets)} datasets)')
    for ds in datasets:
        print(f"=== {ds['dataset']} ===")
        for c in ds['configs']:
            f1_s = f"{c['f1']*100:.1f}% [{c['f1_ci'][0]*100:.1f}–{c['f1_ci'][1]*100:.1f}%]" if c['f1'] is not None else '—'
            r_s = f"{c['recall']*100:.1f}% [{c['recall_ci'][0]*100:.1f}–{c['recall_ci'][1]*100:.1f}%]" if c['recall'] is not None else '—'
            fpr_s = f"{c['fpr']*100:.1f}% [{c['fpr_ci'][0]*100:.1f}–{c['fpr_ci'][1]*100:.1f}%]" if c['fpr'] is not None else '—'
            print(f"  {c['config']:18s} F1={f1_s:24s} R={r_s:24s} FPR={fpr_s}")


if __name__ == '__main__':
    main()
