import math
from fastapi.testclient import TestClient

from backend.analysis import (
    _cached_confidence_intervals,
    bootstrap_f1_ci,
    category_metrics,
    classify_scenario,
    cluster_bootstrap_f1_ci,
    evaluation_confidence_intervals,
    wilson_ci,
)
from backend.main import create_app


def test_classify_scenario():
    assert classify_scenario('icmp-rate', 1) == 'rate_flood'
    assert classify_scenario('syn-32', 1) == 'rate_flood'
    assert classify_scenario('slow-port-scan', 1) == 'port_scan'
    assert classify_scenario('syn-scan', 1) == 'port_scan'
    assert classify_scenario('syn-probe', 1) == 'port_scan'
    assert classify_scenario('sql-body', 1) == 'sqli'
    assert classify_scenario('xss-attribute', 1) == 'xss'
    assert classify_scenario('unknown-exploit', 1) == 'other'
    assert classify_scenario('legitimate-http-burst', 0) == 'benign'
    assert classify_scenario('authorized-scan', 0) == 'benign'


def test_wilson_and_bootstrap_ci():
    assert wilson_ci(0, 0) is None
    lo, hi = wilson_ci(10, 10)
    assert hi == 1.0 and 0.70 < lo < 0.75
    lo0, hi0 = wilson_ci(0, 24)
    assert lo0 == 0.0 and 0.12 < hi0 < 0.15
    assert math.isclose(wilson_ci(5, 10)[0] + wilson_ci(5, 10)[1], 1.0, abs_tol=1e-4)

    cases = [
        {'config': 'C', 'run_id': f'r{i}', 'scenario': 'sql-query', 'label': 1, 'predicted': 1, 'session': f's{i % 3}'}
        for i in range(6)
    ] + [
        {'config': 'C', 'run_id': f'b{i}', 'scenario': 'normal-http', 'label': 0, 'predicted': 0, 'session': f's{i % 3}'}
        for i in range(6)
    ]
    assert bootstrap_f1_ci([]) is None
    f1_ci = bootstrap_f1_ci(cases, iterations=500, seed=42)
    assert f1_ci == [1.0, 1.0]
    assert f1_ci == bootstrap_f1_ci(cases, iterations=500, seed=42)

    # Session-level cluster bootstrap handles multi-session cases and skips single/missing sessions.
    cl_ci, k = cluster_bootstrap_f1_ci(cases, 'session', iterations=500, seed=42)
    assert k == 3 and cl_ci == [1.0, 1.0]
    no_cl, k0 = cluster_bootstrap_f1_ci([{k: v for k, v in c.items() if k != 'session'} for c in cases])
    assert no_cl is None and k0 == 0


def test_ci_caching_and_recomputation():
    rows = [
        {'config': 'C', 'run_id': 'a1', 'scenario': 'sql-query', 'label': 1, 'predicted': 1, 'session': 's1'},
        {'config': 'C', 'run_id': 'a2', 'scenario': 'slow-scan', 'label': 1, 'predicted': 0, 'session': 's2'},
        {'config': 'C', 'run_id': 'b1', 'scenario': 'normal-http', 'label': 0, 'predicted': 0, 'session': 's1'},
        {'config': 'C', 'run_id': 'b2', 'scenario': 'benign-ping', 'label': 0, 'predicted': 1, 'session': 's2'},
    ]
    _cached_confidence_intervals.cache_clear()
    first = evaluation_confidence_intervals(rows, iterations=300, seed=7)
    info1 = _cached_confidence_intervals.cache_info()
    second = evaluation_confidence_intervals(list(reversed(rows)), iterations=300, seed=7)
    info2 = _cached_confidence_intervals.cache_info()
    assert first == second
    assert info2.hits == info1.hits + 1
    assert first[0]['cluster_count'] == 2
    assert first[0]['f1_cluster_ci'] is not None


def test_category_ci_evidence_matches_recomputation():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
    from verify_evidence import verify_category_ci
    verify_category_ci()


def test_category_metrics_and_endpoints(tmp_path):
    rows = [
        {'config': 'B', 'run_id': 'r1', 'scenario': 'sql-query', 'label': 1, 'predicted': 0},
        {'config': 'B', 'run_id': 'r2', 'scenario': 'sql-body', 'label': 1, 'predicted': 0},
        {'config': 'B', 'run_id': 'r3', 'scenario': 'normal-http', 'label': 0, 'predicted': 1},
        {'config': 'C', 'run_id': 'r1', 'scenario': 'sql-query', 'label': 1, 'predicted': 1},
        {'config': 'C', 'run_id': 'r2', 'scenario': 'sql-body', 'label': 1, 'predicted': 1},
        {'config': 'C', 'run_id': 'r3', 'scenario': 'normal-http', 'label': 0, 'predicted': 0},
    ]
    cats = category_metrics(rows)
    sqli_c = next(c for c in cats if c['category'] == 'sqli' and c['config'] == 'C')
    sqli_b = next(c for c in cats if c['category'] == 'sqli' and c['config'] == 'B')
    benign_b = next(c for c in cats if c['category'] == 'benign' and c['config'] == 'B')
    assert (sqli_c['detected'], sqli_c['total'], sqli_c['recall']) == (2, 2, 1.0)
    assert (sqli_b['detected'], sqli_b['total'], sqli_b['recall']) == (0, 2, 0.0)
    assert (benign_b['detected'], benign_b['total'], benign_b['fpr']) == (1, 1, 1.0)

    cis = evaluation_confidence_intervals(rows, iterations=500, seed=42)
    assert len(cis) == 2
    assert all(len(c['f1_ci']) == 2 for c in cis)

    app = create_app(tmp_path / 'cat.sqlite3', with_demo=False)
    app.state.store.insert_cases('lab', rows)
    with TestClient(app) as client:
        ev = client.get('/api/evaluation?dataset=lab').json()
        assert len(ev['categories']) == 4
        assert len(ev['confidence_intervals']) == 2
        summary = client.get('/api/category-ci').json()
        assert summary['available'] is True
        assert len(summary['datasets']) == 6
        names = {d['dataset'] for d in summary['datasets']}
        assert {'benchmark-ab', 'abc-holdout', 'mixed-live', 'ml-adaptation-holdout'}.issubset(names)
