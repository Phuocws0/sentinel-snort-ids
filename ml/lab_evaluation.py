"""Pair frozen RF flow scores with existing Snort decisions on identical inputs."""
import hashlib
import json

from backend.analysis import evaluation, scenario_metrics
from backend.parsers import parse_evaluation
from .features import flow_for_source


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs(root):
    evidence=root/'docs/evidence'
    abc=evidence/'abc'
    cases=json.loads((abc/'holdout/manifest.json').read_text())['cases']
    decisions=parse_evaluation((abc/'trials.csv').read_text())
    snort={r['run_id']:r for r in decisions if r['config']=='C_improved'}
    yield dict(dataset='abc-holdout',unit='One constructed PCAP trial',cases=cases,snort=snort,
               captures=[dict(path=(abc/'holdout/cases'/case['pcap_file']).relative_to(root).as_posix(),
                              sha256=case['pcap_sha256'],run_ids=[case['run_id']]) for case in cases])
    for name in ('mixed','mixed-repeat'):
        base=evidence/name;report=json.loads((base/'report.json').read_text())
        cases=json.loads((base/'manifest.json').read_text())['cases']
        decisions=parse_evaluation((base/'trials.csv').read_text())
        snort={r['run_id']:r for r in decisions if r['config']=='C_replay'}
        yield dict(dataset=name+'-live',unit='One labelled source workload in a controlled live capture',cases=cases,snort=snort,
                   captures=[dict(path=(base/'mixed-capture.pcap').relative_to(root).as_posix(),sha256=report['pcap_sha256'],
                                  run_ids=[case['run_id'] for case in cases])])


def compare_trials(spec,captures):
    """OR over all flows from each declared workload; no tuning on lab labels."""
    decisions=[];cases=[]
    for case in spec['cases']:
        run=case['run_id'];capture=next(c for c in captures if run in c['run_ids'])
        flows=[flow for flow in capture['flows'] if flow_for_source(flow,case['source_ip'],case.get('target'))]
        if not flows:raise ValueError(f'No supported flows for {run}')
        snort=spec['snort'][run]
        if snort['label']!=case['label'] or snort['scenario']!=case['scenario']:
            raise ValueError(f'Snort and manifest labels mismatch for {run}')
        ml=int(any(f['ml_predicted'] for f in flows));hybrid=int(bool(ml or snort['predicted']))
        cases.append(dict(run_id=run,scenario=case['scenario'],label=case['label'],flow_count=len(flows),
                          max_score=max(f['ml_score'] for f in flows),ml=ml,snort=snort['predicted'],hybrid=hybrid,
                          capture_path=capture['path'],flow_ids=[f['flow_id'] for f in flows]))
        for config,predicted in [('Snort_C',snort['predicted']),('ML_RF',ml),('Hybrid_OR',hybrid)]:
            decisions.append(dict(config=config,run_id=run,scenario=case['scenario'],label=case['label'],predicted=predicted))
    # Stable config ordering matches CSV and evaluation.
    decisions.sort(key=lambda r:(r['config'],r['run_id']))
    return dict(dataset=spec['dataset'],unit=spec['unit'],cases=cases,metrics=evaluation(decisions),
                scenarios=scenario_metrics(decisions)),decisions
