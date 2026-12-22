"""Offline trial-level decisions over frozen model scores and actual Snort alerts."""
from backend.analysis import evaluation, scenario_metrics
from backend.packets import read_pcap, handshake_summary
from ml.features import flow_for_source
from ml.lab_evaluation import inputs, digest
from backend.parsers import parse_evaluation
import json

ATTACK_RULES={'1:1000001','1:1000002','1:1000003','1:1000004',
              '1:1000010','1:1000011','1:1000012','1:1000013','1:1000014','1:1000015','122:1','122:5'}
THRESHOLDS=(.30,.50,.70,.85,.95,.99,1.01)


def fresh_input(root,split,base):
    directory=base/split
    manifest=json.loads((directory/'manifest.json').read_text())
    return dict(dataset=split,unit='One source workload in constructed concurrent PCAP',cases=manifest['cases'],
                snort={r['run_id']:r for r in parse_evaluation((directory/'snort-trials.csv').read_text())},
                captures=[dict(path=(directory/manifest['pcap_file']).relative_to(root).as_posix(),
                               sha256=manifest['pcap_sha256'],run_ids=[c['run_id'] for c in manifest['cases']])],
                alerts=directory/'Snort_C/alert_json.txt')


def historical_inputs(root):
    paths=('abc/holdout/C_improved','mixed/C_replay','mixed-repeat/C_replay')
    for spec,path in zip(inputs(root),paths):
        yield dict(spec,alerts=root/'docs/evidence'/path/'alert_json.txt')


def gate_eligible(rules,handshake):
    return rules==['1:1000002'] and handshake['syn_attempts']>0 and handshake['completed_handshakes']==handshake['syn_attempts']


def trial_facts(root,spec,captures):
    alerts=[json.loads(line) for line in spec['alerts'].read_text().splitlines() if line.strip()]
    packets_by_path={c['path']:read_pcap((root/c['path']).read_bytes())[1] for c in captures}
    facts=[]
    for case in spec['cases']:
        run=case['run_id'];source=case['source_ip'];target=case.get('target')
        c=next(c for c in captures if run in c['run_ids'])
        flows=[f for f in c['flows'] if flow_for_source(f,source,target)]
        if not flows:raise ValueError(f'No supported flows: {run}')
        # ABC trials have one peer and omit target in their manifest.
        if target is None:
            peers={f['dst_ip'] if f['src_ip']==source else f['src_ip'] for f in flows}
            if len(peers)!=1:raise ValueError(f'Ambiguous target: {run}')
            target=peers.pop()
        pair=[p for p in packets_by_path[c['path']] if (p['src_ip'],p['dst_ip']) in ((source,target),(target,source))]
        hs=handshake_summary(pair,source,target)
        rules=sorted({a['rule'].rsplit(':',1)[0] for a in alerts if a.get('src_addr')==source and
                      (case.get('target') is None or a.get('dst_addr')==target) and a['rule'].rsplit(':',1)[0] in ATTACK_RULES})
        snort=spec['snort'][run]
        if bool(rules)!=bool(snort['predicted']) or (snort['label'],snort['scenario'])!=(case['label'],case['scenario']):
            raise ValueError(f'Alert/manifest mismatch: {run}')
        facts.append(dict(run_id=run,scenario=case['scenario'],label=case['label'],snort=snort['predicted'],
                          max_score=max(f['ml_score'] for f in flows),flow_count=len(flows),rules=rules,
                          handshake=hs,gate_eligible=gate_eligible(rules,hs),capture_path=c['path']))
    return facts


def gated_decision(fact,threshold,gate):
    retained=fact['snort'] and not (gate and fact['gate_eligible'])
    return int(bool(retained or fact['max_score']>=threshold))


def evaluate_policy(facts,threshold,gate):
    rows=[dict(config='candidate',run_id=f['run_id'],scenario=f['scenario'],label=f['label'],
               predicted=gated_decision(f,threshold,gate)) for f in facts]
    return evaluation(rows)['configs'][0]


def calibrate(facts,public_threshold):
    grid=[dict(threshold=t,gate=g,metrics=evaluate_policy(facts,t,g))
          for g in (False,True) for t in sorted(set(THRESHOLDS+(public_threshold,)))]
    def rank(x):
        m=x['metrics']
        return (m['f1'] or 0,-m['fpr'],m['recall'] or 0,x['threshold'],x['gate'])
    return max(grid,key=rank),grid


def compare(facts,public_threshold,policy):
    rows=[];cases=[]
    for f in facts:
        ml=int(f['max_score']>=public_threshold)
        preds=dict(Snort_C=f['snort'],ML_Enhanced=ml,Hybrid_OR=int(bool(ml or f['snort'])),
                   Hybrid_Tuned=gated_decision(f,policy['threshold'],policy['gate']))
        cases.append(dict(f,decisions=preds))
        rows.extend(dict(config=k,run_id=f['run_id'],scenario=f['scenario'],label=f['label'],predicted=v)
                    for k,v in preds.items())
    return dict(cases=cases,metrics=evaluation(rows),scenarios=scenario_metrics(rows))
