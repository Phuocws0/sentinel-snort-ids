#!/usr/bin/env python3
"""Package source plus small verification artifacts; exclude runtime/private state."""
import os
import zipfile
from pathlib import Path

root=Path(__file__).resolve().parents[1];dest=root/'dist';dest.mkdir(exist_ok=True)
archive=dest/'sentinel-snort-lab.zip';pending=dest/'sentinel-snort-lab.pending.zip'
source_dirs={'.agents','.cursor','.github','backend','docs','frontend','lab','ml','samples','scripts','sensor','tests'}
source_files={'.gitignore','.windsurfrules','AGENTS.md','CLAUDE.md','GEMINI.md','IMPLEMENTATION_PLAN.md','Makefile','README.md','STATUS.md',
              'package.json','package-lock.json','playwright.config.cjs','pyproject.toml','requirements.txt','requirements-dev.txt','requirements.lock.txt','requirements-ml.txt'}
smoke_files={'alert_json.txt','config-check.log','generator.log','lab-fixtures.pcap','pcap-manifest.json','snort-run.log','snort-version.txt','verification.json'}
skip={'.git','.venv','__pycache__','.pytest_cache','dist','node_modules','tmp','.aws','.codex','data','output'}

def allowed(path):
    return path.is_file() and not path.is_symlink() and not path.name.startswith('.env') and '.sqlite' not in path.name and path.suffix not in ('.pem','.key','.pyc')

with zipfile.ZipFile(pending,'w',compression=zipfile.ZIP_DEFLATED) as z:
    for name in sorted(source_files):
        p=root/name
        if allowed(p):z.write(p,Path('sentinel-snort-lab')/name)
    for directory in sorted(source_dirs):
        for d,ds,fs in os.walk(root/directory):
            ds[:]=sorted(x for x in ds if x not in skip and not (Path(d)/x).is_symlink())
            for name in sorted(fs):
                p=Path(d)/name
                if allowed(p):z.write(p,Path('sentinel-snort-lab')/p.relative_to(root))
    for name in sorted(smoke_files):
        p=root/'output/sensor-smoke'/name
        if allowed(p) and p.stat().st_size<=1_000_000:z.write(p,Path('sentinel-snort-lab')/p.relative_to(root))
with zipfile.ZipFile(pending) as z:
    assert z.testzip() is None
    names=z.namelist()
    assert any(n.endswith('/AGENTS.md') for n in names)
    required={
        'sentinel-snort-lab/docs/EXPERIMENT_REPORT.md',
        'sentinel-snort-lab/docs/evidence/README.md',
        'sentinel-snort-lab/docs/evidence/live/live-capture.pcap',
        'sentinel-snort-lab/docs/evidence/benchmark/trials.csv',
        'sentinel-snort-lab/docs/evidence/ui/desktop-live-overview.png',
        'sentinel-snort-lab/docs/evidence/ui/mobile-measured-evaluation.png',
        'sentinel-snort-lab/docs/evidence/abc/report.json',
        'sentinel-snort-lab/docs/evidence/abc/trials.csv',
        'sentinel-snort-lab/docs/evidence/abc/rules/C_selected.rules',
        'sentinel-snort-lab/docs/evidence/ui/desktop-abc-evaluation.png',
        'sentinel-snort-lab/docs/evidence/ui/mobile-packet-evidence.png',
        'sentinel-snort-lab/docs/evidence/mixed/report.json',
        'sentinel-snort-lab/docs/evidence/mixed/mixed-capture.pcap',
        'sentinel-snort-lab/docs/evidence/mixed/resource-samples.json',
        'sentinel-snort-lab/docs/evidence/mixed/diagnostic-slow-scan.pcap',
        'sentinel-snort-lab/docs/evidence/mixed-repeat/report.json',
        'sentinel-snort-lab/docs/evidence/ui/desktop-mixed-evaluation.png',
        'sentinel-snort-lab/docs/report/Sentinel_Experiment_Update_EN.pdf',
        'sentinel-snort-lab/docs/report/Sentinel_Experiment_Update_EN.docx',
        'sentinel-snort-lab/docs/evidence/ml/public-report.json',
        'sentinel-snort-lab/docs/evidence/ml/lab-report.json',
        'sentinel-snort-lab/docs/evidence/ml/flow-predictions.json',
        'sentinel-snort-lab/docs/evidence/ui/desktop-ml-lab.png',
        'sentinel-snort-lab/docs/evidence/ui/mobile-ml-lab.png',
        'sentinel-snort-lab/docs/ML_EXPERIMENT.md',
        'sentinel-snort-lab/docs/ML_ENHANCED.md',
        'sentinel-snort-lab/docs/ML_ADAPTATION.md',
        'sentinel-snort-lab/docs/evidence/ml-adaptation/report.json',
        'sentinel-snort-lab/docs/evidence/ml-adaptation/shap.json',
        'sentinel-snort-lab/docs/evidence/ui/desktop-ml-adaptation.png',
        'sentinel-snort-lab/docs/evidence/ui/mobile-ml-adaptation.png',
        'sentinel-snort-lab/docs/evidence/ml-adaptation-pcaps/dataset.json',
        'sentinel-snort-lab/docs/evidence/ml-enhanced/public-report.json',
        'sentinel-snort-lab/docs/evidence/ml-enhanced/fusion-report.json',
        'sentinel-snort-lab/docs/evidence/ui/desktop-ml-enhanced.png',
        'sentinel-snort-lab/docs/evidence/ui/mobile-ml-enhanced.png',
        'sentinel-snort-lab/docs/evidence/ml-fusion-pcaps/fusion-holdout/cases/mixed.pcap',
        'sentinel-snort-lab/docs/report/Sentinel_Snort_IDS_Report.pdf',
        'sentinel-snort-lab/docs/report/Sentinel_Snort_IDS_Report.docx',
        'sentinel-snort-lab/docs/presentation/Sentinel_Snort_10min.pptx',
    }
    assert required<=set(names),f'Missing handoff evidence: {sorted(required-set(names))}'
    forbidden=[n for n in names if '/.venv/' in n or '/node_modules/' in n or '/tmp/' in n or '.sqlite' in n or
               n.startswith('sentinel-snort-lab/data/') or
               (n.startswith('sentinel-snort-lab/output/') and not n.startswith('sentinel-snort-lab/output/sensor-smoke/'))]
    assert not forbidden,f'Runtime/private files leaked into ZIP: {forbidden}'
os.replace(pending,archive)
print(f'{archive} · {archive.stat().st_size:,} bytes · {len(names)} files')
