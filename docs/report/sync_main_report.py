"""Synchronize Sentinel_Snort_IDS_Report.docx with all final A/B/C, mixed-live, and Hybrid ML results."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
REPORT_DOCX = ROOT / 'report/Sentinel_Snort_IDS_Report.docx'

ABC = json.loads((ROOT / 'evidence/abc/report.json').read_text())
MIXED = json.loads((ROOT / 'evidence/mixed/report.json').read_text())
ML_PUB = json.loads((ROOT / 'evidence/ml/public-report.json').read_text())
ML_ENH_PUB = json.loads((ROOT / 'evidence/ml-enhanced/public-report.json').read_text())
ML_ADAPT = json.loads((ROOT / 'evidence/ml-adaptation/report.json').read_text())
ML_SHAP = json.loads((ROOT / 'evidence/ml-adaptation/shap.json').read_text())
ML_CAL = json.loads((ROOT / 'evidence/ml-calibration/report.json').read_text())

MARKER = '3.6.  Extended Experiments: Calibrated Rule C, Mixed-Live & Hybrid ML'


def pct(v):
    return f'{v * 100:.1f}%' if v is not None else 'Undefined'


def pct2(v):
    return f'{v * 100:.2f}%' if v is not None else 'Undefined'


def insert_paragraph_before(anchor, text='', bold=False, italic=False, size_pt=13, align=None, space_before=0, space_after=6):
    p = anchor.insert_paragraph_before()
    if align is not None:
        p.alignment = align
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = 1.15
    if text:
        run = p.add_run(text)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(size_pt)
        run.bold = bold
        run.italic = italic
        run.font.color.rgb = RGBColor(0, 0, 0)
    return p


def insert_table_before(doc, anchor, headers, rows, widths):
    tbl = doc.add_table(rows=1, cols=len(headers))
    tbl.style = 'Table Grid'
    tbl.autofit = False
    for col, w in zip(tbl.columns, widths):
        col.width = Cm(w)
    for cell, val in zip(tbl.rows[0].cells, headers):
        cell.text = val
        shd = OxmlElement('w:shd')
        shd.set(qn('w:fill'), 'E6EDF3')
        cell._tc.get_or_add_tcPr().append(shd)
        for run in cell.paragraphs[0].runs:
            run.bold = True
    for r in rows:
        for cell, val in zip(tbl.add_row().cells, r):
            cell.text = str(val)
    for row in tbl.rows:
        for cell, w in zip(row.cells, widths):
            cell.width = Cm(w)
            for p in cell.paragraphs:
                p.paragraph_format.space_before = Pt(2)
                p.paragraph_format.space_after = Pt(2)
                for run in p.runs:
                    run.font.name = 'Times New Roman'
                    run.font.size = Pt(10)
    anchor._p.addprevious(tbl._tbl)
    return tbl


def insert_image_before(anchor, path, crop_box, width_cm, caption):
    img = Image.open(path)
    if crop_box:
        w, h = img.size
        img = img.crop((max(0, crop_box[0]), max(0, crop_box[1]), min(w, crop_box[2]), min(h, crop_box[3])))
    buf = BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    p = anchor.insert_paragraph_before()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(2)
    p.add_run().add_picture(buf, width=Cm(width_cm))
    insert_paragraph_before(anchor, caption, italic=True, size_pt=10.5, align=WD_ALIGN_PARAGRAPH.CENTER, space_before=0, space_after=8)


def main():
    doc = Document(REPORT_DOCX)
    if any(MARKER in p.text for p in doc.paragraphs):
        print('Section 3.6 already present in Sentinel_Snort_IDS_Report.docx; skipping duplicate insertion.')
        return

    # 1. Add Section 3.6 entry to TOC right before "Conclusion" TOC line.
    for p in doc.paragraphs[:120]:
        if p.text.strip().startswith('Conclusion\t'):
            toc_p = p.insert_paragraph_before()
            toc_p.paragraph_format.space_before = p.paragraph_format.space_before
            toc_p.paragraph_format.space_after = p.paragraph_format.space_after
            run = toc_p.add_run('3.6.  Extended Experiments: Calibrated Rule C, Mixed-Live & Hybrid ML\t35')
            run.font.name = 'Times New Roman'
            run.font.size = Pt(12)
            break

    # 2. Locate main body CONCLUSION heading.
    anchor = None
    for p in doc.paragraphs[300:]:
        if p.text.strip() == 'CONCLUSION':
            anchor = p
            break
    if anchor is None:
        raise RuntimeError('Could not find CONCLUSION heading in Sentinel_Snort_IDS_Report.docx')

    insert_paragraph_before(anchor, MARKER, bold=True, size_pt=14, space_before=12, space_after=6)
    insert_paragraph_before(
        anchor,
        'Following the initial 44-trial A/B baseline study, three additional controlled evaluations were conducted '
        'on 22 December 2026 to address false negatives (slow scans and HTTP POST/alternate payloads), concurrent '
        'live traffic behavior, and offline Hybrid ML integration. All artifacts are cryptographically verified by '
        'make verify-evidence.',
    )

    # 3.6.1 A/B/C Calibrated Holdout
    insert_paragraph_before(anchor, '3.6.1.  Calibrated Snort Configuration C (A/B/C Holdout)', bold=True, size_pt=13, space_before=8, space_after=4)
    insert_paragraph_before(
        anchor,
        f"Configuration C tuned ICMP/SYN detection thresholds on {ABC['calibration_trials']} dedicated calibration PCAPs "
        f"(selecting 30 matches per 10 seconds), enabled Snort 3's TCP port_scan inspector (GID 122), and added HTTP query "
        f"and client-body signatures before evaluating an untouched {ABC['trials_per_config']}-trial holdout (12 positive, 12 benign).",
    )
    abc_rows = [
        [m['config'], m['tp'], m['fp'], m['tn'], m['fn'], pct(m['precision']), pct(m['recall']), pct(m['f1']), pct(m['fpr'])]
        for m in ABC['metrics']['configs']
    ]
    insert_table_before(
        doc,
        anchor,
        ['Config', 'TP', 'FP', 'TN', 'FN', 'Precision', 'Recall', 'F1', 'FPR'],
        abc_rows,
        [3.1, 1.1, 1.1, 1.1, 1.1, 2.2, 2.2, 2.2, 2.2],
    )

    # 3.6.2 Concurrent Mixed-Live
    r = MIXED['resources']
    c = MIXED['coverage']
    insert_paragraph_before(anchor, '3.6.2.  Concurrent Mixed-Live Capture and Resource Profiling', bold=True, size_pt=13, space_before=10, space_after=4)
    insert_paragraph_before(
        anchor,
        f"Thirteen labelled clients operated concurrently on an internal Docker bridge (172.30.87.0/24), yielding "
        f"{c['packets']} captured Ethernet/IPv4 frames with zero AF_PACKET drops (independent repeat: 989 frames with "
        f"byte-identical workload decisions). Snort C averaged {r['mean_cpu_percent_one_core']:.3f}% of one CPU core and "
        f"peaked at {r['peak_rss_mib']:.3f} MiB RSS across {r['sample_count']} samples. Both C live and C replay achieved "
        f"F1 80.0% versus 50.0% for B replay, while exposing a context-dependent slow-scan miss (detected when its 22 frames "
        f"were replayed in isolation).",
    )
    mixed_rows = [
        [m['config'], m['tp'], m['fp'], m['tn'], m['fn'], pct(m['precision']), pct(m['recall']), pct(m['f1']), pct(m['fpr'])]
        for m in MIXED['metrics']['configs']
    ]
    insert_table_before(
        doc,
        anchor,
        ['Config', 'TP', 'FP', 'TN', 'FN', 'Precision', 'Recall', 'F1', 'FPR'],
        mixed_rows,
        [3.1, 1.1, 1.1, 1.1, 1.1, 2.2, 2.2, 2.2, 2.2],
    )
    insert_image_before(
        anchor,
        ROOT / 'evidence/ui/desktop-mixed-evaluation.png',
        (274, 535, 1404, 1310),
        13.5,
        'Figure 3.13: Sentinel dashboard showing concurrent mixed-live metrics, CPU/RSS profiling, and slow-scan diagnostic.',
    )

    # 3.6.3 Offline Hybrid ML, Domain Adaptation, Calibration & On-Demand Scoring
    xgb_res = next(x for x in ML_ENH_PUB['results'] if x['candidate'] == ML_ENH_PUB['selected'])
    adapt_hold = next(d for d in ML_ADAPT['datasets'] if d['dataset'] == 'holdout')
    sel = ML_CAL['selected']
    insert_paragraph_before(anchor, '3.6.3.  Offline Hybrid ML, Domain Adaptation, TreeSHAP & Calibration', bold=True, size_pt=13, space_before=10, space_after=4)
    insert_paragraph_before(
        anchor,
        f"An optional offline ML pipeline was evaluated alongside Snort C without altering the passive sensor core. "
        f"On CICIDS2017 Improved (strict day-separated split, {ML_PUB['metrics']['n']:,} Friday test flows), 26-feature "
        f"XGBoost ({ML_ENH_PUB['selected']}) achieved F1 {pct2(xgb_res['metrics']['f1'])} (FPR {pct2(xgb_res['metrics']['fpr'])}), "
        f"yet dropped to F1 43.9% on Sentinel lab PCAPs due to domain shift and lack of HTTP payload visibility. "
        f"Adapting XGBoost on a session-separated 192-workload PCAP dataset (96 train / 48 validation / 48 holdout) and "
        f"combining it with a TCP handshake gate raised 48-workload holdout F1 from 77.3% (Snort C) to 88.5% (Recall 95.8%). "
        f"Native TreeSHAP explanations verified exact log-odds additivity across all 48 holdout workloads.",
    )
    wanted = ['Snort_C', 'Snort_Gate', 'Public_Frozen', 'lab14', 'Hybrid_OR', 'Hybrid_Selected']
    adapt_rows = [
        [m['config'], m['tp'], m['fp'], m['tn'], m['fn'], pct(m['precision']), pct(m['recall']), pct(m['f1']), pct(m['fpr'])]
        for k in wanted
        for m in [next(x for x in adapt_hold['metrics']['configs'] if x['config'] == k)]
    ]
    insert_table_before(
        doc,
        anchor,
        ['Method (48 holdout)', 'TP', 'FP', 'TN', 'FN', 'Precision', 'Recall', 'F1', 'FPR'],
        adapt_rows,
        [3.3, 1.05, 1.05, 1.05, 1.05, 2.2, 2.2, 2.2, 2.2],
    )
    insert_paragraph_before(
        anchor,
        f"Finally, 6-fold leave-one-session-out OOF probability calibration and workload aggregation selected "
        f"{sel['model']} + {sel['aggregation']} + {sel['calibrator']} under a validation FPR ≤ 30% constraint. "
        f"Brier score improved across all five evaluation sets (Holdout 0.1505 → 0.1487; ABC holdout 0.2106 → 0.2064, "
        f"ECE 0.1306 → 0.0944; Mixed-live 0.4384 → 0.4371 with Hybrid F1 rising from 70.6% to 73.7%). Because Snort+Gate "
        f"(85.7% F1) still outperformed adapted Hybrid on live Docker traffic, Snort C remains the operational sensor while "
        f"the dashboard ML Lab tab exposes verified offline research tables and safe on-demand PCAP scoring "
        f"(POST /api/ml-score-capture, restricted to registered or allowlisted captures).",
    )
    insert_image_before(
        anchor,
        ROOT / 'evidence/ui/desktop-ml-adaptation.png',
        (260, 0, 1440, 820),
        13.5,
        'Figure 3.14: Sentinel ML Lab tab showing domain adaptation ablation, TreeSHAP contributions, and calibration results.',
    )

    # 3. Append a concise summary paragraph right after CONCLUSION heading's intro so Conclusion reflects final scope.
    for i, p in enumerate(doc.paragraphs):
        if p.text.strip() == 'REFERENCES':
            insert_paragraph_before(
                p,
                'Extended Validation Summary (22 December 2026): Beyond the initial A/B baseline, calibrated Snort Configuration C '
                'improved constructed holdout F1 from 47.6% to 88.9% and concurrent 13-client mixed-live F1 from 50.0% to 80.0% '
                'at 1.756% mean single-core CPU and 49.238 MiB peak RSS. Offline Hybrid ML experiments with TCP handshake gating, '
                '192-workload domain adaptation, native TreeSHAP, and OOF Platt calibration reached 88.5% F1 on synthetic holdout '
                'and improved Brier scores across all five test sets, while honestly documenting live-traffic domain shift so Snort C '
                'remains the authoritative passive sensor.',
                space_before=6,
                space_after=8,
            )
            break

    doc.save(REPORT_DOCX)
    print('Updated', REPORT_DOCX)


if __name__ == '__main__':
    main()
