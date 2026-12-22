"""Build the editable English experiment & Hybrid ML update from retained JSON evidence."""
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
ABC = json.loads((ROOT / 'evidence/abc/report.json').read_text())
MIXED = json.loads((ROOT / 'evidence/mixed/report.json').read_text())
ML_PUB = json.loads((ROOT / 'evidence/ml/public-report.json').read_text())
ML_ENH_PUB = json.loads((ROOT / 'evidence/ml-enhanced/public-report.json').read_text())
ML_ENH_FUS = json.loads((ROOT / 'evidence/ml-enhanced/fusion-report.json').read_text())
ML_ADAPT = json.loads((ROOT / 'evidence/ml-adaptation/report.json').read_text())
ML_SHAP = json.loads((ROOT / 'evidence/ml-adaptation/shap.json').read_text())
ML_CAL = json.loads((ROOT / 'evidence/ml-calibration/report.json').read_text())


def percent(value):
    return f'{value * 100:.1f}%' if value is not None else 'Undefined'


def percent2(value):
    return f'{value * 100:.2f}%' if value is not None else 'Undefined'


def table(doc, headers, rows, widths=None):
    result = doc.add_table(rows=1, cols=len(headers))
    result.style = 'Table Grid'
    if widths is None:
        if len(headers) == 9:
            widths = [3.2, 1.15, 1.15, 1.15, 1.15, 2.3, 2.3, 2.3, 2.3]
        elif len(headers) == 6:
            widths = [4.0, 2.6, 2.6, 2.6, 2.6, 2.6]
        else:
            widths = [17.0 / len(headers)] * len(headers)
    result.autofit = False
    for column, width in zip(result.columns, widths):
        column.width = Cm(width)
    for cell, value in zip(result.rows[0].cells, headers):
        cell.text = value
        shading = OxmlElement('w:shd')
        shading.set(qn('w:fill'), 'E6EDF3')
        cell._tc.get_or_add_tcPr().append(shading)
        for run in cell.paragraphs[0].runs:
            run.bold = True
    for row in rows:
        for cell, value in zip(result.add_row().cells, row):
            cell.text = str(value)
    for row in result.rows:
        for cell, width in zip(row.cells, widths):
            cell.width = Cm(width)
            for para in cell.paragraphs:
                para.paragraph_format.space_after = Pt(2.5)
                para.paragraph_format.space_before = Pt(2.5)
                for run in para.runs:
                    run.font.size = Pt(10)
    return result


def metrics_table(doc, configs):
    rows = [
        [
            m['config'],
            m['tp'],
            m['fp'],
            m['tn'],
            m['fn'],
            percent(m['precision']),
            percent(m['recall']),
            percent(m['f1']),
            percent(m['fpr']),
        ]
        for m in configs
    ]
    table(doc, ['Config', 'TP', 'FP', 'TN', 'FN', 'Precision', 'Recall', 'F1', 'FPR'], rows)


def add_cropped_figure(doc, path, crop_box, width_cm, caption_text):
    image = Image.open(path)
    if crop_box is not None:
        w, h = image.size
        box = (
            max(0, min(crop_box[0], w)),
            max(0, min(crop_box[1], h)),
            max(0, min(crop_box[2], w)),
            max(0, min(crop_box[3], h)),
        )
        image = image.crop(box)
    buffer = BytesIO()
    image.save(buffer, format='PNG')
    buffer.seek(0)
    para = doc.add_paragraph()
    para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    para.add_run().add_picture(buffer, width=Cm(width_cm))
    caption = doc.add_paragraph(caption_text)
    caption.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in caption.runs:
        run.italic = True
        run.font.size = Pt(9)


def main():
    doc = Document()
    section = doc.sections[0]
    section.page_width = Cm(21)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.0)
    section.bottom_margin = Cm(2.0)
    section.left_margin = Cm(2.0)
    section.right_margin = Cm(2.0)
    for name, size in [('Normal', 11), ('Title', 17), ('Heading 1', 13.5), ('Heading 2', 11.5)]:
        style = doc.styles[name]
        style.font.name = 'Times New Roman'
        style.font.size = Pt(size)
        style.font.color.rgb = RGBColor(0, 0, 0)
        for border in style._element.xpath('w:pPr/w:pBdr'):
            border.getparent().remove(border)
        fonts = style._element.get_or_add_rPr().rFonts
        for attr in ('asciiTheme', 'hAnsiTheme', 'eastAsiaTheme', 'cstheme'):
            fonts.attrib.pop(qn(f'w:{attr}'), None)
        if name != 'Normal':
            style.paragraph_format.space_before = Pt(7)
            style.paragraph_format.space_after = Pt(3)
    normal = doc.styles['Normal'].paragraph_format
    normal.space_after = Pt(4.5)
    normal.line_spacing = 1.08
    doc.styles['Title'].font.bold = True

    doc.add_paragraph('Sentinel Experimental & Hybrid ML Update', style='Title')
    doc.add_paragraph('Network Attack Analysis with Snort 3 IDS and Offline Hybrid ML | 22 December 2026')
    doc.add_paragraph('Trần Văn Phước (23IT217), Phạm Anh Quyền (23IT.B181), Nguyễn Trần Hà Tĩnh (23IT.B225) | Supervisor: Dr. Đặng Quang Hiển')
    doc.add_paragraph(
        'This update consolidates all verified measurements performed after the initial 44-trial A/B study: '
        '(1) calibrated Snort Configuration C on a 24-trial constructed holdout, (2) a 13-client concurrent live Docker '
        'experiment with CPU/RSS profiling, and (3) a four-stage offline Hybrid ML investigation covering CICIDS2017 Improved, '
        'TCP handshake gating, 192-workload domain adaptation with TreeSHAP, and leave-one-session-out OOF probability calibration.'
    )

    doc.add_heading('1  Calibrated Configuration C and Constructed Holdout (A/B/C)', level=1)
    doc.add_paragraph(
        f"Snort 3.10.0.0 evaluated four ICMP/SYN threshold candidates on {ABC['calibration_trials']} calibration PCAPs. "
        f"Configuration C froze the selected 30-packet/10-second rate threshold, enabled Snort 3's TCP port_scan inspector "
        f"(GID 122), and added HTTP query and POST body signatures before evaluating the {ABC['trials_per_config']}-trial "
        f"constructed holdout (12 positive, 12 benign)."
    )
    metrics_table(doc, ABC['metrics']['configs'])
    doc.add_paragraph(
        'Configuration C raised holdout F1 from 47.6% (B) to 88.9% with 100% recall and three benign false positives '
        '(legitimate HTTP burst, authorized scan, and code-like search).'
    )

    doc.add_heading('2  Concurrent Mixed-Live Experiment and Resource Profiling', level=1)
    r = MIXED['resources']
    c = MIXED['coverage']
    doc.add_paragraph(
        f"Thirteen pre-labelled clients ran concurrently on an internal Docker bridge (172.30.87.0/24). Snort C operated "
        f"passively while capturing {c['packets']} Ethernet/IPv4 frames with zero drops; B and C were then replayed offline "
        f"on the identical PCAP. Decision unit: one labelled source workload (7 attack, 6 benign)."
    )
    metrics_table(doc, MIXED['metrics']['configs'])
    table(doc, ['Measurement', 'Observed value'], [
        ['Peak overlapping client workloads', r['max_concurrent_clients']],
        ['Client workload span / capture rate', f"{r['workload_seconds']:.3f} s / {c['captured_frames_per_second']:.3f} frames/s"],
        ['Snort C mean CPU (one core) / peak RSS', f"{r['mean_cpu_percent_one_core']:.3f}% / {r['peak_rss_mib']:.3f} MiB"],
        ['Process samples / diagnostic slow-scan replay', f"{r['sample_count']} samples; isolated 22-frame replay: detected"],
    ], widths=[9.0, 8.0])
    add_cropped_figure(
        doc,
        ROOT / 'evidence/ui/desktop-mixed-evaluation.png',
        (274, 535, 1404, 1310),
        13.0,
        'Figure 1. Sentinel dashboard displaying mixed-live metrics, Snort C CPU/RSS profiling, and slow-scan diagnostic.',
    )

    doc.add_page_break()
    doc.add_heading('3  Offline Hybrid ML, Domain Adaptation, and TreeSHAP', level=1)
    xgb_res = next(x for x in ML_ENH_PUB['results'] if x['candidate'] == ML_ENH_PUB['selected'])
    doc.add_paragraph(
        f"To study whether flow-level ML complements Snort C, we trained tree models on CICIDS2017 Improved using a strict "
        f"day-separated split (Monday–Wednesday train, Thursday validation, Friday test of {ML_PUB['metrics']['n']:,} flows). "
        f"Random Forest (14 features) reached F1 {percent2(ML_PUB['metrics']['f1'])} on Friday flows, while engineered 26-feature "
        f"XGBoost ({ML_ENH_PUB['selected']}, selected on validation) achieved F1 {percent2(xgb_res['metrics']['f1'])} with FPR "
        f"{percent2(xgb_res['metrics']['fpr'])}. When transferred directly to Sentinel PCAPs, however, public-only models "
        f"suffered severe domain shift (F1 43.9% on the 48-workload lab holdout) because flow statistics cannot inspect HTTP payloads."
    )
    doc.add_paragraph(
        f"We therefore built a session-separated 192-workload PCAP dataset (6 train / 3 validation / 3 holdout sessions, "
        f"48 holdout workloads) and evaluated domain adaptation plus a TCP handshake gate that suppresses isolated SID 1000002 "
        f"alerts when every observed SYN handshake completes. On the 48-workload holdout:"
    )
    adapt_hold = next(d for d in ML_ADAPT['datasets'] if d['dataset'] == 'holdout')
    wanted = ['Snort_C', 'Snort_Gate', 'Public_Frozen', 'lab14', 'Hybrid_OR', 'Hybrid_Selected']
    metrics_table(doc, [next(m for m in adapt_hold['metrics']['configs'] if m['config'] == k) for k in wanted])
    top_shap = ', '.join(f"{item['feature']} ({item['mean_abs']:.3f})" for item in ML_SHAP['importance'][:4])
    doc.add_paragraph(
        f"Native XGBoost TreeSHAP (verified for log-odds additivity across all 48 holdout workloads) identified top contributors: "
        f"{top_shap}. On retrospective mixed-live captures, Snort+Gate reached F1 85.7% whereas uncalibrated adapted Hybrid "
        f"dropped to 70.6%, demonstrating that synthetic-lab training does not automatically generalize to live Docker traffic."
    )

    doc.add_heading('4  OOF Probability Calibration and Safe On-Demand PCAP Scoring', level=1)
    sel = ML_CAL['selected']
    doc.add_paragraph(
        f"To reduce single-flow outlier sensitivity and produce calibrated probabilities without touching holdout, we ran "
        f"6-fold leave-one-session-out OOF calibration over 24 combinations (lab14/lab26 × max/top2_mean/top3_mean/q75 × "
        f"raw/platt/isotonic) under a validation FPR ≤ 30% constraint. Validation selected {sel['model']} + {sel['aggregation']} "
        f"+ {sel['calibrator']} (TCP gate enabled, Hybrid threshold {sel['fusion_policy']['threshold']})."
    )
    cal_rows = []
    for ds in ML_CAL['datasets']:
        cal = ds['calibration']
        base_h = next(m for m in ds['metrics']['configs'] if m['config'] == 'Baseline_Hybrid')
        cal_h = next(m for m in ds['metrics']['configs'] if m['config'] == 'Calibrated_Hybrid')
        cal_rows.append([
            ds['dataset'],
            f"{cal['baseline_brier']:.4f} → {cal['calibrated_brier']:.4f}",
            f"{cal['baseline_ece']:.4f} → {cal['calibrated_ece']:.4f}",
            f"{percent(base_h['f1'])} → {percent(cal_h['f1'])}",
            f"{base_h['fp']}/{base_h['fn']} → {cal_h['fp']}/{cal_h['fn']}",
        ])
    table(
        doc,
        ['Dataset', 'Brier (raw → cal)', 'ECE (raw → cal)', 'Hybrid F1', 'FP/FN (raw → cal)'],
        cal_rows,
        widths=[3.4, 3.6, 3.4, 3.4, 3.2],
    )
    doc.add_paragraph(
        'Brier score improved on all five datasets, ECE fell sharply on ABC holdout (0.1306 → 0.0944), and Mixed-live Hybrid F1 '
        'rose from 70.6% to 73.7% (eliminating the remaining false negative). The dashboard ML Lab tab also provides safe on-demand '
        'PCAP scoring (POST /api/ml-score-capture) restricted strictly to SQLite-registered or allowlisted lab captures—never '
        'arbitrary browser paths—returning calibrated probabilities and top TreeSHAP contributors while keeping Snort C as the primary sensor.'
    )
    add_cropped_figure(
        doc,
        ROOT / 'evidence/ui/desktop-ml-adaptation.png',
        (260, 0, 1440, 820),
        13.0,
        'Figure 2. Sentinel ML Lab dashboard showing domain adaptation ablation and native TreeSHAP explanations.',
    )

    doc.core_properties.title = 'Sentinel Experimental & Hybrid ML Update'
    doc.core_properties.author = 'Sentinel project team'
    doc.save(ROOT / 'report/Sentinel_Experiment_Update_EN.docx')


if __name__ == '__main__':
    main()
