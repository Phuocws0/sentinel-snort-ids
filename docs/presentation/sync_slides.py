"""Append 3 matching-theme slides (Rule C + Mixed-live, Hybrid ML + Adaptation, Calibration + Scoring) before Thank You."""
from io import BytesIO
import json
from pathlib import Path

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
PPTX_PATH = ROOT / 'presentation/Sentinel_Snort_10min.pptx'

ABC = json.loads((ROOT / 'evidence/abc/report.json').read_text())
MIXED = json.loads((ROOT / 'evidence/mixed/report.json').read_text())
ML_ENH = json.loads((ROOT / 'evidence/ml-enhanced/public-report.json').read_text())
ML_ADAPT = json.loads((ROOT / 'evidence/ml-adaptation/report.json').read_text())
ML_SHAP = json.loads((ROOT / 'evidence/ml-adaptation/shap.json').read_text())
ML_CAL = json.loads((ROOT / 'evidence/ml-calibration/report.json').read_text())

BG = RGBColor(0x0B, 0x12, 0x20)
CARD = RGBColor(0x13, 0x1E, 0x33)
BORDER = RGBColor(0x23, 0x34, 0x52)
MINT = RGBColor(0x6D, 0xE0, 0xBB)
WHITE = RGBColor(0xF4, 0xF7, 0xFB)
SLATE = RGBColor(0xA6, 0xB6, 0xC9)
MUTED = RGBColor(0x7D, 0x90, 0xA8)
HEADER_BG = RGBColor(0x1A, 0x2A, 0x45)
ROW_ALT = RGBColor(0x0F, 0x18, 0x29)
HIGHLIGHT = RGBColor(0x16, 0x32, 0x3A)


def pct(v):
    return f'{v * 100:.1f}%' if v is not None else '—'


def style_slide(slide, eyebrow, title, subtitle, page_label):
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = BG

    # Eyebrow
    tb = slide.shapes.add_textbox(Inches(0.62), Inches(0.35), Inches(8.0), Inches(0.28))
    p = tb.text_frame.paragraphs[0]
    r = p.add_run()
    r.text = eyebrow
    r.font.name = 'Inter'
    r.font.size = Pt(10)
    r.font.bold = True
    r.font.color.rgb = MINT

    # Top-right tag
    tr = slide.shapes.add_textbox(Inches(10.0), Inches(0.35), Inches(2.7), Inches(0.28))
    p = tr.text_frame.paragraphs[0]
    p.alignment = PP_ALIGN.RIGHT
    r = p.add_run()
    r.text = f'SNORT 3  /  IDS LAB  ·  {page_label}'
    r.font.name = 'Inter'
    r.font.size = Pt(9.5)
    r.font.color.rgb = MUTED

    # Title
    tt = slide.shapes.add_textbox(Inches(0.62), Inches(0.68), Inches(12.1), Inches(0.60))
    p = tt.text_frame.paragraphs[0]
    r = p.add_run()
    r.text = title
    r.font.name = 'Inter'
    r.font.size = Pt(27)
    r.font.bold = True
    r.font.color.rgb = WHITE

    # Subtitle
    st = slide.shapes.add_textbox(Inches(0.62), Inches(1.30), Inches(12.1), Inches(0.36))
    p = st.text_frame.paragraphs[0]
    r = p.add_run()
    r.text = subtitle
    r.font.name = 'Inter'
    r.font.size = Pt(13)
    r.font.color.rgb = SLATE


def add_card(slide, left, top, width, height, heading=None):
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    shape.adjustments[0] = 0.04
    shape.fill.solid()
    shape.fill.fore_color.rgb = CARD
    shape.line.color.rgb = BORDER
    shape.line.width = Pt(1)
    if heading:
        tb = slide.shapes.add_textbox(Inches(left + 0.2), Inches(top + 0.14), Inches(width - 0.4), Inches(0.32))
        p = tb.text_frame.paragraphs[0]
        r = p.add_run()
        r.text = heading
        r.font.name = 'Inter'
        r.font.size = Pt(12.5)
        r.font.bold = True
        r.font.color.rgb = MINT
    return shape


def add_bullets(slide, left, top, width, height, items, font_size=11.5):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    for i, text in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(6)
        r = p.add_run()
        r.text = f'•  {text}'
        r.font.name = 'Inter'
        r.font.size = Pt(font_size)
        r.font.color.rgb = WHITE


def add_table(slide, left, top, width, height, headers, rows, highlight_rows=()):
    tbl_shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(left), Inches(top), Inches(width), Inches(height))
    tbl = tbl_shape.table
    for c, h in enumerate(headers):
        cell = tbl.cell(0, c)
        cell.fill.solid()
        cell.fill.fore_color.rgb = HEADER_BG
        p = cell.text_frame.paragraphs[0]
        p.alignment = PP_ALIGN.LEFT if c == 0 else PP_ALIGN.CENTER
        r = p.add_run()
        r.text = str(h)
        r.font.name = 'Inter'
        r.font.size = Pt(10)
        r.font.bold = True
        r.font.color.rgb = MINT
    for r_idx, row in enumerate(rows):
        bg = HIGHLIGHT if r_idx in highlight_rows else (ROW_ALT if r_idx % 2 else CARD)
        for c, val in enumerate(row):
            cell = tbl.cell(r_idx + 1, c)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT if c == 0 else PP_ALIGN.CENTER
            r = p.add_run()
            r.text = str(val)
            r.font.name = 'Inter'
            r.font.size = Pt(10)
            r.font.bold = r_idx in highlight_rows
            r.font.color.rgb = WHITE
    return tbl


def add_cropped_image(slide, img_path, crop_box, left, top, width, max_height=None):
    img = Image.open(img_path)
    if crop_box:
        w, h = img.size
        img = img.crop((max(0, crop_box[0]), max(0, crop_box[1]), min(w, crop_box[2]), min(h, crop_box[3])))
    buf = BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    aspect = img.height / img.width
    calc_h = width * aspect
    if max_height is not None and calc_h > max_height:
        return slide.shapes.add_picture(buf, Inches(left), Inches(top), height=Inches(max_height))
    return slide.shapes.add_picture(buf, Inches(left), Inches(top), width=Inches(width))


def remove_slide(prs, index):
    slides = prs.slides._sldIdLst
    rId = slides[index].rId
    prs.part.drop_rel(rId)
    slides.remove(slides[index])


def move_slide(prs, old_index, new_index):
    slides = prs.slides._sldIdLst
    el = slides[old_index]
    slides.remove(el)
    slides.insert(new_index, el)


def main():
    prs = Presentation(PPTX_PATH)
    # Remove previously generated extended slides so script is cleanly re-runnable
    markers = (
        'CALIBRATED RULE C & CONCURRENT MIXED-LIVE',
        'OFFLINE HYBRID ML & DOMAIN ADAPTATION',
        'CALIBRATION, EXPLAINABILITY & ON-DEMAND SCORING',
    )
    to_remove = [
        i for i, s in enumerate(prs.slides)
        if any(sh.has_text_frame and any(m in sh.text for m in markers) for sh in s.shapes)
    ]
    for idx in reversed(to_remove):
        remove_slide(prs, idx)

    blank = prs.slide_layouts[6]

    # --- New Slide A: Calibrated Rule C & Concurrent Mixed-Live ---
    s1 = prs.slides.add_slide(blank)
    style_slide(
        s1,
        'CALIBRATED RULE C & CONCURRENT MIXED-LIVE',
        'Calibrated Rule C lifts F1 to 88.9% holdout and 80.0% mixed-live',
        'Snort 3 port_scan inspector + HTTP query/body signatures evaluated on 24 holdout trials and 13 concurrent Docker clients.',
        '20 / 23',
    )
    add_card(s1, 0.62, 1.85, 6.35, 2.35, 'A/B/C Constructed Holdout (24 trials/config)')
    abc_rows = [
        [m['config'], f"{m['tp']}/{m['fp']}/{m['tn']}/{m['fn']}", pct(m['recall']), pct(m['f1']), pct(m['fpr'])]
        for m in ABC['metrics']['configs']
    ]
    add_table(s1, 0.80, 2.32, 6.00, 1.65, ['Config', 'TP/FP/TN/FN', 'Recall', 'F1', 'FPR'], abc_rows, highlight_rows=(2,))

    add_card(s1, 0.62, 4.38, 6.35, 2.70, '13-Client Mixed-Live (990 frames, 0 drops)')
    mix_rows = [
        [m['config'], f"{m['tp']}/{m['fp']}/{m['tn']}/{m['fn']}", pct(m['recall']), pct(m['f1']), pct(m['fpr'])]
        for m in MIXED['metrics']['configs']
    ]
    add_table(s1, 0.80, 4.85, 6.00, 1.50, ['Config', 'TP/FP/TN/FN', 'Recall', 'F1', 'FPR'], mix_rows, highlight_rows=(1, 2))
    r = MIXED['resources']
    add_bullets(
        s1,
        0.80,
        6.45,
        6.00,
        0.55,
        [f"Snort C: {r['mean_cpu_percent_one_core']:.3f}% 1-core CPU · {r['peak_rss_mib']:.2f} MiB peak RSS · isolated 22-frame slow-scan detected."],
        font_size=10,
    )

    add_card(s1, 7.20, 1.85, 5.52, 5.23, 'Actual Dashboard · Mixed-Live & CPU/RSS Evidence')
    add_cropped_image(s1, ROOT / 'evidence/ui/desktop-mixed-evaluation.png', (274, 535, 1404, 1310), 7.38, 2.38, 5.16)
    add_bullets(
        s1,
        7.38,
        6.08,
        5.16,
        0.90,
        [
            'Independent repeat (989 frames) reproduced identical 39-row trial CSV.',
            'Slow scan missed in mixed traffic but detected when replayed alone.',
        ],
        font_size=10.5,
    )

    # --- New Slide B: Offline Hybrid ML & Domain Adaptation ---
    s2 = prs.slides.add_slide(blank)
    style_slide(
        s2,
        'OFFLINE HYBRID ML & DOMAIN ADAPTATION',
        'Hybrid ML + TCP Gate reaches 88.5% holdout F1',
        'Public CICIDS2017 models suffer domain shift on lab PCAPs; session-separated adaptation and TCP gating close the gap.',
        '21 / 23',
    )
    add_card(s2, 0.62, 1.85, 6.35, 1.85, 'Public Dataset vs. Lab Domain Shift')
    xgb = next(x for x in ML_ENH['results'] if x['candidate'] == ML_ENH['selected'])
    add_bullets(
        s2,
        0.80,
        2.32,
        6.00,
        1.25,
        [
            f"CICIDS2017 Improved (547,262 Friday flows): XGBoost 26f F1 = {xgb['metrics']['f1']*100:.2f}%, FPR = {xgb['metrics']['fpr']*100:.2f}%.",
            'Direct transfer to 48 lab workloads drops to F1 = 43.9% (no HTTP payload visibility).',
            'TCP Handshake Gate suppresses isolated SID 1000002 when all SYN handshakes complete.',
        ],
        font_size=10.5,
    )

    add_card(s2, 0.62, 3.88, 6.35, 3.20, '48-Workload Holdout Ablation (192-workload dataset)')
    hold = next(d for d in ML_ADAPT['datasets'] if d['dataset'] == 'holdout')
    names = {'Snort_C': 'Snort C', 'Snort_Gate': 'Snort + TCP Gate', 'Public_Frozen': 'Public XGB (frozen)', 'lab14': 'Lab XGB 14f', 'Hybrid_Selected': 'Hybrid Gate + ML'}
    adapt_rows = []
    for k, lbl in names.items():
        m = next(x for x in hold['metrics']['configs'] if x['config'] == k)
        adapt_rows.append([lbl, f"{m['tp']}/{m['fp']}/{m['tn']}/{m['fn']}", pct(m['recall']), pct(m['f1']), pct(m['fpr'])])
    add_table(s2, 0.80, 4.35, 6.00, 2.55, ['Method', 'TP/FP/TN/FN', 'Recall', 'F1', 'FPR'], adapt_rows, highlight_rows=(4,))

    add_card(s2, 7.20, 1.85, 5.52, 5.23, 'Actual Dashboard · ML Lab Adaptation & TreeSHAP')
    add_cropped_image(s2, ROOT / 'evidence/ui/desktop-ml-adaptation.png', (270, 95, 1420, 740), 7.38, 2.38, 5.16, max_height=3.20)
    add_bullets(
        s2,
        7.38,
        5.82,
        5.16,
        1.15,
        [
            'Strict session split: 6 train / 3 validation / 3 holdout sessions (no leakage).',
            'Native XGBoost TreeSHAP verified for exact log-odds additivity on all 48 cases.',
        ],
        font_size=10.5,
    )

    # --- New Slide C: Calibration, TreeSHAP & Safe On-Demand Scoring ---
    s3 = prs.slides.add_slide(blank)
    style_slide(
        s3,
        'CALIBRATION, EXPLAINABILITY & ON-DEMAND SCORING',
        'OOF Platt calibration improves Brier on all 5 datasets',
        '6-fold leave-one-session-out OOF calibration + q75 aggregation selected on validation (FPR ≤ 30%); safe PCAP scoring in UI.',
        '22 / 23',
    )
    add_card(s3, 0.62, 1.85, 6.55, 3.15, 'Probability Calibration (lab14 + q75 + Platt)')
    cal_rows = []
    for ds in ML_CAL['datasets']:
        cal = ds['calibration']
        bh = next(m for m in ds['metrics']['configs'] if m['config'] == 'Baseline_Hybrid')
        ch = next(m for m in ds['metrics']['configs'] if m['config'] == 'Calibrated_Hybrid')
        cal_rows.append([
            ds['dataset'],
            f"{cal['baseline_brier']:.4f} → {cal['calibrated_brier']:.4f}",
            f"{cal['baseline_ece']:.4f} → {cal['calibrated_ece']:.4f}",
            f"{pct(bh['f1'])} → {pct(ch['f1'])}",
        ])
    add_table(s3, 0.80, 2.32, 6.20, 2.50, ['Dataset', 'Brier (raw→cal)', 'ECE (raw→cal)', 'Hybrid F1'], cal_rows, highlight_rows=(1, 3))

    add_card(s3, 0.62, 5.18, 6.55, 1.90, 'Top Native TreeSHAP Contributors (48 Holdout)')
    top4 = [f"{it['feature']}: mean |SHAP| = {it['mean_abs']:.3f}" for it in ML_SHAP['importance'][:4]]
    add_bullets(s3, 0.80, 5.62, 6.20, 1.35, top4, font_size=10.5)

    add_card(s3, 7.40, 1.85, 5.32, 2.45, 'Safe On-Demand PCAP Scoring (Dashboard)')
    add_bullets(
        s3,
        7.58,
        2.32,
        4.96,
        1.85,
        [
            'POST /api/ml-score-capture scores only SQLite-registered or allowlisted lab PCAPs.',
            'Rejects arbitrary browser paths (422) and verifies model SHA-256 before inference.',
            'Returns calibrated probability + top TreeSHAP features per workload.',
        ],
        font_size=10.5,
    )

    add_card(s3, 7.40, 4.48, 5.32, 2.60, 'Honest Domain-Shift Finding')
    add_bullets(
        s3,
        7.58,
        4.95,
        4.96,
        1.95,
        [
            'On retrospective live Docker traffic (mixed-live), Snort+Gate (85.7% F1) still beats calibrated Hybrid (73.7% F1).',
            'Therefore Snort C remains the authoritative passive IDS; ML serves as verified offline analysis.',
            'All 9 evidence suites + 49 pytest + 7 DOM tests PASS.',
        ],
        font_size=10.5,
    )

    # Reorder: move the 3 new slides (currently indices 20, 21, 22) right before the old Slide 20 (index 19, Thank you)
    # Original order: 0..18, 19(ThankYou), 20(s1), 21(s2), 22(s3)
    # Desired order:  0..18, 20(s1), 21(s2), 22(s3), 19(ThankYou)
    move_slide(prs, 19, 22)

    prs.save(PPTX_PATH)
    print(f'Saved updated deck with {len(prs.slides)} slides to {PPTX_PATH}')


if __name__ == '__main__':
    main()
