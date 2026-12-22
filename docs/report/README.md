# English course report

Final deliverable: [47-page PDF](Sentinel_Information_System_Security_Report_EN.pdf).

The report follows the supplied five-part structure: Introduction, Theoretical Basis, System Analysis and Design, Implementation, Conclusion. References and the original front-matter order follow the template. The two covers reuse the source PDF's vector border/logo and university/faculty text; project title, names, supervisor and date are replaced. Unprovided class information is omitted.

The template is `/home/tvphuoc/Downloads/Báo cáo đồ án chuyên ngành 1.pdf`; it remains unchanged. The builder reads it when rebuilding. Report tooling requires ReportLab, PyMuPDF and Pillow in the selected Python environment; it is separate from the app's locked dependencies.

```bash
.venv/bin/python docs/report/build_report.py
```

Real application screenshots are retained under `evidence/`. Desktop/live/mobile/evaluation images were captured by the actual Chromium E2E workflow (`npx playwright test`), with extra read-only views captured using `node docs/report/capture_evidence.cjs` against the running local app. The latter requires the retained `live-lab` dataset. The raw JSON dialog is expanded before capture. Crops only remove surrounding interface areas; they do not change displayed values. UI language is preserved as captured; report prose and captions are English.

The live and A/B measurements are the retained 30 November 2026 UTC experiments, independently revalidated by `make check` during report preparation. This report session did not perform a new live capture or rerun the benchmark. The marker SID is excluded from attack decisions. The constructed trial set is not production traffic.

Final checks: 47 rendered pages visually reviewed; exact team/instructor and absence of old cover names verified; all text within page bounds; 14 figure captions, 14 table captions, 14 web references; 70 PDF links including contents destinations and reference URLs. `manifest.json` records the final report, template and screenshot hashes. `page-map.json` maps physical pages to the Roman/Arabic labels.

The 47-page PDF is the layout-controlled artifact of the DOC-06 report.

## Subsequent deliverables and synchronized main report (22 December 2026)

- **Recommended primary submission:** [Sentinel_Snort_IDS_Report.docx](Sentinel_Snort_IDS_Report.docx) and [Sentinel_Snort_IDS_Report.pdf](Sentinel_Snort_IDS_Report.pdf) — synchronized with Section 3.6 and an updated Conclusion covering A/B, calibrated A/B/C holdout, 13-client concurrent mixed-live + CPU/RSS, and all 4 offline Hybrid ML stages (CICIDS2017, TCP gate, 192-workload adaptation + TreeSHAP, OOF Platt calibration + on-demand PCAP scoring). Regenerated via `sync_main_report.py` and LibreOffice.
- **Standalone experimental & ML update:** [Sentinel_Experiment_Update_EN.docx](Sentinel_Experiment_Update_EN.docx) and [Sentinel_Experiment_Update_EN.pdf](Sentinel_Experiment_Update_EN.pdf) — rebuilt from live JSON evidence by `build_experiment_addendum.py` for use alongside the earlier 47-page ReportLab PDF ([Sentinel_Information_System_Security_Report_EN.pdf](Sentinel_Information_System_Security_Report_EN.pdf)).
- **Synchronized 23-slide presentation:** [Sentinel_Snort_10min.pptx](../presentation/Sentinel_Snort_10min.pptx) and [PRESENTATION_SCRIPT.md](../PRESENTATION_SCRIPT.md) — updated via `docs/presentation/sync_slides.py` to match all final metrics and dashboard screenshots.
