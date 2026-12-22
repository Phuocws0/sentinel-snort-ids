# Evidence index

These files are retained outputs from the project-run Snort/container and real
Chromium tests. They are not dashboard demo fixtures. Recompute their hashes,
PCAP packet counts, A/B predictions and metrics with:

```bash
make verify-evidence
```

## Controlled-live run

- [`live/verification.json`](live/verification.json): timestamp, network scope,
  Snort version, packet/alert/SID counts, hashes and import result.
- [`live/live-capture.pcap`](live/live-capture.pcap): actual capture from the
  private internal Docker bridge.
- [`live/alert_json.txt`](live/alert_json.txt): Snort 3 JSON alerts.
- [`live/client-trials.json`](live/client-trials.json): four HTTP cases, bounded
  ICMP/SYN counts and timestamps; all target addresses are lab-private.
- `live/snort-live.log`, `live/capture-summary.json`: sensor output and capture
  summary.

## A/B benchmark

- [`benchmark/report.json`](benchmark/report.json): Snort config hashes, metrics,
  alert counts and method limitations.
- [`benchmark/trials.csv`](benchmark/trials.csv): 88 config/trial result rows.
- [`benchmark/trial-manifest.json`](benchmark/trial-manifest.json): 44 PCAP
  labels, scenario names, packet counts and SHA-256.
- `benchmark/cases/`: the 44 constructed input PCAPs.
- `benchmark/A_baseline/` and `benchmark/B_tuned/`: original Snort JSONL/logs.

## Browser screenshots

Screenshots were captured by Playwright + Chromium at 1440×1000 desktop and
390×844 mobile viewport after the E2E workflow imported these retained results
into an isolated test SQLite database.

- Demo dashboard: [desktop](ui/desktop-overview.png),
  [mobile](ui/mobile-overview.png).
- Controlled-live dashboard (31 imported alerts):
  [desktop](ui/desktop-live-overview.png),
  [mobile](ui/mobile-live-overview.png).
- Measured A/B dashboard (44 trials per config):
  [desktop](ui/desktop-measured-evaluation.png),
  [mobile](ui/mobile-measured-evaluation.png).
- Additional presentation screenshots from the local app, captured in a
  read-only browser session after selecting the imported `live-lab` dataset:
  [Rule & Lab](ui/desktop-rule-lab.png),
  [alert list](ui/desktop-alerts-live.png),
  [case review](ui/desktop-review-live.png),
  [raw alert event](ui/desktop-raw-event-live.png). These are UI captures of
  imported evidence; they do not independently authenticate the sensor source.

## A/B/C extension (22 December 2026)

- [Selection](abc/selection.json), [calibration manifest](abc/calibration/manifest.json):
  16 constructed calibration PCAPs, four candidate configurations and rule hashes.
- [Holdout manifest](abc/holdout/manifest.json), [report](abc/report.json),
  [CSV](abc/trials.csv): 24 distinct constructed holdout PCAPs, 72 decisions,
  scenario breakdown and observed time from first frame to first attack alert.
- `abc/calibration/` and `abc/holdout/`: PCAPs, real Snort logs, per-config
  detection details and real `-T` output; [selected rule](abc/rules/C_selected.rules).
- Browser: [ABC desktop](ui/desktop-abc-evaluation.png), [ABC mobile](ui/mobile-abc-evaluation.png),
  [PCAP desktop](ui/desktop-packet-evidence.png), [PCAP mobile](ui/mobile-packet-evidence.png).

## Controlled mixed-live (22 December 2026)

- [Manifest](mixed/manifest.json), [report](mixed/report.json), [capture](mixed/mixed-capture.pcap),
  [trial CSV](mixed/trials.csv): 13 labelled simultaneous source workloads;
  Snort C live plus B/C offline replay on the same filtered capture.
- [Resource samples](mixed/resource-samples.json), [capture summary](mixed/capture-summary.json),
  [cleanup](mixed/cleanup.json), per-client receipts; real Snort process CPU/RSS and capture verification.
- [Diagnostic PCAP subset](mixed/diagnostic-slow-scan.pcap), `mixed/C_isolated_scan/`:
  frozen C replay on the 22-frame slow-scan subset, excluded from mixed metrics.
- [Mixed evaluation desktop](ui/desktop-mixed-evaluation.png), [mobile](ui/mobile-mixed-evaluation.png),
  [PCAP desktop](ui/desktop-mixed-packet.png), [mobile](ui/mobile-mixed-packet.png).
- [Repeat run](mixed-repeat/report.json), [repeat PCAP](mixed-repeat/mixed-capture.pcap):
  independent controlled execution with the same recipes and rule bytes, 989 frames;
  trial predictions match the first run, resource samples retained separately.

## Optional ML experiment (22 December 2026)

- [Public report](ml/public-report.json), [label counts](ml/public-counts.csv):
  original corrected CICIDS2017 archive digest, day split, sampling audit, fixed
  RF model hash and held-out confusion counts.
- [Lab report](ml/lab-report.json), [flow predictions](ml/flow-predictions.json):
  separate comparisons of Snort C, RF and OR hybrid on ABC holdout and the two
  retained mixed-live captures. Model score and features per flow retained.
- [ML desktop](ui/desktop-ml-lab.png), [ML mobile](ui/mobile-ml-lab.png).
  Procedure and limits in [ML_EXPERIMENT](../ML_EXPERIMENT.md). Raw public data
  and model live in ignored runtime `data/ml/`.

Screenshots show the UI state; the JSON/CSV/PCAP files above remain the primary
machine-checkable evidence. Browser checks do not imply a full accessibility
audit or validate sensor authenticity outside this controlled project lab.

## Enhanced ML and fusion (22 December 2026)

- [Validation selection](ml-enhanced/selection.json), [public report](ml-enhanced/public-report.json)
  contain nine candidate configurations, five thresholds and Friday counts.
- [Fusion calibration](ml-fusion-pcaps/fusion-calibration/manifest.json) and
  [holdout](ml-fusion-pcaps/fusion-holdout/manifest.json) retain constructed
  concurrent PCAPs, real Snort C logs and trial decisions.
- [Frozen policy](ml-enhanced/fusion-selection.json), [fusion report](ml-enhanced/fusion-report.json),
  [flow scores](ml-enhanced/fusion-flow-scores.json) retain offline experimental predictions.
- Browser: [enhanced desktop](ui/desktop-ml-enhanced.png),
  [enhanced mobile](ui/mobile-ml-enhanced.png).

## Lab adaptation and ablation (22 December 2026)

- [Dataset](ml-adaptation-pcaps/dataset.json) and twelve session subdirectories
  preserve 192 labelled constructed workloads, PCAPs, actual Snort C offline logs
  and decision CSVs.
- [Selection](ml-adaptation/selection.json), [report](ml-adaptation/report.json)
  and [TreeSHAP](ml-adaptation/shap.json) preserve candidate/threshold grids,
  validation, holdout, retrospective comparisons and explanations.
- Browser: [adaptation desktop](ui/desktop-ml-adaptation.png),
  [adaptation mobile](ui/mobile-ml-adaptation.png).
