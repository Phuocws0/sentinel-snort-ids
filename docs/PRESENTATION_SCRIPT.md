# 10-Minute Presentation Script — Network Attack Analysis with Snort IDS

**Speaking time:** 9 minutes 45 seconds, plus 15 seconds for two speaker handoffs.  
**Product demo video:** shown after slide 20; it is not part of the ten minutes.  
**Presenters:** replace the three **[Name]** placeholders before presenting.

## Files

- [PowerPoint deck — synchronized 23 slides](presentation/Sentinel_Snort_10min.pptx)
- [Earlier Canva backup — 20 slides (pre-extension)](https://www.canva.com/d/pQoQJof8UGrM01e)

The synchronized 23-slide PowerPoint deck uses Inter throughout and preserves the Vietnamese dashboard screenshots alongside English slide copy and narration. Slides 20–22 cover the calibrated Rule C, concurrent 13-client mixed-live, domain-adapted Hybrid ML, TreeSHAP, OOF Platt calibration, and safe on-demand PCAP scoring.

## Timing and speakers

| Speaker | Slides | Speaking time |
|---|---:|---:|
| Speaker 1 · Trần Văn Phước | 1–8 | 3:15 |
| Speaker 2 · Phạm Anh Quyền | 9–16 | 3:15 |
| Speaker 3 · Nguyễn Trần Hà Tĩnh | 17–23 | 3:15 |
| Handoffs | between speakers | 0:15 |
| **Total** |  | **10:00** |

## Speaker 1 · Slides 1–7

### Slide 1 · Network Attack Analysis with Snort IDS · 0:15

“Good morning. Our project studies network attack detection with Snort IDS. We built a local lab to generate traffic, inspect alerts, and compare rule behavior on labeled PCAPs.”

### Slide 2 · More alerts do not always mean better detection · 0:35

“A broad rule can match legitimate traffic and create false positives. A very narrow rule can miss a slow scan or a different payload. We want alerts that help an analyst prioritize review.”

“For example, a burst of ordinary HTTP requests may look suspicious to a rate rule, while a slow scan may stay below its threshold. The quality of an IDS depends on both kinds of errors.”

### Slide 3 · Can local rules cut false alarms? · 0:35

“We compare a broad baseline with local Snort rules on the same labeled PCAPs. Our deliverables are a repeatable lab, the alert and packet evidence, a review dashboard, and an A/B evaluation. We do not use an alert as proof that an attack succeeded.”

“This gives us two views of the project: what the sensor observes and how an analyst can inspect the evidence afterward.”

### Slide 4 · An IDS detects; an IPS can block · 0:25

“An IDS observes traffic and raises alerts. An IPS is commonly placed inline so it can allow or block packets. Our Snort sensor runs passively, so it records matches but does not stop traffic. HTTPS also hides URI content unless TLS is decrypted at an authorized point.”

### Slide 5 · A rule match starts an investigation · 0:20

“The process is: traffic reaches Snort, a rule matches, Snort writes an alert, and an analyst reviews the related PCAP. The analyst checks the rule condition and the target system before deciding what the alert means.”

### Slide 6 · A Snort rule combines a header and options · 0:40

“The rule header selects the action, protocol, source and destination, ports, and direction. Options such as content and detection filter describe the match. The SID identifies a rule, and the revision number tracks changes. This structure helps explain what our project rules actually check.”

“For example, the header limits which TCP or ICMP packets a rule can inspect. The options then describe what to look for and what message to attach to the alert.”

### Slide 7 · ICMP echo and TCP SYN rate rules · 0:25

“For both ICMP echo and TCP SYN, the local rules count packets by source and alert at twenty packets within ten seconds. The detection filter makes the threshold explicit. It is a controlled lab setting; a production threshold would need to reflect the traffic baseline.”

**Handoff:** “I’ll hand over to [Name] to show the HTTP signatures, lab setup, and evaluation method.”

## Speaker 2 · Slides 8–14

### Slide 8 · Three HTTP URI checks · 0:40

“The HTTP URI rules look for UNION followed by SELECT for one SQL injection pattern, and the string less-than-script for one XSS pattern. SID 1000005 is a benign lab marker used to check ingestion. These signatures cover specific visible URI strings, not every payload variant.”

“Different capitalization, encoding, parameter placement, or payload structure can evade a simple string match. The marker is deliberately benign so we can test the data pipeline without labeling it as an attack.”

### Slide 9 · One Ubuntu host, isolated Docker network · 0:25

“The dashboard and API run on the Ubuntu host at loopback. The test client, Snort, and harmless web target run on the internal Docker bridge at 172.30.86.0 slash 24. No ports are published, so the test traffic stays in the lab. A second virtual machine is not required.”

### Slide 10 · Evidence moves through a reviewable pipeline · 0:40

“Snort captures packets and writes alert JSON. The parser normalizes timestamps and avoids duplicate imports. SQLite stores events and trial labels. In the dashboard, an analyst can filter, inspect raw alerts, review PCAP evidence, and export CSV or JSON. SHA-256 detects file changes but does not authenticate the log source.”

“Keeping the raw event alongside normalized fields lets the analyst return to the original alert. The hash helps detect later byte changes, but it cannot establish who produced a file.”

### Slide 11 · Snort ran inside the Docker lab · 0:25

“In the controlled run, Snort captured 264 packets and produced 31 alerts across all five project SIDs. We imported those results into the dashboard for review. The screenshot shows that imported data; the app does not independently verify a running sensor. Thirty-one alerts do not mean thirty-one confirmed attacks.”

### Slide 12 · Compare both rule sets on the same PCAPs · 0:25

“We prepared twenty-two traffic recipes and repeated each twice, giving forty-four constructed trials per configuration. Both configurations used the same PCAPs and the same labels. Each recipe repeat is useful for checking consistency, but it is not an independent sample from a real network.”

### Slide 13 · A trial is scored once · 0:25

“A trial is positive when it contains an attack scenario. It is predicted positive if an attack SID alerts at least once. A benign trial with an alert is a false positive; a benign trial without one is a true negative. The benign marker SID is excluded from attack metrics.”

### Slide 14 · What do the metrics measure? · 0:30

“Precision is true positives divided by all positive alerts. Recall is true positives divided by all labeled attack trials. F1 balances precision and recall, and false-positive rate divides false positives by all benign trials. Each metric describes a different part of the same confusion matrix.”

**Handoff:** “Now [Name] will present the measured results, error cases, and limits of the experiment.”

## Speaker 3 · Slides 15–20

### Slide 15 · Local rules reduce false alarms, with lower recall · 0:50

“The baseline produced 26 true positives, 18 false positives, no true negatives, and no false negatives. Precision was 59.1 percent, recall was 100 percent, F1 was 74.3 percent, and false-positive rate was 100 percent.

The local rules produced 20 true positives, two false positives, 16 true negatives, and six false negatives. Precision rose to 90.9 percent, false-positive rate fell to 11.1 percent, recall was 76.9 percent, and F1 was 83.3 percent. These percentages apply to this constructed test set.”

### Slide 16 · Different error types call for different tuning · 0:40

“The two false positives came from legitimate HTTP bursts that crossed the rate threshold. More context or a better-tuned threshold may help. The six false negatives were two slow scans, two alternate SQL injection patterns, and two alternate XSS patterns. Those results point to signature coverage gaps. Lowering every threshold could add false positives, so the changes need to be tested against PCAPs.”

“Each of these categories appeared twice because every recipe was repeated. We describe them as fixture cases, not as six independent real-world incidents.”

### Slide 17 · The local configuration trades recall for fewer false alarms · 0:25

“The baseline flagged every benign trial in this fixture. The local rules reduced the false-positive rate to 11.1 percent, while missing six labeled attack trials. That trade-off is why precision and recall should be read together, then checked against the packet and target-system context.”

### Slide 18 · What this experiment can—and cannot—show · 0:25

“This was a small constructed dataset with repeated recipes, not representative enterprise traffic. The HTTP rules inspect clear URI text; TLS was not decrypted. Snort ran passively, and we did not measure production throughput. So the results compare these two rule sets on this fixture only.”

### Slide 19 · Tune for useful evidence, then verify with the PCAP · 0:25

“We built the rules, isolated lab, evidence pipeline, dashboard, and A/B evaluation. On this fixture, the local rules reduced false alarms and improved precision, while lowering recall. The practical goal is to prioritize analyst review and verify each alert against its PCAP.”

### Slide 20 · Calibrated Rule C & Concurrent Mixed-Live · 0:35

“To address the missed scans and alternate payloads, we calibrated Configuration C on 16 dedicated PCAPs—choosing 30 packets per 10 seconds, enabling Snort 3’s TCP port_scan inspector, and adding HTTP query and POST body signatures. On the 24-trial holdout, F1 rose from 47.6 percent for B to 88.9 percent for C. In a 13-client concurrent live Docker capture of 990 frames with zero drops, C achieved 80 percent F1 versus 50 percent for B, using 1.756 percent of one CPU core and 49.24 MiB peak RSS.”

### Slide 21 · Offline Hybrid ML & Domain Adaptation · 0:35

“Next, we tested whether flow-level ML complements Snort C offline. On CICIDS2017 Improved, 26-feature XGBoost achieved 98.78 percent F1, but dropped to 43.9 percent F1 on lab PCAPs due to domain shift and lack of HTTP payload visibility. Adapting XGBoost on a session-separated 192-workload dataset and adding a TCP handshake gate raised 48-workload holdout F1 from 77.3 percent for Snort C to 88.5 percent, with 95.8 percent recall and verified native TreeSHAP explanations.”

### Slide 22 · TreeSHAP, Calibration & Safe On-Demand Scoring · 0:30

“Using 6-fold out-of-fold Platt calibration and 75th-percentile workload aggregation improved Brier scores across all five datasets and raised mixed-live Hybrid F1 from 70.6 to 73.7 percent. Crucially, on real live Docker traffic, Snort plus TCP gate still reached 85.7 percent F1, so Snort C remains our primary passive sensor while the ML Lab tab provides verified offline analysis and safe on-demand PCAP scoring restricted to registered captures.”

### Slide 23 · References, demo, and questions · 0:15

“Our references include the course modules, official Snort 3 documentation, and CICIDS2017 Improved. The live product demo follows this talk. Thank you; we are happy to take questions.”

## Separate product demo video

Show the live dashboard **after** slide 23. Suggested sequence: select `mixed-live`, open an alert and its PCAP packet context, switch to **Evaluation** for A/B/C and mixed-live CPU/RSS metrics, then open **ML Lab** to inspect calibration, TreeSHAP, and run **Chấm điểm ML** on a retained capture.
