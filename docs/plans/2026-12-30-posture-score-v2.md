# Security posture score, version 2: declaration

Status: declared 30 Dec 2026; built on staging first. Replaces the version 1 score everywhere an organisation's posture score is shown or stored.

## Why version 1 is replaced

Version 1: `100 − min(5 × open critical, 40) − min(2 × open high, 20) − 10 if more than 20% of in-service assets have criticality ≥ 8`.

- **It saturates.** Past 8 open critical and 10 open high alerts the deductions are at their cap. With 74 critical and 162 high open, fixing 65 criticals does not move the score, so it fails as a progress measure.
- **It ignores fleet size.** 5 criticals on 10 devices and on 2,000 devices score the same.
- **It ignores threat, exposure and asset value.** A KEV flaw on an internet-facing server counts like a theoretical one on a printer.
- **It ignores coverage.** Unmonitored devices raise no alerts, so blind spots make the score look better.

## Principles (from the sources below)

1. No hard caps: every fix moves the score (NIST SP 800-40r4 §3.6 on actionable metrics; Qualys TruRisk damps volume without a cap).
2. Normalise by fleet size: risk per assessed device, as Microsoft Exposure Score, Tenable CES and Qualys average per asset.
3. Weight each finding by severity, threat (P1, CISA KEV, EPSS), the asset's criticality and internet exposure (CVSS v4 BTE idea; FIRST EPSS; the vendors above).
4. Separate parts, each with a published formula (NIST SP 800-55 Vol. 1, 2024: implementation, effectiveness, timeliness measures).
5. Count coverage, because what is not monitored is not measured (SP 800-40r4; CIS Controls v8.1 Control 1).
6. Keep the most urgent items visible outside the average: averaging can hide a single exploited, exposed device.

## The formula

### Per open alert: a risk weight

`r = B × T × C × I`

| Factor | Values |
|---|---|
| B, severity | critical 1.0 · high 0.5 · medium 0.2 · low 0.05 |
| T, threat | 5 for P1 (possible compromise) · 4 for P2 (exploited: CISA KEV) · otherwise 1 + 3 × EPSS (EPSS 0–1, so 1–4; 1 when unknown) |
| C, asset criticality | 0.5 + criticality / 10 (criticality 1–10, 5 when unset), so 0.6–1.5 |
| I, internet exposure | 1.5 if the asset is internet-facing, else 1.0 |

Open alerts = status open or in progress, on in-service assets (not retired, lost or disposed). False positives never count.
A new-device review (alert type `new_device`) is not a weakness: it carries no risk weight and is counted under Coverage instead (devices reviewed). Otherwise an unreviewed inventory backlog would dominate Exposure and On time and repeat the Unreviewed devices figure (amended 30 Dec 2026, before release).

### Three parts, each 0–100

- **Exposure (weight 50%).** `D = 100 × Σr ÷ N`, where N = in-service assets seen in the last 30 days (at least 1). `Exposure = 100 × e^(−D / 20)`. More risk per device gives a lower score, smoothly and without a floor or cap. The constant 20 is a starting value, to be tuned against history.
- **On time (weight 25%).** `100 × (1 − Σr of alerts past their SLA ÷ Σr of all open alerts)`; 100 when nothing is open. The SLA is each organisation's own (Alerts › SLA policy). This is the turnaround measure BNM RMiT S10.18(b) asks for (patch turnaround by severity).
- **Coverage (weight 25%).** The mean of the shares that apply:
  - agents reporting ÷ agents deployed (left out when no agent is deployed);
  - in-service devices with a known type ÷ in-service devices;
  - in-service devices seen in the last 7 days ÷ in-service devices;
  - in-service devices confirmed into My Assets ÷ in-service devices (devices reviewed; the rest are the Dashboard's Unreviewed devices). Not "no open new-device alert": that alert also closes by itself after 14 days unseen, with no one having looked (amended 31 Dec 2026).

### Overall

`Score = round(0.5 × Exposure + 0.25 × On time + 0.25 × Coverage)`.
With no in-service device there is nothing to measure: Exposure and On time are 100 and Coverage is left out, so the score is 100 (as in version 1).

Bands are unchanged: under 50 At risk · 50–79 Needs attention · 80+ Good.

### Most urgent (shown beside the score, never averaged)

The count of open P1 alerts (possible compromise) plus open P2 alerts (exploited, KEV) on internet-facing assets: the class CISA's risk-based deadlines treat as most urgent. It is a subset of the dashboard's Critical threats (every open P1 and P2), so the card states it as "Most urgent: N of the M critical threats" and opens the same list. (Called Act now in the first draft.)

## What changes where

| Where | Change |
|---|---|
| Dashboard › Security posture | The score, its three parts with their values, Most urgent, the biggest contributors, and a "How this score is calculated" panel with this formula |
| Posture trend (30 days) | Each day's Exposure and On time are rebuilt from the alerts open at that day's end; Coverage uses today's value (past agent and scan status is not kept) |
| Organisations table (superadmin) | Each organisation's version 2 score |
| Nightly snapshot (posture_metrics) | Stores the version 2 score from the first run after release; weekly figures, reports, the chatbot and the MCP tool read it from there |
| Chatbot overview | Version 2 score |

Scores before the release were version 1: a jump on the release day is the change of method, not a change in security. The dashboard's 30-day trend is rebuilt with version 2, so it shows no jump; stored snapshots (weekly figures, reports) jump once on the release day.

## Worked example (illustrative)

2,000 assessed devices, average criticality 6 (C = 1.1); 9 KEV criticals (3 internet-facing), 65 other criticals (EPSS 0.05), 162 highs (EPSS 0.02); 93 alerts overdue; 3 of 10 agents reporting; 8% of devices typed; 85% seen in 7 days; every device reviewed.

- Version 1: 40.
- Version 2: Exposure 57, On time 61, Coverage 56 (30%, 8%, 85%, 100%) → **58**.
- Fixing the 65 non-KEV criticals: Exposure 70 → **64** (version 1 stays 40).
- Fixing only the 9 KEV criticals: Exposure 64; about four times the gain per fix, which steers work to the riskiest items.

## Limits, stated

- The weights are documented heuristics, not a standard: no standard publishes one formula. They are tuned against history and any change is recorded here.
- EPSS × severity is not true risk; the factors are bounded on purpose.
- The score can fall while work is done, when new findings arrive faster than fixes. The trend and the Most urgent count show why.
- Accepted risk earns no credit: an alert closed as a false positive leaves the count; one left open still counts.

## Sources

- NIST SP 800-40 Rev. 4, Guide to Enterprise Patch Management Planning (2022), §3.6 metrics: https://doi.org/10.6028/NIST.SP.800-40r4
- NIST SP 800-55 Vol. 1, Measurement Guide for Information Security (Dec 2024): https://csrc.nist.gov/pubs/sp/800/55/v1/final
- FIRST CVSS v4.0 specification: https://www.first.org/cvss/v4.0/specification-document
- FIRST EPSS: https://www.first.org/epss/
- CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Microsoft Defender exposure score (average of asset scores): https://learn.microsoft.com/en-us/defender-vulnerability-management/tvm-exposure-score
- Microsoft Secure Score (points achieved ÷ possible): https://learn.microsoft.com/en-us/defender-xdr/microsoft-secure-score
- Qualys TruRisk asset score: https://docs.qualys.com/en/vmdr/latest/threat/calculating_asset_risk_score.htm
- Tenable Lumin CES / AES: https://docs.tenable.com/vulnerability-management/Content/Lumin/LuminMetrics.htm
- CIS Controls v8.1 assessment, Safeguard 7.7: https://controls-assessment-specification.readthedocs.io/en/latest/control-7/control-7.7.html
- To verify before citing in reports: CISA BOD 26-04 (reported to replace BOD 22-01, June 2026) and BNM RMiT re-issued September 2026 (S10.18(b), Appendix 12 §16.2.5), as found by web research.
