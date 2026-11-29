# Security baseline framed by BNM RMiT: plan

Status: **R1 and R2 built and verified on staging (29 Nov 2026)**, docs (R3) done; not yet released to production
(R1 is Worker and frontend only; R2 also needs the agent packages uploaded to production). Lab results:
`C:\FYP\AP2\eval\security-baseline\RMIT-CHECKS.md`. Follows `2026-11-28-bnm-rmit.md` (what RMiT is and is not).

Decided by the user on 28 Nov:
- **Option A:** keep the checks and their settings; frame them by RMiT.
- **Close two gaps:** Linux antivirus / EDR, and Windows time sync. Removable media is not in this round.
- **NCII-only paragraphs** get a visible **NCII** tag.

This plan sets out how to do that, with the recommended choice and the alternatives at each point.

## 0. Who supplies what

| Layer | Supplied by | Example (disk encryption) |
|---|---|---|
| **What must be controlled, and why** | **BNM RMiT** | App 5 A.4(e): full disk encryption on all endpoints |
| **How a computer is judged pass or fail** | **CIS Benchmarks** (Level 1 settings) | BitLocker protection on for the system drive |
| **The score and the bar** | **UMEagleEye** | passed ÷ judged checks, against the tenant's target (95% by default) |

- **RMiT** names requirements but no settings, no scoring and no pass mark.
- **CIS** gives concrete settings.
- **The score is UMEagleEye's own.** It is never "% RMiT compliant".
- **Outward wording:** *"Security baseline aligned with BNM RMiT: each check is mapped to the RMiT requirement it
  supports, with settings from the CIS Benchmarks."*

---

## 1. Where things stand

- **The checks:** 30 per OS (Windows, Linux, macOS), in 8 areas, in `workers/src/lib/baseline.ts`. Each has a
  `cis` text (the CIS recommendation title) and a `fix`. The agent sends raw facts and the server judges them.
- **Stored per asset** (`assets.security_baseline`): only `{id, state, found}` per check, plus the totals. Labels,
  CIS titles and fixes are added when the asset is read. **So new labels or references need no migration and no
  agent release.**
- **Shown in:**
  - the asset page *Security baseline* card (grouped by the 8 areas, each check with "CIS Benchmark: …")
  - the dashboard *Baseline* card
  - the PDF report and weekly measures
  - the *Below Security Baseline* alert (label, Why panel rule R10, AI advisory text)
  - the Alert rules page target card
  - the README and stakeholder docs ("30 CIS-based checks")
- **Already in the agent:** the Linux agent reports **ClamAV** in `security.antivirus`, but no other product.
  The Windows agent reports **nothing about time sync**.

## 2. The RMiT mapping (recommended)

A new table, `workers/src/lib/rmitMap.ts`, gives each check:
- a **group**: one RMiT requirement, or the general hardening paragraph
- one or more **references**: a paragraph, an **NCII** flag, and a **link strength**:
  - **direct:** the paragraph names this control (patching, endpoint protection, disk encryption, least
    privilege, remote access, activity logging, time sync)
  - **supports:** the check is one reasonable way to meet a broader paragraph (SMB signing for 10.40, the
    integrity of network services)

The link strength keeps the mapping honest. A reader can see which links RMiT states and which are
UMEagleEye's judgement. A test checks that every check ID on every OS has a mapping and that every
group is used.

The table records the RMiT issue: **BNM/RH/PD 028-98, issued 25 Sep 2026**. That way a later revision is a
table change, like `BASELINE_MODEL` for the rules.

### Groups and checks

Counts are Windows / Linux / macOS, after the two new checks. RMiT paragraphs are paraphrased in the plan
and quoted nowhere.

| # | Group (RMiT requirement) | Paragraphs | W / L / M | Checks |
|---|---|---|---|---|
| 1 | **Patches and supported systems** | 10.17(b)(c), 10.18 (direct) | 3 / 3 / 3 | updates recent, automatic updates, OS still supported; Linux security updates waiting |
| 2 | **Endpoint protection** | App 5 A.4(d), A.4(f) (direct); App 12 §14.4.3 signatures kept current (**NCII**) | 3 / 1 / 2 | Windows antivirus, signatures, SmartScreen (A.4(c), supports); **Linux endpoint protection (new)**; macOS XProtect, Gatekeeper |
| 3 | **Disk encryption** | App 5 A.4(e) (direct), App 5 B.1 (supports) | 1 / 1 / 1 | BitLocker, LUKS, FileVault |
| 4 | **Least privilege and accounts** | 10.54(b) least privilege, 10.54(f)(iii) one credential per person (direct); 10.53 (supports) | 5 / 4 / 6 | few administrators, UAC and secure desktop, Guest off, built-in admin renamed/disabled, root locked, only root UID 0, no empty passwords, auto-login off, admin needed for system settings, sudo asks every time |
| 5 | **Passwords and sign-in** | 10.53 (supports); App 12 §15.3.1(a), §15.3.2 (**NCII**, direct: ≥ 14 characters without MFA, mixed types, expiry) | 5 / 3 / 3 | length, complexity, maximum age, lockout threshold and duration |
| 6 | **Remote access** | App 5 A.3 (direct: hardened endpoints, secure channels, close what is not needed); 10.54(f)(i) (supports) | 2 / 4 / 3 | RDP off or NLA, WinRM Basic off, SSH root login / empty passwords / tries, no VNC or xrdp, Screen Sharing / Remote Login / Remote Apple Events off |
| 7 | **Network protection** | App 5 A.1 (supports: filtering at each zone); 10.40 (supports); App 12 §14.3.3(b) block unauthorised ports (**NCII**) | 5 / 4 / 5 | firewall on and deny inbound, stealth, SMBv1 off, SMB signing, LLMNR off, no plain-text servers, sharing off |
| 8 | **Logging and time** | 10.57(c) activity logged (direct); App 5 A.5 time synchronised (direct); App 5 C.2(f) (supports, PowerShell logging) | 4 / 3 / 3 | logons audited, Security log size, PowerShell logging, auditd, persistent logs, install log kept; time sync (**Windows new**) |
| 9 | **Hardening baseline** | 10.17(a): keep a current security baseline (direct, general); 10.22 (supports, TPM) | 3 / 8 / 4 | Secure Boot, TPM, AutoRun, boot loader permissions, ASLR, IP forwarding, ICMP redirects, AppArmor/SELinux, AIDE, /etc/shadow, SIP, SSV, wake for network, login window |

**Totals: Windows 31, Linux 31, macOS 30.** Groups 1-8 hold the checks with a paragraph of their own: 28, 23 and 26
of them. Group 9 holds the rest, which RMiT covers only through 10.17(a). That is still a real requirement: RMiT tells
an institution to keep a hardening baseline and leaves the settings to it.

### Alternatives to this mapping

| | Recommended: RMiT groups + link strength | Tags only, keep the 8 areas | Paragraph per check, no groups |
|---|---|---|---|
| Asset card grouped by | 9 RMiT groups | the current 8 areas (Updates, Accounts…) | one long list |
| What a reader sees | "Endpoint protection · RMiT App 5 A.4(d)" | area headings, RMiT chips on each check | a chip on each check |
| Honesty of weak links | explicit (direct / supports) | implicit | implicit |
| Work | mapping + card regrouping | mapping + chips | mapping + chips |
| Fit with "replace CIS with RMiT" | strong | weaker: the structure still reads as CIS | medium |

## 3. How it shows (recommended)

- **Asset page card:** title **Security baseline (BNM RMiT)**.
  - Header: "**31 checks aligned with BNM RMiT** (Risk Management in Technology, 25 Sep 2026); settings from the CIS
    Benchmarks Level 1." Unreadable checks are still left out, never counted as passed.
  - Body: grouped by the 9 groups, failed checks first, each group showing *passed of judged*.
  - Each check shows its paragraph chips (`RMiT 10.54(b)`; `supports RMiT 10.40`; `NCII · App 12 §15.3.2`), then
    expected, found and fix. The CIS title moves to a smaller line, "Setting from: CIS …".
- **Dashboard Baseline card:** the organisation % and devices at target as now, plus a small **by RMiT
  requirement** row with the % passed per group across assessed computers. That shows which requirement is
  weakest ("Disk encryption 40%").
- **Alert:** the label stays **Below Security Baseline**, since the alert is about the tenant's target, not RMiT
  compliance. The Why panel and AI advisory name the failed checks with their RMiT paragraphs, and the R10 text
  becomes "…the security baseline (aligned with BNM RMiT)".
- **PDF report:** the baseline section titled "Security baseline (aligned with BNM RMiT)", with the per-group
  table.
- **Alert rules target card:** wording only.
- **Wording everywhere:** "aligned with BNM RMiT", never "RMiT compliant" or "certified". Where space allows, say once
  that RMiT binds BNM-regulated financial institutions and is used here as the reference framework.
- **No change:** device % (passed ÷ judged), the 95% target, "not assessed" under 24 readable, alert behaviour,
  stored data, and the CIS-CAT agreement evaluation (the settings are the same).

### Alternatives for the display

| Choice | Recommended | Alternative | Why the recommendation |
|---|---|---|---|
| Card title | "Security baseline (BNM RMiT)" | "RMiT baseline" | keeps the product term, adds the framework |
| CIS mention | small "Setting from: CIS …" line | removed entirely | RMiT names no settings; hiding where they come from would be less honest, and the CIS-CAT evaluation refers to them |
| Per-group % | asset card and dashboard | asset card only, or none | shows which RMiT requirement is weakest, at no extra data cost (from stored results) |
| Alert label | unchanged | "Below RMiT Baseline" | the target is the tenant's own; a label naming RMiT reads like a compliance finding |

## 4. The two new checks

### 4.1 Linux endpoint protection (`linux.endpoint_protection`, group 2, App 5 A.4(d))

**Recommended, server plus agent:**
- **Agent:** the Linux collector's antivirus list (`security.antivirus`, the same shape as today:
  `{name, enabled, up_to_date}`) also looks for the common endpoint protection services by their systemd unit:
  Microsoft Defender for Endpoint (`mdatp`), CrowdStrike Falcon (`falcon-sensor`), SentinelOne (`sentinelone`),
  Sophos (`sophos-spl`), Trend Micro Deep Security / Vision One (`ds_agent`), ESET (`eea` / `esets`), Trellix /
  McAfee (`mfetpd`), plus ClamAV as now.
- **Rule:**
  - pass if one product is enabled; ClamAV also needs its signature updater (freshclam) active
  - fail with "no antivirus or endpoint protection running"
  - unknown if the agent is older than the list
  - the found text names the product
- **The phone and Windows checks are unchanged.** The Linux device posture score also benefits from the
  longer list.

**Alternatives:**

| | Recommended: ClamAV + common EDR units (agent) | Server only, ClamAV as reported today | Not applicable on Linux servers |
|---|---|---|---|
| Agent build | yes | **no** | no |
| False fails | low (a less common EDR is missed: listed in the docs, easy to add) | **high**: any server protected by an EDR fails | none, but RMiT says *all* endpoints |
| Honest to RMiT A.4(d) | yes | yes, but noisy | no |

### 4.2 Windows time sync (`win.time_sync`, group 8, App 5 A.5)

**Recommended, agent plus server:**
- **Agent** (`windows_inventory.ps1`, baseline section):
  - the Windows Time service (`W32Time`) status and start type
  - the configured source type from `HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters` (`Type`: NTP,
    NT5DS for a domain, AllSync, NoSync)
  - when readable, `w32tm /query /status`: the source and the last successful sync time
- **Rule:**
  - pass: the service is running (or set to start on demand, which is how Windows 11 starts it), the type is not
    NoSync, and, when readable, the last sync is within 7 days
  - fail: NoSync, the service disabled, or no sync for over 7 days
  - admin / unknown: as other checks when unreadable
  - the found text, e.g. "time.windows.com, last sync 2 h ago"
- **Matches the Linux and macOS checks** (`linux.time_sync`, `mac.network_time`), so all three OSes cover App 5 A.5.

**Alternatives:** registry and service state only (simpler, but cannot see a sync that silently stopped), or
`w32tm` only (accurate, but it may need Administrator, so standard-user agents would read "unknown").

### 4.3 The check count

**Recommended: Windows 31, Linux 31, macOS 30.**
- The stakeholders' fairness rule was Windows and Linux judged equally hard; they stay equal.
- macOS already covers both gaps (XProtect / Gatekeeper, network time).
- Also: `CHECKS_PER_OS` becomes a per-OS count and `MIN_READABLE` stays 24. `BASELINE_MODEL` stays 1: no rule
  versioning before roll-out (user, 29 Nov). Every inventory and the nightly step re-judge the stored facts with
  the current rules anyway.

**Alternatives:**

| | Recommended: 31 / 31 / 30 | Keep 30 everywhere: swap one check out per OS | 31 everywhere: add a macOS check |
|---|---|---|---|
| Coverage | +2 RMiT controls | same count, but drops a CIS-CAT-compared check (e.g. `win.security_log`, `linux.ip_forward`) | +1 macOS check (e.g. screen lock after idle), no RMiT gap behind it |
| Docs | "31 checks on Windows and Linux, 30 on macOS" | unchanged | "31 on each" |
| Agent work | Windows + Linux | Windows + Linux | + macOS, untested without a real Mac |

**Effect to expect:** a computer without Linux antivirus or with Windows time sync off loses one judged pass. Its %
moves by about 3 points, and a few more "Below baseline" alerts may open on staging after the nightly step. On
the lab machines: the Ubuntu VMs have no antivirus (fail, as RMiT intends); LAB-WIN11's time service should pass.

## 5. Build plan (one commit per step)

Assumes the recommended choice at every point in §6 unless the user changes one.

### R1: the RMiT frame (server + frontend; no agent, no migration). About 1-2 sessions.

Server:
- **`workers/src/lib/rmitMap.ts` (new):**
  - `RMIT_ISSUE` (BNM/RH/PD 028-98, 25 Sep 2026)
  - the 9 groups (id, title, short explanation)
  - per check ID: group plus references `{para, link: 'direct' | 'supports', ncii?: true}`
- **`rmitMap.test.ts` (new):**
  - every check ID of every OS is mapped, and every group is used
  - no NCII flag outside App 12 paragraphs
  - group counts per OS match §2
- **`lib/baseline.ts`:**
  - `BaselineCheck` gains `group` and `rmit` (from the map at evaluation, so stored results need no change)
  - the header comment names the three layers
  - the `cis` field stays (shown as "Setting from")
- **`services/securityBaseline.ts` `baselineSummary`:** adds `by_group` (passed / judged per group across assessed
  computers, from the stored `{id, state}` and the map). The dashboard and report read it.
- **`services/advisory.ts`, `kg/overview.ts`, `kg/extract.ts`:** failed checks are named with their RMiT paragraph;
  the baseline line says "aligned with BNM RMiT".

Frontend (same building blocks as elsewhere: `Badge`, the section layout of the asset page, `PanelHeading`):
- **`components/assets/BaselineSection.jsx`:**
  - title "Security baseline (BNM RMiT)" and the header sentence
  - grouped by the 9 groups, failed first, each group "passed of judged"
  - each check: paragraph chips (direct / supports), an **NCII** tag where it applies, expected / found / fix, and
    "Setting from: CIS …" in small text
- **`components/dashboard/BaselineCard.jsx`:** the "by RMiT requirement" row (% per group; the weakest first).
- **`utils/reportPdf.js`:** section title "Security baseline (aligned with BNM RMiT)" and a per-group table.
- **Wording only:**
  - `components/common/BaselineTargetCard.jsx`
  - `components/common/WhyAlert.jsx` (R10)
  - `components/common/alertMeta.jsx` (type description, fix text)
  - `pages/AlertRulesPage.jsx`
  - `pages/AlertsPage.jsx` (the "Each check's fix and CIS reference" link becomes "…and its RMiT requirement")

Check:
- server tests, type check and build
- deploy to staging
- open the lab computers' asset pages (umeagleeye, LAB-WIN11, test-web-01)
- the dashboard card and a report PDF
- the % and alerts must be unchanged (the same rules)

### R2: the two new checks (agent + server). About 1-2 sessions plus lab time.

Agent (version stays 0.1.0):
- **`agent-gui/eagleeye/collectors/linux.py`:** `_antivirus` also detects Defender for Endpoint, CrowdStrike Falcon,
  SentinelOne, Sophos, Trend Micro, ESET and Trellix by their systemd units (same `{name, enabled, up_to_date}`
  shape), plus ClamAV as now. Test in `tests/test_linux_inventory.py`.
- **`collectors/windows_inventory.ps1` (baseline section):**
  - `time_sync = {service, start_type, type, source, last_sync}`: the W32Time service, the registry `Type`, and
    `w32tm /query /status` when readable
  - `windows.py` passes it through
  - test in `tests/test_inventory.py`

Server:
- **`lib/baseline.ts`:**
  - rules `linux.endpoint_protection` (group 2) and `win.time_sync` (group 8)
  - per-OS check counts (31 / 31 / 30)
  - `BASELINE_MODEL` stays 1 (no versioning before roll-out); stored inventories are re-judged nightly and on each
    upload, and an agent older than the new facts reads "unknown" for them
- **Map and tests:** the two IDs in `rmitMap.ts`; `baseline.test.ts` with facts recorded on the lab machines
  (pass, fail and unread for each).

Build and check:
- Windows and source agent builds uploaded to staging
- LAB-WIN11 updated from the dashboard (signed update); time sync should **pass**
- an Ubuntu VM (umeagleeye or test-web-01) given the new package: endpoint protection **fails** (no antivirus);
  then `sudo apt install clamav-daemon clamav-freshclam` and it should **pass** at the next inventory
- watch the % move by about 3 points and the Below baseline alerts follow

### R3: docs. About half a session.

- README (baseline paragraph)
- `2026-11-23-security-baseline.md` (a note: now framed by RMiT, 31 / 31 / 30)
- this plan and the RMiT plan status
- stakeholder progress report and feature guide (updated, not recreated)

### What the user does

- Commit after each step (the command is given).
- R2: start LAB-WIN11 and one Ubuntu VM for the check, and stop them afterwards.
- Production release later, on your go-ahead: R1 is Worker + frontend only; R2 also needs the agent packages
  uploaded to production.

Not in this round: the organisation-level RMiT page, the removable media check, production.

Not in this round:
- the **organisation-level RMiT page** (it can now use the inventory measures from integrations)
- the **removable media** check (Appendix 1)
- production release (needs your go-ahead; R2 also needs agent packages uploaded)

## 6. Decisions for the user

1. **Mapping style:** RMiT groups with link strength (recommended), tags on the current areas, or paragraph chips
   only?
2. **Display:** card title "Security baseline (BNM RMiT)" with a small CIS line, and per-group % on the asset card
   and dashboard (recommended)? Or drop CIS entirely / no per-group %?
3. **Linux antivirus:** agent detects common EDR products (recommended), or server-only with ClamAV as today?
4. **Windows time sync:** service + registry + `w32tm` when readable (recommended), or one of the simpler forms?
5. **Check count:** 31 / 31 / 30 (recommended), keep 30 by swapping, or 31 everywhere?
