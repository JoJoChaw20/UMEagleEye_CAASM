# Bahasa Melayu glossary (UMEagleEye)

The terms every Malay text in UMEagleEye uses, so the agent notice, reports, alerts, emails and AI prompts say the
same thing the same way. Build 4 (docs/plans/2026-11-29-frameworks-pdpa-bm.md). Reviewed by the author on
29 Nov 2026; to be reviewed by a native speaker before release.

## Rules

- **Official terms first.** For data protection, the words of the BM Act 709 reprint (15 Sep 2026), the
  Commissioner's BM guidelines and the BM PDP Standard 2015. For IT, the words Malaysian government and MyCERT /
  NACSA BM texts use, with the Dewan Bahasa dan Pustaka (DBP) term where it reads naturally.
- **Kept in English:** product and feature names (UMEagleEye, EagleEye, My Assets, Alerts, Compliance (was Frameworks), Clear
  inventory, Tenant Superadmin), standards and IDs (CVE, CVSS, EPSS, CISA KEV, SBOM, CIS Benchmarks, BNM RMiT,
  MyCERT), protocols and commands (HTTPS, DNS, RDP, SMB, `apt upgrade`), and words Malaysian IT staff use as is
  (port, rollback, sinkhole, banner). Firewall is "tembok api" and patch is "tampalan", as in government texts.
- **No plural "s":** "137 CVE", "3 aset", "2 hari".
- **Register:** formal but plain (as in the Commissioner's guidelines), active voice, "anda" for the reader.
- **Dates:** Malay month abbreviations Jan, Feb, Mac, Apr, Mei, Jun, Jul, Ogo, Sep, Okt, Nov, Dis.
- **Bilingual documents:** where the law asks for both languages (the agent's notice, PDPA s.7(3)), Malay first,
  then English, with "Jika terdapat percanggahan antara kedua-dua versi, versi bahasa Inggeris hendaklah diguna
  pakai."

## Data protection (official, PDPA and the Commissioner's texts)

| English | Bahasa Melayu |
|---|---|
| personal data / sensitive personal data | data peribadi / data peribadi sensitif |
| biometric data | data biometrik |
| personal data breach / data breach | pelanggaran data peribadi / pelanggaran data |
| data controller / data processor / data user (before 2025) | pengawal data / pemproses data / pengguna data |
| data subject / affected data subject | subjek data / subjek data yang terjejas |
| Data Protection Officer | pegawai perlindungan data |
| Personal Data Protection Commissioner / Department | Pesuruhjaya Perlindungan Data Peribadi / Jabatan Perlindungan Data Peribadi (JPDP) |
| significant harm / significant scale | kemudaratan yang ketara / berskala signifikan |
| without unnecessary delay | tanpa kelengahan yang tidak perlu |
| security / retention / data integrity standard | Standard Keselamatan / Standard Penyimpanan / Standard Integriti Data |
| removable media device / cloud computing service | peranti media mudah alih / perkhidmatan pengkomputeran awan |
| record of access / record of disposal / disposal schedule | rekod akses / rekod pelupusan / jadual pelupusan |
| destroyed or permanently deleted | dimusnahkan atau dipadamkan secara kekal |
| notice in the national and English languages | notis dalam bahasa kebangsaan dan bahasa Inggeris |

## Security and IT

| English | Bahasa Melayu |
|---|---|
| alert / open / closed / overdue | amaran / terbuka / ditutup / lewat |
| asset / device / computer / server / workstation | aset / peranti / komputer / pelayan / stesen kerja |
| network / gateway / switch port | rangkaian / get laluan / port suis |
| vulnerability / vulnerable package / vulnerable service | kerentanan / pakej terdedah / perkhidmatan terdedah |
| exploited (in the wild) | dieksploitasi (secara aktif) |
| possible compromise / compromised | kemungkinan pencerobohan / diceroboh |
| threat / threat intelligence / threat feed | ancaman / perisikan ancaman / suapan ancaman |
| threat sightings (the agent feature) | pengesanan ancaman |
| malware / malicious | perisian hasad / berniat jahat |
| exposure / internet-facing | pendedahan / terdedah kepada Internet |
| update / security update / patch / upgrade | kemas kini / kemas kini keselamatan / tampalan / naik taraf |
| patch window / patch cycle | tetingkap tampalan / kitaran tampalan |
| fix / fixed version / fix-time target | pembetulan / versi yang membetulkannya / sasaran masa pembetulan |
| security baseline / hardening | garis dasar keselamatan / pengerasan |
| disk encryption / encrypted | penyulitan cakera / disulitkan |
| firewall / antivirus | tembok api / antivirus (perisian anti-virus in the PDP Standard) |
| password / user ID / sign in / recovery code | kata laluan / ID pengguna / log masuk / kod pemulihan |
| severity: critical / high / medium / low | keterukan: kritikal / tinggi / sederhana / rendah |
| owner / assignee / assign | pemilik / penerima tugas / tugaskan |
| escalate (to a senior analyst / management) | eskalasi (kepada penganalisis kanan / pengurusan) |
| accepted risk / false positive | risiko diterima / positif palsu |
| isolate (a device) | asingkan |
| advisory (remediation) | nasihat keselamatan |
| report / weekly summary / monthly report / executive briefing | laporan / Ringkasan Mingguan / Laporan Bulanan / Taklimat Eksekutif |
| posture score | skor postur |
| requirement / partial evidence / no open issues / needs attention | keperluan / bukti separa / tiada isu terbuka / perlu perhatian |
| scan / active scan / passive listening | imbasan / imbasan aktif / pendengaran pasif |
| agent / network agent | ejen / ejen rangkaian |
| inventory | inventori |
| hostname / MAC address / hardware ID / serial number | nama hos / alamat MAC / ID perkakasan / nombor siri |
| firmware | perisian tegar |
| file hash (fingerprint) | cincangan fail (cap jari) |
| retired / disposed of / lost or stolen | dilupuskan / hilang atau dicuri |
| asset register | daftar aset |
| rogue device | peranti tidak sah |

## Where Malay is used (build 4)

| Place | File |
|---|---|
| Agent privacy notice (Malay first, then English) | agent-gui/eagleeye/privacy.py |
| Report PDF words | frontend/src/utils/reportText.js |
| Report storyline sentences | workers/src/lib/storyText.ts |
| Alert labels, filter descriptions, next step | frontend/src/components/common/alertMeta.jsx |
| Why this alert | frontend/src/components/common/WhyAlert.jsx |
| Emails (Malay first, then English) | workers/src/lib/mailText.ts |
| AI advisories and the assistant (instruction to the model) | workers/src/lib/language.ts `answerLanguage` |

Not yet in Malay: the rest of the dashboard, the Frameworks rows' own figures (titles are translated in the
reports), exposure rule titles and fixes from the server's rule catalogue, the Week by week measure names.
