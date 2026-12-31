// The words of the report PDFs (reportPdf.js and the three layouts) in English and Bahasa Melayu. Plain JS: the Worker builds the PDF
// too. English is worded exactly as the report always was; the Malay follows docs/i18n/glossary-ms.md (CVE, CVSS,
// EPSS, SBOM, KEV, MyCERT and product names kept as they are; Malay has no plural "s"). The Frameworks rows'
// own figures come from the server in English; in a Malay report their titles are translated here and a note
// says the details are in English. Key parity is tested by workers/src/lib/reportText.test.ts.

const s = (n) => (n === 1 ? '' : 's')
const pl = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

export const REPORT_TEXT = {
  en: {
    typeNames: { executive: 'Executive Briefing', weekly: 'Weekly Summary', monthly: 'Monthly Report' },
    securityReport: 'Security Report',
    level: { critical: 'ACT NOW', elevated: 'NEEDS ATTENTION', stable: 'STABLE' },
    alertType: {
      cve_detected: 'Vulnerable package', vulnerable_service: 'Vulnerable service', os_patch_missing: 'Missing OS updates',
      exposure: 'Exposure', cti_match: 'Threat-intel match', port_opened: 'New open port', new_device: 'New device',
      config_change: 'Configuration change', software_change: 'Software change', security_baseline: 'Below security baseline', retired_active: 'Retired but active',
    },
    deviceType: {},
    advisoryStatus: {},
    rmitGroup: {},
    frameworkRow: {},
    range: (from, to) => `${from} to ${to}`,
    titleSuffix: 'Security Posture Report',
    period: (from, to, days) => `Period ${from} to ${to} (${days} days)`,
    generated: (dt) => `Generated ${dt} MYT`,
    noData: 'No data.',
    situation: 'SITUATION',
    tiles: {
      posture: (trend) => `Posture score${trend == null ? '' : ` (${trend > 0 ? '+' : ''}${trend} since last snapshot)`}`,
      openCritical: 'Open critical alerts', openHigh: 'Open high alerts',
      exploitedOrIntel: 'Exploited (KEV / MyCERT) or threat-intel matches',
      exposedAssets: 'Internet-facing assets with critical/high', pastTarget: 'Alerts past their resolution SLA',
    },
    decisions: {
      urgent: (n) => `Start with the ${pl(n, 'action')} on a possible compromise or an exploited weakness (section 2): they are P1 and P2, with the shortest SLA.`,
      exposure: (n) => `Reduce exposure on ${pl(n, 'internet-facing asset')} with critical or high alerts: patch, or restrict access until patched.`,
      assign: (n) => `Assign an owner to the ${pl(n, 'critical alert')} nobody is working on (Alerts page, filter Critical).`,
      escalate: (n) => `Escalate the ${pl(n, 'alert')} past their resolution SLA, or record why they wait.`,
      review: (n) => `Review the ${pl(n, 'new device')} found this period: add the known ones to My Assets with an owner, isolate the unknown.`,
      agent: (n) => `Deploy the EagleEye agent on the computers among the ${n} assets that are not CVE-checked.`,
      owners: (n) => `Give owners to ${pl(n, 'asset')} so alerts reach someone.`,
      none: 'No decision is needed this period: keep the scan and SBOM schedules running.',
    },
    s1: ['Decisions for this period', 'What the facts below call for'],
    s2: ['Do these first', 'Ranked like the Alerts page: possible compromise, exploited, then by risk'],
    col: {
      action: 'Action', asset: 'Asset', why: 'Why', due: 'Due', owner: 'Owner', type: 'Type', exposure: 'Exposure',
      critical: 'Critical', high: 'High', exploited: 'Exploited', cveChecked: 'CVE-checked', measure: 'Measure',
      week: (w) => `Week ${w}`, weekBefore: 'Week before', change: 'Change', alertType: 'Alert type', resolved90: 'Resolved (90 days)',
      typical: 'MTTR (median)', overdue: 'Past SLA by', alert: 'Alert', assigned: 'Assigned', computer: 'Computer', system: 'System',
      checksPassed: 'Checks passed', target: 'Target', rmitRequirement: 'RMiT requirement', rmitParas: 'RMiT paragraphs', of: 'Of',
      requirement: 'Requirement', shows: 'What UMEagleEye shows', status: 'Status', package: 'Package', cves: 'CVEs', cvss: 'CVSS',
      risk: 'Risk', fix: 'Fix', since: 'Since', summary: 'Summary', created: 'Created',
    },
    assignedYes: 'Assigned', unassigned: 'Unassigned', yes: 'Yes', no: 'No', none: 'none', unknown: 'unknown', noneYet: 'none yet',
    emptyActions: 'No open alerts: nothing needs fixing now.',
    s3: ['Where the risk is', 'Assets with the most exploited, critical and high alerts'],
    internetFacing: 'Internet-facing', internal: 'Internal', noSbom: 'No (no SBOM)',
    emptyHotspots: 'No asset has open alerts.',
    s4: (days) => `What changed in the last ${days} days`,
    changes: { newAlerts: 'New alerts', closed: 'Alerts closed', newCritical: 'New critical alerts', newDevices: 'New devices found', newPorts: 'New open ports' },
    weekCompare: (w, backfilled) => `Week ${w} compared with the week before${backfilled ? ' (reconstructed from alert dates)' : ''}`,
    backlogGrew: (net, opened, closed) => `The backlog grew by ${pl(net, 'alert')}: ${opened} opened against ${closed} closed.`,
    backlogShrank: (net, opened, closed) => `The backlog shrank by ${pl(net, 'alert')}: ${closed} closed against ${opened} opened.`,
    backlogEven: 'As many alerts were closed as were opened.',
    s5: 'Remediation progress',
    progress: { open: 'Advisories open', inProgress: 'In progress', acknowledged: 'Acknowledged', resolvedIn: (d) => `Resolved in ${d} days`, criticalNoAssignee: 'Critical alerts with no assignee' },
    fixHeading: 'Resolution SLA: what is due and how long fixes take',
    fix: {
      overdue: (w) => `SLA breached (${w} of work)`, due7: (w) => `SLA due in the next 7 days (${w} of work)`,
      estimated: (n, days) => `Estimated work for all ${n} open alerts (8-hour working days: ${days})`,
      onTime: (a, b) => `SLA compliance, last 30 days (${a} of ${b} resolved within SLA)`, fewerThan: (t, n) => `${t} (fewer than ${n})`,
      note: (n) => `Estimated work per alert: investigate a possible compromise 4 h, update a package 30 min, upgrade a service 1 h, install OS updates 1 h (with a restart), harden a computer below the security baseline 2 h, fix an exposure 30 min, review a change 15 min. Typical time is the median from first seen (or reopened) to resolved; it is a guide once ${n} of a type are resolved.`,
    },
    longestOverdue: 'Longest SLA breaches: alerts past their resolution SLA',
    daysN: (n) => `${n} days`,
    s6: ['Coverage and blind spots', 'What these numbers cannot see'],
    coverage: { known: 'Assets known', cveChecked: 'CVE-checked (agent + SBOM)', agent: 'Running the EagleEye agent', notSeen: 'My Assets not seen for 30 days', noOwner: 'My Assets without an owner' },
    coverageNote: 'Printers, routers, IoT and phones are discovered and watched for changes but cannot be CVE-checked; only computers running the agent are.',
    // the coverage findings (workers lib/coverageFindings.ts), as on the dashboard and the Inventory
    findingsHeading: 'Coverage findings',
    confirmedLine: (pct, n, total) => `${pct}% of My Assets are confirmed by two or more sources (${n} of ${total}).`,
    findings: {
      retired_active: ['Retired but active', 'Marked retired, lost or disposed (in UMEagleEye or a register), yet seen on the network in the last 7 days'],
      not_seen: ['Not seen for 30 days', 'In My Assets and in use, but no agent, scan or listening saw it in 30 days'],
      no_agent: ['No agent', 'Computers and servers in My Assets without the EagleEye agent'],
      not_in_register: ['Not in any register', 'Computers, servers and phones seen on the network that no connected register or spreadsheet lists'],
      no_owner: ['No owner', 'In My Assets with nobody named as owner'],
      waiting: ['Waiting in Discovered', 'Found more than 7 days ago, still seen, not yet added to My Assets'],
      unidentified: ['Unidentified', 'Seen in the last 30 days, device type still unknown'],
      network: ['Network not covered', 'A network with your assets where no agent listens or scans now, or with no full scan in 90 days'],
    },
    noFindings: 'No coverage findings.',
    baselineHeading: 'Security baseline (aligned with BNM RMiT): computers\' settings against 31 checks (30 on macOS)',
    baseline: {
      passed: (target) => `Checks passed across scored computers${target != null ? ` (target ${target}%)` : ''}`,
      atTarget: 'Computers at the target', osAtTarget: (os, a, b) => `${os}: ${a} of ${b} at target`, ofN: (a, b) => `${a} of ${b}`,
    },
    baselineNote: 'Each check is mapped to the BNM RMiT (Risk Management in Technology) requirement it supports; the settings come from the CIS Benchmarks (Level 1) and the percentage is UMEagleEye\'s (checks passed of those judged), not a measure of RMiT compliance. RMiT binds BNM-regulated financial institutions and is used here as the reference framework. The same number of checks for Windows and Linux (macOS one fewer); checks an agent could not read are left out, never counted as passed. Each computer\'s failed checks and how to fix them are on its asset page.',
    fw: {
      status: { attention: 'Needs attention', partial: 'Partial evidence', ok: 'No open issues', info: 'Measured' },
      needAttention: 'Need attention', partial: 'Partial evidence', ok: 'No open issues', empty: 'No requirement needs attention.',
      evidence: (exec) => `Evidence from live data for the organisation's own assessment, not a compliance rating: there is no overall score. ${exec ? 'The full list is in the Monthly report and on the Compliance page. ' : ''}`,
      rowsInEnglish: '',
      onTimeNote: 'Where a row gives a share fixed on time, it counts every alert closed in the last 30 days, changes to review included, as on the Compliance page. The scorecard\'s fixes done on time counts fixes (P1 to P3) closed in the month.',
      rmitHeading: 'BNM RMiT at organisation level: what UMEagleEye shows for each requirement',
      rmitOutside: 'Outside UMEagleEye (governance, backup, third parties, incident drills, audits, training and others) is not shown.',
      pdpaHeading: 'PDPA 2010: what UMEagleEye shows for its security, breach and retention duties',
      pdpaOutside: 'Not legal advice. Outside UMEagleEye (consent and notices, access requests, staff register, backup, cross-border transfers and others) is not shown.',
      isoHeading: 'ISO/IEC 27001:2022: what UMEagleEye shows for the technical Annex A controls',
      isoOutside: (c) => `Evidence for ${c.evidenced} of the ${c.total} Annex A controls (${c.partial_only} of them partial); certification is an auditor's decision against your own Statement of Applicability. The ISMS clauses, people and physical controls, suppliers, backup, secure development and others are not shown.`,
    },
    sA: ['Highest-risk vulnerable packages', 'By composite risk score (the riskiest CVE in each)'],
    emptyPackages: 'No open vulnerable packages.',
    sB: ['Open advisories', 'Newest first'],
    emptyAdvisories: 'No open advisories.',
    sC: 'Inventory and sources',
    inventoryLine: (byType, inet, sboms) => `Assets by type: ${byType}. Internet-facing: ${inet}. SBOMs: ${sboms}.`,
    feedsLine: (feeds) => `Threat-intelligence indicators by feed: ${feeds}.`,
    lastScan: (dt, type, hosts) => `Last network scan: ${dt} MYT (${type}, ${hosts} hosts).`,
    noScan: 'No network scan recorded.',
    confidential: 'UMEagleEye CAASM - Confidential - University of Malaya',
    page: (p, n) => `Page ${p} of ${n}`,
  },

  ms: {
    typeNames: { executive: 'Taklimat Eksekutif', weekly: 'Ringkasan Mingguan', monthly: 'Laporan Bulanan' },
    securityReport: 'Laporan Keselamatan',
    level: { critical: 'BERTINDAK SEKARANG', elevated: 'PERLU PERHATIAN', stable: 'STABIL' },
    alertType: {
      cve_detected: 'Pakej terdedah', vulnerable_service: 'Perkhidmatan terdedah', os_patch_missing: 'Kemas kini OS tertinggal',
      exposure: 'Pendedahan', cti_match: 'Padanan perisikan ancaman', port_opened: 'Port terbuka baharu', new_device: 'Peranti baharu',
      config_change: 'Perubahan konfigurasi', software_change: 'Perubahan perisian', security_baseline: 'Di bawah garis dasar keselamatan', retired_active: 'Dilupuskan tetapi aktif',
    },
    deviceType: { server: 'pelayan', workstation: 'stesen kerja', network: 'rangkaian', iot: 'IoT', mobile: 'peranti mudah alih', unknown: 'tidak diketahui' },
    advisoryStatus: { open: 'terbuka', acknowledged: 'diakui', in_progress: 'dalam tindakan' },
    rmitGroup: {
      patches: 'Tampalan dan sistem yang disokong', endpoint: 'Perlindungan titik akhir', disk: 'Penyulitan cakera',
      privilege: 'Keistimewaan minimum dan akaun', passwords: 'Kata laluan dan log masuk', remote: 'Akses jauh',
      network: 'Perlindungan rangkaian', logging: 'Pengelogan dan masa', hardening: 'Garis dasar pengerasan',
    },
    frameworkRow: {
      inventory: 'Inventori aset teknologi', owners: 'Setiap aset mempunyai pemilik', shadow_it: 'IT bayangan dikesan dan dikurangkan',
      disposal: 'Aset yang dilupuskan benar-benar dilupuskan', baseline: 'Garis dasar pengerasan dikekalkan',
      known_flaws: 'Tiada kelemahan dieksploitasi atau sistem tamat hayat', patch_turnaround: 'Tempoh pemasangan tampalan mengikut keterukan',
      sbom: 'Senarai bahan perisian (SBOM)', network_blueprint: 'Pelan reka bentuk rangkaian', threat_intel: 'Perisikan ancaman siber',
      endpoint_monitoring: 'Ancaman dipantau di titik akhir', vulnerability_assessment: 'Penilaian kerentanan suku tahunan',
      monthly_report: 'Laporan penilaian ancaman bulanan', time_to_respond: 'Masa untuk mengesan dan bertindak balas',
      personal_data_systems: 'Sistem yang menyimpan data peribadi dikenal pasti', marked_security: 'Keselamatan sistem tersebut dijaga',
      marked_exposed: 'Tidak terdedah kepada Internet', malware: 'Antivirus dikemas kini, perisian hasad dihalang',
      access_control: 'Akses dikawal, setiap pengguna dengan ID dan kata laluan', removable_media: 'Media mudah alih dikawal',
      access_records: 'Rekod akses disimpan', beyond_standard: 'Tampalan, penyulitan cakera dan kata laluan yang kukuh',
      breach_readiness: 'Bersedia memberitahu pelanggaran tepat pada masanya', dpo: 'Pegawai Perlindungan Data',
      retention: 'Data yang tidak lagi diperlukan dilupuskan',
      iso_inventory: 'Inventori aset, setiap satu dengan pemilik', iso_classification: 'Aset dikelaskan mengikut kepentingan dan data yang disimpan',
      iso_unknown_devices: 'Peranti tidak dikenali dikesan dan disemak', iso_disposal: 'Peralatan yang dipulangkan dan dilupuskan kekal dilupuskan',
      iso_endpoints: 'Titik akhir dilindungi dan dikonfigurasi dengan selamat', iso_privileged: 'Akses istimewa dihadkan, log masuk dilindungi',
      iso_malware: 'Perlindungan daripada perisian hasad', iso_vulns: 'Kerentanan teknikal diurus',
      iso_software: 'Perisian pada sistem operasi diketahui', iso_media: 'Storan mudah alih dikawal', iso_crypto: 'Cakera disulitkan',
      iso_logging: 'Log disimpan dan jam disegerakkan', iso_monitoring: 'Rangkaian dan titik akhir dipantau bagi anomali',
      iso_threat_intel: 'Perisikan ancaman', iso_network: 'Rangkaian dilindungi dan diasingkan',
      iso_incidents: 'Peristiwa keselamatan dinilai dan dikendalikan', iso_pii: 'Privasi dan perlindungan data peribadi',
      iso_measurement: 'Prestasi keselamatan diukur',
    },
    range: (from, to) => `${from} hingga ${to}`,
    titleSuffix: 'Laporan Postur Keselamatan',
    period: (from, to, days) => `Tempoh ${from} hingga ${to} (${days} hari)`,
    generated: (dt) => `Dijana ${dt} MYT`,
    noData: 'Tiada data.',
    situation: 'SITUASI',
    tiles: {
      posture: (trend) => `Skor postur${trend == null ? '' : ` (${trend > 0 ? '+' : ''}${trend} sejak rekod terakhir)`}`,
      openCritical: 'Amaran kritikal terbuka', openHigh: 'Amaran tinggi terbuka',
      exploitedOrIntel: 'Dieksploitasi (KEV / MyCERT) atau padanan perisikan ancaman',
      exposedAssets: 'Aset terdedah kepada Internet dengan amaran kritikal/tinggi', pastTarget: 'Amaran melepasi SLA penyelesaian',
    },
    decisions: {
      urgent: (n) => `Mulakan dengan ${n} tindakan berkaitan kemungkinan pencerobohan atau kelemahan yang dieksploitasi (bahagian 2): ia P1 dan P2, dengan SLA paling singkat.`,
      exposure: (n) => `Kurangkan pendedahan pada ${n} aset yang terdedah kepada Internet dengan amaran kritikal atau tinggi: pasang tampalan, atau hadkan akses sehingga tampalan dipasang.`,
      assign: (n) => `Tugaskan ${n} amaran kritikal yang belum diuruskan oleh sesiapa kepada seseorang (halaman Alerts, tapisan Critical).`,
      escalate: (n) => `Eskalasi ${n} amaran yang melepasi SLA penyelesaian kepada pengurusan, atau rekodkan sebab ia tertangguh.`,
      review: (n) => `Semak ${n} peranti baharu yang ditemui dalam tempoh ini: tambah peranti yang dikenali ke My Assets bersama pemiliknya, dan asingkan yang tidak dikenali.`,
      agent: (n) => `Pasang ejen EagleEye pada komputer dalam kalangan ${n} aset yang tidak disemak untuk CVE.`,
      owners: (n) => `Tetapkan pemilik bagi ${n} aset supaya amaran sampai kepada seseorang.`,
      none: 'Tiada keputusan diperlukan bagi tempoh ini: teruskan jadual imbasan dan SBOM.',
    },
    s1: ['Keputusan bagi tempoh ini', 'Apa yang perlu dilakukan berdasarkan fakta di bawah'],
    s2: ['Lakukan ini dahulu', 'Disusun seperti halaman Alerts: kemungkinan pencerobohan, dieksploitasi, kemudian mengikut risiko'],
    col: {
      action: 'Tindakan', asset: 'Aset', why: 'Sebab', due: 'Tarikh akhir', owner: 'Pemilik', type: 'Jenis', exposure: 'Pendedahan',
      // short: these columns are 15-16 mm wide
      critical: 'Kritikal', high: 'Tinggi', exploited: 'Eksploit', cveChecked: 'Semak CVE', measure: 'Ukuran',
      week: (w) => `Minggu ${w}`, weekBefore: 'Minggu sebelumnya', change: 'Perubahan', alertType: 'Jenis amaran', resolved90: 'Diselesaikan (90 hari)',
      typical: 'MTTR (median)', overdue: 'Melepasi SLA', alert: 'Amaran', assigned: 'Ditugaskan', computer: 'Komputer', system: 'Sistem',
      checksPassed: 'Semakan lulus', target: 'Sasaran', rmitRequirement: 'Keperluan RMiT', rmitParas: 'Perenggan RMiT', of: 'Daripada',
      requirement: 'Keperluan', shows: 'Apa yang ditunjukkan UMEagleEye', status: 'Status', package: 'Pakej', cves: 'CVE', cvss: 'CVSS',
      risk: 'Risiko', fix: 'Pembetulan', since: 'Sejak', summary: 'Ringkasan', created: 'Dicipta',
    },
    assignedYes: 'Ditugaskan', unassigned: 'Belum ditugaskan', yes: 'Ya', no: 'Tidak', none: 'tiada', unknown: 'tidak diketahui', noneYet: 'belum ada',
    emptyActions: 'Tiada amaran terbuka: tiada apa yang perlu dibetulkan sekarang.',
    s3: ['Di mana risiko berada', 'Aset dengan paling banyak amaran dieksploitasi, kritikal dan tinggi'],
    internetFacing: 'Terdedah kepada Internet', internal: 'Dalaman', noSbom: 'Tidak (tiada SBOM)',
    emptyHotspots: 'Tiada aset yang mempunyai amaran terbuka.',
    s4: (days) => `Perubahan dalam ${days} hari yang lalu`,
    changes: { newAlerts: 'Amaran baharu', closed: 'Amaran ditutup', newCritical: 'Amaran kritikal baharu', newDevices: 'Peranti baharu ditemui', newPorts: 'Port terbuka baharu' },
    weekCompare: (w, backfilled) => `Minggu ${w} berbanding minggu sebelumnya${backfilled ? ' (dibina semula daripada tarikh amaran)' : ''}`,
    backlogGrew: (net, opened, closed) => `Tunggakan bertambah sebanyak ${net} amaran: ${opened} dibuka berbanding ${closed} ditutup.`,
    backlogShrank: (net, opened, closed) => `Tunggakan berkurang sebanyak ${net} amaran: ${closed} ditutup berbanding ${opened} dibuka.`,
    backlogEven: 'Bilangan amaran yang ditutup sama dengan yang dibuka.',
    s5: 'Kemajuan pembetulan',
    progress: { open: 'Nasihat keselamatan terbuka', inProgress: 'Dalam tindakan', acknowledged: 'Diakui', resolvedIn: (d) => `Diselesaikan dalam ${d} hari`, criticalNoAssignee: 'Amaran kritikal tanpa penerima tugas' },
    fixHeading: 'SLA penyelesaian: apa yang perlu disiapkan dan berapa lama pembetulan diambil',
    fix: {
      overdue: (w) => `SLA dilanggar (kerja: ${w})`, due7: (w) => `SLA tamat dalam 7 hari akan datang (kerja: ${w})`,
      estimated: (n, days) => `Anggaran kerja bagi semua ${n} amaran terbuka (hari bekerja 8 jam: ${days})`,
      onTime: (a, b) => `Pematuhan SLA, 30 hari lalu (${a} daripada ${b} diselesaikan dalam SLA)`, fewerThan: (t, n) => `${t} (kurang daripada ${n})`,
      note: (n) => `Anggaran kerja bagi setiap amaran: siasat kemungkinan pencerobohan 4 jam, kemas kini pakej 30 minit, naik taraf perkhidmatan 1 jam, pasang kemas kini OS 1 jam (dengan mula semula), perkukuh komputer di bawah garis dasar keselamatan 2 jam, betulkan pendedahan 30 minit, semak perubahan 15 minit. Masa biasa ialah median dari kali pertama dilihat (atau dibuka semula) hingga diselesaikan; ia menjadi panduan apabila ${n} amaran sejenis telah diselesaikan.`,
    },
    longestOverdue: 'Pelanggaran SLA paling lama: amaran yang melepasi SLA penyelesaian',
    daysN: (n) => `${n} hari`,
    s6: ['Liputan dan titik buta', 'Apa yang tidak dapat dilihat oleh angka ini'],
    coverage: { known: 'Aset diketahui', cveChecked: 'Disemak CVE (ejen + SBOM)', agent: 'Menjalankan ejen EagleEye', notSeen: 'Aset Saya tidak dilihat selama 30 hari', noOwner: 'Aset Saya tanpa pemilik' },
    coverageNote: 'Pencetak, penghala, IoT dan telefon ditemui dan dipantau untuk perubahan tetapi tidak dapat disemak untuk CVE; hanya komputer yang menjalankan ejen disemak.',
    findingsHeading: 'Penemuan liputan',
    confirmedLine: (pct, n, total) => `${pct}% Aset Saya disahkan oleh dua sumber atau lebih (${n} daripada ${total}).`,
    findings: {
      retired_active: ['Dilupuskan tetapi aktif', 'Ditandakan dilupuskan, hilang atau dibuang (dalam UMEagleEye atau daftar), tetapi dilihat dalam rangkaian dalam 7 hari yang lalu'],
      not_seen: ['Tidak dilihat selama 30 hari', 'Dalam Aset Saya dan sedang digunakan, tetapi tiada ejen, imbasan atau pendengaran melihatnya dalam 30 hari'],
      no_agent: ['Tiada ejen', 'Komputer dan pelayan dalam Aset Saya tanpa ejen EagleEye'],
      not_in_register: ['Tiada dalam mana-mana daftar', 'Komputer, pelayan dan telefon yang dilihat dalam rangkaian tetapi tidak disenaraikan oleh daftar atau hamparan yang disambungkan'],
      no_owner: ['Tiada pemilik', 'Dalam Aset Saya tanpa pemilik yang dinamakan'],
      waiting: ['Menunggu dalam Ditemui', 'Ditemui lebih 7 hari lalu, masih dilihat, belum ditambah ke Aset Saya'],
      unidentified: ['Tidak dikenal pasti', 'Dilihat dalam 30 hari yang lalu, jenis peranti masih tidak diketahui'],
      network: ['Rangkaian tidak diliputi', 'Rangkaian dengan aset anda tanpa ejen yang mendengar atau mengimbas kini, atau tanpa imbasan penuh dalam 90 hari'],
    },
    noFindings: 'Tiada penemuan liputan.',
    baselineHeading: 'Garis dasar keselamatan (selaras dengan BNM RMiT): tetapan komputer berbanding 31 semakan (30 pada macOS)',
    baseline: {
      passed: (target) => `Semakan lulus merentas komputer yang dinilai${target != null ? ` (sasaran ${target}%)` : ''}`,
      atTarget: 'Komputer yang mencapai sasaran', osAtTarget: (os, a, b) => `${os}: ${a} daripada ${b} mencapai sasaran`, ofN: (a, b) => `${a} daripada ${b}`,
    },
    baselineNote: 'Setiap semakan dipetakan kepada keperluan BNM RMiT (Risk Management in Technology) yang disokongnya; tetapannya diambil daripada CIS Benchmarks (Tahap 1) dan peratusan ialah ukuran UMEagleEye (semakan lulus daripada yang dinilai), bukan ukuran pematuhan RMiT. RMiT mengikat institusi kewangan yang dikawal selia oleh BNM dan digunakan di sini sebagai rangka kerja rujukan. Bilangan semakan yang sama bagi Windows dan Linux (macOS kurang satu); semakan yang tidak dapat dibaca oleh ejen diketepikan, dan tidak sekali-kali dikira sebagai lulus. Semakan yang gagal bagi setiap komputer dan cara membetulkannya terdapat di halaman asetnya.',
    fw: {
      status: { attention: 'Perlu perhatian', partial: 'Bukti separa', ok: 'Tiada isu terbuka', info: 'Diukur' },
      needAttention: 'Perlu perhatian', partial: 'Bukti separa', ok: 'Tiada isu terbuka', empty: 'Tiada keperluan yang memerlukan perhatian.',
      evidence: (exec) => `Bukti daripada data langsung untuk penilaian organisasi sendiri, bukan penarafan pematuhan: tiada skor keseluruhan. ${exec ? 'Senarai penuh terdapat dalam Laporan Bulanan dan di halaman Compliance. ' : ''}`,
      rowsInEnglish: 'Butiran setiap keperluan dalam bahasa Inggeris. ',
      onTimeNote: 'Jika sesuatu baris memberi bahagian yang dibetulkan tepat masa, ia mengira setiap amaran yang ditutup dalam 30 hari lalu, termasuk semakan perubahan, seperti di halaman Compliance. Pembetulan tepat masa dalam kad skor mengira pembetulan (P1 hingga P3) yang ditutup dalam bulan ini.',
      rmitHeading: 'BNM RMiT di peringkat organisasi: apa yang ditunjukkan UMEagleEye bagi setiap keperluan',
      rmitOutside: 'Perkara di luar UMEagleEye (tadbir urus, sandaran, pihak ketiga, latihan insiden, audit, latihan kakitangan dan lain-lain) tidak ditunjukkan.',
      pdpaHeading: 'PDPA 2010: apa yang ditunjukkan UMEagleEye bagi kewajipan keselamatan, pelanggaran dan penyimpanan',
      pdpaOutside: 'Bukan nasihat undang-undang. Perkara di luar UMEagleEye (persetujuan dan notis, permintaan akses, daftar kakitangan, sandaran, pemindahan rentas sempadan dan lain-lain) tidak ditunjukkan.',
      isoHeading: 'ISO/IEC 27001:2022: apa yang ditunjukkan UMEagleEye bagi kawalan teknikal Lampiran A',
      isoOutside: (c) => `Bukti bagi ${c.evidenced} daripada ${c.total} kawalan Lampiran A (${c.partial_only} daripadanya separa); pensijilan ialah keputusan juruaudit berdasarkan Penyata Kebolehgunaan (Statement of Applicability) organisasi sendiri. Klausa ISMS, kawalan manusia dan fizikal, pembekal, sandaran, pembangunan selamat dan lain-lain tidak ditunjukkan.`,
    },
    sA: ['Pakej terdedah dengan risiko tertinggi', 'Mengikut skor risiko komposit (CVE paling berisiko bagi setiap pakej)'],
    emptyPackages: 'Tiada pakej terdedah yang terbuka.',
    sB: ['Nasihat keselamatan terbuka', 'Terbaharu dahulu'],
    emptyAdvisories: 'Tiada nasihat keselamatan yang terbuka.',
    sC: 'Inventori dan sumber',
    inventoryLine: (byType, inet, sboms) => `Aset mengikut jenis: ${byType}. Terdedah kepada Internet: ${inet}. SBOM: ${sboms}.`,
    feedsLine: (feeds) => `Penunjuk perisikan ancaman mengikut suapan: ${feeds}.`,
    lastScan: (dt, type, hosts) => `Imbasan rangkaian terakhir: ${dt} MYT (${type}, ${hosts} hos).`,
    noScan: 'Tiada imbasan rangkaian direkodkan.',
    confidential: 'UMEagleEye CAASM - Sulit - Universiti Malaya',
    page: (p, n) => `Halaman ${p} daripada ${n}`,
  },
}

// ── The three reports (docs/plans/2026-12-31-reports-split-design.md §8, §9) ───────────────────────────────────
// Sentences or points, never words joined by a dot or a bar. The system's own terms stay (P1 to P4, SLA, KEV, SBOM,
// posture score, threat intel, MyCERT, internet-facing) and are explained the first time each report uses them
// (firstMention below). People appear by username only.

const MONTHS_EN_FULL = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December']
const MONTHS_MS_FULL = ['Januari', 'Februari', 'Mac', 'April', 'Mei', 'Jun', 'Julai', 'Ogos', 'September', 'Oktober', 'November', 'Disember']
const myt = (d) => new Date(new Date(d).getTime() + 8 * 3600000)      // Malaysia wall clock, read as UTC
/** "21 to 27 December 2026", "28 December 2026 to 3 January 2027": the days [start, end) cover, in Malaysia time. */
function dayRange(start, end, months, to) {
  const a = myt(start), b = myt(new Date(end).getTime() - 1)
  const d = (x) => x.getUTCDate(), m = (x) => months[x.getUTCMonth()], y = (x) => x.getUTCFullYear()
  if (y(a) !== y(b)) return `${d(a)} ${m(a)} ${y(a)} ${to} ${d(b)} ${m(b)} ${y(b)}`
  if (a.getUTCMonth() !== b.getUTCMonth()) return `${d(a)} ${m(a)} ${to} ${d(b)} ${m(b)} ${y(b)}`
  return `${d(a)} ${to} ${d(b)} ${m(b)} ${y(b)}`
}
const monthOf = (start, months) => { const a = myt(start); return `${months[a.getUTCMonth()]} ${a.getUTCFullYear()}` }
const weekNo = (p) => Number(String(p.isoWeek ?? '').split('-W')[1] ?? 0)
const signed = (n) => `${n > 0 ? '+' : ''}${n}`
// how the closed ones closed: fixed, or set aside as a false alarm or an accepted risk
const closedHow = (closed, fixed) => (fixed == null || closed === 0 ? '' : fixed === closed ? ', all fixed'
  : ` (${fixed} fixed, ${closed - fixed} set aside as ${closed - fixed === 1 ? 'a false alarm or an accepted risk' : 'false alarms or accepted risks'})`)
const closedHowMs = (closed, fixed) => (fixed == null || closed === 0 ? '' : fixed === closed ? ', semuanya dibetulkan'
  : ` (${fixed} dibetulkan, ${closed - fixed} diketepikan sebagai penggera palsu atau risiko yang diterima)`)
// hours as hours or whole days; a range across organisations as "a to b"
const hoursText = (h, lang) => (h >= 48 && h % 24 === 0 ? (lang === 'ms' ? `${h / 24} hari` : pl(h / 24, 'day')) : (lang === 'ms' ? `${h} jam` : pl(h, 'hour')))
const span = (pair, lang) => {
  const [a, b] = Array.isArray(pair) ? pair : [pair, pair]
  const [ta, tb] = [hoursText(a, lang), hoursText(b, lang)]
  if (a === b) return ta
  const [na, ...ua] = ta.split(' ')
  const to = lang === 'ms' ? 'hingga' : 'to'
  // "3 to 15 days", or "24 hours to 3 days" when the units differ
  return ua.join(' ').replace(/s$/, '') === tb.split(' ').slice(1).join(' ').replace(/s$/, '') ? `${na} ${to} ${tb}` : `${ta} ${to} ${tb}`
}

const EN_R = {
  typeHelp: {
    executive: 'For the director: the situation, the top 3 risks and the decisions needed, in 1 to 2 pages. Covers the last 30 days.',
    weekly: 'For the team lead: the work to do and who holds it, for the last finished week (Monday to Sunday, Malaysia time).',
    monthly: 'For management and auditors: the scorecard, trends and compliance for the last finished calendar month.',
  },
  allOrgs: 'all organisations',
  header: {
    executive: (org) => `Executive security briefing for ${org ?? 'all organisations'}`,
    weekly: (org) => `Weekly security summary for ${org ?? 'all organisations'}`,
    monthly: (org) => `Monthly security report for ${org ?? 'all organisations'}`,
  },
  periodText: {
    executive: (p) => `Situation as of ${reportDate(p.end, 'en')}, compared with 30 days earlier`,
    weekly: (p, at) => `Week of ${dayRange(p.start, p.end, MONTHS_EN_FULL, 'to')} (week ${weekNo(p)}), with open work as of ${reportDate(at, 'en')}`,
    monthly: (p, at) => `${monthOf(p.start, MONTHS_EN_FULL)}, with open work as of ${reportDate(at, 'en')}`,
  },
  situation: { critical: 'Situation: critical', elevated: 'Situation: needs attention', stable: 'Situation: stable' },
  sentence: (st) => {
    const p1 = st.by_tier[1], p2 = st.by_tier[2], ct = st.critical_threats
    const threats = ct > 0
      // only the kinds that are open: never "0 possible break-ins"
      ? `We have ${pl(ct, 'critical threat')}: ${[p1 > 0 && pl(p1, 'possible break-in'), p2 > 0 && `${pl(p2, 'flaw')} attackers are using`].filter(Boolean).join(' and ')}${st.most_urgent > 0 ? `, ${st.most_urgent} of them most urgent` : ''}.`
      : 'No critical threats are open.'
    const late = st.fixes_past_sla > 0
      ? `${st.fixes_past_sla} security ${st.fixes_past_sla === 1 ? 'fix is' : 'fixes are'} past their deadline${st.fixes_past_sla_unassigned > 0 ? `, ${st.fixes_past_sla_unassigned} with no one assigned` : ''}.`
      : 'No security fix is past its deadline.'
    return `${threats} ${late}`
  },
  term: {
    p1: ['P1', 'possible break-in'], p2: ['P2', 'flaw attackers are using now'], p3: ['P3', 'security fix to apply'], p4: ['P4', 'change to review'],
    criticalThreats: ['Critical threats', 'possible break-ins and flaws attackers are using'],
    mostUrgent: ['Most urgent', 'break-ins, or attacked flaws on devices reachable from the internet'],
    sla: ['SLA', 'fix deadline'],
    fixesPastSla: ['Fixes past SLA', 'security fixes past their deadline'],
    reviewsPastSla: ['Reviews past SLA', 'changes to review past their deadline'],
    slaAttainment: ['SLA attainment', 'fixes done by their deadline, of those that fell due'],
    mttr: ['MTTR', 'typical time to fix'],
    posture: ['Posture score', 'security score out of 100'],
    // the posture score's parts, named as on the Dashboard; each a score out of 100, higher is better
    exposure: ['Open risk', 'out of 100, higher means less risk open'], onTime: ['Within deadline', 'out of 100, higher means less open risk is past its deadline'],
    coverage: ['Estate watched', 'out of 100, higher means we see more of our devices'],
    kev: ['KEV', 'flaws known to be used by attackers, from the US CISA list'],
    mycert: ['MyCERT', "Malaysia's national cyber response team"],
    threatIntel: ['Threat intel', 'warning signs seen on our devices, to check, not proof of attack'],
    internetFacing: ['Internet-facing', 'reachable from the internet'],
    sbom: ['SBOM', 'the software list of a computer'],
    vulnerablePackage: ['Vulnerable package', 'software with a known flaw'],
    agent: ['Agent', 'UMEagleEye software on a device that reports to us'],
    baseline: ['Security baseline', 'security settings check'],
    advisory: ['Advisory', 'AI fix guide'],
    rmit: ['RMiT', 'Risk Management in Technology, Bank Negara Malaysia'],
    pdpa: ['PDPA', 'Personal Data Protection Act 2010'],
    iso: ['ISO 27001', 'the ISO 27001 security standard'],
    epss: ['EPSS', 'chance of attack'], cvss: ['CVSS', 'severity rating'],
  },
  decision: {
    assign_threats: (d) => `Assign someone to the ${pl(d.n, 'critical threat')} that no one is handling.`,
    urgent_change: (d) => `Approve an urgent change window to fix ${pl(d.n, 'attacked flaw')} on devices reachable from the internet.`,
    late_fixes: (d) => `Support the team on ${pl(d.n, 'late fix', 'late fixes')}: ${!d.weeks ? 'nothing was fixed in the last 30 days, so the backlog is not shrinking.'
      : d.growing ? `at the current pace the late ones take about ${pl(d.weeks, 'week')}, but new fixes arrive faster than they are closed.`
        : `at the current pace the late ones clear in about ${pl(d.weeks, 'week')}.`}`,
    agent_rollout: (d) => `Require the UMEagleEye agent on ${pl(d.n, 'computer')} whose software we cannot check.`,
    review_devices: (d) => `Ask the team to review ${pl(d.n, 'new device')} found on the network.`,
    compliance: (d) => `Review the ${pl(d.n, 'compliance point')} that need attention (section 4).`,
  },
  noDecision: 'No decision is needed from you now.',
  guide: (v) => `Guide: ${v}`,
  guideNote: 'Guide targets are fixed values, the same for every organisation. They are a yardstick, not your agreed targets.',
  now: 'now',
  // the platform superadmin's All tenants report (reportPortfolio.js): one row per organisation
  portfolio: {
    name: 'Portfolio summary',
    header: (type) => `Portfolio summary of all organisations: ${type}`,
    sentence: (tt) => (tt.organisations === 0 ? 'No organisation yet.'
      : `Of ${pl(tt.organisations, 'organisation')}, ${tt.critical} ${tt.critical === 1 ? 'is' : 'are'} critical, ${tt.elevated} ${tt.elevated === 1 ? 'needs' : 'need'} attention and ${tt.stable} ${tt.stable === 1 ? 'is' : 'are'} stable.`),
    tile: {
      organisations: 'Organisations', levels: (tt) => `${tt.critical} critical, ${tt.elevated} need attention, ${tt.stable} stable.`,
      together: 'All organisations together.', median: 'Middle posture score', medianWhy: 'Half the organisations with devices score above it. 80 or more is good.',
    },
    section: {
      attention: ['Needs your attention', 'Organisations that are not stable, whose data stopped arriving, or with no devices yet, worst first.'],
      every: ['Every organisation', 'Where each one stands now, and how it kept its fix deadlines in the period.'],
      activity: ['Activity and data', 'New problems against closed ones in the period, and whether data and reports keep coming.'],
      feeds: ['Warning sources', 'The threat-intelligence feeds every organisation shares.'],
      read: ['How to read this summary', 'What the figures are, and where the details are.'],
    },
    level: { critical: 'Critical', elevated: 'Needs attention', stable: 'Stable' },
    attentionLine: (r) => `${pl(r.critical_threats, 'critical threat')}${r.most_urgent ? `, ${r.most_urgent} most urgent` : ''}. ${pl(r.fixes_past_sla, 'fix', 'fixes')} past SLA${r.fixes_past_sla_unassigned ? `, ${r.fixes_past_sla_unassigned} with no one assigned` : ''}.`,
    staleLine: (days) => (days == null ? 'No device has sent data yet.' : `No new device data for ${pl(days, 'day')}.`),
    allStable: 'Every organisation is stable, and data keeps arriving from all of them.',
    noDevices: 'No devices yet. Its posture of 100 and Stable mean nothing is watched, not that all is well.',
    none: 'No organisation yet.',
    never: 'never',
    was: 'was',
    col: {
      organisation: 'Organisation', situation: 'Situation', posture: 'Posture (change)', critical: 'Critical threats', late: 'Fixes past SLA',
      attainment: 'SLA attainment', onTime: 'Fixes done on time', watched: 'Estate watched', devices: 'Devices', opened: 'New', closed: 'Closed',
      backlog: 'Backlog change', lastData: 'Last device data', lastReport: (type) => `Last ${type}`,
    },
    notes: [
      'Each row is that organisation\'s own figures, as its own reports and Dashboard show them. Organisations are never added together, except in the tiles.',
      'No device names or usernames appear here: the details are in each organisation\'s own reports.',
      'Posture is the score out of 100 now, with its change since the start of the period. SLA attainment counts fixes (P1 to P3) whose deadline fell in the period; "was" is the period before.',
      'Last device data is the newest sighting of any of its devices; more than 7 days ago is shown in red.',
    ],
    slaDiffers: 'The organisations keep different fix deadlines (SLA policy): each share is against the organisation\'s own.',
  },
  unassigned: 'no one yet',
  // a deactivated handler keeps the alerts and cannot act on them
  handlerName: (r) => (r.handler == null ? 'no one yet' : r.handler_inactive ? `${r.handler} (inactive)` : r.handler),
  noneOpen: 'None open.',
  outOf100: (n) => `${n} out of 100`,
  pctOf: (n) => `${n}%`,
  hours: (h) => (h >= 48 ? `${Math.round((h / 24) * 10) / 10} days` : `${Math.round(h * 10) / 10} hours`),
  daysLate: (n) => `${pl(n, 'day')} late`,
  pointsUnit: ' points',
  change: { up: (n, unit = '') => `up ${n}${unit}`, down: (n, unit = '') => `down ${n}${unit}`, same: 'no change', none: 'no earlier figure' },
  vsPrev: { executive: 'in 30 days', weekly: 'on the week before', monthly: 'on last month' },
  // the earlier on-time figure's counts, said when it rests on few fixes (FEW_FIXES)
  thenOf: (n, of) => `(then ${n} of ${of} on time)`,
  tile: {
    posture: 'Higher is better. 80 or more is good.',
    criticalThreats: (mu) => (mu > 0 ? `${mu} of them most urgent.` : 'None of them most urgent.'),
    openNow: 'Open now.',
    fixesPastSla: (u) => (u > 0 ? `${u} with no one assigned.` : 'Every one has someone assigned.'),
    onTime: 'Fixes done by their deadline, of those fixed.',
    p1: 'Check these first: someone may be inside.',
    p2: 'Attackers are using these flaws now.',
    newProblems: 'New problems found this week.',
    fixed: 'Problems fixed this week.',
  },
  label: {
    fixesOnTime: 'Fixes done on time', newProblems: 'New problems', fixedProblems: 'Problems fixed',
  },
  section: {
    topRisks: ['Top 3 risks', 'The three things most likely to hurt us, worst first.'],
    decisions: ['Decisions needed from you', 'Only those that apply now.'],
    better: ['Is it getting better?', 'The security score over the last 30 days, and the three parts it is made of.'],
    compliance: ['Compliance at a glance', 'Points that need attention, as on the Compliance page.'],
    actNow: ['Act now', 'Every open P1 and P2, worst first, as listed on the Alerts page.'],
    lateByOwner: ['Late fixes by person', 'Who holds the late fixes. The "no one yet" row needs an owner first.'],
    longest: ['The longest-late fixes', 'The 10 fixes furthest past their deadline, with who handles each.'],
    dueSoon: ['Due in the next 7 days', 'Fixes and change reviews that become late this week if no one acts, soonest first.'],
    changes: ['What changed this week', 'What the week brought, against what it closed.'],
    weekVsWeek: ['This week against last week', 'Each measure for the week, the week before, and the change.'],
    sbom: ['Software with known flaws', 'As on the SBOM page.'],
    intel: ['Warning signs', 'As on the Threat intel page.'],
    reviews: ['Changes to review past their deadline', 'Reviews (P4) by kind, kept apart from the fixes.'],
    scorecard: ['Scorecard', 'Each figure for the month, its guide target, and the change on last month.'],
    trends: ['Trends', 'How the month went, day by day and week by week.'],
    deadlines: ['Deadlines by priority', 'How well each priority met its fix deadline this month, as on the SLA performance page.'],
    risk: ['Where the risk sits', 'The 10 devices with the most serious open problems.'],
    devices: ['Devices and how much we can see', 'What the figures above can and cannot see.'],
    vulns: ['Software with known flaws', 'Vulnerable packages found and fixed this month.'],
    intelMonth: ['Warning signs', 'MyCERT warnings and threat intel on our devices this month.'],
    frameworks: ['Compliance', 'Every point of the three frameworks, as on the Compliance page.'],
    longest10: ['The 10 longest-late fixes', 'By name, with who handles each and how many days late.'],
    appendix: ['How the figures are made', 'The rules behind the numbers, and the technical names.'],
  },
  risk: {
    what: 'What could happen', where: 'Where', deadline: 'Deadline', handledBy: 'Handled by', action: 'What to do',
    impact: {
      1: 'An attacker may already be inside this device.',
      2: 'Attackers are using this flaw now, and this device can be hit.',
      3: 'A known flaw that should be fixed before attackers use it.',
      4: 'A change on the network that needs a look.',
    },
  },
  better: {
    parts: {
      exposure: '100 means nothing is open. Each open problem lowers it by how serious it is, for every 100 devices.',
      onTime: '100 means none of the open risk is past its fix deadline.',
      coverage: '100 means every device can be checked and was seen lately.',
    },
    noCoverage: 'Not measured yet.',
    // the backlog is opened against closed; the fixes are said apart from those set aside
    backlog: (days, opened, closed, fixed) => {
      const net = opened - closed
      return `In ${days} days, ${opened} new ${opened === 1 ? 'problem was' : 'problems were'} found and ${closed} ${closed === 1 ? 'was' : 'were'} closed${closedHow(closed, fixed)}, ${net > 0 ? `so the backlog grew by ${net}` : net < 0 ? `so the backlog shrank by ${-net}` : 'so the backlog stayed the same'}.`
    },
    scoreLine: (now, then) => (then == null ? `The score is ${now} out of 100.` : `The score went from ${then} to ${now} out of 100 (${signed(now - then)}).`),
  },
  compliance: {
    names: { rmit: 'Bank Negara RMiT', pdpa: 'Personal Data Protection Act (PDPA)', iso: 'ISO 27001 security standard' },
    line: (name, n) => (n > 0 ? `${name}: ${pl(n, 'point needs', 'points need')} attention.` : `${name}: nothing needs attention.`),
    closing: 'The Weekly and Monthly reports hold the details. The Dashboard shows the live figures.',
  },
  week: {
    dueCount: (n) => (n > 0 ? `${pl(n, 'alert falls', 'alerts fall')} due in the next 7 days, fixes and change reviews together, as on the Dashboard.` : 'Nothing falls due in the next 7 days.'),
    noneLate: 'No fix is past its deadline.',
    newDevices: (n) => `New devices found: ${n}.`,
    newPorts: (n) => `New open ports: ${n}.`,
    identity: (n) => `Device identity changes (name or network card): ${n}.`,
    newExploited: (n) => `New flaws attackers are using: ${n}.`,
    newIntel: (n) => `New warning signs on our devices: ${n}.`,
    mycert: (n) => `MyCERT warnings that concern us: ${n}.`,
    backlog: (opened, closed, fixed) => {
      const net = opened - closed
      return `The backlog: ${opened} new, ${closed} closed${closedHow(closed, fixed)}, ${net > 0 ? `so it grew by ${net}` : net < 0 ? `so it shrank by ${-net}` : 'so it stayed the same'}.`
    },
    noWeekTable: 'A report for every organisation has no week table: weeks are recorded for each organisation.',
    actNowMore: (shown, total) => `This list shows the first ${shown} of ${total} open P1 and P2 alerts; the Alerts page lists them all.`,
    measures: {
      open_end: 'Open problems', tier12: 'Critical threats (P1 and P2)', overdue_fix_end: 'Fixes past SLA (P1 to P3)', overdue_review_end: 'Reviews past SLA (P4)',
      new: 'New problems', resolved: 'Problems fixed', on_time_pct: 'Fixed by their deadline, all priorities (%)', median_resolve_hours: 'MTTR (hours)',
      kev_open_end: 'Open flaws attackers are using', mycert_touching: 'MyCERT warnings that concern us', assets_total: 'Devices',
      posture_score: 'Posture score', baseline_pct: 'Security baseline (%)', baseline_at_target: 'Computers at the baseline target',
    },
    sbomExploited: (n) => `Software flaws attackers are using: ${n}.`,
    sbomOverdue: (n) => `Software fixes past their deadline: ${n}.`,
    sbomVulnerable: (n) => `Vulnerable packages open: ${n}.`,
    topUpgrades: (n) => `The top ${n} upgrades, by computers affected`,
    checked: (a, b) => `Computers whose software we can check: ${a} of ${b}.`,
    intelOpen: (n) => `Warning signs open: ${n}.`,
    intelOverdue: (n) => `Past their deadline: ${n}.`,
    intelUnassigned: (n) => `Handled by no one: ${n}.`,
    feedsHead: 'Warning sources',
    feed: (f) => (f.ok == null ? `${f.source}: not loaded yet.` : `${f.source}: ${f.ok ? 'working' : 'not working'}${f.last_ok_at ? `, last good update ${reportDate(f.last_ok_at, 'en')}` : ''}.`),
    noReviews: 'No change to review is past its deadline.',
  },
  month: {
    score: {
      posture: 'Posture score at month end', critical_threats: 'Critical threats now', fixes_past_sla: 'Fixes past SLA now',
      sla_attainment: 'SLA attainment', on_time: 'Fixes done on time (of those closed this month)', median_fix: 'MTTR',
    },
    trendsPosture: 'Posture score by day',
    trendsWeeks: 'New problems against problems fixed, by week',
    trendsTiers: 'Open problems by priority at the end of each week',
    noWeeks: 'A report for every organisation has no weekly trend: weeks are recorded for each organisation.',
    exploitedHead: 'Flaws attackers are using, by kind',
    devicesLine: (n, added, removed) => `Devices in use: ${n} (${added} added and ${removed} removed this month).`,
    // the fix deadlines in force: [strictest, loosest] hours per kind (one organisation's are equal)
    slaLine: (h) => `Fix deadlines in force: P1 ${span(h.compromise, 'en')}. P2 ${span(h.kev_exposed, 'en')} on a device reachable from the internet, ${span(h.kev, 'en')} elsewhere. P3 by severity: critical ${span(h.critical, 'en')}, high ${span(h.high, 'en')}, medium ${span(h.medium, 'en')}, low ${span(h.low, 'en')}. P4 ${span(h.review, 'en')}.`,
    confirmedLine: (a, b) => `Confirmed as ours by two or more sources: ${a} of ${b}.`,
    typedLine: (a, b) => `With a device type: ${a} of ${b}.`,
    seenLine: (a, b) => `Seen in the last 7 days: ${a} of ${b}.`,
    agentsLine: (a, b) => `UMEagleEye agents online: ${a} of ${b}.`,
    checkedLine: (a, b) => `Computers whose software we can check: ${a} of ${b}.`,
    noOwnerLine: (n) => `Devices with no owner recorded: ${n}.`,
    notSeenLine: (n) => `Not seen for 30 days: ${n}.`,
    baselineLine: (p) => (p == null ? 'Security baseline: not measured yet.' : `Security baseline, checks passed: ${p}%.`),
    vulnNew: (n) => `New this month: ${n}.`, vulnFixed: (n) => `Fixed this month: ${n}.`, vulnExploited: (n) => `Flaws attackers are using: ${n}.`,
    vulnOpen: (n) => `Open now: ${n}.`,
    // two counts: the warnings linked to our open alerts may have been published in any month
    mycertLine: (pub, ours) => `MyCERT warnings published this month: ${pub}. MyCERT warnings linked to our open alerts: ${ours}.`,
    intelLine: (n, c) => `Warning signs on our devices: ${n} new, ${c} closed.`,
    handlers: (n, u) => (n === 0 ? 'no one yet' : `${pl(n, 'handler')}${u > 0 ? `, ${u} with no one` : ''}`),
    appendix: [
      'The posture score is 100 less what it loses for open risk (open problems weighed by how serious they are, per 100 devices), for late fixes, and for what we cannot see. 80 or more is good.',
      'A fix deadline (SLA) starts when a problem is first seen, or again when it reopens. P1 has the shortest deadline and P4 the longest; the deadlines in force are the last point below.',
      'SLA attainment counts the problems whose deadline fell in the month: those fixed by it, against all of them, still-open late ones included.',
      'Technical names: a CVE id names one known flaw; CVSS (severity rating) scores how bad a flaw is, 0 to 10; EPSS (chance of attack) is the chance it is used in the next 30 days.',
    ],
  },
  col: {
    no: 'No.', what: 'What to do', device: 'Device', deadline: 'Deadline', handledBy: 'Handled by', lateFixes: 'Late fixes',
    oldest: 'Oldest', daysLate: 'Days late', thisWeek: 'This week', lastWeek: 'Last week', software: 'Software', upgradeTo: 'Upgrade to',
    computers: 'Computers', priority: 'Priority', fellDue: 'Fell due', met: 'Met', shareMet: 'Share met', lateNow: 'Late now',
    d0_30: 'Up to 30 days', d31_90: '31 to 90 days', d90p: 'Over 90 days', criticalThreats: 'Critical threats', fixes: 'Fixes',
    internet: 'Internet', handlers: 'Handlers', kind: 'Kind', count: 'Count', thisMonth: 'This month', lastMonth: 'Last month', guide: 'Guide',
    weekStart: 'Week',
  },
}

const MS_R = {
  typeHelp: {
    executive: 'Untuk pengarah: situasi, 3 risiko utama dan keputusan yang diperlukan, dalam 1 hingga 2 halaman. Meliputi 30 hari yang lalu.',
    weekly: 'Untuk ketua pasukan: kerja yang perlu dibuat dan siapa yang memegangnya, bagi minggu terakhir yang selesai (Isnin hingga Ahad, waktu Malaysia).',
    monthly: 'Untuk pengurusan dan juruaudit: kad skor, trend dan pematuhan bagi bulan kalendar terakhir yang selesai.',
  },
  allOrgs: 'semua organisasi',
  header: {
    executive: (org) => `Taklimat keselamatan eksekutif bagi ${org ?? 'semua organisasi'}`,
    weekly: (org) => `Ringkasan keselamatan mingguan bagi ${org ?? 'semua organisasi'}`,
    monthly: (org) => `Laporan keselamatan bulanan bagi ${org ?? 'semua organisasi'}`,
  },
  periodText: {
    executive: (p) => `Situasi setakat ${reportDate(p.end, 'ms')}, berbanding 30 hari sebelumnya`,
    weekly: (p, at) => `Minggu ${dayRange(p.start, p.end, MONTHS_MS_FULL, 'hingga')} (minggu ke-${weekNo(p)}), dengan kerja terbuka setakat ${reportDate(at, 'ms')}`,
    monthly: (p, at) => `${monthOf(p.start, MONTHS_MS_FULL)}, dengan kerja terbuka setakat ${reportDate(at, 'ms')}`,
  },
  situation: { critical: 'Situasi: kritikal', elevated: 'Situasi: perlu perhatian', stable: 'Situasi: stabil' },
  sentence: (st) => {
    const p1 = st.by_tier[1], p2 = st.by_tier[2], ct = st.critical_threats
    const threats = ct > 0
      ? `Kita mempunyai ${ct} ancaman kritikal: ${[p1 > 0 && `${p1} kemungkinan pencerobohan`, p2 > 0 && `${p2} kelemahan yang sedang digunakan penyerang`].filter(Boolean).join(' dan ')}${st.most_urgent > 0 ? `, ${st.most_urgent} daripadanya paling mendesak` : ''}.`
      : 'Tiada ancaman kritikal yang terbuka.'
    const late = st.fixes_past_sla > 0
      ? `${st.fixes_past_sla} pembetulan keselamatan telah melepasi tarikh akhir${st.fixes_past_sla_unassigned > 0 ? `, ${st.fixes_past_sla_unassigned} tanpa sesiapa yang ditugaskan` : ''}.`
      : 'Tiada pembetulan keselamatan yang melepasi tarikh akhir.'
    return `${threats} ${late}`
  },
  term: {
    p1: ['P1', 'kemungkinan pencerobohan'], p2: ['P2', 'kelemahan yang sedang digunakan penyerang'], p3: ['P3', 'pembetulan keselamatan yang perlu dipasang'], p4: ['P4', 'perubahan untuk disemak'],
    criticalThreats: ['Ancaman kritikal', 'kemungkinan pencerobohan dan kelemahan yang digunakan penyerang'],
    mostUrgent: ['Paling mendesak', 'pencerobohan, atau kelemahan yang diserang pada peranti yang boleh dicapai dari Internet'],
    sla: ['SLA', 'tarikh akhir pembetulan'],
    fixesPastSla: ['Pembetulan melepasi SLA', 'pembetulan keselamatan yang melepasi tarikh akhir'],
    reviewsPastSla: ['Semakan melepasi SLA', 'perubahan untuk disemak yang melepasi tarikh akhir'],
    slaAttainment: ['Pencapaian SLA', 'pembetulan yang siap menjelang tarikh akhir, daripada yang tiba tarikh akhirnya'],
    mttr: ['MTTR', 'masa biasa untuk membetulkan'],
    posture: ['Skor postur', 'skor keselamatan daripada 100'],
    exposure: ['Risiko terbuka', 'daripada 100, lebih tinggi bermakna kurang risiko terbuka'],
    onTime: ['Belum melepasi tarikh akhir', 'daripada 100, lebih tinggi bermakna kurang risiko terbuka melepasi tarikh akhir'],
    coverage: ['Aset dipantau', 'daripada 100, lebih tinggi bermakna lebih banyak peranti yang kita lihat'],
    kev: ['KEV', 'kelemahan yang diketahui digunakan penyerang, daripada senarai CISA Amerika Syarikat'],
    mycert: ['MyCERT', 'pasukan tindak balas siber kebangsaan Malaysia'],
    threatIntel: ['Perisikan ancaman', 'tanda amaran pada peranti kita, untuk disemak, bukan bukti serangan'],
    internetFacing: ['Terdedah kepada Internet', 'boleh dicapai dari Internet'],
    sbom: ['SBOM', 'senarai perisian sesebuah komputer'],
    vulnerablePackage: ['Pakej terdedah', 'perisian dengan kelemahan yang diketahui'],
    agent: ['Ejen', 'perisian UMEagleEye pada peranti yang melapor kepada kita'],
    baseline: ['Garis dasar keselamatan', 'semakan tetapan keselamatan'],
    advisory: ['Nasihat keselamatan', 'panduan pembetulan AI'],
    rmit: ['RMiT', 'Risk Management in Technology, Bank Negara Malaysia'],
    pdpa: ['PDPA', 'Akta Perlindungan Data Peribadi 2010'],
    iso: ['ISO 27001', 'piawaian keselamatan ISO 27001'],
    epss: ['EPSS', 'peluang diserang'], cvss: ['CVSS', 'penarafan keterukan'],
  },
  decision: {
    assign_threats: (d) => `Tugaskan seseorang kepada ${d.n} ancaman kritikal yang belum diuruskan oleh sesiapa.`,
    urgent_change: (d) => `Luluskan tetingkap perubahan segera untuk membetulkan ${d.n} kelemahan yang diserang pada peranti yang boleh dicapai dari Internet.`,
    late_fixes: (d) => `Sokong pasukan bagi ${d.n} pembetulan yang lewat: ${!d.weeks ? 'tiada yang dibetulkan dalam 30 hari yang lalu, jadi tunggakan tidak berkurang.'
      : d.growing ? `pada kadar semasa yang lewat mengambil masa kira-kira ${d.weeks} minggu, tetapi pembetulan baharu tiba lebih cepat daripada yang ditutup.`
        : `pada kadar semasa yang lewat selesai dalam kira-kira ${d.weeks} minggu.`}`,
    agent_rollout: (d) => `Wajibkan ejen UMEagleEye pada ${d.n} komputer yang perisiannya tidak dapat kita semak.`,
    review_devices: (d) => `Minta pasukan menyemak ${d.n} peranti baharu yang ditemui dalam rangkaian.`,
    compliance: (d) => `Semak ${d.n} perkara pematuhan yang perlu perhatian (bahagian 4).`,
  },
  noDecision: 'Tiada keputusan diperlukan daripada anda sekarang.',
  guide: (v) => `Panduan: ${v}`,
  guideNote: 'Sasaran panduan ialah nilai tetap, sama bagi setiap organisasi. Ia ukuran perbandingan, bukan sasaran yang dipersetujui organisasi anda.',
  now: 'sekarang',
  portfolio: {
    name: 'Ringkasan portfolio',
    header: (type) => `Ringkasan portfolio semua organisasi: ${type}`,
    sentence: (tt) => (tt.organisations === 0 ? 'Belum ada organisasi.'
      : `Daripada ${tt.organisations} organisasi, ${tt.critical} kritikal, ${tt.elevated} perlu perhatian dan ${tt.stable} stabil.`),
    tile: {
      organisations: 'Organisasi', levels: (tt) => `${tt.critical} kritikal, ${tt.elevated} perlu perhatian, ${tt.stable} stabil.`,
      together: 'Semua organisasi bersama.', median: 'Skor postur pertengahan', medianWhy: 'Separuh organisasi yang mempunyai peranti mendapat skor lebih tinggi. 80 ke atas adalah baik.',
    },
    section: {
      attention: ['Perlu perhatian anda', 'Organisasi yang tidak stabil, datanya berhenti diterima, atau belum mempunyai peranti, yang paling teruk dahulu.'],
      every: ['Setiap organisasi', 'Kedudukan setiap satu sekarang, dan cara ia mematuhi tarikh akhir pembetulan dalam tempoh ini.'],
      activity: ['Aktiviti dan data', 'Masalah baharu berbanding yang ditutup dalam tempoh ini, dan sama ada data dan laporan terus diterima.'],
      feeds: ['Sumber amaran', 'Suapan risikan ancaman yang dikongsi oleh setiap organisasi.'],
      read: ['Cara membaca ringkasan ini', 'Maksud angka, dan di mana butirannya.'],
    },
    level: { critical: 'Kritikal', elevated: 'Perlu perhatian', stable: 'Stabil' },
    attentionLine: (r) => `${r.critical_threats} ancaman kritikal${r.most_urgent ? `, ${r.most_urgent} paling mendesak` : ''}. ${r.fixes_past_sla} pembetulan melepasi SLA${r.fixes_past_sla_unassigned ? `, ${r.fixes_past_sla_unassigned} tanpa sesiapa ditugaskan` : ''}.`,
    staleLine: (days) => (days == null ? 'Belum ada peranti yang menghantar data.' : `Tiada data peranti baharu selama ${days} hari.`),
    allStable: 'Setiap organisasi stabil, dan data terus diterima daripada kesemuanya.',
    noDevices: 'Belum ada peranti. Postur 100 dan Stabil bermaksud tiada apa yang dipantau, bukan semuanya baik.',
    none: 'Belum ada organisasi.',
    never: 'tiada',
    was: 'sebelum',
    col: {
      organisation: 'Organisasi', situation: 'Situasi', posture: 'Postur (perubahan)', critical: 'Ancaman kritikal', late: 'Pembetulan melepasi SLA',
      attainment: 'Pencapaian SLA', onTime: 'Pembetulan tepat masa', watched: 'Aset dipantau', devices: 'Peranti', opened: 'Baharu', closed: 'Ditutup',
      backlog: 'Perubahan tunggakan', lastData: 'Data peranti terakhir', lastReport: (type) => `${type} terakhir`,
    },
    notes: [
      'Setiap baris ialah angka organisasi itu sendiri, seperti yang ditunjukkan oleh laporan dan Papan pemukanya. Organisasi tidak dijumlahkan bersama, kecuali dalam jubin.',
      'Tiada nama peranti atau nama pengguna di sini: butirannya terdapat dalam laporan setiap organisasi.',
      'Postur ialah skor daripada 100 sekarang, dengan perubahannya sejak awal tempoh. Pencapaian SLA mengira pembetulan (P1 hingga P3) yang tarikh akhirnya jatuh dalam tempoh ini; "sebelum" ialah tempoh sebelumnya.',
      'Data peranti terakhir ialah penampakan terbaru mana-mana perantinya; lebih 7 hari lalu ditunjukkan dengan warna merah.',
    ],
    slaDiffers: 'Organisasi mempunyai tarikh akhir pembetulan yang berbeza (polisi SLA): setiap bahagian diukur mengikut polisi organisasi itu sendiri.',
  },
  unassigned: 'belum ada sesiapa',
  handlerName: (r) => (r.handler == null ? 'belum ada sesiapa' : r.handler_inactive ? `${r.handler} (tidak aktif)` : r.handler),
  noneOpen: 'Tiada yang terbuka.',
  outOf100: (n) => `${n} daripada 100`,
  pctOf: (n) => `${n}%`,
  hours: (h) => (h >= 48 ? `${Math.round((h / 24) * 10) / 10} hari` : `${Math.round(h * 10) / 10} jam`),
  daysLate: (n) => `lewat ${n} hari`,
  pointsUnit: ' mata',
  change: { up: (n, unit = '') => `naik ${n}${unit}`, down: (n, unit = '') => `turun ${n}${unit}`, same: 'tiada perubahan', none: 'tiada angka terdahulu' },
  vsPrev: { executive: 'dalam 30 hari', weekly: 'berbanding minggu sebelumnya', monthly: 'berbanding bulan lalu' },
  thenOf: (n, of) => `(ketika itu ${n} daripada ${of} tepat masa)`,
  tile: {
    posture: 'Lebih tinggi lebih baik. 80 ke atas adalah baik.',
    criticalThreats: (mu) => (mu > 0 ? `${mu} daripadanya paling mendesak.` : 'Tiada yang paling mendesak.'),
    openNow: 'Terbuka sekarang.',
    fixesPastSla: (u) => (u > 0 ? `${u} tanpa sesiapa yang ditugaskan.` : 'Setiap satu mempunyai orang yang ditugaskan.'),
    onTime: 'Pembetulan yang siap menjelang tarikh akhir, daripada yang dibetulkan.',
    p1: 'Semak ini dahulu: mungkin ada orang di dalam.',
    p2: 'Penyerang sedang menggunakan kelemahan ini.',
    newProblems: 'Masalah baharu yang ditemui minggu ini.',
    fixed: 'Masalah yang dibetulkan minggu ini.',
  },
  label: {
    fixesOnTime: 'Pembetulan tepat masa', newProblems: 'Masalah baharu', fixedProblems: 'Masalah dibetulkan',
  },
  section: {
    topRisks: ['3 risiko utama', 'Tiga perkara yang paling mungkin memudaratkan kita, yang paling teruk dahulu.'],
    decisions: ['Keputusan yang diperlukan daripada anda', 'Hanya yang berkaitan sekarang.'],
    better: ['Adakah keadaan bertambah baik?', 'Skor keselamatan dalam 30 hari yang lalu, dan tiga bahagian yang membentuknya.'],
    compliance: ['Pematuhan sepintas lalu', 'Perkara yang perlu perhatian, seperti di halaman Compliance.'],
    actNow: ['Bertindak sekarang', 'Setiap P1 dan P2 yang terbuka, yang paling teruk dahulu, seperti di halaman Alerts.'],
    lateByOwner: ['Pembetulan lewat mengikut orang', 'Siapa yang memegang pembetulan lewat. Baris "belum ada sesiapa" perlu pemilik dahulu.'],
    longest: ['Pembetulan paling lewat', '10 pembetulan yang paling jauh melepasi tarikh akhir, dengan pengendali masing-masing.'],
    dueSoon: ['Tamat dalam 7 hari akan datang', 'Pembetulan dan semakan perubahan yang akan lewat minggu ini jika tiada tindakan, yang terdekat dahulu.'],
    changes: ['Apa yang berubah minggu ini', 'Apa yang dibawa minggu ini, berbanding apa yang ditutup.'],
    weekVsWeek: ['Minggu ini berbanding minggu lalu', 'Setiap ukuran bagi minggu ini, minggu sebelumnya, dan perubahannya.'],
    sbom: ['Perisian dengan kelemahan yang diketahui', 'Seperti di halaman SBOM.'],
    intel: ['Tanda amaran', 'Seperti di halaman Threat intel.'],
    reviews: ['Perubahan untuk disemak yang melepasi tarikh akhir', 'Semakan (P4) mengikut jenis, diasingkan daripada pembetulan.'],
    scorecard: ['Kad skor', 'Setiap angka bagi bulan ini, sasaran panduannya, dan perubahan berbanding bulan lalu.'],
    trends: ['Trend', 'Perjalanan bulan ini, hari demi hari dan minggu demi minggu.'],
    deadlines: ['Tarikh akhir mengikut keutamaan', 'Sejauh mana setiap keutamaan mencapai tarikh akhir pembetulan bulan ini, seperti di halaman SLA performance.'],
    risk: ['Di mana risiko berada', '10 peranti dengan masalah terbuka paling serius.'],
    devices: ['Peranti dan sejauh mana kita dapat melihat', 'Apa yang dapat dan tidak dapat dilihat oleh angka di atas.'],
    vulns: ['Perisian dengan kelemahan yang diketahui', 'Pakej terdedah yang ditemui dan dibetulkan bulan ini.'],
    intelMonth: ['Tanda amaran', 'Amaran MyCERT dan perisikan ancaman pada peranti kita bulan ini.'],
    frameworks: ['Pematuhan', 'Setiap perkara bagi tiga rangka kerja, seperti di halaman Compliance.'],
    longest10: ['10 pembetulan paling lewat', 'Mengikut nama, dengan pengendali masing-masing dan bilangan hari lewat.'],
    appendix: ['Cara angka dihasilkan', 'Peraturan di sebalik angka, dan nama teknikal.'],
  },
  risk: {
    what: 'Apa yang boleh berlaku', where: 'Di mana', deadline: 'Tarikh akhir', handledBy: 'Dikendalikan oleh', action: 'Apa yang perlu dibuat',
    impact: {
      1: 'Penyerang mungkin sudah berada di dalam peranti ini.',
      2: 'Penyerang sedang menggunakan kelemahan ini, dan peranti ini boleh diserang.',
      3: 'Kelemahan yang diketahui dan perlu dibetulkan sebelum penyerang menggunakannya.',
      4: 'Perubahan dalam rangkaian yang perlu disemak.',
    },
  },
  better: {
    parts: {
      exposure: '100 bermakna tiada masalah terbuka. Setiap masalah terbuka menurunkannya mengikut tahap keseriusan, bagi setiap 100 peranti.',
      onTime: '100 bermakna tiada risiko terbuka yang melepasi tarikh akhir pembetulan.',
      coverage: '100 bermakna setiap peranti dapat disemak dan dilihat baru-baru ini.',
    },
    noCoverage: 'Belum diukur.',
    backlog: (days, opened, closed, fixed) => {
      const net = opened - closed
      return `Dalam ${days} hari, ${opened} masalah baharu ditemui dan ${closed} ditutup${closedHowMs(closed, fixed)}, ${net > 0 ? `jadi tunggakan bertambah sebanyak ${net}` : net < 0 ? `jadi tunggakan berkurang sebanyak ${-net}` : 'jadi tunggakan tidak berubah'}.`
    },
    scoreLine: (now, then) => (then == null ? `Skor ialah ${now} daripada 100.` : `Skor berubah daripada ${then} kepada ${now} daripada 100 (${signed(now - then)}).`),
  },
  compliance: {
    names: { rmit: 'Bank Negara RMiT', pdpa: 'Akta Perlindungan Data Peribadi (PDPA)', iso: 'Piawaian keselamatan ISO 27001' },
    line: (name, n) => (n > 0 ? `${name}: ${n} perkara perlu perhatian.` : `${name}: tiada yang perlu perhatian.`),
    closing: 'Laporan Mingguan dan Bulanan mengandungi butirannya. Papan pemuka menunjukkan angka semasa.',
  },
  week: {
    dueCount: (n) => (n > 0 ? `${n} amaran tamat dalam 7 hari akan datang, pembetulan dan semakan perubahan bersama, seperti di Papan pemuka.` : 'Tiada yang tamat dalam 7 hari akan datang.'),
    noneLate: 'Tiada pembetulan yang melepasi tarikh akhir.',
    newDevices: (n) => `Peranti baharu ditemui: ${n}.`,
    newPorts: (n) => `Port terbuka baharu: ${n}.`,
    identity: (n) => `Perubahan identiti peranti (nama atau kad rangkaian): ${n}.`,
    newExploited: (n) => `Kelemahan baharu yang digunakan penyerang: ${n}.`,
    newIntel: (n) => `Tanda amaran baharu pada peranti kita: ${n}.`,
    mycert: (n) => `Amaran MyCERT yang berkaitan dengan kita: ${n}.`,
    backlog: (opened, closed, fixed) => {
      const net = opened - closed
      return `Tunggakan: ${opened} baharu, ${closed} ditutup${closedHowMs(closed, fixed)}, ${net > 0 ? `jadi ia bertambah sebanyak ${net}` : net < 0 ? `jadi ia berkurang sebanyak ${-net}` : 'jadi ia tidak berubah'}.`
    },
    noWeekTable: 'Laporan bagi semua organisasi tiada jadual mingguan: minggu direkodkan bagi setiap organisasi.',
    actNowMore: (shown, total) => `Senarai ini menunjukkan ${shown} daripada ${total} amaran P1 dan P2 yang terbuka; halaman Alerts menyenaraikan kesemuanya.`,
    measures: {
      open_end: 'Masalah terbuka', tier12: 'Ancaman kritikal (P1 dan P2)', overdue_fix_end: 'Pembetulan melepasi SLA (P1 hingga P3)', overdue_review_end: 'Semakan melepasi SLA (P4)',
      new: 'Masalah baharu', resolved: 'Masalah dibetulkan', on_time_pct: 'Dibetulkan menjelang tarikh akhir, semua keutamaan (%)', median_resolve_hours: 'MTTR (jam)',
      kev_open_end: 'Kelemahan terbuka yang digunakan penyerang', mycert_touching: 'Amaran MyCERT yang berkaitan dengan kita', assets_total: 'Peranti',
      posture_score: 'Skor postur', baseline_pct: 'Garis dasar keselamatan (%)', baseline_at_target: 'Komputer yang mencapai sasaran garis dasar',
    },
    sbomExploited: (n) => `Kelemahan perisian yang digunakan penyerang: ${n}.`,
    sbomOverdue: (n) => `Pembetulan perisian yang melepasi tarikh akhir: ${n}.`,
    sbomVulnerable: (n) => `Pakej terdedah yang terbuka: ${n}.`,
    topUpgrades: (n) => `${n} naik taraf utama, mengikut bilangan komputer terjejas`,
    checked: (a, b) => `Komputer yang perisiannya dapat kita semak: ${a} daripada ${b}.`,
    intelOpen: (n) => `Tanda amaran terbuka: ${n}.`,
    intelOverdue: (n) => `Melepasi tarikh akhir: ${n}.`,
    intelUnassigned: (n) => `Tidak dikendalikan oleh sesiapa: ${n}.`,
    feedsHead: 'Sumber amaran',
    feed: (f) => (f.ok == null ? `${f.source}: belum dimuatkan.` : `${f.source}: ${f.ok ? 'berfungsi' : 'tidak berfungsi'}${f.last_ok_at ? `, kemas kini baik terakhir ${reportDate(f.last_ok_at, 'ms')}` : ''}.`),
    noReviews: 'Tiada perubahan untuk disemak yang melepasi tarikh akhir.',
  },
  month: {
    score: {
      posture: 'Skor postur pada akhir bulan', critical_threats: 'Ancaman kritikal sekarang', fixes_past_sla: 'Pembetulan melepasi SLA sekarang',
      sla_attainment: 'Pencapaian SLA', on_time: 'Pembetulan tepat masa (daripada yang ditutup bulan ini)', median_fix: 'MTTR',
    },
    trendsPosture: 'Skor postur mengikut hari',
    trendsWeeks: 'Masalah baharu berbanding masalah dibetulkan, mengikut minggu',
    trendsTiers: 'Masalah terbuka mengikut keutamaan pada akhir setiap minggu',
    noWeeks: 'Laporan bagi semua organisasi tiada trend mingguan: minggu direkodkan bagi setiap organisasi.',
    exploitedHead: 'Kelemahan yang digunakan penyerang, mengikut jenis',
    devicesLine: (n, added, removed) => `Peranti yang digunakan: ${n} (${added} ditambah dan ${removed} dikeluarkan bulan ini).`,
    slaLine: (h) => `Tarikh akhir pembetulan yang berkuat kuasa: P1 ${span(h.compromise, 'ms')}. P2 ${span(h.kev_exposed, 'ms')} pada peranti yang boleh dicapai dari internet, ${span(h.kev, 'ms')} di tempat lain. P3 mengikut keterukan: kritikal ${span(h.critical, 'ms')}, tinggi ${span(h.high, 'ms')}, sederhana ${span(h.medium, 'ms')}, rendah ${span(h.low, 'ms')}. P4 ${span(h.review, 'ms')}.`,
    confirmedLine: (a, b) => `Disahkan milik kita oleh dua sumber atau lebih: ${a} daripada ${b}.`,
    typedLine: (a, b) => `Dengan jenis peranti: ${a} daripada ${b}.`,
    seenLine: (a, b) => `Dilihat dalam 7 hari yang lalu: ${a} daripada ${b}.`,
    agentsLine: (a, b) => `Ejen UMEagleEye dalam talian: ${a} daripada ${b}.`,
    checkedLine: (a, b) => `Komputer yang perisiannya dapat kita semak: ${a} daripada ${b}.`,
    noOwnerLine: (n) => `Peranti tanpa pemilik yang direkodkan: ${n}.`,
    notSeenLine: (n) => `Tidak dilihat selama 30 hari: ${n}.`,
    baselineLine: (p) => (p == null ? 'Garis dasar keselamatan: belum diukur.' : `Garis dasar keselamatan, semakan lulus: ${p}%.`),
    vulnNew: (n) => `Baharu bulan ini: ${n}.`, vulnFixed: (n) => `Dibetulkan bulan ini: ${n}.`, vulnExploited: (n) => `Kelemahan yang digunakan penyerang: ${n}.`,
    vulnOpen: (n) => `Terbuka sekarang: ${n}.`,
    mycertLine: (pub, ours) => `Amaran MyCERT yang diterbitkan bulan ini: ${pub}. Amaran MyCERT yang berkaitan dengan amaran terbuka kita: ${ours}.`,
    intelLine: (n, c) => `Tanda amaran pada peranti kita: ${n} baharu, ${c} ditutup.`,
    handlers: (n, u) => (n === 0 ? 'belum ada sesiapa' : `${n} pengendali${u > 0 ? `, ${u} tanpa sesiapa` : ''}`),
    appendix: [
      'Skor postur ialah 100 tolak apa yang hilang kerana risiko terbuka (masalah terbuka ditimbang mengikut keseriusan, bagi setiap 100 peranti), pembetulan yang lewat, dan apa yang tidak dapat kita lihat. 80 ke atas adalah baik.',
      'Tarikh akhir pembetulan (SLA) bermula apabila masalah mula-mula dilihat, atau semula apabila ia dibuka semula. P1 mempunyai tarikh akhir paling singkat dan P4 paling panjang; tarikh akhir yang berkuat kuasa ialah perkara terakhir di bawah.',
      'Pencapaian SLA mengira masalah yang tarikh akhirnya jatuh dalam bulan ini: yang dibetulkan menjelang tarikh itu, berbanding kesemuanya, termasuk yang masih terbuka dan lewat.',
      'Nama teknikal: ID CVE menamakan satu kelemahan yang diketahui; CVSS (penarafan keterukan) menilai tahap keterukan kelemahan, 0 hingga 10; EPSS (peluang diserang) ialah peluang ia digunakan dalam 30 hari akan datang.',
    ],
  },
  col: {
    no: 'Bil.', what: 'Apa yang perlu dibuat', device: 'Peranti', deadline: 'Tarikh akhir', handledBy: 'Dikendalikan oleh', lateFixes: 'Pembetulan lewat',
    oldest: 'Paling lama', daysLate: 'Hari lewat', thisWeek: 'Minggu ini', lastWeek: 'Minggu lalu', software: 'Perisian', upgradeTo: 'Naik taraf kepada',
    computers: 'Komputer', priority: 'Keutamaan', fellDue: 'Tiba tarikh akhir', met: 'Dicapai', shareMet: 'Bahagian dicapai', lateNow: 'Lewat sekarang',
    d0_30: 'Hingga 30 hari', d31_90: '31 hingga 90 hari', d90p: 'Lebih 90 hari', criticalThreats: 'Ancaman kritikal', fixes: 'Pembetulan',
    internet: 'Internet', handlers: 'Pengendali', kind: 'Jenis', count: 'Bilangan', thisMonth: 'Bulan ini', lastMonth: 'Bulan lalu', guide: 'Panduan',
    weekStart: 'Minggu',
  },
}

for (const [lang, extra] of [['en', EN_R], ['ms', MS_R]]) {
  const { col, ...rest } = extra
  Object.assign(REPORT_TEXT[lang], rest)
  Object.assign(REPORT_TEXT[lang].col, col)
}

// Names and acronyms keep their capital mid-sentence; a plain word does not.
const KEEP_CASE = /^(MyCERT|[A-Z]{2}|[A-Z]\d)/
/** A report's term(key, lower): the term with its plain explanation the first time the report uses it, the term alone
 *  after. One per report: call firstMention again for the next report. */
export function firstMention(t) {
  const seen = new Set()
  return (key, lower = false) => {
    const [base, why] = t.term[key]
    const word = lower && !KEEP_CASE.test(base) ? base[0].toLowerCase() + base.slice(1) : base
    if (seen.has(key)) return word
    seen.add(key)
    return `${word} (${why})`
  }
}

const MONTHS_MS = ['Jan', 'Feb', 'Mac', 'Apr', 'Mei', 'Jun', 'Jul', 'Ogo', 'Sep', 'Okt', 'Nov', 'Dis']

/** "12 Dis 2026" / "12 Dec 2026" in Malaysia time, without relying on the runtime's locale data. */
export function reportDate(d, lang) {
  const t = new Date(d)
  if (lang !== 'ms') return t.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'Asia/Kuala_Lumpur' })
  const my = new Date(t.getTime() + 8 * 3600000)
  return `${my.getUTCDate()} ${MONTHS_MS[my.getUTCMonth()]} ${my.getUTCFullYear()}`
}

/** Date and time in Malaysia: "12 Dis 2026, 09:05" / the en-GB form the report always used. */
export function reportDateTime(d, lang) {
  const t = new Date(d)
  if (lang !== 'ms') return t.toLocaleString('en-GB', { timeZone: 'Asia/Kuala_Lumpur' })
  const my = new Date(t.getTime() + 8 * 3600000)
  return `${reportDate(t, 'ms')}, ${String(my.getUTCHours()).padStart(2, '0')}:${String(my.getUTCMinutes()).padStart(2, '0')}`
}

export const reportText = (lang) => REPORT_TEXT[lang] ?? REPORT_TEXT.en

/** Fewer fixes than this behind the earlier on-time figure: its change line says how many ("up 80 points" on one fix). */
export const FEW_FIXES = 5
/** A tile's change line, with the earlier figure's counts ({ on_time, of }) when it rests on few fixes. */
export function fewFixes(change, base, t) {
  return change?.text && base && base.of > 0 && base.of < FEW_FIXES ? { ...change, text: `${change.text} ${t.thenOf(base.on_time, base.of)}` } : change
}
export { s as pluralS }
