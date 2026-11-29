// The words of the report PDF (reportPdf.js) in English and Bahasa Melayu. Plain JS: the Worker builds the PDF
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
      exposedAssets: 'Internet-facing assets with critical/high', pastTarget: 'Alerts past their fix-time target',
    },
    decisions: {
      urgent: (n) => `Start with the ${pl(n, 'action')} on a possible compromise or an exploited weakness (section 2): they have the shortest fix-time targets.`,
      exposure: (n) => `Reduce exposure on ${pl(n, 'internet-facing asset')} with critical or high alerts: patch, or restrict access until patched.`,
      assign: (n) => `Assign an owner to the ${pl(n, 'critical alert')} nobody is working on (Alerts page, filter Critical).`,
      escalate: (n) => `Escalate the ${pl(n, 'alert')} past their fix-time target, or record why they wait.`,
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
      typical: 'Typical time to resolve', overdue: 'Overdue', alert: 'Alert', assigned: 'Assigned', computer: 'Computer', system: 'System',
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
    fixHeading: 'Fix-time: what is due and how long fixes take',
    fix: {
      overdue: (w) => `Overdue (${w} of work)`, due7: (w) => `Due in the next 7 days (${w} of work)`,
      estimated: (n, days) => `Estimated work for all ${n} open alerts (8-hour working days: ${days})`,
      onTime: (a, b) => `Fixed on time, last 30 days (${a} of ${b})`, fewerThan: (t, n) => `${t} (fewer than ${n})`,
      note: (n) => `Estimated work per alert: investigate a possible compromise 4 h, update a package 30 min, upgrade a service 1 h, install OS updates 1 h (with a restart), harden a computer below the security baseline 2 h, fix an exposure 30 min, review a change 15 min. Typical time is the median from first seen (or reopened) to resolved; it is a guide once ${n} of a type are resolved.`,
    },
    longestOverdue: 'Longest overdue: alerts past their fix-time target',
    daysN: (n) => `${n} days`,
    s6: ['Coverage and blind spots', 'What these numbers cannot see'],
    coverage: { known: 'Assets known', cveChecked: 'CVE-checked (agent + SBOM)', agent: 'Running the EagleEye agent', notSeen: 'Not seen in 14 days', noOwner: 'Without an owner' },
    coverageNote: 'Printers, routers, IoT and phones are discovered and watched for changes but cannot be CVE-checked; only computers running the agent are.',
    baselineHeading: 'Security baseline (aligned with BNM RMiT): computers\' settings against 31 checks (30 on macOS)',
    baseline: {
      passed: (target) => `Checks passed across scored computers${target != null ? ` (target ${target}%)` : ''}`,
      atTarget: 'Computers at the target', osAtTarget: (os, a, b) => `${os}: ${a} of ${b} at target`, ofN: (a, b) => `${a} of ${b}`,
    },
    baselineNote: 'Each check is mapped to the BNM RMiT (Risk Management in Technology) requirement it supports; the settings come from the CIS Benchmarks (Level 1) and the percentage is UMEagleEye\'s (checks passed of those judged), not a measure of RMiT compliance. RMiT binds BNM-regulated financial institutions and is used here as the reference framework. The same number of checks for Windows and Linux (macOS one fewer); checks an agent could not read are left out, never counted as passed. Each computer\'s failed checks and how to fix them are on its asset page.',
    fw: {
      status: { attention: 'Needs attention', partial: 'Partial evidence', ok: 'No open issues', info: 'Measured' },
      needAttention: 'Need attention', partial: 'Partial evidence', ok: 'No open issues', empty: 'No requirement needs attention.',
      evidence: (exec) => `Evidence from live data for the organisation's own assessment, not a compliance rating: there is no overall score. ${exec ? 'The full list is in the Monthly report and on the Frameworks page. ' : ''}`,
      rowsInEnglish: '',
      rmitHeading: 'BNM RMiT at organisation level: what UMEagleEye shows for each requirement',
      rmitOutside: 'Outside UMEagleEye (governance, backup, third parties, incident drills, audits, training and others) is not shown.',
      pdpaHeading: 'PDPA 2010: what UMEagleEye shows for its security, breach and retention duties',
      pdpaOutside: 'Not legal advice. Outside UMEagleEye (consent and notices, access requests, staff register, backup, cross-border transfers and others) is not shown.',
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
      exposedAssets: 'Aset terdedah kepada Internet dengan amaran kritikal/tinggi', pastTarget: 'Amaran melepasi sasaran masa pembetulan',
    },
    decisions: {
      urgent: (n) => `Mulakan dengan ${n} tindakan berkaitan kemungkinan pencerobohan atau kelemahan yang dieksploitasi (bahagian 2): sasaran masa pembetulannya paling singkat.`,
      exposure: (n) => `Kurangkan pendedahan pada ${n} aset yang terdedah kepada Internet dengan amaran kritikal atau tinggi: pasang tampalan, atau hadkan akses sehingga tampalan dipasang.`,
      assign: (n) => `Tugaskan ${n} amaran kritikal yang belum diuruskan oleh sesiapa kepada seseorang (halaman Alerts, tapisan Critical).`,
      escalate: (n) => `Eskalasi ${n} amaran yang melepasi sasaran masa pembetulan kepada pengurusan, atau rekodkan sebab ia tertangguh.`,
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
      typical: 'Masa biasa untuk diselesaikan', overdue: 'Lewat', alert: 'Amaran', assigned: 'Ditugaskan', computer: 'Komputer', system: 'Sistem',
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
    fixHeading: 'Masa pembetulan: apa yang perlu disiapkan dan berapa lama pembetulan diambil',
    fix: {
      overdue: (w) => `Lewat (kerja: ${w})`, due7: (w) => `Perlu disiapkan dalam 7 hari akan datang (kerja: ${w})`,
      estimated: (n, days) => `Anggaran kerja bagi semua ${n} amaran terbuka (hari bekerja 8 jam: ${days})`,
      onTime: (a, b) => `Dibetulkan tepat pada masanya, 30 hari lalu (${a} daripada ${b})`, fewerThan: (t, n) => `${t} (kurang daripada ${n})`,
      note: (n) => `Anggaran kerja bagi setiap amaran: siasat kemungkinan pencerobohan 4 jam, kemas kini pakej 30 minit, naik taraf perkhidmatan 1 jam, pasang kemas kini OS 1 jam (dengan mula semula), perkukuh komputer di bawah garis dasar keselamatan 2 jam, betulkan pendedahan 30 minit, semak perubahan 15 minit. Masa biasa ialah median dari kali pertama dilihat (atau dibuka semula) hingga diselesaikan; ia menjadi panduan apabila ${n} amaran sejenis telah diselesaikan.`,
    },
    longestOverdue: 'Paling lama lewat: amaran yang melepasi sasaran masa pembetulan',
    daysN: (n) => `${n} hari`,
    s6: ['Liputan dan titik buta', 'Apa yang tidak dapat dilihat oleh angka ini'],
    coverage: { known: 'Aset diketahui', cveChecked: 'Disemak CVE (ejen + SBOM)', agent: 'Menjalankan ejen EagleEye', notSeen: 'Tidak dilihat dalam 14 hari', noOwner: 'Tanpa pemilik' },
    coverageNote: 'Pencetak, penghala, IoT dan telefon ditemui dan dipantau untuk perubahan tetapi tidak dapat disemak untuk CVE; hanya komputer yang menjalankan ejen disemak.',
    baselineHeading: 'Garis dasar keselamatan (selaras dengan BNM RMiT): tetapan komputer berbanding 31 semakan (30 pada macOS)',
    baseline: {
      passed: (target) => `Semakan lulus merentas komputer yang dinilai${target != null ? ` (sasaran ${target}%)` : ''}`,
      atTarget: 'Komputer yang mencapai sasaran', osAtTarget: (os, a, b) => `${os}: ${a} daripada ${b} mencapai sasaran`, ofN: (a, b) => `${a} daripada ${b}`,
    },
    baselineNote: 'Setiap semakan dipetakan kepada keperluan BNM RMiT (Risk Management in Technology) yang disokongnya; tetapannya diambil daripada CIS Benchmarks (Tahap 1) dan peratusan ialah ukuran UMEagleEye (semakan lulus daripada yang dinilai), bukan ukuran pematuhan RMiT. RMiT mengikat institusi kewangan yang dikawal selia oleh BNM dan digunakan di sini sebagai rangka kerja rujukan. Bilangan semakan yang sama bagi Windows dan Linux (macOS kurang satu); semakan yang tidak dapat dibaca oleh ejen diketepikan, dan tidak sekali-kali dikira sebagai lulus. Semakan yang gagal bagi setiap komputer dan cara membetulkannya terdapat di halaman asetnya.',
    fw: {
      status: { attention: 'Perlu perhatian', partial: 'Bukti separa', ok: 'Tiada isu terbuka', info: 'Diukur' },
      needAttention: 'Perlu perhatian', partial: 'Bukti separa', ok: 'Tiada isu terbuka', empty: 'Tiada keperluan yang memerlukan perhatian.',
      evidence: (exec) => `Bukti daripada data langsung untuk penilaian organisasi sendiri, bukan penarafan pematuhan: tiada skor keseluruhan. ${exec ? 'Senarai penuh terdapat dalam Laporan Bulanan dan di halaman Frameworks. ' : ''}`,
      rowsInEnglish: 'Butiran setiap keperluan dalam bahasa Inggeris. ',
      rmitHeading: 'BNM RMiT di peringkat organisasi: apa yang ditunjukkan UMEagleEye bagi setiap keperluan',
      rmitOutside: 'Perkara di luar UMEagleEye (tadbir urus, sandaran, pihak ketiga, latihan insiden, audit, latihan kakitangan dan lain-lain) tidak ditunjukkan.',
      pdpaHeading: 'PDPA 2010: apa yang ditunjukkan UMEagleEye bagi kewajipan keselamatan, pelanggaran dan penyimpanan',
      pdpaOutside: 'Bukan nasihat undang-undang. Perkara di luar UMEagleEye (persetujuan dan notis, permintaan akses, daftar kakitangan, sandaran, pemindahan rentas sempadan dan lain-lain) tidak ditunjukkan.',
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
export { s as pluralS }
