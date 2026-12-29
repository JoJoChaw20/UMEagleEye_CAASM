// "Why this alert": what was observed on the asset (evidence), what it was compared
// with (knowledge) and the rule that turned the two into an alert. Built from the alert's
// details only, so it works for every alert the server stores. In English or Bahasa Melayu
// (tr, the user's language; terms: docs/i18n/glossary-ms.md). Rule codes (R1…R13) stay as they are;
// R12 is MyCERT's named programs (details.rule, stored), R13 retired-but-active (shown here only).
import { Eye, BookOpen, Scale, Radar } from 'lucide-react'
import { RISKY_PORTS, riskReasons, affectedVersions, versionList, isPackageAlert, r12Copies } from './alertMeta'
import { tr } from '../../i18n/lang'
import { advisoryLineText } from '../../utils/advisoryLine'

const host = (e) => e.asset?.hostname || e.asset?.ip_address || tr('this asset', 'aset ini')
const SBOM_NOTE = () => tr('(packages listed by the EagleEye agent on that computer)', '(pakej yang disenaraikan oleh ejen EagleEye pada komputer itu)')
const KEV_NOW = (n) => tr(
  `${n} of them ${n === 1 ? 'is' : 'are'} on CISA's Known Exploited Vulnerabilities list: attackers are using ${n === 1 ? 'it' : 'them'} now`,
  `${n} daripadanya tersenarai dalam Known Exploited Vulnerabilities CISA: penyerang sedang menggunakannya sekarang`)
const NAMED_IN = (t) => tr(`Named in threat-intel event "${t}"`, `Dinamakan dalam peristiwa perisikan ancaman "${t}"`)
const DRIFT_RULE = () => tr('Drift · The asset differs from its drift baseline', 'Hanyutan · Aset berbeza daripada garis dasar hanyutannya')

function chain(e) {
  const d = e.details ?? {}
  const where = host(e)
  switch (e.event_type) {
    case 'cve_detected': {
      if (isPackageAlert(d)) {
        const n = d.cve_count ?? 0
        const copies = (d.installed_versions ?? []).map(v => v.version)
        const vers = versionList(copies.length ? copies : [d.package_version])
        const epss = d.max_cvss && d.max_epss ? (d.max_epss * 100).toFixed(1) : null
        const known = [tr(
          `Grype lists ${n} CVE${n === 1 ? '' : 's'} for ${d.package_name} ${vers}${d.max_cvss ? ` (worst CVSS ${d.max_cvss}` : ''}${epss ? `, highest ${epss}% chance of exploitation in 30 days (EPSS))` : d.max_cvss ? ')' : ''}`,
          `Grype menyenaraikan ${n} CVE bagi ${d.package_name} ${vers}${d.max_cvss ? ` (CVSS terburuk ${d.max_cvss}` : ''}${epss ? `, kemungkinan tertinggi ${epss}% dieksploitasi dalam 30 hari (EPSS))` : d.max_cvss ? ')' : ''}`)]
        if (d.kev_count) known.push(KEV_NOW(d.kev_count))
        for (const t of d.ti_event_titles ?? []) known.push(NAMED_IN(t))
        if (d.malware) {
          // a malware advisory: the package itself is the threat, there is nothing to upgrade to
          const release = d.malware_scope === 'version'
          known.push(release
            ? tr('The advisory lists this release as malicious (published to steal data or run an attacker\'s code): there is no fixed version, it is removed',
              'Nasihat itu menyenaraikan keluaran ini sebagai berniat jahat (diterbitkan untuk mencuri data atau menjalankan kod penyerang): tiada versi yang dibetulkan, ia dibuang')
            : tr('A malware record covers every version of this name, so the match is by name only: it may be another product\'s own package of the same name',
              'Rekod perisian hasad meliputi setiap versi nama ini, jadi padanan hanya mengikut nama: ia mungkin pakej produk lain yang sama nama'))
          return {
            evidence: tr(`${d.package_name} ${vers} ${copies.length > 1 ? 'are' : 'is'} in ${where}'s SBOM ${SBOM_NOTE()}`,
              `${d.package_name} ${vers} terdapat dalam SBOM ${where} ${SBOM_NOTE()}`),
            knowledge: known,
            rule: release
              ? tr('R1 · A release an advisory calls malware: as urgent as an exploited CVE (the threat-intel alert R8 for the same package asks to investigate the computer)',
                'R1 · Keluaran yang dinyatakan sebagai perisian hasad oleh nasihat: sama mendesak seperti CVE yang dieksploitasi (amaran perisikan ancaman R8 bagi pakej yang sama meminta komputer disiasat)')
              : tr('R1 · A name a malware record covers in full: reviewed, because a product can use the same name for its own package',
                'R1 · Nama yang diliputi sepenuhnya oleh rekod perisian hasad: disemak, kerana produk boleh menggunakan nama yang sama untuk pakejnya sendiri'),
          }
        }
        known.push(d.fix_to
          ? tr(`Upgrading to ${d.fix_to} fixes ${d.fixable_count ?? n} of them${d.no_fix_count ? `; ${d.no_fix_count} have no fix yet` : ''}`,
            `Naik taraf kepada ${d.fix_to} membetulkan ${d.fixable_count ?? n} daripadanya${d.no_fix_count ? `; ${d.no_fix_count} belum ada pembetulan` : ''}`)
          : tr('No fixed version is published yet', 'Belum ada versi yang membetulkannya'))
        return {
          evidence: tr(`${d.package_name} ${vers} ${copies.length > 1 ? 'are' : 'is'} in ${where}'s SBOM ${SBOM_NOTE()}`,
            `${d.package_name} ${vers} terdapat dalam SBOM ${where} ${SBOM_NOTE()}`),
          knowledge: known,
          rule: tr('R1 · A package with known vulnerabilities (Grype matched it against its vulnerability database); one alert per package, its CVEs inside',
            'R1 · Pakej dengan kerentanan yang diketahui (Grype memadankannya dengan pangkalan data kerentanannya); satu amaran bagi setiap pakej, CVE-nya di dalamnya'),
        }
      }
      const epss = d.epss_score != null ? (d.epss_score * 100).toFixed(1) : null
      const known = [`${d.cve_id}${d.cvss_base_score ? `: CVSS ${d.cvss_base_score}` : ''}${epss != null
        ? tr(`, ${epss}% chance of exploitation in 30 days (EPSS)`, `, kemungkinan ${epss}% dieksploitasi dalam 30 hari (EPSS)`) : ''}`]
      if (d.kev) known.push(tr("On CISA's Known Exploited Vulnerabilities list: attackers are using it now", 'Tersenarai dalam Known Exploited Vulnerabilities CISA: penyerang sedang menggunakannya sekarang'))
      for (const t of d.ti_event_titles ?? []) known.push(NAMED_IN(t))
      const many = affectedVersions(d).length > 1
      const pkg = many ? `${d.package_name} ${versionList(affectedVersions(d).map(v => v.version))}` : `${d.package_name}${d.package_version ? ` ${d.package_version}` : ''}`
      return {
        evidence: tr(`${pkg} ${many ? 'are' : 'is'} in ${where}'s SBOM ${SBOM_NOTE()}`, `${pkg} terdapat dalam SBOM ${where} ${SBOM_NOTE()}`),
        knowledge: known,
        rule: tr('R1 · A package with a known vulnerability (Grype matched it against its vulnerability database)',
          'R1 · Pakej dengan kerentanan yang diketahui (Grype memadankannya dengan pangkalan data kerentanannya)'),
      }
    }
    case 'retired_active': {
      const when = d.last_seen ? new Date(d.last_seen).toLocaleString() : null
      if (d.source === 'inventory') {
        const marked = d.marked_at ? new Date(d.marked_at).toLocaleString() : null
        return {
          evidence: tr(`${where} was seen on the network ${when ? `on ${when}` : 'recently'} by UMEagleEye's agents or scans, after it was marked ${d.status_label ?? d.status}`,
            `${where} dilihat dalam rangkaian ${when ? `pada ${when}` : 'baru-baru ini'} oleh ejen atau imbasan UMEagleEye, selepas ia ditandakan ${d.status_label ?? d.status}`),
          knowledge: [
            tr(`Its status in the Inventory is ${d.status_label ?? d.status}${marked ? `, set on ${marked}` : ''}${d.asset_tag ? ` (asset tag ${d.asset_tag})` : ''}${d.owner ? `, owner ${d.owner}` : ''}`,
              `Statusnya dalam Inventori ialah ${d.status_label ?? d.status}${marked ? `, ditetapkan pada ${marked}` : ''}${d.asset_tag ? ` (tag aset ${d.asset_tag})` : ''}${d.owner ? `, pemilik ${d.owner}` : ''}`),
          ],
          rule: tr('R13 · A device marked retired, disposed of, lost or stolen, seen on the network in the last 7 days (marked in the Inventory: seen after the marking)',
            'R13 · Peranti yang ditandakan dilupuskan, dibuang, hilang atau dicuri, dilihat dalam rangkaian dalam 7 hari yang lalu (ditandakan dalam Inventori: dilihat selepas ditandakan)'),
        }
      }
      return {
        evidence: tr(`${where} was seen on the network ${when ? `on ${when}` : 'recently'} by UMEagleEye's agents or scans`,
          `${where} dilihat dalam rangkaian ${when ? `pada ${when}` : 'baru-baru ini'} oleh ejen atau imbasan UMEagleEye`),
        knowledge: [
          tr(`${d.tool ?? 'A connected asset register'} lists it as ${d.status_label ?? d.status}${d.record_name ? ` (record "${d.record_name}"${d.asset_tag ? `, asset tag ${d.asset_tag}` : ''})` : ''}${d.owner ? `, assigned to ${d.owner}` : ''}`,
            `${d.tool ?? 'Daftar aset yang disambungkan'} menyenaraikannya sebagai ${d.status_label ?? d.status}${d.record_name ? ` (rekod "${d.record_name}"${d.asset_tag ? `, tag aset ${d.asset_tag}` : ''})` : ''}${d.owner ? `, diserahkan kepada ${d.owner}` : ''}`),
          tr('The register record and the device were matched by hardware ID, serial number or MAC address, never by name alone',
            'Rekod daftar dan peranti dipadankan melalui ID perkakasan, nombor siri atau alamat MAC, tidak sekali-kali melalui nama sahaja'),
        ],
        rule: tr('R13 · A device a connected asset register lists as retired, disposed of, lost or stolen, seen on the network in the last 7 days',
          'R13 · Peranti yang disenaraikan oleh daftar aset yang disambungkan sebagai dilupuskan, hilang atau dicuri, dilihat dalam rangkaian dalam 7 hari yang lalu'),
      }
    }
    case 'security_baseline': {
      const failed = d.failed_checks ?? []
      const list = failed.slice(0, 6).map(c => c.label).join('; ')
      return {
        evidence: tr(`${where} passes ${d.passed} of ${d.judged} security-baseline checks (${d.percent}%), from the settings its EagleEye agent read`,
          `${where} lulus ${d.passed} daripada ${d.judged} semakan garis dasar keselamatan (${d.percent}%), daripada tetapan yang dibaca oleh ejen EagleEye-nya`),
        knowledge: [
          tr(`The organisation's target is ${d.target}% (Detection rules page)`, `Sasaran organisasi ialah ${d.target}% (halaman Detection rules)`),
          ...(failed.length ? [tr(`Failed: ${list}${failed.length > 6 ? ` and ${failed.length - 6} more` : ''}`, `Gagal: ${list}${failed.length > 6 ? ` dan ${failed.length - 6} lagi` : ''}`)] : []),
        ],
        rule: tr('R10 · A computer below its organisation\'s security-baseline target (checks aligned with BNM RMiT, settings from the CIS Benchmarks: 31 on Windows and Linux, 30 on macOS)',
          'R10 · Komputer di bawah sasaran garis dasar keselamatan organisasinya (semakan selaras dengan BNM RMiT, tetapan daripada CIS Benchmarks: 31 bagi Windows dan Linux, 30 bagi macOS)'),
      }
    }
    case 'os_patch_missing': {
      if (d.platform === 'linux') {
        const names = (d.packages ?? []).slice(0, 5).map(p => p.name).join(', ')
        const more = names ? `: ${names}${d.updates > 5 ? ', …' : ''}` : ''
        return {
          evidence: tr(`${where} runs ${d.product ?? 'Linux'}; its package manager lists ${d.updates} update${d.updates === 1 ? '' : 's'} from the security channel not yet installed (EagleEye agent inventory)`,
            `${where} menjalankan ${d.product ?? 'Linux'}; pengurus pakejnya menyenaraikan ${d.updates} kemas kini daripada saluran keselamatan yang belum dipasang (inventori ejen EagleEye)`),
          knowledge: [tr(`The distribution published these as security fixes${more}`, `Pengedaran itu menerbitkannya sebagai pembetulan keselamatan${more}`)],
          rule: tr('R8 · Security updates the distribution has released but the computer has not installed (apt / dnf security channel)',
            'R8 · Kemas kini keselamatan yang telah dikeluarkan oleh pengedaran tetapi belum dipasang pada komputer (saluran keselamatan apt / dnf)'),
        }
      }
      const known = d.patch_status === 'unsupported'
        ? [tr('Microsoft has stopped releasing security updates for this Windows version', 'Microsoft telah berhenti mengeluarkan kemas kini keselamatan bagi versi Windows ini')]
        : [tr(`Microsoft has released build ${d.latest_build ?? 'newer'}${d.kb ? ` (KB${d.kb})` : ''}, which fixes ${Number(d.cves ?? 0).toLocaleString()} CVEs this build is missing`,
          `Microsoft telah mengeluarkan binaan ${d.latest_build ?? 'yang lebih baharu'}${d.kb ? ` (KB${d.kb})` : ''}, yang membetulkan ${Number(d.cves ?? 0).toLocaleString()} CVE yang tertinggal pada binaan ini`)]
      if (d.exploited) known.push(tr(`${d.exploited} of them ${d.exploited === 1 ? 'is' : 'are'} marked "exploited" by Microsoft: attackers are using ${d.exploited === 1 ? 'it' : 'them'} now`,
        `${d.exploited} daripadanya ditandakan "exploited" oleh Microsoft: penyerang sedang menggunakannya sekarang`))
      return {
        evidence: tr(`${where} runs ${d.product ?? 'Windows'}, build ${d.build ?? '?'} (EagleEye agent inventory)`, `${where} menjalankan ${d.product ?? 'Windows'}, binaan ${d.build ?? '?'} (inventori ejen EagleEye)`),
        knowledge: known,
        rule: tr("R8 · A Windows build older than Microsoft's fixed builds (Security Update Guide) is missing those fixes",
          'R8 · Binaan Windows yang lebih lama daripada binaan Microsoft yang telah dibetulkan (Security Update Guide) ketinggalan pembetulan tersebut'),
      }
    }
    case 'cti_match': {
      const sources = (d.sources ?? []).join(', ') || tr('a threat feed', 'suapan ancaman')
      if (d.rule === 'R12') {
        const copies = r12Copies(d)
        // a table row reads as a sentence in English ("18: before 18.7, fixed in 18.7"); Malay keeps the advisory's own line
        const line = advisoryLineText(d.advisory_line)
        return {
          evidence: tr(`${copies.en} installed on ${where} (agent inventory)`, `${copies.ms} dipasang pada ${where} (inventori ejen)`),
          knowledge: [tr(line.row ? `${(d.ti_event_titles ?? [])[0] ?? 'A MyCERT advisory'}, affected: ${line.text}` : `${(d.ti_event_titles ?? [])[0] ?? 'A MyCERT advisory'}: "${line.text}"`,
            `${(d.ti_event_titles ?? [])[0] ?? 'Satu nasihat MyCERT'}: "${d.advisory_line}"`)],
          rule: tr("R12 · A program an advisory names is installed below the advisory's fixed version (vendor-installed programs only; Linux distribution packages are checked by their CVEs)",
            'R12 · Program yang dinamakan oleh nasihat dipasang di bawah versi yang dibetulkan (program yang dipasang daripada vendor sahaja; pakej pengedaran Linux disemak melalui CVE)'),
        }
      }
      if (d.match_kind === 'watchlist') {
        return {
          evidence: d.matched_on === 'package'
            ? tr(`${d.observed} is a package in ${where}'s SBOM`, `${d.observed} ialah pakej dalam SBOM ${where}`)
            : tr(`${d.observed} is installed on ${where} (agent inventory)`, `${d.observed} dipasang pada ${where} (inventori ejen)`),
          knowledge: [tr(`"${d.indicator_value}" is on the software watchlist of ${sources}`, `"${d.indicator_value}" tersenarai dalam senarai pantauan perisian ${sources}`)],
          rule: tr('R6 · Software a threat-intel event watches is present: exposure to what the event warns about, not a compromise',
            'R6 · Perisian yang dipantau oleh peristiwa perisikan ancaman wujud: pendedahan kepada apa yang diamaran oleh peristiwa itu, bukan pencerobohan'),
        }
      }
      if (d.match_kind === 'sighting') {
        const did = d.matched_on === 'connection'
          ? tr(`${where} connected to ${d.observed}${d.port ? ` on port ${d.port}` : ''}${d.process ? ` (program ${d.process})` : ''}`,
            `${where} menyambung ke ${d.observed}${d.port ? ` pada port ${d.port}` : ''}${d.process ? ` (program ${d.process})` : ''}`)
          : tr(`${where} looked up ${d.observed} (a DNS answer it received)`, `${where} mencari ${d.observed} (jawapan DNS yang diterimanya)`)
        const listed = d.indicator_type === 'url'
          ? tr(`${d.indicator_value} hosts a URL listed by ${sources}${d.listed_urls?.length ? ` (${d.listed_urls[0]})` : ''}`,
            `${d.indicator_value} mengehos URL yang disenaraikan oleh ${sources}${d.listed_urls?.length ? ` (${d.listed_urls[0]})` : ''}`)
          : tr(`${d.indicator_type === 'ip' ? 'The IP' : 'The domain'} ${d.indicator_value} is listed by ${sources}${d.observed !== d.indicator_value ? ` (${d.observed} is under it)` : ''}`,
            `${d.indicator_type === 'ip' ? 'IP' : 'Domain'} ${d.indicator_value} disenaraikan oleh ${sources}${d.observed !== d.indicator_value ? ` (${d.observed} berada di bawahnya)` : ''}`)
        const count = (d.count ?? 1).toLocaleString()
        return {
          evidence: tr(`${did}, ${count} time${d.count === 1 ? '' : 's'} (EagleEye agent; checked on the computer, only matches are sent)`,
            `${did}, ${count} kali (ejen EagleEye; disemak dalam komputer, hanya padanan yang dihantar)`),
          knowledge: [listed],
          rule: tr('R7 · A computer contacted a domain or IP in threat intel: treat as a possible compromise',
            'R7 · Komputer menghubungi domain atau IP dalam perisikan ancaman: anggap sebagai kemungkinan pencerobohan'),
        }
      }
      if (d.match_kind === 'public_address') {
        const listed = (d.listings ?? []).slice(0, 4).map((l) => {
          const kind = l.kind === 'c2' ? tr(' as a command-and-control or malware server', ' sebagai pelayan kawalan (command-and-control) atau perisian hasad')
            : l.kind === 'malware' ? tr(' (a malware download on it)', ' (muat turun perisian hasad padanya)') : ''
          const conf = l.confidence != null ? tr(` (${Math.round(l.confidence * 100)}% confidence)`, ` (keyakinan ${Math.round(l.confidence * 100)}%)`) : ''
          return tr(`${l.source} lists ${l.value}${kind}${conf}`, `${l.source} menyenaraikan ${l.value}${kind}${conf}`)
        })
        const whose = d.address_status === 'ours'
          ? tr("The organisation's own public address", 'Alamat awam milik organisasi sendiri')
          : tr("A public address your agents connect from (not yet confirmed as the organisation's)", 'Alamat awam yang digunakan oleh ejen anda untuk menyambung (belum disahkan sebagai milik organisasi)')
        return {
          evidence: tr(`${whose} ${d.indicator_value}; the alert sits on ${where}, its gateway or the computer that reported it`,
            `${whose} ${d.indicator_value}; amaran ini diletakkan pada ${where}, iaitu get laluannya atau komputer yang melaporkannya`),
          knowledge: listed.length ? listed : [tr(`Listed by ${sources}`, `Disenaraikan oleh ${sources}`)],
          rule: d.address_status === 'ours'
            ? tr("R11 · The organisation's own public address is on a blocklist: something behind it is probably infected or misused",
              'R11 · Alamat awam milik organisasi sendiri berada dalam senarai sekatan: kemungkinan besar ada sesuatu di sebaliknya yang dijangkiti atau disalah guna')
            : tr('R11 · A public address agents connect from is on a blocklist: confirm whose it is (a review item until marked ours)',
              'R11 · Alamat awam yang digunakan oleh ejen berada dalam senarai sekatan: sahkan milik siapa (perkara untuk disemak sehingga ditandakan milik kita)'),
        }
      }
      const what = d.matched_on === 'ip' ? tr(`public IP ${d.observed}`, `IP awam ${d.observed}`) : tr(`hostname ${d.observed}`, `nama hos ${d.observed}`)
      const how = d.indicator_type === 'domain' && d.observed !== d.indicator_value
        ? tr(` (a subdomain of ${d.indicator_value})`, ` (subdomain bagi ${d.indicator_value})`)
        : d.indicator_type === 'url' ? tr(` (it hosts ${d.indicator_value})`, ` (ia mengehos ${d.indicator_value})`) : ''
      const thing = d.indicator_type === 'ip' ? tr('The IP', 'IP itu') : d.indicator_type === 'url' ? tr('A URL on it', 'URL padanya') : tr('The domain', 'Domain itu')
      return {
        evidence: tr(`${where}'s ${what}`, `${what} bagi ${where}`),
        knowledge: [tr(`${thing} is listed by ${sources}${how}`, `${thing} disenaraikan oleh ${sources}${how}`)],
        rule: tr('R5 · An address or name of your own asset is in threat intel: treat as a possible compromise',
          'R5 · Alamat atau nama aset anda sendiri berada dalam perisikan ancaman: anggap sebagai kemungkinan pencerobohan'),
      }
    }
    case 'vulnerable_service': {
      const known = [tr(`NVD lists ${d.cve_count ?? 'known'} CVE${d.cve_count === 1 ? '' : 's'} for ${d.product} ${d.version ?? ''}${d.max_cvss ? ` (worst CVSS ${d.max_cvss})` : ''}`,
        `NVD menyenaraikan ${d.cve_count ?? 'beberapa'} CVE bagi ${d.product} ${d.version ?? ''}${d.max_cvss ? ` (CVSS terburuk ${d.max_cvss})` : ''}`)]
      if (d.kev_count) known.push(tr(`${d.kev_count} of them ${d.kev_count === 1 ? 'is' : 'are'} on CISA's Known Exploited Vulnerabilities list`, `${d.kev_count} daripadanya tersenarai dalam Known Exploited Vulnerabilities CISA`))
      if (d.distro) known.push(tr(`The banner names ${d.distro}: the distribution may have backported the fixes (lower confidence)`, `Banner menamakan ${d.distro}: pengedaran itu mungkin telah menyertakan pembetulan ke versi lama (keyakinan lebih rendah)`))
      if (d.outside_sbom) known.push(tr("The device's SBOM does not list this version, so its package scan cannot see it (a container, or a program installed by hand)", 'SBOM peranti tidak menyenaraikan versi ini, jadi imbasan pakejnya tidak dapat melihatnya (kontena, atau program yang dipasang secara manual)'))
      const seen = d.seen ?? `${d.product} ${d.version ?? ''}`
      const id = `${d.vendor ? `${d.vendor} ` : ''}${d.product} ${d.version ?? ''}`
      return {
        evidence: tr(`A scan of ${where} found port ${d.port} answering "${seen}", identified as ${id} (Rapid7 Recog fingerprints)`,
          `Imbasan ${where} mendapati port ${d.port} menjawab "${seen}", dikenal pasti sebagai ${id} (cap jari Rapid7 Recog)`),
        knowledge: known,
        rule: tr('R9 · A product version with known CVEs on a device without an SBOM (version from the network banner)',
          'R9 · Versi produk dengan CVE yang diketahui pada peranti tanpa SBOM (versi daripada banner rangkaian)'),
      }
    }
    case 'exposure': {
      const ev = d.evidence ?? {}
      const seen = [
        ev.product && `${ev.product}${ev.version ? ` ${ev.version}` : ''}`,
        ev.realm && tr(`a login prompt (realm "${ev.realm}")`, `gesaan log masuk (realm "${ev.realm}")`),
        ev.title && tr(`a page titled "${ev.title}"`, `halaman bertajuk "${ev.title}"`),
        ev.http_status && `HTTP ${ev.http_status}`,
        ev.not_after && tr(`a certificate valid until ${new Date(ev.not_after).toLocaleDateString()}`, `sijil sah sehingga ${new Date(ev.not_after).toLocaleDateString()}`),
        ev.security && tr(`RDP security "${ev.security}"`, `keselamatan RDP "${ev.security}"`),
        ev.dialect && tr(`SMB ${ev.dialect} without required signing`, `SMB ${ev.dialect} tanpa tandatangan wajib`),
        ev.checked, ev.what && tr(`${ev.what}, and the asset is internet-facing`, `${ev.what}, dan aset itu terdedah kepada Internet`),
      ].filter(Boolean)
      return {
        evidence: tr(`An active scan of ${where} found port ${d.port} open${seen.length ? `: ${seen.join(', ')}` : ''}`,
          `Imbasan aktif ${where} mendapati port ${d.port} terbuka${seen.length ? `: ${seen.join(', ')}` : ''}`),
        // the fix and title come from the server's rule catalogue (workers/src/lib/exposureRules.ts), in English
        knowledge: [d.fix ?? tr('This configuration is a known risk', 'Konfigurasi ini ialah risiko yang diketahui')],
        rule: tr(`Exposure · ${d.title ?? 'A risky configuration seen now'} (stays open while scans still see it)`,
          `Pendedahan · ${d.title ?? 'Konfigurasi berisiko yang dilihat sekarang'} (kekal terbuka selagi imbasan masih melihatnya)`),
      }
    }
    case 'port_opened':
    case 'port_closed': {
      const opened = e.event_type === 'port_opened'
      const svc = RISKY_PORTS[d.port] ? ` (${RISKY_PORTS[d.port]})` : ''
      return {
        evidence: d.source === 'agent'
          ? tr(`The EagleEye agent on ${where} reports a program listening on port ${d.port} from the network${svc}`, `Ejen EagleEye pada ${where} melaporkan program yang mendengar pada port ${d.port} dari rangkaian${svc}`)
          : tr(`A scan of ${where} found port ${d.port} ${opened ? 'open' : 'closed'}${svc}`, `Imbasan ${where} mendapati port ${d.port} ${opened ? 'terbuka' : 'tertutup'}${svc}`),
        knowledge: [tr(`The asset's drift baseline had it ${opened ? 'closed' : 'open'}`, `Garis dasar hanyutan aset merekodkannya ${opened ? 'tertutup' : 'terbuka'}`)],
        rule: DRIFT_RULE(),
      }
    }
    case 'config_change': {
      if (d.changed_attribute !== 'local_admins') return driftDefault(d, where)
      const names = Array.isArray(d.added)
      return {
        evidence: names
          ? tr(`The EagleEye agent on ${where} reports new local administrators: ${d.added.join(', ')}`, `Ejen EagleEye pada ${where} melaporkan pentadbir tempatan baharu: ${d.added.join(', ')}`)
          : tr(`The EagleEye agent on ${where} reports ${d.to} local administrators`, `Ejen EagleEye pada ${where} melaporkan ${d.to} pentadbir tempatan`),
        knowledge: [names
          ? tr(`The drift baseline had ${Array.isArray(d.from) && d.from.length ? d.from.join(', ') : 'none'}`, `Garis dasar hanyutan merekodkan ${Array.isArray(d.from) && d.from.length ? d.from.join(', ') : 'tiada'}`)
          : tr(`The drift baseline had ${d.from} (names are not collected: the agent's privacy setting)`, `Garis dasar hanyutan merekodkan ${d.from} (nama tidak dikumpul: tetapan privasi ejen)`)],
        rule: DRIFT_RULE(),
      }
    }
    case 'new_device': {
      const id = `${d.ip ?? tr('a device', 'sebuah peranti')}${d.mac ? ` (${d.mac})` : ''}${d.hostname ? `, ${d.hostname}` : ''}`
      const who = d.source === 'network_agent' ? tr('The network agent found', 'Ejen rangkaian menemui')
        : d.source === 'passive_scan' ? tr('A passive scan saw', 'Imbasan pasif melihat') : tr('A network scan saw', 'Imbasan rangkaian melihat')
      return {
        evidence: `${who} ${id}`,
        knowledge: [tr('No known asset in this organisation had that identity', 'Tiada aset yang diketahui dalam organisasi ini mempunyai identiti itu')],
        rule: tr('Discovery · A device nobody has claimed joined the network', 'Penemuan · Peranti yang belum dituntut oleh sesiapa menyertai rangkaian'),
      }
    }
    default:
      return driftDefault(d, where)
  }
}

// Any other drift change: what the device reports now against its drift baseline
function driftDefault(d, where) {
  if (d.from == null && d.to == null) return null
  const what = d.changed_attribute ?? d.package ?? tr('a change', 'perubahan')
  return {
    evidence: tr(`${where} now reports ${what}: ${String(d.to ?? '—')}`, `${where} kini melaporkan ${what}: ${String(d.to ?? '—')}`),
    knowledge: [tr(`The asset's drift baseline had ${String(d.from ?? '—')}`, `Garis dasar hanyutan aset merekodkan ${String(d.from ?? '—')}`)],
    rule: DRIFT_RULE(),
  }
}

// What the targeted active scan of a new device found (tenant setting "Investigate new
// devices automatically"; details.investigation, written by the server).
function investigationText(inv, ip) {
  const when = (t) => (t ? ` (${new Date(t).toLocaleString()})` : '')
  switch (inv.status) {
    case 'queued':
      return tr(`An active scan of ${ip ?? 'this device'} is queued; the agent that heard it runs it a few minutes after it was found.`,
        `Imbasan aktif ${ip ?? 'peranti ini'} dalam baris gilir; ejen yang mendengarnya akan menjalankannya beberapa minit selepas ia ditemui.`)
    case 'no_answer':
      return tr(`The active scan got no answer${when(inv.completed_at)}: the device left the network or blocks probes.`,
        `Imbasan aktif tidak mendapat jawapan${when(inv.completed_at)}: peranti telah meninggalkan rangkaian atau menyekat penyiasatan.`)
    case 'failed':
      return tr(`The active scan did not run: ${inv.reason ?? 'unknown reason'}.`, `Imbasan aktif tidak dijalankan: ${inv.reason ?? 'sebab tidak diketahui'}.`)
    case 'completed': {
      const ports = (inv.open_ports ?? []).map((p) =>
        [`${p.port}/${p.protocol ?? 'tcp'}`, p.service, [p.product, p.version].filter(Boolean).join(' ')].filter(Boolean).join(' '))
      return [
        ports.length ? tr(`Open ports: ${ports.join(', ')}`, `Port terbuka: ${ports.join(', ')}`) : tr('No open ports found', 'Tiada port terbuka ditemui'),
        inv.os ? tr(`OS guess: ${inv.os}`, `Anggaran OS: ${inv.os}`) : null,
        inv.hostname ? tr(`Name: ${inv.hostname}`, `Nama: ${inv.hostname}`) : null,
      ].filter(Boolean).join(' · ') + when(inv.completed_at)
    }
    default:
      return null
  }
}

function Step({ icon: Icon, label, children }) {
  return (
    <div className="flex gap-2.5">
      <Icon className="w-4 h-4 text-eagle-400 mt-0.5 shrink-0" />
      <div className="min-w-0">
        <p className="text-[11px] uppercase tracking-wide text-dark-500">{label}</p>
        <div className="text-xs text-dark-200 break-words">{children}</div>
      </div>
    </div>
  )
}

export default function WhyAlert({ event }) {
  const c = chain(event)
  if (!c) return null
  const reasons = riskReasons({ ...event, asset_internet_facing: event.asset?.is_internet_facing, asset_criticality: event.asset?.criticality_score })
  return (
    <div className="rounded-lg border border-dark-700 bg-dark-800/40 p-3 space-y-2.5">
      <p className="text-sm font-semibold text-dark-100">{tr('Why this alert', 'Mengapa amaran ini')}</p>
      <Step icon={Eye} label={tr('Evidence', 'Bukti')}>{c.evidence}</Step>
      <Step icon={BookOpen} label={tr('Compared with', 'Dibandingkan dengan')}>
        <ul className="space-y-0.5">{c.knowledge.map((k, i) => <li key={i}>{k}</li>)}</ul>
      </Step>
      <Step icon={Scale} label={tr('Rule', 'Peraturan')}>{c.rule}</Step>
      {event.event_type === 'new_device' && event.details?.investigation && investigationText(event.details.investigation, event.details.ip) && (
        <Step icon={Radar} label={tr('Investigated', 'Disiasat')}>{investigationText(event.details.investigation, event.details.ip)}</Step>
      )}
      {reasons.some(r => !r.down) && (
        <p className="text-[11px] text-dark-400">{tr('Ranked up by', 'Dinaikkan kedudukannya oleh')}: {reasons.filter(r => !r.down).map(r => r.label).join(' · ')}</p>
      )}
      {reasons.some(r => r.down) && (
        <p className="text-[11px] text-dark-400">{tr('Ranked down by', 'Diturunkan kedudukannya oleh')}: {reasons.filter(r => r.down).map(r => r.label).join(' · ')}</p>
      )}
    </div>
  )
}
