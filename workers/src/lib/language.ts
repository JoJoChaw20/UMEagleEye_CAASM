// The languages UMEagleEye writes in (build 4, docs/plans/2026-11-29-frameworks-pdpa-bm.md): English and Bahasa
// Melayu. users.language: alert texts, AI advisories and the assistant, reports the user makes;
// tenants.report_language: the reports made automatically. Terms follow docs/i18n/glossary-ms.md.

export const LANGUAGES = ['en', 'ms'] as const
export type Lang = typeof LANGUAGES[number]

export const isLang = (v: unknown): v is Lang => v === 'en' || v === 'ms'
export const langOf = (v: unknown): Lang => (isLang(v) ? v : 'en')

/** For an AI prompt: how to answer in the user's language. */
export function answerLanguage(lang: Lang): string {
  return lang === 'ms'
    ? 'Write the whole answer in Bahasa Melayu (Malaysian Malay, formal but plain). Keep product names, CVE IDs, commands, file paths, port numbers and widely used technical words (firewall, patch, SBOM, CVSS) in English where Malaysian IT staff would.'
    : 'Write the answer in English.'
}

// Common Malay words that English does not use, and common English words that Malay does not use.
const MALAY_WORDS = new Set(('apa apakah adakah berapa berapakah banyak bagaimana bagaimanakah mengapa kenapa bila bilakah siapa mana manakah '
  + 'yang saya kami kita anda awak mereka untuk dengan tidak tiada bukan ini itu ada adalah ialah dan atau pada dalam daripada kepada oleh bagi '
  + 'akan telah sudah belum masih lagi perlu boleh bolehkah perlukah sila tolong tunjukkan senaraikan terangkan jelaskan senarai '
  + 'aset amaran tempoh peranti pelayan rangkaian ejen pemilik keselamatan kerentanan kelemahan terdedah aktif kritikal tinggi sederhana rendah '
  + 'laporan pematuhan perlindungan syarikat imbasan paling semua setiap mempunyai baiki membaiki dibaiki').split(' '))
const ENGLISH_WORDS = new Set(('the a an is are was were what which how why when who where do does did my our your we you i it this that these those '
  + 'of to in on for and or with have has can should must many much there any all').split(' '))

/**
 * PURE. Whether a question is written in Malay: at least two Malay words, and more of them than English ones.
 * "Berapa banyak aset aktif yang saya ada?" is; "Is the data on my SBOM page up to date?" is not. A Malay question is
 * answered in Malay whatever users.language says (Round 3, M-B: it was answered in English).
 */
export function looksMalay(text: string): boolean {
  let ms = 0, en = 0
  for (const w of text.toLowerCase().split(/[^a-z]+/)) {
    if (MALAY_WORDS.has(w)) ms++
    else if (ENGLISH_WORDS.has(w)) en++
  }
  return ms >= 2 && ms > en
}

/** The language to answer a question in: Malay for a question written in Malay, else the user's language. */
export function questionLanguage(question: string, userLang: Lang): Lang {
  return looksMalay(question) ? 'ms' : userLang
}

const MONTHS_MS =['Jan', 'Feb', 'Mac', 'Apr', 'Mei', 'Jun', 'Jul', 'Ogo', 'Sep', 'Okt', 'Nov', 'Dis']

/** "12 Dis" / "12 Dec" in Malaysia time, without relying on the runtime's locale data. */
export function shortDate(d: Date, lang: Lang, withYear = false): string {
  const my = new Date(d.getTime() + 8 * 3600_000)
  if (lang === 'en') return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', ...(withYear ? { year: 'numeric' } : {}), timeZone: 'Asia/Kuala_Lumpur' })
  return `${my.getUTCDate()} ${MONTHS_MS[my.getUTCMonth()]}${withYear ? ` ${my.getUTCFullYear()}` : ''}`
}
