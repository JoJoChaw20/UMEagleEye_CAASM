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

const MONTHS_MS = ['Jan', 'Feb', 'Mac', 'Apr', 'Mei', 'Jun', 'Jul', 'Ogo', 'Sep', 'Okt', 'Nov', 'Dis']

/** "12 Dis" / "12 Dec" in Malaysia time, without relying on the runtime's locale data. */
export function shortDate(d: Date, lang: Lang, withYear = false): string {
  const my = new Date(d.getTime() + 8 * 3600_000)
  if (lang === 'en') return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', ...(withYear ? { year: 'numeric' } : {}), timeZone: 'Asia/Kuala_Lumpur' })
  return `${my.getUTCDate()} ${MONTHS_MS[my.getUTCMonth()]}${withYear ? ` ${my.getUTCFullYear()}` : ''}`
}
