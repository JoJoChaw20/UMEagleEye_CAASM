// Reports kept before their language (and, for the platform superadmin's own, their title) were recorded: read from
// the stored PDF what it is, once, and keep it on the record (services/reportStore.ts). jsPDF writes text
// uncompressed, one `(...) Tj` per line. The words looked for are the report's own (frontend/src/utils/reportText.js:
// the page footer, the running header "<type>: <organisation>", the portfolio header), in every language UMEagleEye
// writes, and the organisation names are the database's: nothing here is a fixed string.
//
// An organisation report's organisation is its tenant_id (every record has it); its old PDFs do not name it.
import { REPORT_TEXT } from '../../../frontend/src/utils/reportText.js'
import { platformTitle } from '../../../frontend/src/utils/reportList.js'
import { LANGUAGES, type Lang } from '../lib/language'
import { putReportMeta, type ReportMeta } from './reportStore'

const TYPES = ['executive', 'weekly', 'monthly'] as const
type Type = typeof TYPES[number]
/** The words of reportText.js read here. */
interface Text {
  page: (p: number, n: number | string) => string
  typeNames: Record<Type, string>
  header: Record<Type, (org: string | null) => string>
  allOrgs: string
  portfolio: { header: (type: string) => string }
}
const textOf = (lang: Lang) => REPORT_TEXT[lang] as unknown as Text

/** The PDF's bytes as text (latin1: one character a byte, as jsPDF writes its strings). */
export const pdfText = (bytes: ArrayBuffer): string => {
  const b = new Uint8Array(bytes)
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return s
}

/** Every line of text the PDF draws, unescaped. */
const lines = (text: string): string[] =>
  [...text.matchAll(/\(((?:\\.|[^\\)])*)\) Tj/g)].map((m) => m[1]!.replace(/\\(.)/g, '$1'))

/** The language a report PDF is written in, from its page footer ("Page 1 of 4"); null when it is not one of ours. */
export function pdfLanguage(text: string): Lang | null {
  const all = lines(text)
  for (const lang of LANGUAGES) {
    const footer = textOf(lang).page(1, '')
    if (all.some((l) => l.startsWith(footer))) return lang
  }
  return null
}

/** What a report PDF covers: the one organisation (of `names`) its header names, else null. */
export function pdfOrganisation(text: string, names: string[]): string | null {
  const all = new Set(lines(text).map((l) => l.trim().toLowerCase()))
  const named = names.filter((name) => LANGUAGES.some((lang) => {
    const t = textOf(lang)
    return TYPES.some((type) => all.has(`${t.typeNames[type]}: ${name}`.toLowerCase()) || all.has(t.header[type](name).toLowerCase()))
  }))
  return named.length === 1 ? named[0]! : null
}

/** A superadmin report's title, as /platform/upload writes it, from what its PDF covers; null when unclear. */
function titleOf(text: string, type: string, lang: Lang, names: string[]): string | null {
  const t = textOf(lang)
  if (!(TYPES as readonly string[]).includes(type)) return null
  const all = new Set(lines(text).map((l) => l.trim()))
  const tn = t.typeNames[type as Type]
  if (all.has(t.portfolio.header(tn))) return platformTitle(t, type, null)
  const org = pdfOrganisation(text, names)
  if (org) return platformTitle(t, type, org)
  if (all.has(`${tn}: ${t.allOrgs}`)) return platformTitle(t, type, t.allOrgs)
  return null
}

/** The record needs its PDF read: no language yet, or the superadmin's own without a title, and not read before. */
const needsReading = (m: ReportMeta) =>
  !m.identified && m.status === 'completed' && (!m.language || (m.tenant_id == null && !m.title))

/**
 * For the listed records kept before language and title were recorded: read each one's PDF once (at most `limit` a
 * call; the rest on a later list), add what was found and keep it, with `identified` so it is not read again even
 * when nothing was found. Returns the records as they now are; a record that fails to read is listed as it was.
 */
export async function identifyReports(metas: ReportMeta[], opts: { bucket: R2Bucket, kv: KVNamespace, names: string[] | (() => Promise<string[]>), limit?: number }): Promise<ReportMeta[]> {
  const todo = metas.filter(needsReading).slice(0, opts.limit ?? 20)
  if (!todo.length) return metas
  const names = typeof opts.names === 'function' ? await opts.names() : opts.names
  const found = new Map<string, ReportMeta>()
  await Promise.all(todo.map(async (m) => {
    try {
      const obj = await opts.bucket.get(m.r2_key)
      const next: ReportMeta = { ...m, identified: true }
      if (obj) {
        const text = pdfText(await obj.arrayBuffer())
        const lang = m.language as Lang | undefined ?? pdfLanguage(text) ?? undefined
        if (lang) next.language = lang
        if (m.tenant_id == null && !m.title && lang) {
          const title = titleOf(text, m.report_type, lang, names)
          if (title) next.title = title
        }
      }
      await putReportMeta(opts.kv, next)
      found.set(m.filename, next)
    } catch (err) {
      console.error('reportIdentify: could not read', m.filename, err)
    }
  }))
  return metas.map((m) => found.get(m.filename) ?? m)
}
