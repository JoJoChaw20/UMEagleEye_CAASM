/**
 * services/reportStore.ts: the stored reports' records (KV report:<filename>, written by routes/reports.ts and the
 * report queue), read by the Reports page list and by the portfolio summary's "last report" column.
 *
 * Retention: a report stays listed for 13 months from when it was made (REPORT_RETENTION_DAYS): a year of Monthly
 * reports plus the current one, as audit evidence (RMiT, ISO 27001), where the record once lapsed after 90 days and the
 * report left the list while its PDF stayed in R2. Records written with the old 90 days are extended when the list
 * reads them, once. A failed report's record still lapses after a day.
 */
export interface ReportMeta {
  filename: string
  report_type: string
  created_at: string
  r2_key: string
  tenant_id: string | null
  status: string
  /** 'platform': a report the platform superadmin made and kept (routes/reports.ts /platform), in no organisation */
  scope?: 'platform'
  /** what it covers, as the superadmin's list shows it ("Portfolio summary (Weekly Summary)") */
  title?: string
  requested_by?: string
  /** the report's language (en, ms); on records kept from before it was recorded, read from the PDF (services/reportIdentify.ts) */
  language?: string
  /** the PDF has been read for its language and organisation: it is not read again */
  identified?: boolean
}

/**
 * The name a report is listed and downloaded under: an organisation's report has its organisation first
 * ("lab network_report_weekly_1798702531936.pdf"), so whoever sees it knows whose it is. Made when listed, from the
 * organisation's name now, so older reports get it too; the stored name (KV and R2 key) does not change. The
 * superadmin's own reports, and one whose organisation was deleted (organisation null), keep the stored name.
 */
export function reportFileName(meta: Pick<ReportMeta, 'filename' | 'tenant_id'>, organisation: string | null): string {
  if (meta.tenant_id == null || !organisation) return meta.filename
  // eslint-disable-next-line no-control-regex
  return `${organisation.replace(/[\\/:*?"<>|\x00-\x1f]/g, '-')}_${meta.filename}`
}

/** The platform superadmin's own report: of no organisation (made by it, or an all-organisations one from before). */
export const isPlatformReport = (m: Pick<ReportMeta, 'tenant_id'>) => m.tenant_id == null

export const REPORT_RETENTION_DAYS = 395

/** When a report's record lapses: 13 months after it was made, in seconds (KV's expiration). */
export function reportExpiration(createdAt: string | Date): number {
  return Math.floor(new Date(createdAt).getTime() / 1000) + REPORT_RETENTION_DAYS * 86_400
}

/** Store a report's record until its retention ends. */
export async function putReportMeta(kv: KVNamespace, meta: ReportMeta): Promise<void> {
  await kv.put(`report:${meta.filename}`, JSON.stringify(meta), { expiration: reportExpiration(meta.created_at) })
}

/** Every stored PDF report's record; malformed records and other files are skipped. kv null: none. */
export async function listReportMetas(kv: KVNamespace | null): Promise<ReportMeta[]> {
  if (!kv) return []
  const out: ReportMeta[] = []
  let cursor: string | undefined
  do {
    const page = await kv.list({ prefix: 'report:', cursor })
    for (const key of page.keys) {
      const raw = await kv.get(key.name)
      if (!raw) continue
      try {
        const meta = JSON.parse(raw) as ReportMeta
        if (!meta.filename?.endsWith('.pdf')) continue
        out.push(meta)
        // a record written with the old 90 days: kept to its full retention (a day's slack, as KV rounds)
        const until = reportExpiration(meta.created_at)
        if (meta.status !== 'failed' && key.expiration != null && key.expiration < until - 86_400 && until > Date.now() / 1000 + 60) {
          await kv.put(key.name, raw, { expiration: until })
        }
      } catch { /* a malformed record is skipped */ }
    }
    cursor = page.list_complete ? undefined : (page as { cursor?: string }).cursor
  } while (cursor)
  return out
}
