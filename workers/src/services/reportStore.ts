/**
 * services/reportStore.ts: the stored reports' records (KV report:<filename>, written by routes/reports.ts and the
 * report queue), read by the Reports page list and by the portfolio summary's "last report" column.
 */
export interface ReportMeta {
  filename: string
  report_type: string
  created_at: string
  r2_key: string
  tenant_id: string | null
  status: string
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
        if (meta.filename?.endsWith('.pdf')) out.push(meta)
      } catch { /* a malformed record is skipped */ }
    }
    cursor = page.list_complete ? undefined : (page as { cursor?: string }).cursor
  } while (cursor)
  return out
}
