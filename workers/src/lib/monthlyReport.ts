// The Monthly report made automatically on the 1st of each month (RMiT App 5 C.3: a monthly threat assessment
// report), by the nightly job that runs at 00:00 Malaysia time (cron 0 16 * * * UTC). PURE; tested by
// monthlyReport.test.ts.

const MY_OFFSET_MS = 8 * 3600_000   // Malaysia time, UTC+8, no daylight saving

/** The calendar date in Malaysia at this instant. */
function malaysiaDate(now: Date): Date {
  return new Date(now.getTime() + MY_OFFSET_MS)
}

/** True on the 1st of a month in Malaysia: the nightly run at 00:00 makes the Monthly reports. */
export function isMonthlyReportDay(now: Date): boolean {
  return malaysiaDate(now).getUTCDate() === 1
}

/** The month the report covers: the one that just ended, "2026-11" for a run on 1 December. */
export function reportedMonth(now: Date): string {
  const d = malaysiaDate(now)
  const prev = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 1, 1))
  return `${prev.getUTCFullYear()}-${String(prev.getUTCMonth() + 1).padStart(2, '0')}`
}

/**
 * The report's file name: listed with the Monthly reports (routes/reports.ts lists report:* entries) and
 * found by the Frameworks page (services/frameworkMeasures.ts reads report:report_monthly_*). One per tenant
 * and month, so a repeated run writes the same file again rather than a second report.
 */
export function monthlyReportName(now: Date, tenantId: string): string {
  return `report_monthly_${reportedMonth(now)}_${tenantId.slice(0, 8)}.pdf`
}
