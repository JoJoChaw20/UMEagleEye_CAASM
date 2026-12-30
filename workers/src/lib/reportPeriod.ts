/**
 * lib/reportPeriod.ts: the period each report covers (docs/plans/2026-12-31-reports-split-design.md §5). PURE.
 *
 *   executive  the last 30 days, against the 30 days before
 *   weekly     the last finished week, Monday to Sunday, Malaysia time (the week-vs-week table's week)
 *   monthly    the last finished calendar month, Malaysia time (the scheduled Monthly's month)
 *
 * start is inclusive, end exclusive; all ISO strings in UTC.
 */
import { isoWeek, weekBounds, weekStartOf } from './weekly'

export const REPORT_TYPES = ['executive', 'weekly', 'monthly'] as const
export type ReportType = typeof REPORT_TYPES[number]

export interface ReportPeriod {
  type: ReportType
  start: string
  end: string
  prevStart: string
  prevEnd: string
  days: number
  isoWeek: string | null     // the weekly report's ISO week, '2026-W52'
  month: string | null       // the monthly report's month, '2026-11'
}

const DAY = 86400_000
const MYT_OFFSET_MS = 8 * 3600_000   // Malaysia, UTC+8, no daylight saving

export function isReportType(v: unknown): v is ReportType {
  return typeof v === 'string' && (REPORT_TYPES as readonly string[]).includes(v)
}

/** 00:00 Malaysia time on the 1st of the month `offset` months from (year, month0), as a UTC instant. */
function monthStartMyt(year: number, month0: number, offset: number): Date {
  return new Date(Date.UTC(year, month0 + offset, 1) - MYT_OFFSET_MS)
}

export function reportPeriod(type: ReportType, now: Date): ReportPeriod {
  if (type === 'weekly') {
    // weekStartOf gives the Monday's Malaysia date; weekBounds turns it into instants
    const thisWeek = weekBounds(weekStartOf(now)).start
    const last = weekBounds(weekStartOf(new Date(thisWeek.getTime() - 7 * DAY)))
    const prev = weekBounds(weekStartOf(new Date(thisWeek.getTime() - 14 * DAY)))
    return {
      type, start: last.start.toISOString(), end: last.end.toISOString(),
      prevStart: prev.start.toISOString(), prevEnd: prev.end.toISOString(),
      days: 7, isoWeek: isoWeek(weekStartOf(last.start)), month: null,
    }
  }
  if (type === 'monthly') {
    const local = new Date(now.getTime() + MYT_OFFSET_MS)      // Malaysia wall clock, read as UTC
    const y = local.getUTCFullYear(), m = local.getUTCMonth()
    const start = monthStartMyt(y, m, -1), end = monthStartMyt(y, m, 0), prevStart = monthStartMyt(y, m, -2)
    const startLocal = new Date(start.getTime() + MYT_OFFSET_MS)
    return {
      type, start: start.toISOString(), end: end.toISOString(), prevStart: prevStart.toISOString(), prevEnd: start.toISOString(),
      days: Math.round((end.getTime() - start.getTime()) / DAY), isoWeek: null,
      month: `${startLocal.getUTCFullYear()}-${String(startLocal.getUTCMonth() + 1).padStart(2, '0')}`,
    }
  }
  const start = new Date(now.getTime() - 30 * DAY)
  return {
    type, start: start.toISOString(), end: now.toISOString(),
    prevStart: new Date(now.getTime() - 60 * DAY).toISOString(), prevEnd: start.toISOString(),
    days: 30, isoWeek: null, month: null,
  }
}
