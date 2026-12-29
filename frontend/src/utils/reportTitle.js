// A readable title for a report file on the Reports page (the file name stays underneath).
//   weekly_2026-12-21_to_2026-12-27_e0322546.pdf  -> Weekly Summary · 21–27 Dec 2026   (scheduled, since 29 Dec)
//   weekly_2026-W52_e0322546.pdf                  -> Weekly Summary · 21–27 Dec 2026   (scheduled, ISO week: older files)
//   report_monthly_2026-11_e0322546.pdf           -> Monthly Report · November 2026
//   report_executive_1795339044059.pdf            -> Executive Briefing · 22 Nov 2026, 10:57 pm   (made by hand)
// Anything else: the file name itself.

const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const MONTH = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December']
const KIND = { weekly: 'Weekly Summary', monthly: 'Monthly Report', executive: 'Executive Briefing' }
const DAY = 86400000

const utc = (iso) => new Date(`${iso}T00:00:00Z`)

/** "21–27 Dec 2026", "29 Dec 2026 – 4 Jan 2027", "26 Jan – 1 Feb 2026". */
export function rangeText(start, end) {
  const [a, b] = [start, end]
  const d = (x) => x.getUTCDate(), m = (x) => MON[x.getUTCMonth()], y = (x) => x.getUTCFullYear()
  if (y(a) !== y(b)) return `${d(a)} ${m(a)} ${y(a)} – ${d(b)} ${m(b)} ${y(b)}`
  if (m(a) !== m(b)) return `${d(a)} ${m(a)} – ${d(b)} ${m(b)} ${y(b)}`
  return `${d(a)}–${d(b)} ${m(b)} ${y(b)}`
}

/** The Monday of ISO week `week` of `year` (UTC). */
export function isoWeekMonday(year, week) {
  const jan4 = Date.UTC(year, 0, 4)
  const week1Monday = jan4 - ((new Date(jan4).getUTCDay() + 6) % 7) * DAY
  return new Date(week1Monday + (week - 1) * 7 * DAY)
}

export function reportTitle(filename, locale = undefined) {
  const name = String(filename || '')
  let m = name.match(/^weekly_(\d{4}-\d{2}-\d{2})_to_(\d{4}-\d{2}-\d{2})_/)
  if (m) return `${KIND.weekly} · ${rangeText(utc(m[1]), utc(m[2]))}`
  m = name.match(/^weekly_(\d{4})-W(\d{2})_/)
  if (m) {
    const monday = isoWeekMonday(Number(m[1]), Number(m[2]))
    return `${KIND.weekly} · ${rangeText(monday, new Date(monday.getTime() + 6 * DAY))}`
  }
  m = name.match(/^report_monthly_(\d{4})-(\d{2})_/)
  if (m && Number(m[2]) >= 1 && Number(m[2]) <= 12) return `${KIND.monthly} · ${MONTH[Number(m[2]) - 1]} ${m[1]}`
  m = name.match(/^report_(weekly|monthly|executive)_(\d{12,14})\.pdf$/)
  if (m) {
    const at = new Date(Number(m[2]))
    const when = at.toLocaleString(locale, { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' })
    return `${KIND[m[1]]} · ${when}`
  }
  return name
}
