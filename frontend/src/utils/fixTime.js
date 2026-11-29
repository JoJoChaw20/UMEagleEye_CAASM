// Fix-time figures in words (workers/src/services/fixTime.ts). Plain JS: the Worker builds the report
// PDF with it too (reportPdf.js).

// lang 'ms' (Bahasa Melayu): minit / jam / hari, for the reports in Malay
const UNITS = {
  en: { min: 'min', h: 'h', days: 'days', working: 'working days' },
  ms: { min: 'minit', h: 'jam', days: 'hari', working: 'hari bekerja' },
}

/** Hours as people say them: "45 min", "6 h", "3.5 days". */
export function hoursText(h, lang = 'en') {
  if (h == null || Number.isNaN(Number(h))) return '-'
  const u = UNITS[lang] ?? UNITS.en
  const n = Number(h)
  if (n < 1) return `${Math.round(n * 60)} ${u.min}`
  if (n < 48) return `${Math.round(n * 10) / 10} ${u.h}`
  return `${Math.round(n / 2.4) / 10} ${u.days}`
}

/** Hands-on WORK (estimated effort), which is not calendar time: always hours, with 8-hour working
 *  days when it is a lot ("156 h (19.5 working days)"). hoursText is for elapsed time. */
export function workText(h, lang = 'en') {
  if (h == null || Number.isNaN(Number(h))) return '-'
  const u = UNITS[lang] ?? UNITS.en
  const n = Number(h)
  if (n < 1) return `${Math.round(n * 60)} ${u.min}`
  const hours = `${Math.round(n * 10) / 10} ${u.h}`
  return n >= 16 ? `${hours} (${Math.round(n / 0.8) / 10} ${u.working})` : hours
}

/** On-time share colour band: 80%+ good, 50%+ fair, below poor; null when nothing was resolved. */
export function onTimeBand(pct) {
  if (pct == null) return null
  return pct >= 80 ? 'good' : pct >= 50 ? 'fair' : 'poor'
}
