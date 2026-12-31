/**
 * lib/csv.ts: the CSV files the app hands out (routes/breaches.ts register, routes/reports.ts portfolio summary).
 * A byte order mark so Excel reads UTF-8 (Malay text, names), CRLF line ends, RFC 4180 quoting, and OWASP's guard
 * against CSV injection: typed text starting with = + - @ tab or carriage return would run as a formula in Excel,
 * so it gets a leading apostrophe. Numbers are not typed text and stay as they are (-5 is -5).
 */
const FORMULA_START = /^[=+\-@\t\r]/

export function csvCell(v: unknown): string {
  if (v == null) return ''
  if (typeof v === 'number') return String(v)
  let s = v instanceof Date ? v.toISOString() : String(v)
  if (FORMULA_START.test(s)) s = `'${s}`
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

/** A whole file: the header row, then one line per row. */
export function csvFile(header: string[], rows: unknown[][]): string {
  return `\uFEFF${[header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n')}\r\n`
}
