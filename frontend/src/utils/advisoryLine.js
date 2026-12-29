// A MyCERT advisory's affected line as people read it. Rule R12 keeps the advisory's own line
// (workers/src/lib/mycert.ts: a table row's cells joined by " | "), so a table row arrives as
// "18 | Before 18.7 | 18.7 | Supported". Shown as "18: before 18.7, fixed in 18.7 (supported)".
// A line that is a sentence ("Firefox versions prior to 150.0.3") is kept word for word.

const AFFECTED_START = /^(before|below|prior to|up to|earlier than|older than|all versions|versions?)\b/i
const VERSION_START = /^v?\d/

/** { text, row }: row is true when the line was a table row and was rewritten (so it is not quoted). */
export function advisoryLineText(line) {
  const raw = String(line ?? '').trim()
  if (!raw.includes('|')) return { text: raw, row: false }
  const cells = raw.split('|').map((c) => c.trim()).filter(Boolean)
  if (cells.length < 2) return { text: cells[0] ?? '', row: false }
  const [head, ...rest] = cells
  let affected = null
  let fixed = null
  const extra = []
  for (const c of rest) {
    if (!affected && AFFECTED_START.test(c)) affected = c.charAt(0).toLowerCase() + c.slice(1)
    else if (!fixed && VERSION_START.test(c)) fixed = c
    else extra.push(c.charAt(0).toLowerCase() + c.slice(1))
  }
  let text = head
  if (affected) text += `: ${affected}`
  if (fixed) text += `${affected ? ',' : ':'} fixed in ${fixed}`
  if (extra.length) text += `${affected || fixed ? ' ' : ': '}(${extra.join(', ')})`
  return { text, row: true }
}
