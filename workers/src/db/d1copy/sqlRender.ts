// Renders a bound statement (text with ?N placeholders + params) to plain SQL with literals, for
// `wrangler d1 execute --file`, which cannot bind parameters. Pure.
import type { Stmt } from '../../kg/store'

export const MAX_RENDERED_BYTES = 100_000

const quote = (s: string): string => `'${s.replace(/'/g, "''")}'`

function literal(v: unknown): string {
  if (v === null) return 'NULL'
  if (typeof v === 'string') return quote(v)
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('renderStatement: non-finite number parameter')
    return v < 0 ? `(${v})` : String(v)
  }
  if (typeof v === 'boolean') return v ? '1' : '0'
  if (typeof v === 'object') return quote(JSON.stringify(v))
  throw new Error(`renderStatement: unsupported parameter type ${typeof v}`)
}

/**
 * One pass over the text: a quoted SQL literal is copied as is, `?N` is replaced by the literal of params[N-1]. One pass
 * (not a replace per N) means a value that itself contains "?1" is never read again, and ?10 is never taken for ?1.
 * Throws on a bare `?`, a missing parameter, or a result above 100,000 bytes (D1's SQL text limit).
 */
export function renderStatement(s: Stmt): string {
  const params = s.params ?? []
  const out = s.text.replace(/'(?:[^']|'')*'|\?(\d*)/g, (m, n: string | undefined) => {
    if (n === undefined) return m
    if (n === '') throw new Error('renderStatement: bare ? placeholder; use ?N')
    const i = Number(n)
    if (i < 1 || i > params.length) throw new Error(`renderStatement: ?${n} has no parameter`)
    return literal(params[i - 1])
  })
  if (Buffer.byteLength(out) > MAX_RENDERED_BYTES) throw new Error(`renderStatement: statement is over ${MAX_RENDERED_BYTES.toLocaleString('en-US')} bytes`)
  return out
}
