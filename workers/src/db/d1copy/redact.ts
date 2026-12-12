// Wrangler prints the failing SQL when a statement fails, and that SQL holds row data (including
// secret ciphertext). Everything the copy tools print from wrangler goes through redactSql first.

/**
 * Replaces every SQL string literal ('...' with '' inside, including one cut off at the end of the
 * text) with '?', in one left-to-right pass so quote pairing is never lost; a blob X'..' becomes
 * X'?' the same way. The token in SQLite's `near "...":` becomes "?".
 */
export function redactSql(text: string): string {
  return text
    .replace(/'(?:[^']|'')*(?:'|$)/g, "'?'")
    .replace(/near "[^"]*"/g, 'near "?"')
}
