// Wrangler prints the failing SQL when a statement fails, and that SQL holds row data (including
// secret ciphertext). Everything the copy tools print from wrangler goes through redactSql first.

/**
 * Cuts everything from the first ' in the text to the end, leaving '?. This does not depend on
 * quote pairing, so an apostrophe outside SQL ("Couldn't") or a literal spanning lines cannot
 * expose a value; the price is losing diagnostic text after the first '. The token in SQLite's
 * `near "...":` becomes "?".
 */
export function redactSql(text: string): string {
  return text
    .replace(/'[\s\S]*$/, "'?")
    .replace(/near "[^"]*"/g, 'near "?"')
}
