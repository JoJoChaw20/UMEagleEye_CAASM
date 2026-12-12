// How the copy tools run wrangler and read its --json output.

/**
 * The environment for a wrangler child process. WRANGLER_WRITE_LOGS=false stops wrangler writing
 * every message (including --json query results with row data) to its log folder on disk;
 * CI=1 keeps it from prompting.
 */
export function wranglerEnv(base: Record<string, string | undefined>): Record<string, string | undefined> {
  return { ...base, CI: '1', WRANGLER_WRITE_LOGS: 'false' }
}

/** The rows of `wrangler d1 execute --json` output, or null if it failed or is not JSON. Never throws. */
export function parseD1Json(raw: string): Record<string, unknown>[] | null {
  try {
    const parsed = JSON.parse(raw.slice(Math.max(0, raw.indexOf('[')))) as { results?: Record<string, unknown>[]; success?: boolean }[]
    return parsed[0]?.success && Array.isArray(parsed[0].results) ? parsed[0].results : null
  } catch {
    return null
  }
}
