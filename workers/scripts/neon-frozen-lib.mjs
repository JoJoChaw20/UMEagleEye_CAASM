// Neon is frozen (18 Dec 2026): staging and production run on Cloudflare D1, and Neon is kept read-only as a backup.
// A script that can WRITE to Neon refuses to run unless NEON_WRITES_OK=1 is set on purpose.
export function neonFrozenRefusal(env) {
  if (env.NEON_WRITES_OK === '1') return null
  return 'Refusing to run: Neon is frozen (read-only backup). The app now stores all data in Cloudflare D1, so this script would write to a database nothing reads. Set NEON_WRITES_OK=1 only if you really mean to write to Neon.'
}
