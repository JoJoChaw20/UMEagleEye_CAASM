/**
 * Read the stored MyCERT advisories again with the current parser (lib/mycert.ts) and update what rule R12 reads:
 * source_meta.affected_lines (lib/advisoryProducts.ts). Nothing else of an event changes.
 *
 * MyCERT answers only requests from Malaysia or Singapore, so this runs on a PC there. It fetches each advisory's page
 * one at a time (a second apart: MyCERT is a public service) and writes through `wrangler d1 execute --remote`.
 * scripts/mycert-backfill.ts cannot do this since the move to D1 (it opens the database the Postgres way).
 *
 *   npm run mycert-reparse -- --target staging [--dry-run]
 *
 * R12 then matches at the next threat-intel match: the nightly feeds, or an agent's next inventory upload.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { mycertAdvisoryUrl, parseMycertAdvisory } from '../src/lib/mycert'
import { fetchMycertDirect } from '../src/services/mycert'

const WORKERS = process.cwd()
if (!existsSync(path.join(WORKERS, 'wrangler.toml'))) { console.error('Run from workers/ (npm run mycert-reparse -- ...)'); process.exit(2) }
const DB = { staging: { name: 'umeagleeye-staging', env: ['--env', 'staging'] }, production: { name: 'umeagleeye-prod', env: [] as string[] } } as const
const args = process.argv.slice(2)
const opt = (n: string) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined }
const target = (opt('target') ?? 'staging') as keyof typeof DB
if (!(target in DB)) { console.error('--target must be staging or production'); process.exit(2) }
const dryRun = args.includes('--dry-run')

const WRANGLER = path.join(WORKERS, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
function wrangler(extra: string[]): string {
  const r = spawnSync(process.execPath, [WRANGLER, 'd1', 'execute', DB[target].name, '--remote', ...DB[target].env, ...extra], { cwd: WORKERS, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  if (r.status !== 0) { console.error(r.stderr || r.stdout); process.exit(1) }
  return r.stdout
}
const q = (s: string) => `'${s.replace(/'/g, "''")}'`

const out = wrangler(['--json', '--command', "SELECT external_id FROM ti_events WHERE origin = 'mycert' ORDER BY external_id"])
const ids = ((JSON.parse(out.slice(out.indexOf('['))) as { results: { external_id: string }[] }[])[0]?.results ?? []).map((r) => r.external_id)
console.log(`${target}: ${ids.length} stored MyCERT advisories${dryRun ? ' (dry run: nothing written)' : ''}`)

const updates: string[] = []
let failed = 0
for (const id of ids) {
  try {
    const a = parseMycertAdvisory(await fetchMycertDirect(mycertAdvisoryUrl(id)))
    if (!a || a.id !== id) throw new Error('the page holds no advisory, or another one')
    updates.push(`UPDATE ti_events SET source_meta = json_set(COALESCE(source_meta, '{}'), '$.affected_lines', json(${q(JSON.stringify(a.affectedLines))})) WHERE origin = 'mycert' AND external_id = ${q(id)};`)
    console.log(`${id}: ${a.affectedLines.length} affected line(s)`)
  } catch (err) {
    failed++
    console.error(`${id} FAILED: ${err instanceof Error ? err.message : String(err)}`)
  }
  await new Promise((r) => setTimeout(r, 1000))
}
console.log(`\n${updates.length} parsed, ${failed} failed`)
if (dryRun || updates.length === 0) process.exit(0)
const dir = mkdtempSync(path.join(tmpdir(), 'mycert-reparse-'))
try {
  const file = path.join(dir, 'update.sql')
  writeFileSync(file, updates.join('\n'))
  wrangler(['--file', file, '--yes'])
  console.log(`Written: affected_lines on ${updates.length} advisories. R12 matches at the next threat-intel match (nightly, or an agent's inventory upload).`)
} finally { rmSync(dir, { recursive: true, force: true }) }
