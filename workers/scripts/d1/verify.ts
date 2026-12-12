// Verifies a loaded D1 database against the export manifest: per table, the row count and the
// order-independent bucket digest of every row read back with quote(). Prints table names, counts,
// PASS/FAIL and bucket numbers only. On ALL PASS it marks the manifest verified (cleanup needs that).
//   npm run d1:verify -- staging
//   npm run d1:verify -- production --confirm-production
import { readFileSync } from 'node:fs'
import type { Catalog, CatalogTable } from '../../src/db/d1copy/catalog'
import { TableDigest, d1QuoteSelect } from '../../src/db/d1copy/rows'
import { CATALOG_FILE, errorLines, latestExportDir, readManifest, refuse, resolveTarget, runWrangler, writeManifest } from './common'

const PAGE = 1000
const MIN_PAGE = 25

type D1Row = Record<string, unknown>

/** Runs one read-only query on the remote D1 and returns its rows; exits on failure. */
function query(d1Name: string, sql: string): D1Row[] | null {
  const r = runWrangler(['d1', 'execute', d1Name, '--remote', '--json', '--command', sql])
  if (!r.ok) return null
  const start = r.raw.indexOf('[')
  const parsed = JSON.parse(r.raw.slice(start)) as { results: D1Row[]; success: boolean }[]
  if (!parsed[0]?.success) return null
  return parsed[0].results
}

function verifyTable(d1Name: string, t: CatalogTable): { count: number; digest: TableDigest } {
  const counted = query(d1Name, `SELECT count(*) AS n FROM "${t.name.replace(/"/g, '""')}"`)
  if (!counted) refuse(`count query failed on ${t.name}`)
  const digest = new TableDigest()
  const select = d1QuoteSelect(t)
  let last = 0
  let page = PAGE
  for (;;) {
    const rows = query(d1Name, select.replace('?1', String(last)).replace('?2', String(page)))
    if (!rows) {
      // A page of large rows can be too big for one response: retry smaller.
      if (page <= MIN_PAGE) refuse(`read-back failed on ${t.name} after rowid ${last}`)
      page = Math.max(MIN_PAGE, Math.floor(page / 4))
      continue
    }
    for (const r of rows) digest.add(String(r.pk), String(r.lit))
    if (rows.length < page) break
    last = Number(rows[rows.length - 1]!._r)
  }
  return { count: Number(counted[0]!.n), digest }
}

function main() {
  const { target, d1Name } = resolveTarget(process.argv.slice(2))
  const dir = latestExportDir(target)
  const m = readManifest(dir)
  const files = m.tables.flatMap((t) => t.files)
  if (files.some((f) => !m.loaded.includes(f))) refuse(`the newest ${target} export is not fully loaded; run d1:load first.`)
  const catalog = JSON.parse(readFileSync(CATALOG_FILE, 'utf8')) as Catalog
  const byName = new Map(catalog.tables.map((t) => [t.name, t]))
  let failed = 0
  for (const mt of m.tables) {
    const t = byName.get(mt.name)
    if (!t) refuse(`${mt.name} is in the manifest but not in the catalog`)
    const { count, digest } = verifyTable(d1Name, t)
    const readBack = digest.count
    if (count === mt.rows && readBack === mt.rows && digest.digest() === mt.digest) {
      console.log(`${mt.name} ${mt.rows} PASS`)
    } else {
      failed++
      const got = digest.buckets()
      const bad = mt.buckets.map((b, i) => (b === got[i] ? -1 : i)).filter((i) => i >= 0)
      console.log(`${mt.name} ${mt.rows}(neon) ${count}(d1) FAIL buckets [${bad.join(',')}]`)
    }
  }
  if (failed) {
    console.log(`${failed} of ${m.tables.length} TABLES FAIL`)
    process.exit(1)
  }
  m.verified = true
  writeManifest(dir, m)
  console.log(`ALL ${m.tables.length} TABLES PASS`)
}

try { main() } catch (e) { console.error(`ERROR: ${errorLines(String(e instanceof Error ? e.message : e))}`); process.exit(1) }
