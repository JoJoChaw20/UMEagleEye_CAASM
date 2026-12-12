// Exports every row of a Neon database from ONE read-only snapshot into INSERT files for D1, in a
// private temp folder, with per-table row counts and bucket digests in manifest.json.
//   npm run d1:export -- staging
//   npm run d1:export -- production --confirm-production     (only with the owner's OK)
// Prints table names, row and file counts, and the folder path. Never row data.
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import type pg from 'pg'
import { catalogDiff, loadOrder, subsetDiff, type Catalog, type CatalogTable } from '../../src/db/d1copy/catalog'
import { TableDigest, exportSelect, pkLiteral, rowLiteral } from '../../src/db/d1copy/rows'
import { ROWS_PER_FILE, fileHeader, fitsOneStatement, insertStatements, splitRowStatements } from '../../src/db/d1copy/sqlFile'
import {
  CATALOG_FILE, assertStagingMarker, catalogFile, newExportDir, openSnapshot, resolveTarget, writeManifest,
  type Manifest, type ManifestTable,
} from './common'
import { readCatalog } from './pgCatalog'

const FETCH = 1000
const qi = (name: string) => `"${name.replace(/"/g, '""')}"`

/** Timestamps to_char cannot write as an ISO string (infinity, BC) stop the export. */
async function assertFiniteTimestamps(client: pg.Client, t: CatalogTable): Promise<void> {
  const ts = t.columns.filter((c) => c.kind === 'timestamptz').map((c) => qi(c.name))
  if (!ts.length) return
  const cond = ts.map((c) => `NOT isfinite(${c}) OR ${c} < '0001-01-01T00:00:00Z'`).join(' OR ')
  const { rows: [r] } = await client.query(`SELECT count(*)::int AS n FROM ${qi(t.name)} WHERE ${cond}`)
  if (r.n > 0) throw new Error(`${t.name} has ${r.n} rows with an infinite or BC timestamp; not mapped`)
}

async function exportTable(client: pg.Client, t: CatalogTable, ord: number, dir: string): Promise<ManifestTable> {
  const digest = new TableDigest()
  const files: string[] = []
  let splitRows = 0
  let pending: { lit: string; pk: string }[] = []
  let split: string[] = []   // statements for rows too large for one INSERT
  let rowsInFile = 0
  const flush = () => {
    if (!rowsInFile) return
    const name = `${String(ord).padStart(3, '0')}-${t.name}-${String(files.length + 1).padStart(3, '0')}.sql`
    const body = [...insertStatements(t, pending), ...split].join('\n')
    writeFileSync(path.join(dir, name), `${fileHeader(t, files.length)}${body}\n`)
    files.push(name)
    pending = []
    split = []
    rowsInFile = 0
  }
  await client.query(`DECLARE c NO SCROLL CURSOR FOR ${exportSelect(t)}`)
  for (;;) {
    const { rows } = await client.query(`FETCH ${FETCH} FROM c`)
    if (!rows.length) break
    for (const row of rows as Record<string, string | null>[]) {
      const lit = rowLiteral(t, row)
      const pk = pkLiteral(t, row)
      digest.add(pk, lit)
      if (fitsOneStatement(t, lit)) pending.push({ lit, pk })
      else { split.push(...splitRowStatements(t, row)); splitRows++ }
      if (++rowsInFile >= ROWS_PER_FILE) flush()
    }
  }
  flush()
  await client.query('CLOSE c')
  return { name: t.name, rows: digest.count, splitRows, digest: digest.digest(), buckets: digest.buckets(), files }
}

async function main() {
  const { target, databaseUrl } = resolveTarget(process.argv.slice(2))
  // The target's own catalog (from d1:introspect) must still hold, and every table must fit the
  // D1 schema, which is generated from the staging catalog. Production may lack staging's newer
  // tables; those stay empty in its D1.
  const expected = JSON.parse(readFileSync(catalogFile(target), 'utf8')) as Catalog
  const d1Schema = JSON.parse(readFileSync(CATALOG_FILE, 'utf8')) as Catalog
  const client = await openSnapshot(databaseUrl)
  let dir: string | undefined
  try {
    if (target === 'staging') await assertStagingMarker(client)
    const catalog = await readCatalog(client)
    const diff = catalogDiff(expected, catalog)
    if (diff.length) throw new Error(`catalog changed since introspection: ${diff.join(', ')}`)
    const misfit = subsetDiff(d1Schema, catalog)
    if (misfit.length) throw new Error(`tables that do not fit the D1 schema: ${misfit.join(', ')}`)
    const { rows: [{ at }] } = await client.query(`SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS at`)
    dir = newExportDir(target)
    const byName = new Map(catalog.tables.map((t) => [t.name, t]))
    const tables: ManifestTable[] = []
    console.log('table rows files')
    for (const [i, name] of loadOrder(catalog).entries()) {
      const t = byName.get(name)!
      await assertFiniteTimestamps(client, t)
      const m = await exportTable(client, t, i + 1, dir)
      tables.push(m)
      console.log(`${m.name} ${m.rows} ${m.files.length}${m.splitRows ? ` (${m.splitRows} large rows split)` : ''}`)
    }
    await client.query('COMMIT')
    const manifest: Manifest = { target, snapshotAt: at, catalogTables: catalog.tables.length, tables, loaded: [] }
    writeManifest(dir, manifest)
    const rows = tables.reduce((n, t) => n + t.rows, 0)
    const files = tables.reduce((n, t) => n + t.files.length, 0)
    console.log(`snapshot ok: ${tables.length} tables, ${rows} rows, ${files} files, snapshot ${at}`)
    console.log(`folder: ${dir}`)
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {})
    if (dir) { rmSync(dir, { recursive: true, force: true }); console.error('incomplete export folder deleted.') }
    throw e
  } finally {
    await client.end()
  }
}

main().catch((e) => { console.error(`ERROR: ${e instanceof Error ? e.message : String(e)}`); process.exit(1) })
