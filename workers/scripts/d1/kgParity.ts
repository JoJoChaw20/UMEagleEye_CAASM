// Node parity, Neon versus D1: for each graph SOURCES table, up to 200 rows present in both databases go through the same
// extractor and safeDelta (Neon row from the frozen Postgres SQL, D1 row from the ported SQL), and nodes and edges are compared.
//   npm run d1:kgparity -- staging
//   npm run d1:kgparity -- production --confirm-production
// Neon is read only through resolveTarget/openSnapshot (REPEATABLE READ, READ ONLY, the Day 0 target guards); D1 with remote SELECTs.
// Prints per table: compared, equal, differing, and for a difference only the node TYPE and field NAMES, never a value. The JSON
// report (hashed ids, no values) goes to the OS temp folder, outside the repo. Exit 0 on PASS, 1 on FAIL. No target is implied.
import { mkdtempSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import type pg from 'pg'
import { runKgParitySafe } from '../../src/db/d1copy/kgParityRun'
import { SOURCES_FOR_TEST } from '../../src/kg/sync'
import { SOURCES_PG } from './kgSourcesPg'
import { assertStagingMarker, openSnapshot, resolveTarget, runWrangler } from './common'

async function main() {
  const { target, databaseUrl, d1Name } = resolveTarget(process.argv.slice(2))
  const client: pg.Client = await openSnapshot(databaseUrl)
  let report
  try {
    if (target === 'staging') await assertStagingMarker(client)
    report = await runKgParitySafe({
      neon: { query: (text, params) => client.query(text, params as unknown[]) as unknown as Promise<{ rows: Record<string, any>[] }> }, // eslint-disable-line @typescript-eslint/no-explicit-any
      run: runWrangler, d1Name, sources: SOURCES_FOR_TEST, pg: SOURCES_PG, log: l => console.log(l),
    })
  } finally {
    await client.query('ROLLBACK').catch(() => undefined)
    await client.end().catch(() => undefined)
  }
  if (report) {
    const dir = mkdtempSync(path.join(os.tmpdir(), `umeagleeye-kgparity-${target}-`))
    const file = path.join(dir, 'report.json')
    writeFileSync(file, JSON.stringify({ target, at: new Date().toISOString(), ...report }, null, 1) + '\n')
    console.log(`report (hashed ids, no values): ${file}`)
  }
  process.exit(report?.pass ? 0 : 1)
}

main().catch(() => { console.error('FAIL: unexpected error (details withheld: they may name a host or a value)'); process.exit(1) })
