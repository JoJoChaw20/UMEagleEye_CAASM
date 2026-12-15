// Retrieval probe, Neon versus D1 + Vectorize: the same questions and the same stored vectors put to both, the ranked lists compared
// and checked against the proposed gates (src/db/d1copy/probeMath.ts). Logic and tests: src/db/d1copy/probeRun.ts.
//   npm run d1:probe -- staging
//   npm run d1:probe -- production --confirm-production
// Neon is read only through resolveTarget/openSnapshot (REPEATABLE READ, READ ONLY, the Day 0 target guards). D1 and Vectorize are
// read with remote SELECTs and `vectorize query` (no writes, no AI call: semantic probes use each node's own stored vector).
// D1 is read with one `--command` per statement (`--file` is an import and returns no rows), so title-derived text is on the wrangler
// command line; a notice says so before the first D1 call. Prints counts, means, PASS/FAIL and fixture ids only. The JSON report (hashed keys, no values) goes to the OS temp folder, outside
// the repo. Fixture: scripts/d1/fixtures/retrieval-probes.json (generic text). Exit 0 on PASS, 1 on FAIL. No target is implied.
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import type pg from 'pg'
import { runProbeSafe, type FixtureQuestion } from '../../src/db/d1copy/probeRun'
import { accessSqlPg, keywordQueryPg, keywordSqlPg, semanticSqlPg } from './kgSourcesPg'
import { assertStagingMarker, D1_DIR, openSnapshot, resolveTarget, runWrangler } from './common'

async function main() {
  const { target, databaseUrl, d1Name } = resolveTarget(process.argv.slice(2))
  const fixture = (JSON.parse(readFileSync(path.join(D1_DIR, 'fixtures', 'retrieval-probes.json'), 'utf8')) as { questions: FixtureQuestion[] }).questions
  const client: pg.Client = await openSnapshot(databaseUrl)
  let result
  try {
    if (target === 'staging') await assertStagingMarker(client)
    result = await runProbeSafe({
      neon: { query: (text, params) => client.query(text, params as unknown[]) as unknown as Promise<{ rows: Record<string, any>[] }> }, // eslint-disable-line @typescript-eslint/no-explicit-any
      run: runWrangler, target, d1Name, fixture, log: l => console.log(l),
      pg: { keywordQuery: keywordQueryPg, accessSql: accessSqlPg, keywordSql: keywordSqlPg, semanticSql: semanticSqlPg },
    })
  } finally {
    await client.query('ROLLBACK').catch(() => undefined)
    await client.end().catch(() => undefined)
  }
  if (result) {
    const dir = mkdtempSync(path.join(os.tmpdir(), `umeagleeye-probe-report-${target}-`))
    const file = path.join(dir, 'report.json')
    writeFileSync(file, JSON.stringify({ target, at: new Date().toISOString(), ...result }, null, 1) + '\n')
    console.log(`report (keyed hashes, no values): ${file}`)
  }
  process.exit(result?.gate.pass ? 0 : 1)
}

main().catch(() => { console.error('FAIL: unexpected error (details withheld: they may name a host or a value)'); process.exit(1) })
