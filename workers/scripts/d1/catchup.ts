// Catch-up copy of a Neon database into its already loaded D1: compares block digests per table from
// ONE read-only Neon snapshot per round with the D1 read-back, copies only the differing blocks, and
// repeats until a round changes few rows. --check only compares and prints PASS/FAIL.
//   npm run d1:catchup -- staging [--check] [--threshold=N] [--max-rounds=N] [--allow-volatile]
//   npm run d1:catchup -- production --confirm-production     (only with the owner's OK)
// Neon is only read. Prints table names, counts, block numbers and PASS/FAIL. Never row data, keys or
// raw wrangler output. Exit: 0 done, 1 not converged / failed / check FAIL, 2 refused.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { catalogDiff, subsetDiff, type Catalog, type CatalogTable } from '../../src/db/d1copy/catalog'
import type { KeyedRow } from '../../src/db/d1copy/catchupBlocks'
import { parseCatchupArgs, runCatchup, type CatchupDeps, type Snapshot } from '../../src/db/d1copy/catchupRun'
import { d1KeyedSelect, d1RowOf } from '../../src/db/d1copy/catchupSql'
import { SafeCatchupError, errorLine, registerCleanup, sqlstateSuffix } from '../../src/db/d1copy/catchupSafe'
import { exportSelect } from '../../src/db/d1copy/rows'
import { OversizeRowError } from '../../src/db/d1copy/sqlFile'
import { assertNoTriggers } from '../../src/db/d1copy/target'
import {
  CATALOG_FILE, assertNotSwitched, assertStagingMarker, catalogFile, errorLines, openSnapshot, queryD1, refuse, resolveTarget,
  runWrangler, stamp, triggerCount,
} from './common'
import { assertFiniteTimestamps, readCatalog } from './pgCatalog'

const FETCH = 1000
const PAGE = 1000
const MIN_PAGE = 25

/** Reads one table of D1 back as keyed row hashes; a page of large rows retries smaller. */
function sleepMs(ms: number): void { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms) }

function readD1(d1Name: string, t: CatalogTable, sleep: (ms: number) => void = sleepMs): KeyedRow[] {
  const select = d1KeyedSelect(t)
  const out: KeyedRow[] = []
  let last = 0
  let page = PAGE
  let retried = false
  for (;;) {
    const rows = queryD1(d1Name, select.replace('?1', String(last)).replace('?2', String(page)))
    if (!rows) {
      // One network blip must not shrink the page: retry the same page once after a pause.
      if (!retried) { retried = true; sleep(2000); continue }
      retried = false
      if (page <= MIN_PAGE) throw new SafeCatchupError(`read-back failed on ${t.name} after rowid ${last}`)
      page = Math.max(MIN_PAGE, Math.floor(page / 4))
      continue
    }
    for (const r of rows) out.push(d1RowOf(t, r))
    if (rows.length < page) break
    page = PAGE
    retried = false
    last = Number(rows[rows.length - 1]!._r)
  }
  return out
}

async function main() {
  let parsed: ReturnType<typeof parseCatchupArgs>
  try { parsed = parseCatchupArgs(process.argv.slice(2)) } catch (e) { refuse((e as Error).message) }
  const { rest, opts } = parsed
  const { target, databaseUrl, d1Name } = resolveTarget(rest)
  if (opts.mode === 'copy') {
    assertNotSwitched(d1Name)
    try { assertNoTriggers(triggerCount(d1Name), d1Name) } catch (e) {
      const flag = target === 'production' ? ' --confirm-production' : ''
      refuse(`${(e as Error).message.replace(/;.*$/s, '.')}\nRun: npm run d1:postload -- ${target} --drop${flag}`)
    }
  }
  // The target's own catalog (from d1:introspect) must still hold, and every table must fit the D1
  // schema, which is generated from the staging catalog.
  const expected = JSON.parse(readFileSync(catalogFile(target), 'utf8')) as Catalog
  const d1Schema = JSON.parse(readFileSync(CATALOG_FILE, 'utf8')) as Catalog

  const dir = mkdtempSync(path.join(os.tmpdir(), `umeagleeye-d1-catchup-${target}-${stamp()}-`))
  // refuse() and Ctrl+C end the process without running `finally`, so the folder is removed on exit too.
  registerCleanup(dir)
  const deps: CatchupDeps = {
    async snapshot(): Promise<Snapshot> {
      // runRound reads all of D1 before this is called and closes the snapshot before any D1 write, so the
      // Neon transaction is open only while Neon is scanned (never idle behind blocking wrangler calls).
      const client = await openSnapshot(databaseUrl)
      let failed = false
      // A Neon disconnect must not surface as an uncaught stack trace: it fails the next query instead.
      let lost = false
      let lostCode = ''
      client.on('error', (err: unknown) => { lost = true; failed = true; lostCode = sqlstateSuffix(err) })
      const lostError = () => new SafeCatchupError(`Neon connection lost${lostCode ? ` (postgres error${lostCode})` : ''} during the round; nothing was written by this round`)
      try {
        if (target === 'staging') await assertStagingMarker(client)
        const catalog = await readCatalog(client)
        const diff = catalogDiff(expected, catalog)
        if (diff.length) throw new SafeCatchupError(`catalog changed since introspection: ${diff.join(', ')}`)
        const misfit = subsetDiff(d1Schema, catalog)
        if (misfit.length) throw new SafeCatchupError(`tables that do not fit the D1 schema: ${misfit.join(', ')}`)
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {})
        await client.end().catch(() => {})
        throw e
      }
      return {
        async scan(t, onRow) {
          try {
            try { await assertFiniteTimestamps(client, t) } catch (e) {
              const m = (e as Error).message
              throw /^\w+ has \d+ rows with an infinite or BC timestamp; not mapped$/.test(m) ? new SafeCatchupError(m) : e
            }
            await client.query(`DECLARE c NO SCROLL CURSOR FOR ${exportSelect(t)}`)
            for (;;) {
              const { rows } = await client.query(`FETCH ${FETCH} FROM c`)
              if (!rows.length) break
              for (const row of rows as Record<string, string | null>[]) onRow(row)
            }
            await client.query('CLOSE c')
          } catch (e) { failed = true; throw lost ? lostError() : e }
        },
        // COMMIT ends the read-only snapshot before any D1 write of the round; after a failure, ROLLBACK.
        async close() {
          try { await client.query(failed ? 'ROLLBACK' : 'COMMIT') } catch (e) { throw lost ? lostError() : e } finally { await client.end().catch(() => {}) }
        },
      }
    },
    async readD1(t) { return readD1(d1Name, t) },
    applyFile(name, sql) {
      const file = path.join(dir, name)
      // The file holds row data: it is removed right after wrangler returns, whatever happens.
      try {
        writeFileSync(file, sql)
        const r = runWrangler(['d1', 'execute', d1Name, '--remote', '--file', file, '--yes'])
        return { ok: r.ok, out: errorLines(r.out) }
      } finally {
        rmSync(file, { force: true })
      }
    },
    guard() {
      if (triggerCount(d1Name) > 0) throw new SafeCatchupError('triggers appeared on the D1 during the run; this round wrote nothing')
    },
    triggers: () => triggerCount(d1Name),
    log: (line) => console.log(line),
  }
  try {
    process.exitCode = await runCatchup(expected, deps, opts)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

// A thrown message could quote row data, so only a SafeCatchupError's message, else the error kind
// (and an oversize row's table), is printed.
main().catch((e) => {
  console.error(errorLine(e))
  if (e instanceof OversizeRowError) console.error(`table: ${e.table}`)
  process.exit(1)
})
