// Loads the newest export of a target into its D1 database, one SQL file at a time, in manifest order.
//   npm run d1:load -- staging
//   npm run d1:load -- production --confirm-production     (only with the owner's OK)
// Resumable: files already applied are listed in manifest.loaded and skipped. Every statement is
// INSERT ... ON CONFLICT DO NOTHING (or a split row's assigning UPDATE first), so re-applying the
// file that was in flight when a run stopped gives the same data. Wrangler output is redacted.
// Refuses a D1 that has triggers (run `npm run d1:postload -- <target> --drop` first).
import path from 'node:path'
import { assertNoTriggers } from '../../src/db/d1copy/target'
import { parseD1Json } from '../../src/db/d1copy/wrangler'
import { errorLines, latestExportDir, readManifest, refuse, resolveTarget, runWrangler, writeManifest } from './common'

function triggerCount(d1Name: string): number {
  const r = runWrangler(['d1', 'execute', d1Name, '--remote', '--json', '--command',
    `SELECT count(*) AS n FROM sqlite_schema WHERE type = 'trigger'`])
  const rows = r.ok ? parseD1Json(r.raw) : null
  if (!rows?.length) refuse(`trigger count query failed on ${d1Name}:\n${errorLines(r.out)}`)
  return Number(rows[0]!.n)
}

function main() {
  const { target, d1Name } = resolveTarget(process.argv.slice(2))
  try { assertNoTriggers(triggerCount(d1Name), d1Name) } catch (e) { refuse((e as Error).message) }
  const dir = latestExportDir(target)
  const m = readManifest(dir)
  if (m.target !== target) refuse(`the newest ${target} export says target "${m.target}".`)
  const files = m.tables.flatMap((t) => t.files)
  let done = files.filter((f) => m.loaded.includes(f)).length
  if (done) console.log(`resuming: ${done}/${files.length} files already loaded`)
  for (const f of files) {
    if (m.loaded.includes(f)) continue
    const r = runWrangler(['d1', 'execute', d1Name, '--remote', '--file', path.join(dir, f), '--yes'])
    if (!r.ok) {
      console.error(`FAILED on ${f} (${done}/${files.length} loaded). Wrangler said (redacted):\n${errorLines(r.out)}`)
      process.exit(1)
    }
    m.loaded.push(f)
    writeManifest(dir, m)
    console.log(`${f} ok (${++done}/${files.length})`)
  }
  console.log(`loaded ${done}/${files.length} files into ${d1Name}`)
}

main()
