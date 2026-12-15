// Fills, verifies or syncs the Vectorize index from D1's embeddings (logic and tests: src/db/d1copy/vectorRun.ts).
//   npm run d1:vectorize -- staging --fill|--verify|--sync [--allow-large-delete]
//   npm run d1:vectorize -- staging --verify --fts-check
//   npm run d1:vectorize -- production --confirm-production --fill|--verify|--sync
// D1 is read with remote SELECTs. --fill and --sync WRITE the index (vectorize upsert; --sync also delete-vectors) and refuse
// unless the metadata indexes are exactly role_group, scope, type; they need the owner's OK per environment.
// --sync deletes an index id only if it is absent from two D1 reads taken after the index was listed, and refuses
// (exit 1, no delete) when D1 has no embedded nodes or the delete is over 10% of the index / 1000 ids, unless --allow-large-delete.
// --verify reads only (vectorize get/info/list-*, D1 SELECT). Its optional --fts-check runs the FTS integrity-check, an
// INSERT-form statement through `d1 execute --remote` (a no-op, but a write command): it needs the owner's OK per environment.
// Output is counts and PASS/FAIL only. The NDJSON goes to a temp folder under the OS temp directory and is deleted afterwards
// (not if the process is killed). No target is implied: name it.
import os from 'node:os'
import { parseVectorizeArgs, runVectorize } from '../../src/db/d1copy/vectorRun'
import { refuse, runWrangler } from './common'

async function main() {
  let opts
  try { opts = parseVectorizeArgs(process.argv.slice(2)) } catch (e) { refuse((e as Error).message) }
  const pass = await runVectorize(opts, {
    run: runWrangler, tmpBase: os.tmpdir(), log: l => console.log(l),
    sleep: ms => new Promise(r => setTimeout(r, ms)), now: () => new Date(),
  })
  process.exit(pass ? 0 : 1)
}

main()
