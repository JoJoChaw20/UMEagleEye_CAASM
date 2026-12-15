// Fills, verifies or syncs the Vectorize index from D1's embeddings (logic and tests: src/db/d1copy/vectorRun.ts).
//   npm run d1:vectorize -- staging --fill|--verify|--sync
//   npm run d1:vectorize -- production --confirm-production --fill|--verify|--sync
// Reads D1 (remote, SELECT only). --fill and --sync write the index (vectorize upsert; --sync also delete-vectors), so they
// need the owner's OK per environment. --verify is read-only. Output is counts and PASS/FAIL only. The NDJSON goes to a
// temp folder under the OS temp directory and is deleted afterwards. No target is implied: name it.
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
