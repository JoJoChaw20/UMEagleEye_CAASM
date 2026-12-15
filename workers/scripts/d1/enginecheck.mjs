// D1 engine check: runs the d1 tests (src/**/*.d1.test.ts) with the test shim recording every distinct statement it runs
// (text + parameters; db/testing/d1Shim.ts D1_CAPTURE_DIR), then replays them on a LOCAL workerd D1 (miniflare from
// node_modules, in memory, one fresh database per test file built from drizzle-d1/ + scripts/d1/postload.sql). It catches the
// limits of D1's SQLite that node:sqlite lacks and the shim does not copy. Local only: no Cloudflare account, no remote D1.
//   npm run d1:enginecheck              every d1 test file
//   npm run d1:enginecheck -- cti sbom  only the files whose path holds one of these words
// Prints the failures that come from the engine (by statement, with the test file that sent it) and a count of the
// others: replaying one file's statements in a fresh database out of their tests' order breaks keys and foreign keys,
// which says nothing about the SQL. Exit code 1 when an engine failure is found or the d1 test run itself exits non-zero. Never prints parameter values.
import { build } from 'esbuild'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { cloudflareWorkersStub } from '../test/cfStub.mjs'

process.env.WRANGLER_WRITE_LOGS = 'false'
const root = new URL('../../', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const require = createRequire(join(root, 'package.json'))
const { Miniflare } = require('miniflare')

// An error from the engine's limits or its build (not from the replayed data): these fail on D1 whatever the rows are.
const ENGINE = /too complex|out of memory|NOMEM|too many|too large|too big|TOOBIG|too long|maximum depth|exceeds|no such function|not authorized|syntax error|No SQL statements|malformed|unsupported/i

const words = process.argv.slice(2)
const find = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? find(join(dir, e.name)) : e.name.endsWith('.d1.test.ts') ? [join(dir, e.name)] : [])
const tests = find(join(root, 'src')).filter((f) => !words.length || words.some((w) => f.replace(/\\/g, '/').includes(w)))
if (!tests.length) { console.error('no d1 test file matches'); process.exit(2) }

const out = mkdtempSync(join(tmpdir(), 'eagleeye-enginecheck-'))
const captureDir = join(out, 'capture')
let mf
try {
  // 1) run the d1 tests with the shim recording what it runs
  const sourceOf = new Map()
  const files = []
  for (const file of tests) {
    const name = relative(join(root, 'src'), file).replace(/[\\/]/g, '_').replace(/\.ts$/, '.mjs')
    await build({ entryPoints: [file], bundle: true, platform: 'node', format: 'esm', outfile: join(out, name), logLevel: 'error', plugins: [cloudflareWorkersStub],
      banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" } })
    sourceOf.set(name, relative(root, file).replace(/\\/g, '/'))
    files.push(join(out, name))
  }
  console.log(`running ${files.length} d1 test files with statement capture...`)
  const run = spawnSync(process.execPath, ['--test', '--test-reporter=dot', ...files], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, D1_CAPTURE_DIR: captureDir }, maxBuffer: 1 << 28 })
  const summary = String(run.stdout).split('\n').filter((l) => /^# (tests|pass|fail)/.test(l))
  console.log(`d1 tests: exit ${run.status}${summary.length ? ` (${summary.join(', ')})` : ''}`)

  // 2) the setup statements of a fresh D1: the migrations, then postload (a trigger ends at its END; line)
  const migrations = readdirSync(join(root, 'drizzle-d1')).filter((f) => f.endsWith('.sql')).sort()
    .flatMap((f) => readFileSync(join(root, 'drizzle-d1', f), 'utf8').split('--> statement-breakpoint')).map((s) => s.trim()).filter(Boolean)
  const post = []
  let cur = []
  for (const line of readFileSync(join(root, 'scripts', 'd1', 'postload.sql'), 'utf8').split('\n')) {
    if (!cur.length && (!line.trim() || line.trim().startsWith('--'))) continue
    cur.push(line)
    const trigger = /^\s*CREATE\s+TRIGGER/i.test(cur[0])
    if ((trigger && /^\s*END;\s*$/.test(line)) || (!trigger && /;\s*$/.test(line))) { post.push(cur.join('\n')); cur = [] }
  }
  const setup = [...migrations, ...post]

  // 3) replay each file's statements on its own fresh local D1
  const captures = readdirSync(captureDir).filter((f) => f.endsWith('.jsonl'))
  const bindings = Object.fromEntries(captures.map((_, i) => [`DB${i}`, `enginecheck-${i}`]))
  mf = new Miniflare({ modules: true, script: 'export default { fetch() { return new Response("") } }', d1Databases: bindings, d1Persist: false })
  const decode = (p) => p && typeof p === 'object' ? ('$bigint' in p ? Number(p.$bigint) : Uint8Array.from(Buffer.from(p.$blob, 'hex')).buffer) : p
  const engine = []
  const other = new Map()
  let replayed = 0
  // each test file has its own database (in sequence: replaying several at once was slower, workerd being one thread)
  const replayFile = async (i, capture) => {
    const test = sourceOf.get(capture.replace(/\.\d+\.jsonl$/, '')) ?? capture
    const db = await mf.getD1Database(`DB${i}`)
    for (const s of setup) {
      try { await db.prepare(s).run() } catch (e) { throw new Error(`setup failed (${test}): ${String(e.message ?? e).slice(0, 200)}`) }
    }
    const lines = readFileSync(join(captureDir, capture), 'utf8').split('\n').filter(Boolean)
    for (const line of lines) {
      const { sql, params } = JSON.parse(line)
      replayed++
      try { await db.prepare(sql).bind(...params.map(decode)).all() } catch (e) {
        const msg = String(e.message ?? e)
        if (ENGINE.test(msg)) engine.push({ test, msg: msg.slice(0, 160), sql: sql.replace(/\s+/g, ' ').slice(0, 220) })
        else {
          const key = msg.replace(/^D1_ERROR: /, '').replace(/'[^']*'/g, "'…'").replace(/\d+/g, 'N').slice(0, 100)
          other.set(key, (other.get(key) ?? 0) + 1)
        }
      }
    }
  }
  for (const [i, capture] of captures.entries()) await replayFile(i, capture)

  // 4) report
  console.log(`\nreplayed ${replayed} distinct statements (text + parameters) from ${captures.length} test files on local workerd D1`)
  const bySql = new Map()
  for (const f of engine) {
    const k = f.msg + '\n' + f.sql
    const e = bySql.get(k) ?? { ...f, tests: new Set(), n: 0 }
    e.tests.add(f.test); e.n++
    bySql.set(k, e)
  }
  console.log(`engine failures: ${engine.length} executions, ${bySql.size} distinct statements`)
  for (const e of bySql.values()) console.log(`\n- ${e.msg}\n  from: ${[...e.tests].join(', ')} (${e.n}x)\n  sql: ${e.sql}`)
  const others = [...other.entries()].sort((a, b) => b[1] - a[1])
  console.log(`\nother errors (replay order and data; not engine limits): ${others.reduce((n, [, c]) => n + c, 0)}`)
  for (const [k, n] of others.slice(0, 10)) console.log(`  ${n} x ${k}`)
  process.exitCode = engine.length || run.status !== 0 ? 1 : 0
} finally {
  if (mf) await mf.dispose()
  rmSync(out, { recursive: true, force: true })
}
