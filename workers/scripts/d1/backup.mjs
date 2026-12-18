// Offline copy of a D1 database, table by table (wrangler d1 export refuses a database with FTS5 tables, but a
// per-table data export works). The folder holds secrets and password hashes: it must be outside the repo.
//
//   npm run d1:backup -- <staging|production> --out <folder outside the repo> [--confirm-production] [--list]
//
// Restore: Time Travel is the quick way (npx wrangler d1 time-travel restore <db> --bookmark=<id>, 30 days).
// From these files: create the schema (schema.sql), load each <table>.sql, then npm run d1:postload -- <target>.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, writeFileSync, chmodSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const WORKERS = path.resolve(HERE, '../..')
const REPO = path.resolve(WORKERS, '..')
const DBS = { staging: 'umeagleeye-staging', production: 'umeagleeye-prod' }
const SKIP = /^(sqlite_|_cf_|kg_nodes_fts)/

const args = process.argv.slice(2)
const target = args.find((a) => a in DBS)
const outIdx = args.indexOf('--out')
const out = outIdx >= 0 ? args[outIdx + 1] : undefined
const listOnly = args.includes('--list')
const fail = (m) => { console.error(`REFUSED: ${m}`); process.exit(2) }

if (!target) fail('name the target: staging or production.')
if (target === 'production' && !args.includes('--confirm-production')) fail('production needs --confirm-production.')
if (!listOnly) {
  if (!out) fail('give --out <folder>, outside the repo.')
  // Compared without case: Windows gives the drive letter as c: in one place and C: in another.
  const abs = path.resolve(out).toLowerCase()
  const repo = REPO.toLowerCase()
  if (abs === repo || abs.startsWith(repo + path.sep)) fail('the backup holds secrets and must not be inside the repo.')
}
const db = DBS[target]
const env = { ...process.env, WRANGLER_WRITE_LOGS: 'false' }
const wrangler = (a) => spawnSync(process.execPath, [path.join(WORKERS, 'node_modules/wrangler/bin/wrangler.js'), ...a], { cwd: WORKERS, env, encoding: 'utf8', maxBuffer: 1 << 28 })

const q = wrangler(['d1', 'execute', db, '--remote', '--json', '--command', "SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL AND type IN ('table','index','trigger','view') ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, name"])
if (q.status !== 0) { console.error('ERROR: could not read the schema'); process.exit(1) }
const rows = JSON.parse(q.stdout)[0].results
const tables = rows.filter((r) => /^CREATE TABLE/i.test(r.sql) && !SKIP.test(r.name)).map((r) => r.name)
console.log(`${db}: ${tables.length} tables to export`)
if (listOnly) { console.log(tables.join('\n')); process.exit(0) }

const dir = path.resolve(out, `${db}-${new Date().toISOString().replace(/[:.]/g, '-')}`)
mkdirSync(dir, { recursive: true })
writeFileSync(path.join(dir, 'schema.sql'), rows.filter((r) => !SKIP.test(r.name) && !/^CREATE VIRTUAL/i.test(r.sql)).map((r) => r.sql + ';').join('\n') + '\n', { mode: 0o600 })
let failed = 0
for (const t of tables) {
  const f = path.join(dir, `${t}.sql`)
  const r = wrangler(['d1', 'export', db, '--remote', '--table', t, '--no-schema', '--output', f])
  if (r.status !== 0 || !existsSync(f)) { failed++; console.log(`FAIL ${t}`); continue }
  try { chmodSync(f, 0o600) } catch { /* not supported on this system */ }
  console.log(`ok   ${t}`)
}
console.log(failed ? `${failed} of ${tables.length} tables FAILED` : `ALL ${tables.length} TABLES EXPORTED to ${dir}`)
process.exit(failed ? 1 : 0)
