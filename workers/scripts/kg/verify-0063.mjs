// Read-only check of migration 0063 (breach register and identification evidence in the graph), on staging.
//
//   node scripts/kg/verify-0063.mjs                    run the checks (SELECT only, in READ ONLY transactions)
//   node scripts/kg/verify-0063.mjs --print-rollback   print the rollback SQL and run nothing
//
// Target: guardTarget() (workers/.env.staging, DB_TARGET=staging, host differs from production's), then
// this script's own host check (never ep-orange-tree-apsuadoy, only ep-red-flower-apslpk3f), then
// assertStagingBranch() on the staging_marker table. No query runs before all three pass.
//
// It never reads integrations (secret, settings), snmp_communities or the breach narratives: breach_register
// is only counted, and node props are only matched against a pattern and counted.
import { assertStagingBranch, guardTarget } from './lib.mjs'

const PRODUCTION_ENDPOINT = 'ep-orange-tree-apsuadoy'
const STAGING_ENDPOINT = 'ep-red-flower-apslpk3f'

const ROLLBACK = `-- Rollback for 0063. Apply by hand, to staging only, after the user confirms.
-- Drizzle has no down migrations: the __drizzle_migrations row for 0063 stays. On the shared
-- database the cleaner path is a follow-up migration 0064 with these statements.
DROP TRIGGER IF EXISTS kg_breach_register ON breach_register;
DROP TRIGGER IF EXISTS kg_asset_identification_write ON assets;
DROP TRIGGER IF EXISTS kg_asset_identification_change ON assets;
DELETE FROM kg_outbox WHERE table_name IN ('asset_identification', 'breach_register');
DELETE FROM kg_edges WHERE from_key LIKE 'breach:%' OR from_key LIKE 'identification:%';
DELETE FROM kg_nodes WHERE type IN ('breach', 'identification');`

if (process.argv.includes('--print-rollback')) {
  console.log(ROLLBACK)
  process.exit(0)
}

// Neon-era script: it checks Postgres migration 0063 through Neon READ ONLY transactions and the Neon
// endpoint names above. Both environments are on D1 since 23 Dec 2026 and lib.mjs now talks to D1 only.
console.error('verify-0063.mjs is a Neon-era script and has not been ported to D1. Nothing was run.')
process.exit(2)

const { sql, db, dbHost } = guardTarget()
function refuse(msg) {
  console.error(`\nREFUSED: ${msg}`)
  process.exit(2)
}
if (dbHost.includes(PRODUCTION_ENDPOINT)) refuse('the database host is PRODUCTION.')
if (!dbHost.includes(STAGING_ENDPOINT)) refuse(`the database host is not the staging endpoint ${STAGING_ENDPOINT}.`)

// Every statement runs alone in a READ ONLY transaction, and only SELECT or WITH is sent.
async function query(text, params = []) {
  if (!/^\s*(select|with)\b/i.test(text)) refuse('only SELECT statements are allowed in this script.')
  const [rows] = await sql.transaction([sql(text, params)], { readOnly: true })
  return rows
}

await assertStagingBranch(query)
console.log(`Target: staging (${db})  [read-only]\n`)

const TYPES = ['identification', 'breach']
const TABLES = ['asset_identification', 'breach_register']
const n = (v) => Number(v ?? 0)
const check = (label, got, want = 0) => console.log(`  ${got === want ? 'OK  ' : 'FAIL'} ${label}: ${got} (expected ${want})`)

// 1. Triggers
const TRIGGERS = ['kg_breach_register', 'kg_asset_identification_write', 'kg_asset_identification_change', 'kg_asset_drift']
const trig = await query(
  `select t.tgname, c.relname, t.tgenabled from pg_trigger t join pg_class c on c.oid = t.tgrelid
   where not t.tgisinternal and t.tgname = any($1::text[])`, [TRIGGERS])
console.log('1. Triggers')
for (const name of TRIGGERS) {
  const t = trig.find(r => r.tgname === name)
  console.log(`  ${t ? 'OK  ' : 'MISS'} ${name}${t ? ` on ${t.relname} (enabled: ${t.tgenabled})` : ''}${name === 'kg_asset_drift' ? '  [0062, for D3]' : ''}`)
}

// 2. Outbox
const outbox = await query(
  `select table_name, count(*)::int as queued, count(*) filter (where attempts >= 5)::int as set_aside
   from kg_outbox where table_name = any($1::text[]) group by table_name`, [TABLES])
console.log('\n2. Outbox')
let pending = 0
for (const t of TABLES) {
  const r = outbox.find(x => x.table_name === t)
  pending += n(r?.queued)
  console.log(`  ${t.padEnd(22)} queued ${n(r?.queued)}, attempts >= 5: ${n(r?.set_aside)}`)
}

// 3. After a drain
console.log(`\n3. Graph${pending ? `  (outbox still holds ${pending} rows: drain first, then read these counts)` : ''}`)
const [counts] = await query(
  `select (select count(*) from kg_nodes where type = 'identification')::int as identification_nodes,
          (select count(*) from assets)::int as assets,
          (select count(*) from kg_nodes where type = 'breach')::int as breach_nodes,
          (select count(*) from breach_register)::int as breaches`)
console.log(`  identification nodes ${counts.identification_nodes} beside assets ${counts.assets}`)
console.log(`  breach nodes ${counts.breach_nodes} beside breach_register rows ${counts.breaches}`)

const [scope] = await query(
  `select count(*)::int as n from kg_nodes where type = 'breach' and (role_group <> 'analyst' or tenant_id is null)`)
check(`breach nodes with role_group <> 'analyst' or no tenant`, scope.n)

const [embedded] = await query(
  `select count(*)::int as n from kg_nodes where type = any($1::text[]) and embedding is not null`, [TYPES])
check('identification and breach nodes with an embedding', embedded.n)

const [leak] = await query(
  `select count(*)::int as n from kg_nodes where type = any($1::text[]) and props::text ~* '(secret|settings|community)'`, [TYPES])
check(`nodes whose props match (secret|settings|community)`, leak.n)

const [edges] = await query(
  `select count(*) filter (where a.asset_id is not null and a.tenant_id is distinct from b.tenant_id)::int as cross_tenant,
          count(*) filter (where a.asset_id is null)::int as dangling
   from kg_edges e
   join kg_nodes b on b.key = e.from_key and b.type = 'breach'
   left join assets a on a.asset_id::text = substring(e.to_key from 7)
   where e.relation = 'BREACH_ON' and e.to_key like 'asset:%'`)
check(`BREACH_ON edges whose asset is in another company`, edges.cross_tenant)
console.log(`  info BREACH_ON edges whose asset no longer exists (0 after a drain): ${edges.dangling}`)

// 4. Embedding estimate inputs
const sizes = await query(
  `select type, count(*)::int as nodes, coalesce(avg(length(title) + length(body)), 0)::int as avg_chars
   from kg_nodes where type = any($1::text[]) group by type`, [TYPES])
console.log('\n4. Embedding estimate inputs')
for (const t of TYPES) {
  const r = sizes.find(x => x.type === t)
  console.log(`  ${t.padEnd(15)} nodes ${n(r?.nodes)}, avg title+body ${n(r?.avg_chars)} chars`)
}
console.log('  0 neurons while these types stay out of EMBEDDED_TYPES')

console.log(`\nRollback (not run; apply by hand only after the user confirms):\n${ROLLBACK}`)
