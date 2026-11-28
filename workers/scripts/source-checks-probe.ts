// Read-only probe of the source-check SQL (services/sourceChecks.ts) against a database:
//   npx esbuild scripts/source-checks-probe.ts --bundle --platform=node --format=esm --outfile=<tmp>/probe.mjs
//   node <tmp>/probe.mjs <staging|production> <tenant id>      (run from workers/, reads .env.<target>)
// Prints counts only, writes nothing.
import { readFileSync } from 'node:fs'
import { and, eq, sql } from 'drizzle-orm'
import { getDb } from '../src/db/client'
import { assets } from '../src/db/schema'
import { SOURCE_CHECKS } from '../src/lib/sourceChecks'
import { listedOnly, sourceCheckSql, sourceSummary } from '../src/services/sourceChecks'

const [target, tenantId] = process.argv.slice(2)
const file = readFileSync(`.env.${target}`, 'utf8')
const env = Object.fromEntries(file.split(/\r?\n/).filter((l) => /^[A-Z_]+=/.test(l))
  .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).replace(/^["']|["']$/g, '')]))
if (env.DB_TARGET !== target) throw new Error(`.env.${target} is not ${target}`)
const db = getDb(env.DATABASE_URL)

const summary = await sourceSummary(db, tenantId)
console.log('summary', JSON.stringify(summary))
for (const check of SOURCE_CHECKS) {
  const [r] = await db.select({ n: sql<number>`count(*)::int` }).from(assets).where(and(eq(assets.tenantId, tenantId!), sourceCheckSql(check)))
  console.log(`assets ${check}: ${r?.n}`)
}
for (const check of [undefined, 'not_seen', 'no_agent'] as const) {
  const l = await listedOnly(db, tenantId, { check, page: 1, limit: 3 })
  console.log(`listed ${check ?? 'all'}: ${l.total}`, l.items.map((i) => `${i.integration_name}:${(i.data as { name?: string }).name ?? i.external_id}`).join(', '))
}
