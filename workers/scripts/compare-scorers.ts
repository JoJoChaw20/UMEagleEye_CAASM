/**
 * compare-scorers.ts — READ-ONLY side-by-side of criticality v2 and v3 for every asset of one tenant
 * (or all tenants), with the reasons and the Importance level each gives. For reviewing v3 on staging
 * before release (plan Part 4.2), and for the report.
 *
 * Run from workers/ (reads .env.<target>; DB_TARGET must match, as in scripts/db):
 *   npx tsx scripts/compare-scorers.ts --target staging [--tenant <slug>] [--csv scores.csv]
 *
 * Only SELECTs are issued; nothing is written to the database.
 */
import { readFileSync, existsSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { neon } from '@neondatabase/serverless'
import { agentRoleOf, scoreDetail, type ScoreInput } from '../src/lib/rescore'
import { importanceLevel } from '../src/lib/importance'
import type { ScoringResultV2 } from '../src/lib/criticalityV2'
import type { ScoringResultV3 } from '../src/lib/criticalityV3'

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`)
  return i > 0 ? process.argv[i + 1] : undefined
}
function die(msg: string): never { console.error(`\nERROR: ${msg}`); process.exit(1) }

const target = arg('target') ?? 'staging'
const slug = arg('tenant')
const csvOut = arg('csv')
if (!['staging', 'production'].includes(target)) die('--target must be staging or production')

const envFile = path.resolve(process.cwd(), `.env.${target}`)
if (!existsSync(envFile)) die(`${envFile} not found (run from workers/)`)
const vars: Record<string, string> = {}
for (const raw of readFileSync(envFile, 'utf8').replace(/^﻿/, '').split(/\r?\n/)) {
  const line = raw.trim(); const eq = line.indexOf('=')
  if (line && !line.startsWith('#') && eq > 0) vars[line.slice(0, eq).trim()] = line.slice(eq + 1).trim().replace(/^(['"])(.*)\1$/, '$2')
}
if (vars['DB_TARGET'] !== target) die(`${path.basename(envFile)} has DB_TARGET="${vars['DB_TARGET'] ?? ''}", not "${target}"`)
const url = vars['DATABASE_URL'] ?? die('DATABASE_URL missing')

async function main() {
  const sql = neon(url)
  const tenant = slug ? (await sql`SELECT tenant_id, name FROM tenants WHERE slug = ${slug}` as Record<string, unknown>[])[0] : null
  if (slug && !tenant) die(`tenant "${slug}" not found`)
  const rows = await sql`
    SELECT asset_id, hostname, ip_address, device_type, device_type_source, device_type_hint, is_internet_facing, internet_facing_override,
           os_info, owner, endpoint_inventory, personal_data, criticality_score, in_my_assets
    FROM assets WHERE lifecycle NOT IN ('retired', 'lost', 'disposed')
      AND (${tenant ? tenant['tenant_id'] as string : null}::uuid IS NULL OR tenant_id = ${tenant ? tenant['tenant_id'] as string : null}::uuid)` as Record<string, unknown>[]

  console.log(`\n${tenant ? `Tenant ${tenant['name']} (${slug})` : 'All tenants'} on ${target}: ${rows.length} assets in service\n`)

  const out = rows.map(r => {
    const input: ScoreInput = {
      deviceType: r['device_type'] as string, deviceTypeSource: r['device_type_source'] as string,
      deviceTypeHint: (r['device_type_hint'] ?? null) as ScoreInput['deviceTypeHint'],
      isInternetFacing: r['is_internet_facing'] as boolean, internetFacingOverride: r['internet_facing_override'] as boolean | null,
      hostname: r['hostname'] as string | null, osInfo: r['os_info'] as Record<string, unknown> | null,
      owner: r['owner'] as string | null, agentRole: agentRoleOf(r['endpoint_inventory']),
      personalData: r['personal_data'] as string | null, inventory: r['endpoint_inventory'],
    }
    const v2 = scoreDetail(input, 2) as ScoringResultV2, v3 = scoreDetail(input, 3) as ScoringResultV3
    return { r, v2, v3, name: (r['hostname'] as string | null) ?? (r['ip_address'] as string) ?? String(r['asset_id']).slice(0, 8) }
  }).sort((a, b) => (b.v3.score - b.v2.score) - (a.v3.score - a.v2.score) || a.name.localeCompare(b.name))

  const pad = (s: unknown, n: number) => String(s ?? '').slice(0, n).padEnd(n)
  console.log(`${pad('Asset', 24)} ${pad('Type', 11)} ${pad('v2', 3)} ${pad('v3', 3)} ${pad('Δ', 3)} ${pad('Importance', 18)} ${pad('Conf', 6)} What v3 added`)
  for (const o of out) {
    const d = o.v3.score - o.v2.score
    const added = o.v3.details.filter(f => /reported by agent|marked by a person|AI-inferred|listening, reported/.test(f.label) && !/domain controller/.test(f.label))
      .map(f => `${f.label} (+${f.points})`)
    const lv = importanceLevel(o.v2.score) === o.v3.level ? o.v3.level : `${importanceLevel(o.v2.score)} → ${o.v3.level}`
    console.log(`${pad(o.name, 24)} ${pad(o.r['device_type'], 11)} ${pad(o.v2.score, 3)} ${pad(o.v3.score, 3)} ${pad(d > 0 ? `+${d}` : d, 3)} ${pad(lv, 18)} ${pad(o.v3.confidence, 6)} ${added.join('; ')}`)
  }

  const changed = out.filter(o => o.v2.score !== o.v3.score)
  const levels = (k: 'v2' | 'v3') => ['low', 'medium', 'high', 'critical'].map(l => `${l} ${out.filter(o => importanceLevel(o[k].score) === l).length}`).join(', ')
  console.log(`\nChanged: ${changed.length} of ${out.length} (up ${changed.filter(o => o.v3.score > o.v2.score).length}, down ${changed.filter(o => o.v3.score < o.v2.score).length}); level changed: ${out.filter(o => importanceLevel(o.v2.score) !== o.v3.level).length}`)
  console.log(`Importance v2: ${levels('v2')}`)
  console.log(`Importance v3: ${levels('v3')}`)
  console.log(`v3 confidence: high ${out.filter(o => o.v3.confidence === 'high').length}, medium ${out.filter(o => o.v3.confidence === 'medium').length}, low ${out.filter(o => o.v3.confidence === 'low').length}`)

  if (csvOut) {
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`
    const lines = ['asset,ip,type,in_my_assets,v2,v3,delta,v2_level,v3_level,confidence,v3_factors']
    for (const o of out) lines.push([o.name, o.r['ip_address'], o.r['device_type'], o.r['in_my_assets'], o.v2.score, o.v3.score, o.v3.score - o.v2.score,
      importanceLevel(o.v2.score), o.v3.level, o.v3.confidence, o.v3.factors.join(' | ')].map(esc).join(','))
    writeFileSync(csvOut, lines.join('\n'))
    console.log(`\nWrote ${csvOut}`)
  }
}

main().catch(e => die((e as Error).message))
