/**
 * evaluate-identification.ts: READ-ONLY accuracy of device identification (plan Part 8, step 9c) on a
 * labelled set of devices: the rules alone (lib/identification.ts without the AI's answer) against the
 * rules + AI (with os_info.ai_identification), and the older type classifier (assets.device_type) for
 * reference. For the FYP report.
 *
 * Run from workers/ (reads .env.<target>; DB_TARGET must match, as in scripts/db):
 *   npm run eval:identification -- --target staging --labels C:\FYP\AP2\eval\identification\labelled-devices.csv
 *       [--out C:\FYP\AP2\eval\identification]
 *
 * The labelled CSV has: tenant, ip, mac, name_seen, true_type, true_vendor, true_model, true_os, truth,
 * in_eval (yes | control | no), notes. A blank true_* cell is not scored for that field. Rows marked
 * "control" have their own agent and are reported apart (the agent path, not identification without one).
 * Only SELECTs are issued. Writes RESULTS.md and results.csv to --out.
 *
 * --d1 reads the target's D1 database through wrangler (`d1 execute --remote`) instead of Neon: staging and
 * production moved to D1 in December 2026. It also writes asset-ids.json (the devices without an agent), the
 * body for POST /api/assets/ai-identify when the AI is asked again for the labelled set.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import path from 'node:path'
import { neon } from '@neondatabase/serverless'
import { identify, type IdField, type Identification } from '../src/lib/identification'

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`)
  return i > 0 ? process.argv[i + 1] : undefined
}
function die(msg: string): never { console.error(`\nERROR: ${msg}`); process.exit(1) }

const target = arg('target') ?? 'staging'
const labelsPath = arg('labels') ?? die('--labels <csv> is required')
const outDir = arg('out') ?? path.dirname(labelsPath)
if (!['staging', 'production'].includes(target)) die('--target must be staging or production')
const envFile = path.resolve(process.cwd(), `.env.${target}`)
if (!existsSync(envFile)) die(`${envFile} not found (run from workers/)`)
const vars: Record<string, string> = {}
for (const raw of readFileSync(envFile, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/)) {
  const line = raw.trim(); const eq = line.indexOf('=')
  if (line && !line.startsWith('#') && eq > 0) vars[line.slice(0, eq).trim()] = line.slice(eq + 1).trim().replace(/^(['"])(.*)\1$/, '$2')
}
if (vars['DB_TARGET'] !== target) die(`${path.basename(envFile)} has DB_TARGET="${vars['DB_TARGET'] ?? ''}", not "${target}"`)
const useD1 = process.argv.includes('--d1')
const url = useD1 ? '' : (vars['DATABASE_URL'] ?? die('DATABASE_URL missing'))

/** One read-only SELECT on the target's D1 database through wrangler (no shell, so the SQL needs no quoting). */
function d1Select(query: string): Record<string, unknown>[] {
  if (!/^\s*SELECT\b/i.test(query)) die('d1Select runs SELECTs only')
  const wrangler = createRequire(import.meta.url).resolve('wrangler/bin/wrangler.js')
  const db = target === 'production' ? 'umeagleeye-prod' : 'umeagleeye-staging'
  const envArgs = target === 'production' ? [] : ['--env', 'staging']
  const out = execFileSync(process.execPath, [wrangler, 'd1', 'execute', db, '--remote', ...envArgs, '--json', '--command', query],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'inherit'] })
  const parsed = JSON.parse(out.slice(out.indexOf('['))) as Array<{ results: Record<string, unknown>[] }>
  return parsed[0]?.results ?? []
}
const fromJson = (v: unknown) => (typeof v === 'string' ? (() => { try { return JSON.parse(v) } catch { return null } })() : v ?? null)

// ── the labelled CSV ──
export function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = []
  let row: string[] = [], cell = '', quoted = false
  const src = text.replace(/^\uFEFF/, '')
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!
    if (quoted) {
      if (ch === '"' && src[i + 1] === '"') { cell += '"'; i++ } else if (ch === '"') quoted = false; else cell += ch
    } else if (ch === '"') quoted = true
    else if (ch === ',') { row.push(cell); cell = '' }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && src[i + 1] === '\n') i++
      row.push(cell); cell = ''
      if (row.some((c) => c.trim())) rows.push(row)
      row = []
    } else cell += ch
  }
  if (cell || row.length) { row.push(cell); if (row.some((c) => c.trim())) rows.push(row) }
  const [head, ...body] = rows
  return body.map((r) => Object.fromEntries((head ?? []).map((h, i) => [h.trim(), (r[i] ?? '').trim()])))
}

// ── matching a prediction to the truth (lenient on spelling, strict on meaning) ──
const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()
const VENDOR_STOP = /\b(inc|incorporated|corp|corporation|co|ltd|limited|llc|gmbh|technologies|technology|electronics|systems|international|computer)\b/g
const vendorKey = (s: string) => {
  const v = norm(s).replace(VENDOR_STOP, '').replace(/\s+/g, ' ').trim()
  return /^(hp|hewlett packard)/.test(v) ? 'hp' : v.replace(/\s/g, '')
}
export function same(field: IdField, truth: string, got: string): boolean {
  if (field === 'type') return truth === got
  if (field === 'vendor') {
    // "OPPO" is "GUANGDONG OPPO MOBILE TELECOMMUNICATIONS CORP.,LTD": every word of the shorter name in the longer
    const a = vendorKey(truth), b = vendorKey(got)
    if (!a || !b) return false
    if (a.startsWith(b) || b.startsWith(a)) return true
    const words = (s: string) => norm(s).replace(VENDOR_STOP, ' ').split(/\s+/).filter(Boolean)
    const [short, long] = [words(truth), words(got)].sort((x, y) => x.length - y.length)
    return short!.length > 0 && short!.every((w) => long!.includes(w))
  }
  const a = norm(truth), b = norm(got)
  if (!a || !b) return false
  if (field === 'os') {
    // the OS family is what matters ("Windows 11 Home" vs "Windows 11 Pro" both right; "Android" vs "Linux" wrong)
    const family = a.split(' ').slice(0, a.startsWith('cisco') ? 2 : 1).join(' ')
    return b.includes(family) || a.includes(b)
  }
  return a.includes(b) || b.includes(a)              // model: either names the other
}

type Outcome = 'right' | 'wrong' | 'none' | 'unscored'
interface Scored {
  row: Record<string, string>; found: boolean; rules: Identification | null; withAi: Identification | null; oldType: string | null
  assetId?: string; aiBy?: string | null; aiAt?: string | null
}

const FIELDS: IdField[] = ['type', 'vendor', 'model', 'os']
const truthOf = (row: Record<string, string>, f: IdField) => row[`true_${f}`] ?? ''
const valueOf = (id: Identification | null, f: IdField) => {
  const v = id ? (f === 'model' ? id.model_name : id[f]) : null
  return v ?? null
}
function outcome(row: Record<string, string>, f: IdField, got: string | null): Outcome {
  const truth = truthOf(row, f)
  if (!truth) return 'unscored'
  if (!got) return 'none'
  return same(f, truth, got) ? 'right' : 'wrong'
}

async function main() {
  const labels = parseCsv(readFileSync(labelsPath, 'utf8')).filter((r) => r['in_eval'] !== 'no' && r['ip'])
  const tenants = [...new Set(labels.map((r) => r['tenant']!))]
  const assets = useD1
    ? d1Select(`SELECT t.name AS tenant, a.asset_id, a.ip_address AS ip, a.mac_address AS mac, a.hostname, a.hardware_vendor,
        a.os_info, a.device_type, a.device_type_source, a.endpoint_inventory,
        (SELECT json_group_array(ad.ip_address) FROM asset_addresses ad WHERE ad.asset_id = a.asset_id AND ad.ended_at IS NULL) AS ips
      FROM assets a JOIN tenants t ON t.tenant_id = a.tenant_id
      WHERE t.name IN (${tenants.map((t) => `'${t.replace(/'/g, "''")}'`).join(', ')})
        AND a.lifecycle NOT IN ('retired', 'lost', 'disposed')`)
      .map((r) => ({ ...r, os_info: fromJson(r['os_info']), endpoint_inventory: fromJson(r['endpoint_inventory']), ips: fromJson(r['ips']) }))
    : await neon(url)`
    SELECT t.name AS tenant, a.asset_id, a.ip_address AS ip, a.mac_address AS mac, a.hostname, a.hardware_vendor, a.os_info, a.device_type,
           a.device_type_source, a.endpoint_inventory,
           ARRAY(SELECT ad.ip_address FROM asset_addresses ad WHERE ad.asset_id = a.asset_id AND ad.ended_at IS NULL) AS ips
    FROM assets a JOIN tenants t ON t.tenant_id = a.tenant_id
    WHERE t.name = ANY(${tenants}) AND a.lifecycle NOT IN ('retired', 'lost', 'disposed')` as Record<string, unknown>[]

  const scored: Scored[] = labels.map((row) => {
    const mac = row['mac']?.toLowerCase()
    const a = assets.find((x) => x['tenant'] === row['tenant'] && ((mac && String(x['mac'] ?? '').toLowerCase() === mac)
      || x['ip'] === row['ip'] || ((x['ips'] as string[] | null) ?? []).includes(row['ip']!)))
    if (!a) return { row, found: false, rules: null, withAi: null, oldType: null }
    const osInfo = (a['os_info'] ?? {}) as Record<string, unknown>
    const base = { hostname: a['hostname'] as string | null, mac: a['mac'] as string | null, macVendor: a['hardware_vendor'] as string | null,
      deviceType: a['device_type'] as string, deviceTypeSource: a['device_type_source'] as string,
      inventory: a['endpoint_inventory'] as Record<string, unknown> | null }
    const { ai_identification: _ai, ...rulesOs } = osInfo
    return {
      row, found: true, assetId: String(a['asset_id']),
      aiBy: ((osInfo['ai_identification'] ?? null) as Record<string, string> | null)?.['by'] ?? null,
      aiAt: ((osInfo['ai_identification'] ?? null) as Record<string, string> | null)?.['at'] ?? null,
      rules: identify({ ...base, osInfo: rulesOs }),
      withAi: identify({ ...base, osInfo }),
      oldType: a['device_type'] === 'unknown' ? null : (a['device_type'] as string),
    }
  })

  // ── the tables ──
  const lines: string[] = []
  const pct = (n: number, d: number) => (d ? `${Math.round((n / d) * 100)}%` : '–')
  const section = (title: string, set: Scored[]) => {
    const found = set.filter((s) => s.found)
    lines.push(`## ${title}`, '', `${set.length} labelled device(s), ${found.length} found on ${target}.`, '')
    lines.push('| Field | Method | Scored | Right | Wrong | No answer | Accuracy (right / scored) | Precision (right / answered) |', '|---|---|---|---|---|---|---|---|')
    for (const f of FIELDS) {
      const methods: Array<[string, (s: Scored) => string | null]> = [
        ...(f === 'type' ? [['Before (old type classifier)', (s: Scored) => s.oldType] as [string, (s: Scored) => string | null]] : []),
        ['Rules only', (s) => valueOf(s.rules, f)?.value ?? null],
        ['Rules + AI', (s) => valueOf(s.withAi, f)?.value ?? null],
      ]
      for (const [name, get] of methods) {
        const outs = found.map((s) => outcome(s.row, f, get(s))).filter((o) => o !== 'unscored')
        const right = outs.filter((o) => o === 'right').length, wrong = outs.filter((o) => o === 'wrong').length
        const none = outs.filter((o) => o === 'none').length
        lines.push(`| ${f} | ${name} | ${outs.length} | ${right} | ${wrong} | ${none} | ${pct(right, outs.length)} | ${pct(right, right + wrong)} |`)
      }
    }
    lines.push('', '**Type accuracy by confidence (rules + AI)**', '', '| Confidence | Answered | Right | Accuracy |', '|---|---|---|---|')
    for (const level of ['high', 'medium', 'low'] as const) {
      const at = found.filter((s) => s.withAi?.type?.confidence === level && truthOf(s.row, 'type'))
      const right = at.filter((s) => same('type', truthOf(s.row, 'type'), s.withAi!.type!.value)).length
      lines.push(`| ${level} | ${at.length} | ${right} | ${pct(right, at.length)} |`)
    }
    const aiFilled = found.filter((s) => s.withAi && FIELDS.some((f) => valueOf(s.withAi, f)?.ai))
    lines.push('', `The AI filled at least one field the rules left open on ${aiFilled.length} of ${found.length} device(s).`, '')
  }
  const isControl = (s: Scored) => s.row['in_eval'] === 'control'
  lines.unshift(`# Device identification: rules only vs rules + AI`, '',
    `Run ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC on ${target}, labels ${path.basename(labelsPath)}. ` +
    'Accuracy counts a missing answer as wrong; precision only counts answers given. Truths marked CHECK in the labels are as reviewed.', '')
  {
    // which model gave the stored AI answers, and when: a re-run is only comparable if this is the model meant
    const byModel = new Map<string, { n: number; first: string; last: string }>()
    for (const s of scored.filter((x) => x.found && !isControl(x))) {
      const k = s.aiBy ?? '(no AI answer stored)'
      const e = byModel.get(k) ?? { n: 0, first: s.aiAt ?? '', last: s.aiAt ?? '' }
      e.n++
      if (s.aiAt && (!e.first || s.aiAt < e.first)) e.first = s.aiAt
      if (s.aiAt && s.aiAt > e.last) e.last = s.aiAt
      byModel.set(k, e)
    }
    lines.splice(4, 0, '**Stored AI answers (devices without an agent):** ' + [...byModel].map(([k, e]) =>
      `${k}: ${e.n}${e.first ? ` (${e.first.slice(0, 16)} to ${e.last.slice(0, 16)} UTC)` : ''}`).join('; '), '')
  }
  section('Devices without an agent (the identification this measures)', scored.filter((s) => !isControl(s)))
  section('Control: devices with their own agent', scored.filter(isControl))
  const missing = scored.filter((s) => !s.found)
  if (missing.length) lines.push('## Not found on ' + target, '', ...missing.map((s) => `- ${s.row['tenant']} ${s.row['ip']} ${s.row['mac'] ?? ''}`), '')

  // ── per device ──
  const cells = (v: string | null | undefined) => `"${String(v ?? '').replace(/"/g, '""')}"`
  const csv = ['tenant,ip,in_eval,found,' + FIELDS.flatMap((f) => [`true_${f}`, `rules_${f}`, `ai_${f}`, `${f}_conf`, `${f}_rules_ok`, `${f}_ai_ok`]).join(',')]
  for (const s of scored) {
    csv.push([s.row['tenant'], s.row['ip'], s.row['in_eval'], s.found ? 'yes' : 'no', ...FIELDS.flatMap((f) => {
      const r = valueOf(s.rules, f), a = valueOf(s.withAi, f)
      return [truthOf(s.row, f), r?.value, a?.value, a?.confidence, outcome(s.row, f, r?.value ?? null), outcome(s.row, f, a?.value ?? null)]
    })].map(cells).join(','))
  }
  writeFileSync(path.join(outDir, 'RESULTS.md'), lines.join('\n') + '\n', 'utf8')
  writeFileSync(path.join(outDir, 'results.csv'), csv.join('\n') + '\n', 'utf8')
  // one request body per tenant: a tenant user may only ask about its own devices
  const askIds: Record<string, { asset_ids: string[] }> = {}
  for (const s of scored.filter((x) => x.found && !isControl(x) && x.assetId)) {
    (askIds[s.row['tenant']!] ??= { asset_ids: [] }).asset_ids.push(s.assetId!)
  }
  writeFileSync(path.join(outDir, 'asset-ids.json'), JSON.stringify(askIds, null, 2) + '\n', 'utf8')
  console.log(lines.join('\n'))
  console.log(`\nWritten: ${path.join(outDir, 'RESULTS.md')} and results.csv`)
}

main().catch((err) => { console.error(err); process.exit(1) })
