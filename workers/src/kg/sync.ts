/**
 * kg/sync.ts — keeps the graph in step with the source tables.
 *
 * Triggers (migration 0029) list every changed row in kg_outbox. Nothing polls it: a write
 * sends one debounced queue message (signalKgSync), the chatbot applies what is outstanding
 * before it answers, and the existing 6-hourly cron drains anything left. Rows are claimed for
 * 90 seconds so concurrent drains split the work, and a drain that dies leaves them to the next.
 *
 * The debounce drops the signal of any write inside its window, so every signalled job is followed
 * by one sweep once the window has passed. The sweep ends the chain: a write after the window sends
 * its own signal. (A sweep that looked again whenever it applied rows never stopped while agents
 * uploaded every few minutes, about 1,400 queue messages a day; the free tier is 10,000 operations.)
 * Agent uploads have their own 30-minute window: the chatbot applies what is outstanding before it
 * answers, so the graph need not follow every 5-minute passive upload.
 */
import type { Env } from '../types'
import {
  extractAddress, extractAdvisory, extractAgent, extractAsset, extractDependency, extractEvent, extractFixCheck, extractIdentifier,
  extractLink, extractPosture, extractRelationship, extractSbom, extractScan, extractSoftware, extractTiEvent,
  extractTopology, safeDelta, type GraphDelta, type Row,
} from './extract'
import { extractDrift, extractSensors, withAssetExtras } from './extractMore'
import { extractBreach, extractIdentification } from './extractEvidence'
import { backfillEmbeddings, deleteStatements, edgesStatements, embedChanged, kgQuery, nodesStatements, runBatch, type Q, type Stmt } from './store'
import { refreshProblems } from './problems'
import { inList } from './kgSql'
import { pushVectors } from './vectors'
import type { Decode } from '../db/d1Sql'
import { recordJob } from './perf'
import { dataGapStatement, dataIdsOf, signalKbLearnDataSafe, type DataIdRef } from '../knowledge/dataGaps'

interface Source { prefix: string; pk: string; sql: string; decode: Decode<Row>; extract: (r: Row) => GraphDelta }

const ASSET_JOIN = `JOIN assets a ON a.asset_id = t.asset_id`
const ids = (expr: string) => inList(expr, 1)

// The raw D1 row as the Neon driver gave it (plan 2c Global Constraints): timestamptz -> Date, bool -> boolean, jsonb and
// arrays -> objects, numeric -> string with the column's scale, ints -> number. Written from scripts/d1/catalog.staging.json.
const ID_INVENTORY = `json_object('os', json(endpoint_inventory -> '$.os'), 'hardware', json(endpoint_inventory -> '$.hardware'))`

// Each query names its columns: this list is the allowlist of what can enter the graph.
const SOURCES: Record<string, Source> = {
  assets: {
    prefix: 'asset', pk: 'asset_id', extract: withAssetExtras(extractAsset),
    decode: {
      inv_os: 'json', criticality_score: 'int', posture_score: 'int', security_baseline_percent: ['decimal', 1], security_baseline_target: 'int',
      is_internet_facing: 'bool', internet_facing_override: 'bool', in_my_assets: 'bool', last_scanned: 'date', tags: 'json', archived_at: 'date',
      inventory_collected_at: 'date', network_location: 'json', os_info: 'json', id_inventory: 'json', seen_by: 'json',
    },
    // seen_by is NULL, not [], when the asset has no sources (json_agg on no rows); newest first.
    sql: `SELECT asset_id, tenant_id, hostname, ip_address, mac_address, owner, device_type, hardware_vendor, os_info,
            endpoint_inventory -> '$.os' AS inv_os, criticality_score, posture_score, security_baseline_percent,
            (SELECT t.security_baseline_target FROM tenants t WHERE t.tenant_id = assets.tenant_id) AS security_baseline_target,
            is_internet_facing, internet_facing_override,
            source, in_my_assets, last_scanned,
            serial_number, model, asset_tag, location, department, tags, lifecycle, archived_at, inventory_collected_at, network_location,
            device_type_source,
            ${ID_INVENTORY} AS id_inventory,
            (SELECT CASE WHEN count(*) = 0 THEN NULL ELSE json_group_array(json_object('kind', s.source_kind, 'ref', COALESCE(i.name, s.source_ref), 'last_seen', s.last_seen) ORDER BY s.last_seen DESC) END
             FROM asset_sources s LEFT JOIN integrations i ON i.integration_id = s.source_ref AND i.tenant_id = assets.tenant_id
             WHERE s.asset_id = assets.asset_id) AS seen_by
          FROM assets WHERE ${ids('asset_id')}`,
  },
  asset_addresses: {
    prefix: 'address', pk: 'address_id', extract: extractAddress,
    decode: { first_seen: 'date', last_seen: 'date', ended_at: 'date' },
    sql: `SELECT address_id, asset_id, tenant_id, ip_address, mac_address, first_seen, last_seen, ended_at FROM asset_addresses WHERE ${ids('address_id')}`,
  },
  asset_software: {
    prefix: 'software', pk: 'software_id', extract: extractSoftware, decode: {},
    sql: `SELECT t.software_id, t.asset_id, t.name, t.version, t.publisher, a.tenant_id, a.hostname, a.ip_address
          FROM asset_software t ${ASSET_JOIN} WHERE ${ids('t.software_id')}`,
  },
  asset_identifiers: {
    prefix: 'identifier', pk: 'identifier_id', extract: extractIdentifier, decode: {},
    sql: `SELECT identifier_id, asset_id, tenant_id, kind, value FROM asset_identifiers WHERE ${ids('identifier_id')}`,
  },
  asset_relationships: {
    prefix: 'relationship', pk: 'relationship_id', extract: extractRelationship, decode: { confidence: ['decimal', 2] },
    sql: `SELECT t.relationship_id, t.source_asset_id, t.target_asset_id, t.relationship_type, t.confidence, s.tenant_id, d.tenant_id AS target_tenant_id,
            COALESCE(s.hostname, s.ip_address) AS source_label, COALESCE(d.hostname, d.ip_address) AS target_label
          FROM asset_relationships t JOIN assets s ON s.asset_id = t.source_asset_id JOIN assets d ON d.asset_id = t.target_asset_id
          WHERE ${ids('t.relationship_id')} AND s.tenant_id IS d.tenant_id`,
  },
  sboms: {
    prefix: 'sbom', pk: 'sbom_id', extract: extractSbom, decode: { generated_at: 'date' },
    sql: `SELECT t.sbom_id, t.asset_id, t.format, t.tool_used, t.generated_at, a.tenant_id, a.hostname, a.ip_address
          FROM sboms t ${ASSET_JOIN} WHERE ${ids('t.sbom_id')}`,
  },
  dependencies: {
    prefix: 'dependency', pk: 'dependency_id', extract: extractDependency, decode: {},
    sql: `SELECT t.dependency_id, t.asset_id, t.name, t.version, t.package_manager, a.tenant_id, a.hostname, a.ip_address
          FROM dependencies t ${ASSET_JOIN} WHERE ${ids('t.dependency_id')}`,
  },
  events: {
    prefix: 'event', pk: 'event_id', extract: extractEvent,
    // details in Neon's jsonb key order: extract.ts takes the first 8 evidence scalars, so the order decides which.
    decode: { details: 'jsonb', composite_risk_score: ['decimal', 2], timestamp: 'date', occurrences: 'int', indicators: 'json',
      internet_facing: 'bool', criticality_score: 'int', clock_start: 'date', sla_policy: 'json' },
    // indicators is NULL, not [], for an event with no CTI indicators.
    // the priority inputs are lib/priority.ts's: is_internet_facing (not the override), criticality 5 when unset,
    // the clock from reopened_at or first_seen, and the tenant's fix-time policy (kg/priorityFacts.ts)
    sql: `SELECT t.event_id, t.asset_id, t.event_type, t.severity, t.details, t.composite_risk_score, t.timestamp, t.status, t.occurrences,
            a.tenant_id, a.hostname, a.ip_address,
            a.is_internet_facing AS internet_facing, COALESCE(a.criticality_score, 5) AS criticality_score,
            COALESCE(t.reopened_at, t.first_seen) AS clock_start,
            COALESCE((SELECT tn.sla_policy FROM tenants tn WHERE tn.tenant_id = a.tenant_id), '{}') AS sla_policy,
            (SELECT CASE WHEN count(*) = 0 THEN NULL ELSE json_group_array(json_object('indicator_id', c.indicator_id, 'indicator_type', c.indicator_type, 'value', c.value, 'source', c.source, 'malware_family', c.malware_family, 'attack_software', c.attack_software, 'attack_techniques', json(c.attack_techniques))) END
             FROM event_cti_indicators j JOIN cti_indicators c ON c.indicator_id = j.indicator_id WHERE j.event_id = t.event_id) AS indicators
          FROM events t ${ASSET_JOIN} WHERE ${ids('t.event_id')}`,
  },
  advisories: {
    prefix: 'advisory', pk: 'advisory_id', extract: extractAdvisory,
    decode: { created_at: 'date', details: 'jsonb', composite_risk_score: ['decimal', 2], internet_facing: 'bool', criticality_score: 'int', clock_start: 'date', sla_policy: 'json' },
    sql: `SELECT t.advisory_id, t.event_id, t.summary, t.recommended_action, t.status, t.created_at, e.severity, e.event_type, e.asset_id,
            e.details, e.composite_risk_score,
            a.tenant_id, a.hostname, a.ip_address,
            a.is_internet_facing AS internet_facing, COALESCE(a.criticality_score, 5) AS criticality_score,
            COALESCE(e.reopened_at, e.first_seen) AS clock_start,
            COALESCE((SELECT tn.sla_policy FROM tenants tn WHERE tn.tenant_id = a.tenant_id), '{}') AS sla_policy
          FROM advisories t JOIN events e ON e.event_id = t.event_id JOIN assets a ON a.asset_id = e.asset_id
          WHERE ${ids('t.advisory_id')}`,
  },
  // Plan A: each fix check (verification playbook run) is the tenant's fix history. MCP fix runs are not read.
  playbook_runs: {
    prefix: 'fix_check', pk: 'run_id', extract: extractFixCheck,
    decode: { auto_started: 'int', started_at: 'date', completed_at: 'date', resurfaced_at: 'date' },
    sql: `SELECT t.run_id, t.tenant_id, t.playbook_id, t.playbook_name, t.target_id, t.event_id, t.asset_id, t.status, t.outcome, t.auto_started,
            t.started_at, t.completed_at, t.resurfaced_at, e.event_type, e.severity, e.details ->> '$.cve_id' AS cve_id, e.details ->> '$.port' AS port,
            a.hostname, a.ip_address
          FROM playbook_runs t LEFT JOIN events e ON e.event_id = t.event_id LEFT JOIN assets a ON a.asset_id = t.asset_id
          WHERE t.target_type = 'advisory' AND t.playbook_id <> 'mcp-fix' AND ${ids('t.run_id')}`,
  },
  ti_events: {
    prefix: 'ti_event', pk: 'ti_event_id', extract: extractTiEvent, decode: {},
    sql: `SELECT ti_event_id, tenant_id, title, description, threat_level, status, malware_family FROM ti_events WHERE ${ids('ti_event_id')}`,
  },
  agents: {
    prefix: 'agent', pk: 'agent_id', extract: extractAgent, decode: { retired_at: 'date' },
    sql: `SELECT agent_id, tenant_id, name, status, gateway_ip, version, retired_at, host_asset_id, kind FROM agents WHERE ${ids('agent_id')}`,
  },
  topology_nodes: {
    prefix: 'topology', pk: 'node_id', extract: extractTopology, decode: { layer: 'int' },
    sql: `SELECT node_id, asset_id, tenant_id, parent_node_id, node_type, layer, label FROM topology_nodes WHERE ${ids('node_id')}`,
  },
  network_links: {
    prefix: 'link', pk: 'link_id', extract: extractLink, decode: {},
    sql: `SELECT link_id, tenant_id, a_name, a_port, a_asset_id, b_name, b_port, b_asset_id FROM network_links WHERE ${ids('link_id')}`,
  },
  scan_results: {
    prefix: 'scan', pk: 'scan_id', extract: extractScan, decode: { hosts_discovered: 'int', started_at: 'date' },
    sql: `SELECT scan_id, agent_id, tenant_id, scan_type, subnet, status, hosts_discovered, failure_reason, started_at FROM scan_results WHERE ${ids('scan_id')}`,
  },
  posture_metrics: {
    prefix: 'posture_row', pk: 'snapshot_id', extract: extractPosture,
    decode: { overall_score: 'int', total_assets: 'int', total_critical_assets: 'int', open_critical_events: 'int', timestamp: 'date' },
    sql: `SELECT snapshot_id, tenant_id, overall_score, total_assets, total_critical_assets, open_critical_events, timestamp
          FROM posture_metrics WHERE ${ids('snapshot_id')} ORDER BY timestamp`,
  },
  asset_drift: {
    prefix: 'drift', pk: 'drift_id', extract: extractDrift, decode: { detected_at: 'date' },
    sql: `SELECT t.drift_id, a.tenant_id, t.asset_id, a.hostname, a.ip_address, t.field, t.from_value, t.to_value, t.source, t.outcome, t.at AS detected_at
          FROM asset_drift t ${ASSET_JOIN} WHERE ${ids('t.drift_id')}`,
  },
  discovery_sensors: {
    prefix: 'sensors', pk: 'tenant_id', extract: extractSensors, decode: { sensors: 'json' },
    // A group always has a row, so sensors is never NULL here.
    sql: `SELECT ds.tenant_id, json_group_array(json_object('network', ds.network, 'agent_id', ds.agent_id, 'agent_name', g.name, 'manual', json(iif(ds.manual_agent_id IS NOT NULL, 'true', 'false')))) AS sensors
          FROM discovery_sensors ds JOIN agents g ON g.agent_id = ds.agent_id AND g.tenant_id IS ds.tenant_id
          WHERE ${ids('ds.tenant_id')} GROUP BY ds.tenant_id`,
  },
  // The narratives (root_cause, consequences, chronology, containment, no_notice_reason, commissioner_ref) and
  // created_by are never read: only whether a reason for not notifying was recorded. events has no tenant_id,
  // so an event is joined only when its device belongs to the breach's company.
  breach_register: {
    prefix: 'breach', pk: 'breach_id', extract: extractBreach,
    decode: {
      aware_at: 'date', occurred_at: 'date', sensitive: 'bool', people_affected: 'int', records_affected: 'int', harm_criteria: 'json',
      commissioner_notified_at: 'date', subjects_notified_at: 'date', notice_reason_recorded: 'bool',
    },
    sql: `SELECT b.breach_id, b.tenant_id, b.asset_id, b.event_id, b.title, b.aware_at, b.occurred_at, b.data_types, b.sensitive,
            b.people_affected, b.records_affected, b.system_involved, b.harm_criteria, b.commissioner_notified_at, b.subjects_notified_at,
            (b.no_notice_reason IS NOT NULL AND trim(b.no_notice_reason) <> '') AS notice_reason_recorded,
            a.hostname, a.ip_address, e.event_type
          FROM breach_register b
          LEFT JOIN assets a ON a.asset_id = b.asset_id AND a.tenant_id = b.tenant_id
          LEFT JOIN events e ON e.event_id = b.event_id AND EXISTS (SELECT 1 FROM assets ea WHERE ea.asset_id = e.asset_id AND ea.tenant_id = b.tenant_id)
          WHERE ${ids('b.breach_id')}`,
  },
  // How each device was identified. Reads the asset row only: never an integration or its secret, settings or SNMP communities.
  asset_identification: {
    prefix: 'identification', pk: 'asset_id', extract: extractIdentification, decode: { os_info: 'json', device_type_hint: 'json', id_inventory: 'json' },
    sql: `SELECT asset_id, tenant_id, hostname, ip_address, mac_address, hardware_vendor, os_info, device_type, device_type_source, device_type_hint,
            ${ID_INVENTORY} AS id_inventory
          FROM assets WHERE ${ids('asset_id')}`,
  },
}

export const SOURCES_FOR_TEST = SOURCES

/** dataIds: how many public ids (CVE, CWE, ATT&CK) the finish batch noted as data gaps (knowledge/dataGaps.ts). */
export interface DrainResult { processed: number; remaining: number; blocked: number; quarantined: number; tenants: string[]; dataIds: number }

/** A row that failed this many claims is set aside (excluded from claims) until a new change resets it. */
export const MAX_ATTEMPTS = 5
const CLAIM_SECONDS = 90
const NOW_ISO = `strftime('%Y-%m-%dT%H:%M:%fZ','now')`
const NOW_PLUS = (seconds: number) => `strftime('%Y-%m-%dT%H:%M:%fZ','now','+${seconds} seconds')`

/** What one changed row turns into. A row with no node (deleted, blocked, no tenant) removes its old node. */
interface RowDelta { table: string; id: string; nodes: GraphDelta['nodes']; edges: GraphDelta['edges']; owner: string | null; goneKey: string | null }

/**
 * The requests one drain may use in all. A Worker run has 50 subrequests on the free plan (1,000 on Workers Paid, the
 * owner's plan), and the refreshes and backfill after a queue drain can take 26 of them. The vector push after them adds
 * 2 D1 calls (a read, a write batch), up to 3 upsert calls and up to 5 delete calls for 500 rows, plus at most
 * SPLIT_BUDGET (24) retry calls when Vectorize rejects a chunk: 34 in the worst case. A chat also pays for its model calls and tools, so it gets
 * less. Rows the budget does not reach wait for the next drain.
 */
export const DRAIN_REQUESTS = 18
/**
 * A chat's drain: the six base requests and two splits. Its embedding calls come on top (at most
 * three for 100 rows), so a chat's drain costs at most 11 of the 45 subrequests a chat may use
 * (agent.ts CHAT_SUBREQUESTS).
 */
export const CHAT_DRAIN_REQUESTS = 8
/**
 * Claim, read, the deleted rows' companies, the embedding read, the first write and the finish.
 * Splitting spends only what is above these, so the finish always has its request.
 */
const DRAIN_BASE_REQUESTS = 6

/** One drain's bookkeeping: rows proven bad, rows it did not get to, and the extra requests it may still use. */
interface DrainRun { failed: Set<string>; left: Set<string>; splits: number }

const outboxId = (table: string, id: string) => `${table}|${id}`

// The Workers runtime's words for a run that has used its subrequests. The Neon driver quotes them in its own error.
const SUBREQUEST_LIMIT = /too many (?:subrequests|api requests)/i
const isSubrequestLimit = (err: unknown): boolean => SUBREQUEST_LIMIT.test(`${String(err)} ${String((err as { cause?: unknown } | null)?.cause ?? '')}`)

/**
 * Runs `attempt` on all the items as one request. A failure splits them in two, so one poison row
 * cannot sink the others. Only an item that fails alone is counted as bad. Once the budget is spent,
 * or the Worker reports its subrequest limit (which says nothing about the rows), what was not
 * tried is left for the next drain with nothing counted against it.
 */
async function trySplitting<T>(run: DrainRun, items: T[], idOf: (item: T) => string, what: string, attempt: (part: T[]) => Promise<void>, isSplit = false): Promise<void> {
  if (items.length === 0) return
  const leave = () => { for (const item of items) run.left.add(idOf(item)) }
  if (isSplit) {
    if (run.splits < 1) return leave()
    run.splits--
  }
  try {
    await attempt(items)
  } catch (err) {
    if (isSubrequestLimit(err)) {
      console.warn(`[kg] subrequest limit reached during ${what}: ${items.length} row(s) left for the next drain`)
      run.splits = 0
      return leave()
    }
    if (items.length === 1) {
      console.error(`[kg] ${what} of ${idOf(items[0]!)} failed (attempt counted):`, err)
      run.failed.add(idOf(items[0]!))
      return
    }
    const mid = Math.floor(items.length / 2)
    await trySplitting(run, items.slice(0, mid), idOf, what, attempt, true)
    await trySplitting(run, items.slice(mid), idOf, what, attempt, true)
  }
}

/** Reads every changed row in one request and turns each into its graph delta. */
async function readDeltas(q: Q, byTable: Map<string, string[]>, tenants: Set<string>, run: DrainRun): Promise<{ deltas: RowDelta[]; blocked: number }> {
  const deltas: RowDelta[] = []
  let blocked = 0
  // Counts only, never values: nodes the secret check blocked by node type, and devices with no identification node.
  const blockedByType = new Map<string, number>()
  let noIdentification = 0
  const toDeltas = (table: string, ids: string[], rows: Row[]) => {
    const source = SOURCES[table]!
    const gone = new Set(ids)
    for (const r of rows) {
      const id = String(r[source.pk])
      let delta: ReturnType<typeof safeDelta>
      try {
        const raw = source.extract(r)
        delta = safeDelta(raw)
        if (delta.blocked > 0) {
          const kept = new Set(delta.nodes.map(n => n.key))
          for (const n of raw.nodes) if (!kept.has(n.key)) blockedByType.set(n.type, (blockedByType.get(n.type) ?? 0) + 1)
        }
        // The extractor drops a device whose identification would carry a secret, or that has no company.
        if (table === 'asset_identification' && raw.nodes.length === 0) noIdentification++
      } catch (err) {
        // The row exists, so it must not read as deleted. It fails alone and the rest carry on.
        console.error(`[kg] extract of ${outboxId(table, id)} failed (attempt counted):`, err)
        gone.delete(id)
        run.failed.add(outboxId(table, id))
        continue
      }
      blocked += delta.blocked
      const first = delta.nodes[0]
      if (!first) continue
      gone.delete(id)
      deltas.push({ table, id, nodes: delta.nodes, edges: delta.edges, owner: first.key, goneKey: null })
      for (const n of delta.nodes) if (n.tenantId) tenants.add(n.tenantId)
    }
    for (const id of gone) deltas.push({ table, id, nodes: [], edges: [], owner: null, goneKey: `${source.prefix}:${id}` })
  }
  const rows = [...byTable].filter(([t]) => SOURCES[t]).flatMap(([table, ids]) => ids.map(id => ({ table, id })))
  await trySplitting(run, rows, r => outboxId(r.table, r.id), 'read', async part => {
    const tables = new Map<string, string[]>()
    for (const { table, id } of part) tables.set(table, [...(tables.get(table) ?? []), id])
    const entries = [...tables]
    const results = await runBatch(q, entries.map(([t, ids]) => ({ text: SOURCES[t]!.sql, params: [ids], decode: SOURCES[t]!.decode })))
    // Checked before any row is used, so a short answer cannot make the missing rows read as deleted.
    if (results.length !== entries.length) throw new Error('the read batch returned too few results')
    entries.forEach(([table, ids], i) => toDeltas(table, ids, results[i] ?? []))
  })
  if (blockedByType.size > 0) console.warn(`[kg] blocked by the secret check: ${[...blockedByType].map(([type, n]) => `${type} ${n}`).join(', ')}`)
  if (noIdentification > 0) console.warn(`[kg] ${noIdentification} device(s) got no identification node (a secret in its evidence, or no company)`)
  return { deltas, blocked }
}

/** One write for a set of rows. A failure splits the set in two, so one poison row cannot sink the others. */
async function writeDeltas(q: Q, deltas: RowDelta[], vectors: Map<string, string>, run: DrainRun): Promise<void> {
  await trySplitting(run, deltas, d => outboxId(d.table, d.id), 'write', async part => {
    const nodes = nodesStatements(part.flatMap(d => d.nodes), vectors)
    const owners = part.flatMap(d => (d.owner ? [d.owner] : []))
    const goneKeys = part.flatMap(d => (d.goneKey ? [d.goneKey] : []))
    await runBatch(q, [...nodes, ...edgesStatements(owners, part.flatMap(d => d.edges)), ...deleteStatements(goneKeys)])
  })
}

/**
 * Applies up to `limit` outstanding changes to the graph. With a tenant, only that company's rows
 * are claimed and `remaining` counts its rows plus rows whose company is not yet known, so a
 * "still catching up" note errs on the cautious side. Without one it is global (queue job, cron).
 */
export async function drainOutbox(q: Q, env: Env, limit = 500, tenantId?: string, requests = DRAIN_REQUESTS): Promise<DrainResult> {
  const scope = tenantId ?? null
  // D1 runs one write at a time, so the claim cannot race another drain (no SKIP LOCKED needed).
  const claimed = await q(`
    UPDATE kg_outbox SET claimed_until = ${NOW_PLUS(CLAIM_SECONDS)}, attempts = attempts + 1
    WHERE rowid IN (SELECT rowid FROM kg_outbox
      WHERE (claimed_until IS NULL OR claimed_until < ${NOW_ISO}) AND attempts < ${MAX_ATTEMPTS}
        AND (?2 IS NULL OR tenant_id = ?2) ORDER BY changed_at LIMIT ?1)
    RETURNING table_name, row_pk, tenant_id, changed_at, claimed_until`, [limit, scope])

  const tenants = new Set<string>()
  let blocked = 0
  const run: DrainRun = { failed: new Set(), left: new Set(), splits: Math.max(0, requests - DRAIN_BASE_REQUESTS) }
  let dataRefs: DataIdRef[] = []
  if (claimed.length > 0) {
    const byTable = new Map<string, string[]>()
    for (const c of claimed) {
      byTable.set(c.table_name, [...(byTable.get(c.table_name) ?? []), c.row_pk])
      if (c.tenant_id) tenants.add(String(c.tenant_id))
    }

    // The rows' companies and the deleted rows' companies are all known before anything is written.
    const { deltas, blocked: b } = await readDeltas(q, byTable, tenants, run)
    blocked += b
    const goneKeys = deltas.flatMap(d => (d.goneKey ? [d.goneKey] : []))
    if (goneKeys.length > 0) {
      for (const t of await q(`SELECT DISTINCT tenant_id FROM kg_nodes WHERE ${inList('key', 1)} AND tenant_id IS NOT NULL`, [goneKeys])) {
        if (t.tenant_id) tenants.add(String(t.tenant_id))
      }
    }
    const nodes = deltas.flatMap(d => d.nodes)
    await writeDeltas(q, deltas, await embedChanged(q, env, nodes), run)
    dataRefs = dataIdsOf(nodes)
  }

  // Only entries unchanged since the claim: a newer change stays queued. A failed row stays too,
  // claimed, and is tried again when the claim expires, until it is set aside.
  const idOf = (c: Row) => outboxId(c.table_name, c.row_pk)
  const done = claimed.filter(c => !run.failed.has(idOf(c)) && !run.left.has(idOf(c)))
  // A row is matched by what the claim saw: (table, pk, changed_at, claimed_until). A change after the claim, even in the same
  // millisecond, reset claimed_until to NULL (the trigger's ON CONFLICT), so it stays queued. The tuples travel as one JSON parameter.
  const claimedRows = (rows: Row[]) => JSON.stringify(rows.map(c => [c.table_name, c.row_pk, c.changed_at, c.claimed_until]))
  const CLAIMED = `WITH d AS MATERIALIZED (SELECT json_extract(value, '$[0]') AS table_name, json_extract(value, '$[1]') AS row_pk,
        json_extract(value, '$[2]') AS changed_at, json_extract(value, '$[3]') AS claimed_until FROM json_each(?1))
      `
  const claimedMatch = `SELECT o.rowid FROM kg_outbox o JOIN d ON o.table_name = d.table_name AND o.row_pk = d.row_pk
          AND o.changed_at = d.changed_at AND o.claimed_until = d.claimed_until`
  const finish: Stmt[] = done.length > 0
    ? [{ text: `${CLAIMED}DELETE FROM kg_outbox WHERE rowid IN (${claimedMatch})`, params: [claimedRows(done)] }]
    : []
  // Rows this drain did not get to go back as they were: free to claim, and their attempt returned,
  // so healthy rows behind many poison rows are never set aside. A newer change has already reset them.
  const waiting = claimed.filter(c => run.left.has(idOf(c)))
  if (waiting.length > 0) {
    finish.push({
      text: `${CLAIMED}UPDATE kg_outbox SET claimed_until = NULL, attempts = max(attempts - 1, 0) WHERE rowid IN (${claimedMatch})`,
      params: [claimedRows(waiting)],
    })
  }
  // the public ids of these alerts become data gaps, in this same batch (no extra request); the count stays last
  let gapStmt = dataGapStatement(dataRefs)
  if (gapStmt) finish.push(gapStmt)
  finish.push({
    text: `
    SELECT count(*) FILTER (WHERE (claimed_until IS NULL OR claimed_until < ${NOW_ISO}) AND attempts < ${MAX_ATTEMPTS}) AS n,
           count(*) FILTER (WHERE attempts >= ${MAX_ATTEMPTS}) AS quarantined
    FROM kg_outbox WHERE ?1 IS NULL OR tenant_id = ?1 OR tenant_id IS NULL`,
    params: [scope],
  })
  let finished: Row[][]
  try {
    finished = await runBatch(q, finish)
  } catch (err) {
    // The batch is all or nothing, so nothing of it was kept. A failing data-gap note (a D1 without migration 0012, say)
    // must never hold the graph back: the batch runs once more without it. A subrequest limit is not retried.
    if (!gapStmt || isSubrequestLimit(err)) throw err
    console.error('[kg] data-gap note failed; the drain finishes without it:', err instanceof Error ? err.message : err)
    finish.splice(finish.indexOf(gapStmt), 1)
    gapStmt = null
    finished = await runBatch(q, finish)
  }
  const left = finished[finished.length - 1]?.[0]
  const quarantined = Number(left?.quarantined ?? 0)
  if (quarantined > 0) console.warn(`[kg] ${quarantined} outbox row(s) set aside after ${MAX_ATTEMPTS} failed attempts`)
  return { processed: done.length, remaining: Number(left?.n ?? 0), blocked, quarantined, tenants: [...tenants], dataIds: gapStmt ? dataRefs.length : 0 }
}

// A refresh is about four requests; a drain about ten; the vector push up to 34 more (see DRAIN_REQUESTS); the free plan
// has 50 subrequests in all, Workers Paid 1,000.
const MAX_REFRESH_PER_JOB = 6

const SIGNAL_KEY = 'kg:sync:signal'
const SIGNAL_TTL = 120
const AGENT_SIGNAL_KEY = 'kg:sync:signal:agent'
const AGENT_SIGNAL_TTL = 1800

/** Whether a finished API request may have changed graph tables. Heartbeats, chat and sign-in write none. */
export function shouldSignalKg(method: string, path: string, status: number): boolean {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) || status >= 400) return false
  return !/\/heartbeat$/.test(path) && !/\/chatbot(\/|$)/.test(path) && !/\/auth(\/|$)/.test(path)
}

/** Asks for a sync soon. Many writes in a row send one message; an agent's writes, one per 30 minutes. */
export async function signalKgSync(env: Env, fromAgent = false): Promise<void> {
  const [key, ttl] = fromAgent ? [AGENT_SIGNAL_KEY, AGENT_SIGNAL_TTL] : [SIGNAL_KEY, SIGNAL_TTL]
  if (await env.KV_CACHE.get(key)) return
  await env.KV_CACHE.put(key, '1', { expirationTtl: ttl })
  await env.ADVISORY_QUEUE.send({ type: 'kg_sync' }, { delaySeconds: 30 })
}

/** Why a job is running. A cron run sets neither flag: it finds what is left and schedules no sweep of its own. */
export interface KgSyncFlags { signalled?: boolean; owesSweep?: boolean }

/** What the kg_sync messages of a queue batch ask for. A message with no followUp flag came from a signal. */
export function kgSyncFlags(bodies: unknown[]): KgSyncFlags {
  const messages = bodies as Array<{ followUp?: boolean; owesSweep?: boolean } | null>
  return { signalled: messages.some(m => !m?.followUp), owesSweep: messages.some(m => !!m?.owesSweep) }
}

/** One queue job: drain, refresh the companies it touched, and carry on while it is making progress. */
export async function runKgSync(q: Q, env: Env, refresh: (tenantId: string) => Promise<void>, flags: KgSyncFlags = {}): Promise<void> {
  const r = await drainOutbox(q, env)
  if (r.blocked) console.warn(`[kg] ${r.blocked} node(s) blocked by the secret check`)
  // new public ids in the alerts: one learning run within KB_LEARN_DATA_DELAY (the chat's own drain asks for none)
  if (r.dataIds > 0) await signalKbLearnDataSafe(env)
  // Every drain refreshes the companies it touched, up to what one Worker run can afford. A company
  // past the cap is recovered the next time its chat runs (refreshIfStale). The cron cannot recover
  // it, because the company's rows have already left the outbox.
  const refreshing = r.tenants.slice(0, MAX_REFRESH_PER_JOB)
  if (r.tenants.length > MAX_REFRESH_PER_JOB) console.warn(`[kg] ${r.tenants.length - MAX_REFRESH_PER_JOB} company(ies) not refreshed this round`)
  for (const t of refreshing) {
    try { await refresh(t) } catch (err) { console.error(`[kg] refresh of ${t} failed:`, err) }
  }
  // Each company whose rows changed (a scan, an alert closed or reopened, a fix check finished) gets a learning pass
  // (playbooks/learn.ts) in its own playbook-queue invocation, within the same cap as the refresh. A failed send is logged:
  // the 6-hourly cron sends again.
  if (env.PLAYBOOK_QUEUE) {
    for (const t of refreshing) {
      try { await env.PLAYBOOK_QUEUE.send({ type: 'playbook_learn', tenantId: t }) } catch (err) { console.error(`[kg] learning pass for ${t} not queued:`, err instanceof Error ? err.message : err) }
    }
  }
  const filled = r.remaining === 0 ? await backfillEmbeddings(q, env) : 0
  // The vector index follows kg_nodes.embedding through kg_vector_outbox. A Vectorize error pushes nothing, so an outage is
  // no progress and cannot loop the job; the queued rows wait for the next job or the cron.
  let pushed = { upserted: 0, deleted: 0, dropped: 0, left: 0 }
  if (env.VECTORIZE) {
    // A D1 or Vectorize error here is zero progress (counts only in the log): the job result is unaffected and nothing is requeued.
    try { pushed = await pushVectors(q, env) } catch (err) { console.error(`[kg] vector push failed (${err instanceof Error ? err.name : 'error'}); no progress counted`) }
  }
  // Requeue only when progress was made: a drain that applied nothing (all claimed by others, or
  // failing) waits for the cron instead of spinning. A failed embedding fills nothing, so an outage cannot loop.
  const owesSweep = !!flags.signalled || !!flags.owesSweep
  if ((r.remaining > 0 && r.processed > 0) || filled > 0 || (pushed.upserted + pushed.deleted > 0 && pushed.left > 0)) await env.ADVISORY_QUEUE.send({ type: 'kg_sync', followUp: true, ...(owesSweep ? { owesSweep } : {}) }, { delaySeconds: 1 })
  // Writes during the signal's debounce window send no signal of their own, so a signalled drain looks
  // once more after that window. The sweep, and a cron run, schedule nothing after themselves.
  else if (owesSweep) await env.ADVISORY_QUEUE.send({ type: 'kg_sync', followUp: true }, { delaySeconds: SIGNAL_TTL + 5 })
  console.log(`[kg_sync] processed ${r.processed}, remaining ${r.remaining}, quarantined ${r.quarantined}, embedded ${filled}, vectors +${pushed.upserted} -${pushed.deleted}`)
}

/** The job as the queue and the cron run it: own connection, problems refreshed per changed company. */
export async function runKgSyncJob(env: Env, flags: KgSyncFlags = {}): Promise<void> {
  const q = kgQuery(env)
  await runKgSync(q, env, tenantId => refreshProblems(q, env, tenantId), flags)
}

/**
 * Runs the job once for all the kg_sync messages of a queue batch. A batch is one Worker run, so
 * separate jobs would share its 50 subrequests, and one drain already covers what they ask for.
 */
export async function handleKgSyncMessages(
  env: Env,
  messages: Array<{ body: unknown; ack: () => void; retry: () => void }>,
  run: (env: Env, flags: KgSyncFlags) => Promise<void> = runKgSyncJob,
): Promise<void> {
  if (messages.length === 0) return
  const start = Date.now()
  try {
    await run(env, kgSyncFlags(messages.map(m => m.body)))
    recordJob(env, 'kg_sync', Date.now() - start, true)
    for (const m of messages) m.ack()
  } catch (err) {
    recordJob(env, 'kg_sync', Date.now() - start, false)
    console.error('Queue job failed:', err)
    for (const m of messages) m.retry()
  }
}

/** Signals after work that wrote graph tables. A failed signal is logged, never thrown. */
export async function signalKgSyncSafe(env: Env, fromAgent = false): Promise<void> {
  try { await signalKgSync(env, fromAgent) } catch (err) { console.error('[kg] signal failed:', err) }
}
