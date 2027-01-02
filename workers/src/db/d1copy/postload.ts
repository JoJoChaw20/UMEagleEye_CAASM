// SQL run on a D1 database after its rows are loaded: the SQLite form of the Postgres triggers
// (kg_capture in drizzle/0030_kg_outbox_claim.sql, keep_criticality_override in 0059, events_mark_reopen
// in 0042) and the FTS5 keyword index over kg_nodes. Only the triggers the source catalog has are made,
// so each D1 copy behaves like the Neon database it was copied from.
import type { Catalog, CatalogTable } from './catalog'

type Op = 'INSERT' | 'UPDATE' | 'DELETE'

export interface KgTrigger {
  name: string
  table: string
  /** kg_capture's first argument: the column whose value is the outbox row_pk. */
  pk: string
  /** kg_capture's second argument: the outbox table_name, when not the table itself. */
  alias?: string
  events: Op[]
  /** Columns whose change fires an UPDATE trigger (Postgres WHEN ... IS DISTINCT FROM ...). */
  when?: string[]
}

const IUD: Op[] = ['INSERT', 'UPDATE', 'DELETE']
const ID: Op[] = ['INSERT', 'DELETE']
const U: Op[] = ['UPDATE']

/** One entry per Postgres kg_* trigger (staging has 30); the test checks this against the catalog. */
export const KG_TRIGGERS: KgTrigger[] = [
  { name: 'kg_advisories', table: 'advisories', pk: 'advisory_id', events: IUD },
  { name: 'kg_agents_change', table: 'agents', pk: 'agent_id', events: U,
    when: ['status', 'name', 'version', 'retired_at', 'host_asset_id', 'gateway_ip'] },
  { name: 'kg_agents_write', table: 'agents', pk: 'agent_id', events: ID },
  { name: 'kg_addresses_change', table: 'asset_addresses', pk: 'address_id', events: U,
    when: ['ended_at', 'ip_address', 'mac_address', 'asset_id'] },
  { name: 'kg_addresses_write', table: 'asset_addresses', pk: 'address_id', events: ID },
  { name: 'kg_asset_drift', table: 'asset_drift', pk: 'drift_id', events: ID },
  { name: 'kg_identifiers', table: 'asset_identifiers', pk: 'identifier_id', events: ID },
  { name: 'kg_identifiers_move', table: 'asset_identifiers', pk: 'identifier_id', events: U, when: ['asset_id'] },
  { name: 'kg_relationships', table: 'asset_relationships', pk: 'relationship_id', events: IUD },
  { name: 'kg_software', table: 'asset_software', pk: 'software_id', events: ID },
  { name: 'kg_software_move', table: 'asset_software', pk: 'software_id', events: U, when: ['asset_id'] },
  { name: 'kg_asset_sources', table: 'asset_sources', pk: 'asset_id', alias: 'assets', events: ID },
  { name: 'kg_asset_identification_change', table: 'assets', pk: 'asset_id', alias: 'asset_identification', events: U,
    when: ['device_type', 'device_type_source', 'device_type_hint', 'hardware_vendor', 'os_info',
      'endpoint_inventory', 'hostname', 'mac_address', 'tenant_id', 'ip_address'] },
  { name: 'kg_asset_identification_write', table: 'assets', pk: 'asset_id', alias: 'asset_identification', events: ID },
  { name: 'kg_assets', table: 'assets', pk: 'asset_id', events: IUD },
  { name: 'kg_breach_register', table: 'breach_register', pk: 'breach_id', events: IUD },
  { name: 'kg_dependencies', table: 'dependencies', pk: 'dependency_id', events: ID },
  { name: 'kg_dependencies_move', table: 'dependencies', pk: 'dependency_id', events: U, when: ['asset_id'] },
  { name: 'kg_discovery_sensors', table: 'discovery_sensors', pk: 'tenant_id', alias: 'discovery_sensors', events: IUD },
  { name: 'kg_event_cti', table: 'event_cti_indicators', pk: 'event_id', alias: 'events', events: ID },
  { name: 'kg_events_change', table: 'events', pk: 'event_id', events: U,
    when: ['status', 'severity', 'details', 'composite_risk_score', 'occurrences', 'asset_id'] },
  // kg_capture_event_advisories(): queues every advisory of an event that moved to another asset.
  { name: 'kg_events_move_advisories', table: 'events', pk: 'advisory_id', alias: 'advisories', events: U, when: ['asset_id'] },
  { name: 'kg_events_write', table: 'events', pk: 'event_id', events: ID },
  { name: 'kg_links', table: 'network_links', pk: 'link_id', events: IUD },
  { name: 'kg_posture', table: 'posture_metrics', pk: 'snapshot_id', events: ['INSERT'] },
  { name: 'kg_sboms', table: 'sboms', pk: 'sbom_id', events: IUD },
  { name: 'kg_scans_change', table: 'scan_results', pk: 'scan_id', events: U,
    when: ['status', 'failure_reason', 'hosts_discovered'] },
  { name: 'kg_scans_write', table: 'scan_results', pk: 'scan_id', events: ID },
  { name: 'kg_ti_events', table: 'ti_events', pk: 'ti_event_id', events: IUD },
  { name: 'kg_topology', table: 'topology_nodes', pk: 'node_id', events: IUD },
]

const NOW = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"
const UPSERT = 'ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, ' +
  'tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL'
const CRITICALITY = 'assets_keep_criticality_override'
const REOPEN = 'events_reopen'
const MOVE_ADVISORIES = 'kg_events_move_advisories'
const FTS_TRIGGERS = ['kg_nodes_fts_ai', 'kg_nodes_fts_ad', 'kg_nodes_fts_au']
const VEC_TRIGGERS = ['kg_nodes_vec_ai', 'kg_nodes_vec_au', 'kg_nodes_vec_ad']

const SUFFIX: Record<Op, string> = { INSERT: 'ins', UPDATE: 'upd', DELETE: 'del' }

/** kg_capture's tenant: own tenant_id, else through asset_id, source_asset_id, then event_id. */
function tenantExpr(t: CatalogTable, row: 'NEW' | 'OLD'): string {
  const has = (c: string) => t.columns.some((x) => x.name === c && x.kind !== 'skip')
  const parts: string[] = []
  if (has('tenant_id')) parts.push(`${row}.tenant_id`)
  if (has('asset_id')) parts.push(`(SELECT tenant_id FROM assets WHERE asset_id = ${row}.asset_id)`)
  if (has('source_asset_id')) parts.push(`(SELECT tenant_id FROM assets WHERE asset_id = ${row}.source_asset_id)`)
  if (has('event_id')) {
    parts.push(`(SELECT a.tenant_id FROM events e JOIN assets a ON a.asset_id = e.asset_id WHERE e.event_id = ${row}.event_id)`)
  }
  if (parts.length === 0) return 'NULL'
  return parts.length === 1 ? parts[0]! : `COALESCE(${parts.join(', ')})`
}

function kgTriggerSql(k: KgTrigger, t: CatalogTable): { name: string; sql: string }[] {
  if (k.name === MOVE_ADVISORIES) {
    return [{
      name: k.name,
      sql: `CREATE TRIGGER IF NOT EXISTS ${k.name} AFTER UPDATE OF asset_id ON events FOR EACH ROW ` +
        `WHEN OLD.asset_id IS NOT NEW.asset_id BEGIN\n` +
        `  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'advisories', v.advisory_id, ${NOW}, ` +
        `(SELECT tenant_id FROM assets WHERE asset_id = NEW.asset_id) FROM advisories v WHERE v.event_id = NEW.event_id ` +
        `${UPSERT};\nEND;`,
    }]
  }
  return k.events.map((op) => {
    const name = k.events.length > 1 ? `${k.name}_${SUFFIX[op]}` : k.name
    const row = op === 'DELETE' ? 'OLD' : 'NEW'
    const when = op === 'UPDATE' && k.when?.length
      ? ` WHEN ${k.when.map((c) => `OLD.${c} IS NOT NEW.${c}`).join(' OR ')}`
      : ''
    return {
      name,
      sql: `CREATE TRIGGER IF NOT EXISTS ${name} AFTER ${op} ON ${k.table} FOR EACH ROW${when} BEGIN\n` +
        `  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) VALUES ('${k.alias ?? k.table}', ` +
        `${row}.${k.pk}, ${NOW}, ${tenantExpr(t, row)}) ${UPSERT};\nEND;`,
    }
  })
}

function criticalitySql(): { name: string; sql: string }[] {
  return (['INSERT', 'UPDATE'] as const).map((op) => {
    const name = `${CRITICALITY}_${SUFFIX[op]}`
    return {
      name,
      sql: `CREATE TRIGGER IF NOT EXISTS ${name} AFTER ${op} ON assets FOR EACH ROW ` +
        `WHEN NEW.criticality_override IS NOT NULL BEGIN\n` +
        `  UPDATE assets SET criticality_score = criticality_override WHERE asset_id = NEW.asset_id ` +
        `AND criticality_override IS NOT NULL AND criticality_score IS NOT criticality_override;\nEND;`,
    }
  })
}

function reopenSql(): { name: string; sql: string } {
  return {
    name: REOPEN,
    sql: `CREATE TRIGGER IF NOT EXISTS ${REOPEN} AFTER UPDATE OF status ON events FOR EACH ROW ` +
      `WHEN OLD.status IN ('resolved','false_positive','accepted_risk') AND NEW.status IN ('open','in_progress') BEGIN\n` +
      `  UPDATE events SET reopened_at = ${NOW}, reopen_count = reopen_count + 1 WHERE event_id = NEW.event_id;\nEND;`,
  }
}

const FTS_SQL = [
  `CREATE VIRTUAL TABLE IF NOT EXISTS kg_nodes_fts USING fts5(title, body, content='kg_nodes', ` +
    `content_rowid='rowid', tokenize='unicode61 remove_diacritics 0');`,
  `CREATE TRIGGER IF NOT EXISTS kg_nodes_fts_ai AFTER INSERT ON kg_nodes BEGIN\n` +
    `  INSERT INTO kg_nodes_fts(rowid, title, body) VALUES (NEW.rowid, NEW.title, NEW.body);\nEND;`,
  `CREATE TRIGGER IF NOT EXISTS kg_nodes_fts_ad AFTER DELETE ON kg_nodes BEGIN\n` +
    `  INSERT INTO kg_nodes_fts(kg_nodes_fts, rowid, title, body) VALUES ('delete', OLD.rowid, OLD.title, OLD.body);\nEND;`,
  `CREATE TRIGGER IF NOT EXISTS kg_nodes_fts_au AFTER UPDATE ON kg_nodes BEGIN\n` +
    `  INSERT INTO kg_nodes_fts(kg_nodes_fts, rowid, title, body) VALUES ('delete', OLD.rowid, OLD.title, OLD.body);\n` +
    `  INSERT INTO kg_nodes_fts(rowid, title, body) VALUES (NEW.rowid, NEW.title, NEW.body);\nEND;`,
  `INSERT INTO kg_nodes_fts(kg_nodes_fts) VALUES ('rebuild');`,
]

// The queue of vector changes for the Vectorize index (kg/vectors.ts pushVectors). One row per node key; seq counts the
// changes, so a push deletes only the rows it saw (key, seq). It lives here, not in drizzle-d1/, because schema.d1.ts is
// generated from Neon's catalog and the copy and d1:verify ignore tables the catalog does not have.
const ENQUEUE = (row: 'NEW' | 'OLD') =>
  `  INSERT INTO kg_vector_outbox (key, seq) VALUES (${row}.key, 1) ON CONFLICT(key) DO UPDATE SET seq = kg_vector_outbox.seq + 1;\nEND;`
const VEC_SQL = [
  `CREATE TABLE IF NOT EXISTS kg_vector_outbox (key TEXT PRIMARY KEY NOT NULL, seq INTEGER NOT NULL DEFAULT 1);`,
  `CREATE TRIGGER IF NOT EXISTS kg_nodes_vec_ai AFTER INSERT ON kg_nodes WHEN NEW.embedding IS NOT NULL BEGIN\n${ENQUEUE('NEW')}`,
  `CREATE TRIGGER IF NOT EXISTS kg_nodes_vec_au AFTER UPDATE ON kg_nodes WHEN NEW.embedding IS NOT OLD.embedding ` +
    `OR (NEW.embedding IS NOT NULL AND (NEW.tenant_id IS NOT OLD.tenant_id OR NEW.visibility IS NOT OLD.visibility ` +
    `OR NEW.role_group IS NOT OLD.role_group OR NEW.type IS NOT OLD.type)) BEGIN\n${ENQUEUE('NEW')}`,
  `CREATE TRIGGER IF NOT EXISTS kg_nodes_vec_ad AFTER DELETE ON kg_nodes WHEN OLD.embedding IS NOT NULL BEGIN\n${ENQUEUE('OLD')}`,
]

// Plan A (2027-01-01): each fix check (verification playbook run) reaches the graph (kg/sync.ts source playbook_runs).
// D1-only like the vector queue: Neon's catalog has no such trigger. The update fires only when what the node shows changes,
// not on each step's updated_at. resurfaced_at comes from drizzle-d1/0008, so these run after the migrations.
const FIX_CHECK_PK = (row: 'NEW' | 'OLD') =>
  `  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) VALUES ('playbook_runs', ${row}.run_id, ${NOW}, ${row}.tenant_id) ${UPSERT};\nEND;`
const FIX_CHECK_TRIGGERS = ['kg_playbook_runs_ins', 'kg_playbook_runs_upd', 'kg_playbook_runs_del']
const FIX_CHECK_SQL = [
  `CREATE TRIGGER IF NOT EXISTS kg_playbook_runs_ins AFTER INSERT ON playbook_runs FOR EACH ROW BEGIN\n${FIX_CHECK_PK('NEW')}`,
  `CREATE TRIGGER IF NOT EXISTS kg_playbook_runs_upd AFTER UPDATE ON playbook_runs FOR EACH ROW WHEN OLD.status IS NOT NEW.status ` +
    `OR OLD.outcome IS NOT NEW.outcome OR OLD.resurfaced_at IS NOT NEW.resurfaced_at BEGIN\n${FIX_CHECK_PK('NEW')}`,
  `CREATE TRIGGER IF NOT EXISTS kg_playbook_runs_del AFTER DELETE ON playbook_runs FOR EACH ROW BEGIN\n${FIX_CHECK_PK('OLD')}`,
]

// D1-only like the fix checks: the priority facts on alert and advisory nodes (kg/priorityFacts.ts) depend on the tenant's
// SLA policy, the asset's exposure and criticality, and the alert itself, so a change to any of them re-queues the nodes.
// sla_policy, is_internet_facing and criticality_score exist since drizzle-d1/0000; these run after the migrations.
// Migration 0012 carries the same statements word for word (postload.test.ts checks), as migrations never run postload.
const PRIORITY_TRIGGERS = ['kg_sla_requeue', 'kg_asset_priority_requeue', 'kg_event_advisories_requeue']
export const PRIORITY_SQL = [
  `CREATE TRIGGER IF NOT EXISTS kg_sla_requeue AFTER UPDATE OF sla_policy ON tenants FOR EACH ROW WHEN OLD.sla_policy IS NOT NEW.sla_policy BEGIN
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'events', e.event_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'), NEW.tenant_id
    FROM events e JOIN assets a ON a.asset_id = e.asset_id WHERE a.tenant_id = NEW.tenant_id AND e.status IN ('open','in_progress') ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'advisories', v.advisory_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'), NEW.tenant_id
    FROM advisories v JOIN events e ON e.event_id = v.event_id JOIN assets a ON a.asset_id = e.asset_id
    WHERE a.tenant_id = NEW.tenant_id AND e.status IN ('open','in_progress') AND v.status IN ('open','acknowledged','in_progress') ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
END;`,
  `CREATE TRIGGER IF NOT EXISTS kg_asset_priority_requeue AFTER UPDATE OF is_internet_facing, criticality_score ON assets FOR EACH ROW
  WHEN OLD.is_internet_facing IS NOT NEW.is_internet_facing OR OLD.criticality_score IS NOT NEW.criticality_score BEGIN
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'events', e.event_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'), NEW.tenant_id
    FROM events e WHERE e.asset_id = NEW.asset_id AND e.status IN ('open','in_progress') ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'advisories', v.advisory_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'), NEW.tenant_id
    FROM advisories v JOIN events e ON e.event_id = v.event_id
    WHERE e.asset_id = NEW.asset_id AND e.status IN ('open','in_progress') AND v.status IN ('open','acknowledged','in_progress') ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
END;`,
  `CREATE TRIGGER IF NOT EXISTS kg_event_advisories_requeue AFTER UPDATE OF status, severity, details, composite_risk_score, reopened_at ON events FOR EACH ROW
  WHEN OLD.status IS NOT NEW.status OR OLD.severity IS NOT NEW.severity OR OLD.details IS NOT NEW.details
    OR OLD.composite_risk_score IS NOT NEW.composite_risk_score OR OLD.reopened_at IS NOT NEW.reopened_at BEGIN
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'advisories', v.advisory_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'),
    (SELECT tenant_id FROM assets WHERE asset_id = NEW.asset_id) FROM advisories v WHERE v.event_id = NEW.event_id ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
END;`,
]

function triggers(c: Catalog): { name: string; sql: string }[] {
  const have = new Set((c.triggers ?? []).map((t) => t.name))
  const unknown = [...have].filter((n) => !KG_TRIGGERS.some((k) => k.name === n) && n !== CRITICALITY && n !== REOPEN)
  if (unknown.length) throw new Error(`no SQLite form for trigger(s): ${unknown.join(', ')}`)
  const table = (name: string) => {
    const t = c.tables.find((x) => x.name === name)
    if (!t) throw new Error(`trigger table ${name} is not in the catalog`)
    return t
  }
  const out = KG_TRIGGERS.filter((k) => have.has(k.name)).flatMap((k) => kgTriggerSql(k, table(k.table)))
  if (have.has(CRITICALITY)) out.push(...criticalitySql())
  if (have.has(REOPEN)) out.push(reopenSql())
  return out
}

/** The names of every trigger postloadSql(c) creates, FTS sync triggers included. */
export function postloadTriggerNames(c: Catalog): string[] {
  return [...triggers(c).map((t) => t.name), ...FTS_TRIGGERS, ...VEC_TRIGGERS, ...FIX_CHECK_TRIGGERS, ...PRIORITY_TRIGGERS]
}

/** Idempotent SQL that creates the triggers and the FTS5 index, then fills the index. */
export function postloadSql(c: Catalog): string {
  return [
    `-- GENERATED by npm run d1:postload from the catalog captured ${c.capturedAt}. Do not edit by hand.`,
    ...triggers(c).map((t) => t.sql),
    ...FTS_SQL,
    ...VEC_SQL,
    ...FIX_CHECK_SQL,
    ...PRIORITY_SQL,
  ].join('\n') + '\n'
}

/** SQL that drops every trigger postloadSql(c) creates, so rows can be loaded without firing them. */
export function preloadDropSql(c: Catalog): string {
  return postloadTriggerNames(c).map((n) => `DROP TRIGGER IF EXISTS ${n};`).join('\n') + '\n'
}

/**
 * The tables a migration rebuilds (drizzle-kit's `__new_<table>` copy-and-rename). On D1 a rebuild
 * drops the table's triggers, renumbers its rowids (kg_nodes_fts points by rowid) and, with foreign
 * keys enforced, can cascade-delete child rows; the migration test refuses any such migration.
 */
export function migrationRebuilds(sql: string): string[] {
  return [...sql.matchAll(/CREATE TABLE [`"]__new_([A-Za-z0-9_]+)[`"]/g)].map((m) => m[1]!)
}
