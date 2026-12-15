// Undo merge, the database side (rules in lib/mergeUndo.ts). Before a merge, ONE query reads its journal:
// the copies as rows (to_jsonb), each row the merge will move with the asset it belongs to, the rows it
// will delete, and the survivor. The journal is written FIRST in the merge's own batch, and the survivor
// as it is after the merge LAST, so a merge and its journal are one transaction. Undo is one read and
// one batch: the copies go back with the same ids, their rows move home (only rows still on the
// survivor), deleted rows come back (never over a row that exists), and the survivor's fields go back
// where nobody changed them since.
// Not restored: the installed-software list of a copy that was not kept (its agent's next inventory
// sends it again) and alerts closed by retention since. Kept MERGE_UNDO_DAYS (services/retention.ts).
import { and, eq, getTableColumns, sql, type SQL } from 'drizzle-orm'
import type { SQLiteTable } from 'drizzle-orm/sqlite-core'
import type { DB } from '../db/client'
import { csLike, inJson, jsonList, rawStatement, row, type Decode } from '../db/d1Sql'
import {
  assetIdentifiers, assetMerges, assetRelationships, assetSources, assets, auditLogs, cveFindings, duplicateDismissals, events, topologyNodes,
} from '../db/schema.d1'
import { canonByKind, instantOf, survivorRevert } from '../lib/mergeUndo'
import { D1_VALUE_TARGET, ValueTooLarge, isTooBigError, jsonBytes } from '../lib/valueSize'

type Db = DB
type Pair = [string, string]          // [row id, the asset it belonged to]
type Row = Record<string, unknown>

// The journal keeps rows as SQLite holds them (column name -> stored value: JSON columns as their text, booleans
// as 0/1, timestamps as ISO text), built in SQL by json_object. A journal copied from Neon holds Postgres
// to_jsonb rows (objects, true/false, '+00:00' timestamps): the restore reads both (columnValue).
const ISO_FORMAT = `'%Y-%m-%dT%H:%M:%fZ'`

export interface MergeJournal {
  survivor: Row
  losers: Row[]
  /** rows the merge moves to the survivor, per table */
  moved: Record<MovedTable, Pair[]>
  /** current addresses the merge ends (from its plan) */
  ended: string[]
  /** rows the merge deletes (or leaves on a copy, deleted with it), per table */
  deleted: Record<DeletedTable, Row[]>
  /** the survivor's "Seen by" rows before the merge */
  survivorSources: Row[]
  /** topology nodes whose parent is a copy's node: [node, parent] */
  topologyChildren: Pair[]
  /** open new-device alerts of every asset (the merge closes all but the earliest) */
  newDevicesOpen: string[]
}

// table, primary key, asset column
const MOVED = {
  addresses: ['asset_addresses', 'address_id', 'asset_id'],
  events: ['events', 'event_id', 'asset_id'],
  sboms: ['sboms', 'sbom_id', 'asset_id'],
  dependencies: ['dependencies', 'dependency_id', 'asset_id'],
  source_records: ['source_records', 'record_id', 'asset_id'],
  agents: ['agents', 'agent_id', 'host_asset_id'],
  breaches: ['breach_register', 'breach_id', 'asset_id'],
  links_a: ['network_links', 'link_id', 'a_asset_id'],
  links_b: ['network_links', 'link_id', 'b_asset_id'],
  findings: ['cve_findings', 'finding_id', 'asset_id'],
  identifiers: ['asset_identifiers', 'identifier_id', 'asset_id'],
  software: ['asset_software', 'software_id', 'asset_id'],
  topology: ['topology_nodes', 'node_id', 'asset_id'],
  drift: ['asset_drift', 'drift_id', 'asset_id'],
} as const
type MovedTable = keyof typeof MOVED

const DELETED = {
  cve_findings: 'cve_findings', asset_identifiers: 'asset_identifiers', asset_sources: 'asset_sources',
  duplicate_dismissals: 'duplicate_dismissals', asset_relationships: 'asset_relationships', topology_nodes: 'topology_nodes',
} as const
type DeletedTable = keyof typeof DELETED

// the tables whose whole rows the journal keeps, with their columns (from the schema)
const ROW_TABLES: Record<string, SQLiteTable> = {
  assets, cve_findings: cveFindings, asset_identifiers: assetIdentifiers, asset_sources: assetSources,
  duplicate_dismissals: duplicateDismissals, asset_relationships: assetRelationships, topology_nodes: topologyNodes,
}
type Col = ReturnType<typeof getTableColumns>[string]
const columnsOf = (table: string): Col[] => Object.values(getTableColumns(ROW_TABLES[table]!))
/** A timestamp column (isoTimestamp in the schema), the ones a Postgres journal holds as '2026-12-10T08:00:00.123456+00:00'. */
const isTime = (c: Col): boolean => { try { return c.mapFromDriverValue('2020-01-01T00:00:00.000Z') instanceof Date } catch { return false } }

/**
 * to_jsonb(alias) of a row: every column of the table as a key, a NULL one as null. D1 allows 32 arguments per SQL function
 * (assets has ~50 columns), so json_object takes the first 16 columns and each json_insert adds up to 15 more (1 + 30
 * arguments). json_insert keeps a null-valued key, where json_patch would drop it.
 */
const rowJson = (table: string, alias: string): string => {
  const cols = columnsOf(table)
  let out = `json_object(${cols.slice(0, 16).map((c) => `'${c.name}', ${alias}."${c.name}"`).join(', ')})`
  for (let i = 16; i < cols.length; i += 15) {
    out = `json_insert(${out}, ${cols.slice(i, i + 15).map((c) => `'$."${c.name}"', ${alias}."${c.name}"`).join(', ')})`
  }
  return out
}

/** A column's value read from journal JSON (`src` is the SQL for the json_extract), as the column stores it. */
function columnValue(c: Col, src: string): string {
  return isTime(c) ? `strftime(${ISO_FORMAT}, ${src})` : src
}

const agg = (expr: string, from: string, where: SQL) => sql`(SELECT json_group_array(${sql.raw(expr)}) FROM ${sql.raw(from)} t WHERE ${where})`
const pairs = (table: string, pk: string, col: string, where: SQL) => agg(`json_array(t.${pk}, t.${col})`, table, where)
const rowsOf = (table: string, where: SQL) => agg(rowJson(table, 't'), table, where)

const JOURNAL_KEYS = [
  ...Object.keys(MOVED), 'losers', 'survivor', 'd_findings', 'd_identifiers', 'd_sources', 'd_dismissals', 'd_relationships', 'd_topology',
  'survivor_sources', 'children', 'new_devices',
]
const JOURNAL_DECODE = Object.fromEntries(JOURNAL_KEYS.map((k) => [k, 'json'])) as Decode<Record<string, unknown>>

/**
 * The journal of a merge, read just before it. keepSoftwareOf: the asset whose software list the merge
 * keeps (lib/merge.ts keepSoftware); ended: the address ids the plan ends.
 */
export async function readJournal(db: Db, survivorId: string, loserIds: string[], keepSoftwareOf: string, ended: string[]): Promise<MergeJournal> {
  const L = jsonList(loserIds)
  const A = jsonList([survivorId, ...loserIds])
  const S = sql`${survivorId}`
  // the same conditions as the merge's moves (routes/assets.ts mergeOpToStmts)
  const findingDup = sql`EXISTS (SELECT 1 FROM cve_findings s WHERE s.asset_id = ${S} AND s.cve_id = t.cve_id
    AND s.package_name = t.package_name AND s.package_version = t.package_version)`
  const identifierDup = sql`EXISTS (SELECT 1 FROM asset_identifiers b WHERE b.kind = t.kind AND b.value = t.value
    AND b.identifier_id <> t.identifier_id AND (b.asset_id = ${S} OR (b.asset_id IN ${L} AND b.identifier_id < t.identifier_id)))`
  const loserNodes = sql`(SELECT n.node_id FROM topology_nodes n WHERE n.asset_id IN ${L})`
  const m = (k: MovedTable, where: SQL) => pairs(MOVED[k][0], MOVED[k][1], MOVED[k][2], where)
  // The journal is one D1 value (2 MB), and the survivor as the merge leaves it is another, made of the survivor and the copies
  // (so no bigger than this journal). One too big is refused here, before the merge writes anything (the route answers 413).
  const r = (await row<Record<string, unknown>>(db, sql`SELECT
    (SELECT ${sql.raw(rowJson('assets', 't'))} FROM assets t WHERE t.asset_id = ${S}) AS survivor,
    ${rowsOf('assets', sql`t.asset_id IN ${L}`)} AS losers,
    ${m('addresses', sql`t.asset_id IN ${L}`)} AS addresses,
    ${m('events', sql`t.asset_id IN ${L}`)} AS events,
    ${m('sboms', sql`t.asset_id IN ${L}`)} AS sboms,
    ${m('dependencies', sql`t.asset_id IN ${L}`)} AS dependencies,
    ${m('source_records', sql`t.asset_id IN ${L}`)} AS source_records,
    ${m('agents', sql`t.host_asset_id IN ${L}`)} AS agents,
    ${m('breaches', sql`t.asset_id IN ${L}`)} AS breaches,
    ${m('links_a', sql`t.a_asset_id IN ${L}`)} AS links_a,
    ${m('links_b', sql`t.b_asset_id IN ${L}`)} AS links_b,
    ${m('findings', sql`t.asset_id IN ${L} AND NOT ${findingDup}`)} AS findings,
    ${m('identifiers', sql`t.asset_id IN ${L} AND NOT ${identifierDup}`)} AS identifiers,
    ${m('software', keepSoftwareOf === survivorId ? sql`0` : sql`t.asset_id = ${keepSoftwareOf}`)} AS software,
    ${m('topology', sql`t.asset_id IN ${L}`)} AS topology,
    ${m('drift', sql`t.asset_id IN ${L}`)} AS drift,
    ${rowsOf('cve_findings', sql`t.asset_id IN ${L} AND ${findingDup}`)} AS d_findings,
    ${rowsOf('asset_identifiers', sql`t.asset_id IN ${L} AND ${identifierDup}`)} AS d_identifiers,
    ${rowsOf('asset_sources', sql`t.asset_id IN ${L}`)} AS d_sources,
    ${rowsOf('duplicate_dismissals', sql`t.asset_a IN ${L} OR t.asset_b IN ${L}`)} AS d_dismissals,
    ${rowsOf('asset_relationships', sql`t.source_asset_id IN ${L} OR t.target_asset_id IN ${L}`)} AS d_relationships,
    ${rowsOf('topology_nodes', sql`t.asset_id IN ${A}`)} AS d_topology,
    ${rowsOf('asset_sources', sql`t.asset_id = ${S}`)} AS survivor_sources,
    ${agg('json_array(t.node_id, t.parent_node_id)', 'topology_nodes', sql`t.parent_node_id IN ${loserNodes}`)} AS children,
    ${agg('t.event_id', 'events', sql`t.asset_id IN ${A} AND t.event_type = 'new_device' AND t.status IN ('open', 'in_progress')`)} AS new_devices`,
    JOURNAL_DECODE).catch((e: unknown) => { throw isTooBigError(e) ? new ValueTooLarge('The journal of this merge', D1_VALUE_TARGET + 1) : e }))!
  const list = <T>(k: string) => (r[k] ?? []) as T[]
  const journal: MergeJournal = {
    survivor: r.survivor as Row,
    losers: list<Row>('losers'),
    moved: Object.fromEntries((Object.keys(MOVED) as MovedTable[]).map((k) => [k, list<Pair>(k)])) as Record<MovedTable, Pair[]>,
    ended,
    deleted: {
      cve_findings: list('d_findings'), asset_identifiers: list('d_identifiers'), asset_sources: list('d_sources'),
      duplicate_dismissals: list('d_dismissals'), asset_relationships: list('d_relationships'), topology_nodes: list('d_topology'),
    },
    survivorSources: list('survivor_sources'),
    topologyChildren: list<Pair>('children'),
    newDevicesOpen: list<string>('new_devices'),
  }
  // D1 caps the whole asset_merges row too: it holds the journal and, written last, the survivor as the merge leaves it (the
  // survivor and the copies' fields, at most their rows). Both together must fit.
  const bytes = jsonBytes(journal)
  const after = jsonBytes(journal.survivor) + journal.losers.reduce((n, l) => n + jsonBytes(l), 0)
  if (bytes + after > D1_VALUE_TARGET) throw new ValueTooLarge('The journal of this merge', bytes + after)
  return journal
}

/** The merge's first and last statements: the journal, then the survivor as the merge left it. */
export function journalStatements(db: Db, p: {
  mergeId: string; tenantId: string | null; survivorId: string; loserIds: string[]; loserNames: string[]
  evidence: string[]; reason: string | null; journal: MergeJournal; userId: string
}) {
  return {
    first: db.insert(assetMerges).values({
      mergeId: p.mergeId, tenantId: p.tenantId, survivorId: p.survivorId, loserIds: p.loserIds, loserNames: p.loserNames,
      evidence: p.evidence, reason: p.reason, journal: p.journal, mergedBy: p.userId,
    }),
    last: db.update(assetMerges).set({ survivorAfter: sql`(SELECT ${sql.raw(rowJson('assets', 'a'))} FROM assets a WHERE a.asset_id = ${p.survivorId})` })
      .where(eq(assetMerges.mergeId, p.mergeId)),
  }
}

/** INSERT the journal's rows of one table, each column read from the JSON (never over a row that exists). */
function insertRows(table: string, list: Row[]): SQL {
  const cols = columnsOf(table).filter((c) => c.name in list[0]!)
  return sql`INSERT INTO ${sql.raw(table)} (${sql.raw(cols.map((c) => `"${c.name}"`).join(', '))})
    SELECT ${sql.raw(cols.map((c) => columnValue(c, `json_extract(j.value, '$.${c.name}')`)).join(', '))}
    FROM json_each(${JSON.stringify(list)}) j WHERE true ON CONFLICT DO NOTHING`
}

/** Undo one merge (its row from asset_merges; undoRefusal already checked). One read, one batch. */
export async function undoMerge(db: Db, m: typeof assetMerges.$inferSelect, userId: string): Promise<{ restored: string[]; fieldsReverted: string[] }> {
  const j = m.journal as MergeJournal
  const S = sql`${m.survivorId}`
  const stamp = new Date()
  const current = (await row<{ row: string | null }>(db, sql`SELECT ${sql.raw(rowJson('assets', 'a'))} AS row FROM assets a WHERE a.asset_id = ${S}`, { row: 'json' }))?.row ?? {}
  // A journal written on Neon holds to_jsonb values (timestamps with +00:00, JSON as objects, booleans as true/false);
  // D1 holds ISO text, JSON text and 0/1. Compare by column kind, and write timestamps back as ISO.
  const kinds = new Map(columnsOf('assets').map((c): [string, 'time' | 'json' | 'bool'] | null => isTime(c) ? [c.name, 'time']
    : /Json/.test(c.columnType) ? [c.name, 'json'] : /Boolean/.test(c.columnType) ? [c.name, 'bool'] : null).filter((e): e is [string, 'time' | 'json' | 'bool'] => !!e))
  const revert = survivorRevert(j.survivor, (m.survivorAfter ?? {}) as Row, current as Row, canonByKind(kinds))
  for (const [k, kind] of kinds) {
    if (kind !== 'time' || !(k in revert) || revert[k] == null) continue
    const ms = instantOf(revert[k])
    if (ms != null) revert[k] = new Date(ms).toISOString()
  }
  const json = (v: unknown) => sql`${JSON.stringify(v)}`
  const stmts: SQL[] = []

  // 1. the copies, with their own ids (FKs of everything below point at them)
  if (j.losers.length) stmts.push(insertRows('assets', j.losers))
  // 2. their rows back home, only the ones still on the survivor
  for (const [k, list] of Object.entries(j.moved) as [MovedTable, Pair[]][]) {
    if (!list.length) continue
    const [table, pk, col] = MOVED[k]
    stmts.push(sql`WITH x AS MATERIALIZED (SELECT value FROM json_each(${json(list)}))
      UPDATE ${sql.raw(table)} AS t SET ${sql.raw(col)} = json_extract(x.value, '$[1]') FROM x
      WHERE t.${sql.raw(pk)} = json_extract(x.value, '$[0]') AND t.${sql.raw(col)} = ${S}`)
  }
  // 3. addresses the merge ended are current again, unless another device holds that address now
  if (j.ended.length) {
    stmts.push(sql`UPDATE asset_addresses AS t SET ended_at = NULL WHERE t.address_id IN ${jsonList(j.ended)}
      AND t.ended_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM asset_addresses o WHERE o.ended_at IS NULL AND o.address_id <> t.address_id
        AND o.tenant_id IS t.tenant_id AND o.network_key = t.network_key AND o.ip_address = t.ip_address)`)
  }
  // 4. relationships the merge re-pointed go back to the copy (where that edge is free)
  const rels = j.deleted.asset_relationships
  if (rels.length) {
    const f = (k: string) => `json_extract(x.value, '$.${k}')`
    stmts.push(sql`WITH x AS MATERIALIZED (SELECT value FROM json_each(${json(rels)}))
      UPDATE asset_relationships AS t SET source_asset_id = ${sql.raw(f('source_asset_id'))}, target_asset_id = ${sql.raw(f('target_asset_id'))}
      FROM x
      WHERE t.relationship_id = ${sql.raw(f('relationship_id'))} AND NOT EXISTS (SELECT 1 FROM asset_relationships o WHERE o.relationship_id <> t.relationship_id
        AND o.source_asset_id = ${sql.raw(f('source_asset_id'))} AND o.target_asset_id = ${sql.raw(f('target_asset_id'))} AND o.relationship_type = ${sql.raw(f('relationship_type'))})`)
  }
  // 5. rows the merge deleted come back, never over a row that exists
  for (const [k, list] of Object.entries(j.deleted) as [DeletedTable, Row[]][]) {
    if (!list.length) continue
    stmts.push(insertRows(DELETED[k], list))
  }
  if (j.topologyChildren.length) {
    stmts.push(sql`WITH x AS MATERIALIZED (SELECT value FROM json_each(${json(j.topologyChildren)}))
      UPDATE topology_nodes AS t SET parent_node_id = json_extract(x.value, '$[1]') FROM x
      WHERE t.node_id = json_extract(x.value, '$[0]') AND EXISTS (SELECT 1 FROM topology_nodes n WHERE n.node_id = json_extract(x.value, '$[1]'))`)
  }
  // 6. "Seen by": the survivor loses the sources only a copy had, and gets its first sightings back
  const before = j.survivorSources
  stmts.push(sql`DELETE FROM asset_sources WHERE asset_id = ${S} AND NOT EXISTS (
    SELECT 1 FROM json_each(${json(before)}) AS x WHERE json_extract(x.value, '$.source_kind') = asset_sources.source_kind
      AND json_extract(x.value, '$.source_ref') = asset_sources.source_ref)`)
  if (before.length) {
    stmts.push(sql`WITH x AS MATERIALIZED (SELECT value FROM json_each(${json(before)}))
      UPDATE asset_sources AS s SET first_seen = strftime(${sql.raw(ISO_FORMAT)}, json_extract(x.value, '$.first_seen')) FROM x
      WHERE s.asset_id = ${S} AND s.source_kind = json_extract(x.value, '$.source_kind') AND s.source_ref = json_extract(x.value, '$.source_ref')`)
  }
  // 8. the survivor's fields nobody changed since (7, the alerts, is a builder below)
  const assetCols = new Map(columnsOf('assets').map((c) => [c.name, c]))
  const cols = Object.keys(revert).filter((c) => assetCols.has(c))
  if (cols.length) {
    const set = cols.map((c) => `"${c}" = ${columnValue(assetCols.get(c)!, `json_extract(r.j, '$.${c}')`)}`).join(', ')
    stmts.push(sql`UPDATE assets AS a SET ${sql.raw(set)}, updated_at = ${stamp.toISOString()} FROM (SELECT ${JSON.stringify(Object.fromEntries(cols.map((c) => [c, revert[c]])))} AS j) AS r WHERE a.asset_id = ${S}`)
  }
  const done = [
    ...stmts.map((s) => rawStatement(db, s)),
    // 7. new-device alerts the merge closed as copies are open again
    ...(j.newDevicesOpen.length ? [db.update(events).set({ status: 'open', resolvedAt: null, resolutionNote: null, updatedAt: stamp })
      .where(and(inJson(events.eventId, j.newDevicesOpen), eq(events.status, 'resolved'), csLike(events.resolutionNote, 'Merged:%')))] : []),
    db.update(assetMerges).set({ undoneAt: stamp, undoneBy: userId }).where(and(eq(assetMerges.mergeId, m.mergeId))),
    db.insert(auditLogs).values({
      userId, tenantId: m.tenantId, actionType: 'asset.merge_undo', targetEntity: m.survivorId,
      previousState: { merge_id: m.mergeId, merged_at: m.mergedAt }, newState: { restored: m.loserIds, fields_reverted: cols },
    }),
  ]
  await db.batch(done as unknown as Parameters<typeof db.batch>[0])
  return { restored: m.loserIds as string[], fieldsReverted: cols }
}
