// Undo merge, the database side (rules in lib/mergeUndo.ts). Before a merge, ONE query reads its journal:
// the copies as rows (to_jsonb), each row the merge will move with the asset it belongs to, the rows it
// will delete, and the survivor. The journal is written FIRST in the merge's own batch, and the survivor
// as it is after the merge LAST, so a merge and its journal are one transaction. Undo is one read and
// one batch: the copies go back with the same ids, their rows move home (only rows still on the
// survivor), deleted rows come back (never over a row that exists), and the survivor's fields go back
// where nobody changed them since.
// Not restored: the installed-software list of a copy that was not kept (its agent's next inventory
// sends it again) and alerts closed by retention since. Kept MERGE_UNDO_DAYS (services/retention.ts).
import { and, eq, sql, type SQL } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { assetMerges, auditLogs } from '../db/schema.d1'
import { survivorRevert } from '../lib/mergeUndo'

type Db = ReturnType<typeof getDb>
type Pair = [string, string]          // [row id, the asset it belonged to]
type Row = Record<string, unknown>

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

const ids = (list: readonly string[]) => sql`(${sql.join(list.map((id) => sql`${id}::uuid`), sql`, `)})`
const agg = (expr: string, from: string, where: SQL) => sql`(SELECT coalesce(jsonb_agg(${sql.raw(expr)}), '[]'::jsonb) FROM ${sql.raw(from)} t WHERE ${where})`
const pairs = (table: string, pk: string, col: string, where: SQL) => agg(`jsonb_build_array(t.${pk}, t.${col})`, table, where)
const rows = (table: string, where: SQL) => agg('to_jsonb(t)', table, where)

/**
 * The journal of a merge, read just before it. keepSoftwareOf: the asset whose software list the merge
 * keeps (lib/merge.ts keepSoftware); ended: the address ids the plan ends.
 */
export async function readJournal(db: Db, survivorId: string, loserIds: string[], keepSoftwareOf: string, ended: string[]): Promise<MergeJournal> {
  const L = ids(loserIds)
  const A = ids([survivorId, ...loserIds])
  const S = sql`${survivorId}::uuid`
  // the same conditions as the merge's moves (routes/assets.ts mergeOpToStmts)
  const findingDup = sql`EXISTS (SELECT 1 FROM cve_findings s WHERE s.asset_id = ${S} AND s.cve_id = t.cve_id
    AND s.package_name = t.package_name AND s.package_version = t.package_version)`
  const identifierDup = sql`EXISTS (SELECT 1 FROM asset_identifiers b WHERE b.kind = t.kind AND b.value = t.value
    AND b.identifier_id <> t.identifier_id AND (b.asset_id = ${S} OR (b.asset_id IN ${L} AND b.identifier_id < t.identifier_id)))`
  const loserNodes = sql`(SELECT n.node_id FROM topology_nodes n WHERE n.asset_id IN ${L})`
  const m = (k: MovedTable, where: SQL) => pairs(MOVED[k][0], MOVED[k][1], MOVED[k][2], where)
  const res = await db.execute(sql`SELECT
    (SELECT to_jsonb(t) FROM assets t WHERE t.asset_id = ${S}) AS survivor,
    ${rows('assets', sql`t.asset_id IN ${L}`)} AS losers,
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
    ${m('software', keepSoftwareOf === survivorId ? sql`false` : sql`t.asset_id = ${keepSoftwareOf}::uuid`)} AS software,
    ${m('topology', sql`t.asset_id IN ${L}`)} AS topology,
    ${m('drift', sql`t.asset_id IN ${L}`)} AS drift,
    ${rows('cve_findings', sql`t.asset_id IN ${L} AND ${findingDup}`)} AS d_findings,
    ${rows('asset_identifiers', sql`t.asset_id IN ${L} AND ${identifierDup}`)} AS d_identifiers,
    ${rows('asset_sources', sql`t.asset_id IN ${L}`)} AS d_sources,
    ${rows('duplicate_dismissals', sql`t.asset_a IN ${L} OR t.asset_b IN ${L}`)} AS d_dismissals,
    ${rows('asset_relationships', sql`t.source_asset_id IN ${L} OR t.target_asset_id IN ${L}`)} AS d_relationships,
    ${rows('topology_nodes', sql`t.asset_id IN ${A}`)} AS d_topology,
    ${rows('asset_sources', sql`t.asset_id = ${S}`)} AS survivor_sources,
    ${agg('jsonb_build_array(t.node_id, t.parent_node_id)', 'topology_nodes', sql`t.parent_node_id IN ${loserNodes}`)} AS children,
    ${agg('t.event_id', 'events', sql`t.asset_id IN ${A} AND t.event_type = 'new_device' AND t.status IN ('open', 'in_progress')`)} AS new_devices`)
  const r = res.rows[0] as Record<string, unknown>
  const list = <T>(k: string) => (r[k] ?? []) as T[]
  return {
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
    last: db.update(assetMerges).set({ survivorAfter: sql`(SELECT to_jsonb(a) FROM assets a WHERE a.asset_id = ${p.survivorId}::uuid)` })
      .where(eq(assetMerges.mergeId, p.mergeId)),
  }
}

/** Undo one merge (its row from asset_merges; undoRefusal already checked). One read, one batch. */
export async function undoMerge(db: Db, m: typeof assetMerges.$inferSelect, userId: string): Promise<{ restored: string[]; fieldsReverted: string[] }> {
  const j = m.journal as MergeJournal
  const S = sql`${m.survivorId}::uuid`
  const cur = await db.execute(sql`SELECT to_jsonb(a) AS row FROM assets a WHERE a.asset_id = ${S}`)
  const current = (cur.rows[0] as { row?: Row } | undefined)?.row ?? {}
  const revert = survivorRevert(j.survivor, (m.survivorAfter ?? {}) as Row, current)
  const json = (v: unknown) => sql`${JSON.stringify(v)}::jsonb`
  const stmts: SQL[] = []

  // 1. the copies, with their own ids (FKs of everything below point at them)
  if (j.losers.length) stmts.push(sql`INSERT INTO assets SELECT * FROM jsonb_populate_recordset(NULL::assets, ${json(j.losers)}) ON CONFLICT DO NOTHING`)
  // 2. their rows back home, only the ones still on the survivor
  for (const [k, list] of Object.entries(j.moved) as [MovedTable, Pair[]][]) {
    if (!list.length) continue
    const [table, pk, col] = MOVED[k]
    const recs = list.map(([i, a]) => ({ i, a }))
    stmts.push(sql`UPDATE ${sql.raw(table)} t SET ${sql.raw(col)} = x.a FROM jsonb_to_recordset(${json(recs)}) AS x(i uuid, a uuid)
      WHERE t.${sql.raw(pk)} = x.i AND t.${sql.raw(col)} = ${S}`)
  }
  // 3. addresses the merge ended are current again, unless another device holds that address now
  if (j.ended.length) {
    stmts.push(sql`UPDATE asset_addresses t SET ended_at = NULL WHERE t.address_id IN ${sql`(${sql.join(j.ended.map((i) => sql`${i}::uuid`), sql`, `)})`}
      AND t.ended_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM asset_addresses o WHERE o.ended_at IS NULL AND o.address_id <> t.address_id
        AND o.tenant_id IS NOT DISTINCT FROM t.tenant_id AND o.network_key = t.network_key AND o.ip_address = t.ip_address)`)
  }
  // 4. relationships the merge re-pointed go back to the copy (where that edge is free)
  const rels = j.deleted.asset_relationships
  if (rels.length) {
    stmts.push(sql`UPDATE asset_relationships t SET source_asset_id = x.source_asset_id, target_asset_id = x.target_asset_id
      FROM jsonb_to_recordset(${json(rels)}) AS x(relationship_id uuid, source_asset_id uuid, target_asset_id uuid, relationship_type text)
      WHERE t.relationship_id = x.relationship_id AND NOT EXISTS (SELECT 1 FROM asset_relationships o WHERE o.relationship_id <> t.relationship_id
        AND o.source_asset_id = x.source_asset_id AND o.target_asset_id = x.target_asset_id AND o.relationship_type::text = x.relationship_type)`)
  }
  // 5. rows the merge deleted come back, never over a row that exists
  for (const [k, list] of Object.entries(j.deleted) as [DeletedTable, Row[]][]) {
    if (!list.length) continue
    const table = DELETED[k]
    stmts.push(sql`INSERT INTO ${sql.raw(table)} SELECT * FROM jsonb_populate_recordset(NULL::${sql.raw(table)}, ${json(list)}) ON CONFLICT DO NOTHING`)
  }
  if (j.topologyChildren.length) {
    const recs = j.topologyChildren.map(([i, p]) => ({ i, p }))
    stmts.push(sql`UPDATE topology_nodes t SET parent_node_id = x.p FROM jsonb_to_recordset(${json(recs)}) AS x(i uuid, p uuid)
      WHERE t.node_id = x.i AND EXISTS (SELECT 1 FROM topology_nodes n WHERE n.node_id = x.p)`)
  }
  // 6. "Seen by": the survivor loses the sources only a copy had, and gets its first sightings back
  const before = j.survivorSources
  stmts.push(sql`DELETE FROM asset_sources s WHERE s.asset_id = ${S} AND NOT EXISTS (
    SELECT 1 FROM jsonb_to_recordset(${json(before)}) AS x(source_kind text, source_ref text) WHERE x.source_kind = s.source_kind AND x.source_ref = s.source_ref)`)
  if (before.length) {
    stmts.push(sql`UPDATE asset_sources s SET first_seen = x.first_seen FROM jsonb_to_recordset(${json(before)}) AS x(source_kind text, source_ref text, first_seen timestamptz)
      WHERE s.asset_id = ${S} AND s.source_kind = x.source_kind AND s.source_ref = x.source_ref`)
  }
  // 7. new-device alerts the merge closed as copies are open again
  if (j.newDevicesOpen.length) {
    stmts.push(sql`UPDATE events SET status = 'open', resolved_at = NULL, resolution_note = NULL, updated_at = now()
      WHERE event_id IN ${sql`(${sql.join(j.newDevicesOpen.map((i) => sql`${i}::uuid`), sql`, `)})`} AND status = 'resolved' AND resolution_note LIKE 'Merged:%'`)
  }
  // 8. the survivor's fields nobody changed since
  const cols = Object.keys(revert)
  if (cols.length) {
    const set = sql.join(cols.map((c) => sql.raw(`"${c}" = r."${c}"`)), sql`, `)
    stmts.push(sql`UPDATE assets a SET ${set}, updated_at = now() FROM jsonb_populate_record(NULL::assets, ${json({ ...current, ...revert })}) r WHERE a.asset_id = ${S}`)
  }
  const done = [
    ...stmts.map((s) => db.execute(s)),
    db.update(assetMerges).set({ undoneAt: new Date(), undoneBy: userId }).where(and(eq(assetMerges.mergeId, m.mergeId))),
    db.insert(auditLogs).values({
      userId, tenantId: m.tenantId, actionType: 'asset.merge_undo', targetEntity: m.survivorId,
      previousState: { merge_id: m.mergeId, merged_at: m.mergedAt }, newState: { restored: m.loserIds, fields_reverted: cols },
    }),
  ]
  await db.batch(done as unknown as Parameters<typeof db.batch>[0])
  return { restored: m.loserIds, fieldsReverted: cols }
}
