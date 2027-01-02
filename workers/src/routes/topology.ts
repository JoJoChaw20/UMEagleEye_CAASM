import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, eq, isNull, sql } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb, type DB } from '../db/client'
import { inJson, jsonChunks, jx, newId, rawStatement } from '../db/d1Sql'
import { topologyNodes, assets, tenants } from '../db/schema.d1'

const router = new Hono<{ Bindings: Env }>()

// ── Types ─────────────────────────────────────────────────────────
type NodeType = 'gateway' | 'router' | 'switch' | 'access_point' | 'host'

interface TreeNode {
  node_id: string
  label: string | null
  node_type: string
  layer: number
  asset_id: string | null
  metadata: unknown
  children: TreeNode[]
}

// ── Asset classification ──────────────────────────────────────────
// Rules (priority order):
//   network + internet_facing            → gateway   L1
//   network + fw-/gw- prefix (internal)  → router    L2
//   network + core-sw/core-router prefix → switch    L2
//   network + router/lab-router keyword  → router    L2
//   network + dist-sw prefix             → switch    L3
//   network + wifi/ap- keyword           → access_point L3
//   network (default)                    → switch    L3
//   server + internet_facing             → host      L2  (DMZ)
//   server                               → host      L4
//   workstation                          → host      L5
//   iot                                  → host      L6
export function classifyAsset(asset: typeof assets.$inferSelect): { nodeType: NodeType; layer: number } {
  const h = (asset.hostname ?? '').toLowerCase()
  const dt = asset.deviceType

  if (dt === 'network') {
    if (asset.isInternetFacing)                              return { nodeType: 'gateway',      layer: 1 }
    if (/^(fw|gw|firewall)[-_]/.test(h))                    return { nodeType: 'router',       layer: 2 }
    if (/(core[-_])(sw|switch|router|rtr)/.test(h))         return { nodeType: 'switch',       layer: 2 }
    if (/(^router[-_]|^rtr[-_]|lab[-_]router)/.test(h))    return { nodeType: 'router',       layer: 2 }
    if (/(dist[-_])(sw|switch|router)/.test(h))             return { nodeType: 'switch',       layer: 3 }
    if (/(wifi|^ap[-_]|wap[-_]|access[-_]?point)/.test(h)) return { nodeType: 'access_point', layer: 4 }
    return { nodeType: 'switch', layer: 3 }
  }

  if (dt === 'server')      return { nodeType: 'host', layer: asset.isInternetFacing ? 2 : 4 }
  if (dt === 'workstation') return { nodeType: 'host', layer: 5 }
  if (dt === 'iot' || dt === 'mobile') return { nodeType: 'host', layer: 6 }
  return { nodeType: 'host', layer: 4 }
}

function getSubnet(ip: string): string {
  return ip.split('.').slice(0, 3).join('.')
}

// ── Parent resolution ─────────────────────────────────────────────
interface FlatNode {
  nodeId: string
  nodeType: NodeType
  layer: number
  ip: string
  subnet: string
}

// Type preference: closer to a physical switch is better for hosts
const TYPE_SCORE: Record<string, number> = { switch: 4, router: 3, gateway: 2, access_point: 2, host: 0 }
// Infrastructure node types (what classifyAsset marks as device_type = network).
// Only these may be parented ACROSS subnets, and only to each other.
const INFRA_NODE_TYPES = new Set<NodeType>(['gateway', 'router', 'switch', 'access_point'])

// Same IPv4 /16 (first two octets match). Non-IPv4 on either side → false, so a
// cross-subnet link is only drawn when there is address evidence they're related.
function sameSixteen(a: string, b: string): boolean {
  const re = /^\d{1,3}(\.\d{1,3}){3}$/
  if (!re.test(a) || !re.test(b)) return false
  const pa = a.split('.'), pb = b.split('.')
  return pa[0] === pb[0] && pa[1] === pb[1]
}

export interface ResolvedParents { primary: string | null; all: string[] }

// Returns the PRIMARY parent (the single parent_node_id stored in the tree) and ALL
// parents to draw edges to — the primary plus every candidate TIED with it (same best
// type score AND layer): an end host links to every equal-level gateway/switch of its
// subnet (primary + backups), not just one. Pure.
export function resolveParents(node: FlatNode, others: FlatNode[]): ResolvedParents {
  // Step 1: same /24, strictly lower layer — for EVERY node. Order: best type score,
  // then closest (highest) layer, then lowest IP (deterministic primary).
  const sub = others
    .filter(n => n.subnet === node.subnet && n.layer < node.layer)
    .sort((a, b) =>
      (TYPE_SCORE[b.nodeType] ?? 0) - (TYPE_SCORE[a.nodeType] ?? 0) ||
      b.layer - a.layer ||
      ipToNum(a.ip) - ipToNum(b.ip))
  if (sub.length > 0) {
    const best = sub[0]!
    const tied = sub.filter(c => (TYPE_SCORE[c.nodeType] ?? 0) === (TYPE_SCORE[best.nodeType] ?? 0) && c.layer === best.layer)
    return { primary: best.nodeId, all: tied.map(c => c.nodeId) }
  }

  // Cross-subnet fallback: INFRASTRUCTURE only, and only WITHIN the same IPv4 /16.
  // A non-infra node (server/workstation/iot/unknown) with no same-subnet infra parent
  // stays a ROOT (no parent, no edge). Same tie rule applies here within the /16.
  if (!INFRA_NODE_TYPES.has(node.nodeType)) return { primary: null, all: [] }
  // Only the immediately-higher tier (layer - 1) within the same /16 — a core above its
  // distribution switches. There is deliberately NO "any lower layer" fallback: it
  // bridged non-adjacent tiers (e.g. a subnet's switch to an unrelated gateway of a
  // sibling /24 in the same /16) with no evidence. Lowest IP is the primary; a same-
  // type peer at that tier is a tied (redundant) parent.
  const pool = others
    .filter(n => INFRA_NODE_TYPES.has(n.nodeType) && n.layer === node.layer - 1 && sameSixteen(node.ip, n.ip))
    .sort((a, b) => ipToNum(a.ip) - ipToNum(b.ip))
  if (pool.length === 0) return { primary: null, all: [] }
  const best = pool[0]!
  const tied = pool.filter(c => (TYPE_SCORE[c.nodeType] ?? 0) === (TYPE_SCORE[best.nodeType] ?? 0))
  return { primary: best.nodeId, all: tied.map(c => c.nodeId) }
}

// The single tree parent (topology_nodes.parent_node_id) — the deterministic primary.
export function resolveParent(node: FlatNode, others: FlatNode[]): string | null {
  return resolveParents(node, others).primary
}

// Numeric IP for deterministic tie-breaks (shared by resolveParent + buildTree sort).
function ipToNum(ip: string): number {
  return ip.split('.').reduce((acc, oct) => acc * 256 + (parseInt(oct, 10) || 0), 0)
}

// ── Build tree from flat rows ─────────────────────────────────────
function buildTree(rows: typeof topologyNodes.$inferSelect[]): TreeNode[] {
  const nodeMap = new Map<string, TreeNode>()
  for (const row of rows) {
    nodeMap.set(row.nodeId, {
      node_id: row.nodeId,
      label: row.label,
      node_type: row.nodeType,
      layer: row.layer,
      asset_id: row.assetId,
      metadata: row.metadata,
      children: [],
    })
  }
  const roots: TreeNode[] = []
  for (const row of rows) {
    const node = nodeMap.get(row.nodeId)!
    if (!row.parentNodeId) {
      roots.push(node)
    } else {
      const parent = nodeMap.get(row.parentNodeId)
      if (parent) parent.children.push(node)
      else roots.push(node)
    }
  }
  function ipToNum(ip: string): number {
    return ip.split('.').reduce((acc, oct) => acc * 256 + parseInt(oct, 10), 0)
  }

  // Sort children by layer then IP address ascending
  function sortTree(nodes: TreeNode[]): void {
    nodes.sort((a, b) => {
      if (a.layer !== b.layer) return a.layer - b.layer
      const aIp = (a.metadata as { ip_address?: string })?.ip_address ?? ''
      const bIp = (b.metadata as { ip_address?: string })?.ip_address ?? ''
      return ipToNum(aIp) - ipToNum(bIp)
    })
    for (const n of nodes) sortTree(n.children)
  }
  sortTree(roots)
  return roots
}

/** D1 allows 1000 queries per request. A rebuild needs 1 DELETE + one INSERT per jsonChunks chunk (many nodes each, see insertNodes), so this cap is
 *  reached only by an enormous tenant: the stepwise path is a theoretical safeguard, not the usual case. */
const MAX_BATCH_STATEMENTS = 800

/** The tenant's topology built again from all its devices (My Assets and Discovered alike: the
 *  Network page shows a device the moment an agent sees it). Returns the nodes created.
 *
 *  The old rows are replaced in ONE db.batch (D1 runs a batch as a single transaction): the DELETE and every INSERT chunk
 *  commit together or not at all, so a D1 reset or a cancelled waitUntil leaves the whole old topology or the whole new
 *  one, never a tenant with none. kg triggers still fire once per deleted and inserted row, as before.
 *  In the theoretical case of more statements than the cap, the stepwise path never leaves the tenant empty (see replaceStepwise). */
export async function rebuildTopology(
  db: ReturnType<typeof getDb>, tenantId: string, opts: { maxBatchStatements?: number } = {},
): Promise<number> {
  const cap = opts.maxBatchStatements ?? MAX_BATCH_STATEMENTS
  const tenantAssets = await db.select().from(assets).where(eq(assets.tenantId, tenantId))
  const del = db.delete(topologyNodes).where(eq(topologyNodes.tenantId, tenantId))
  const built = buildNodeRows(tenantAssets, tenantId)
  if (built.length === 0) { await del; return 0 }
  const inserts = insertNodes(db, built)
  if (1 + inserts.length <= cap) {
    await db.batch([del, ...inserts] as unknown as Parameters<typeof db.batch>[0])
    return built.length
  }
  return replaceStepwise(db, tenantAssets, tenantId, cap)
}

/** Over-cap path: the new rows reuse the node id the device already has (new id for a new device) and are upserted in
 *  batches under the cap; the LAST batch deletes the tenant's rows that are not in the new set. Every batch is atomic and
 *  the tenant always has a topology: the old one, then old and new mixed by device, then the new one. */
async function replaceStepwise(db: DB, tenantAssets: (typeof assets.$inferSelect)[], tenantId: string, cap: number): Promise<number> {
  const existing = await db.select({ nodeId: topologyNodes.nodeId, assetId: topologyNodes.assetId })
    .from(topologyNodes).where(eq(topologyNodes.tenantId, tenantId))
  const idByAsset = new Map(existing.filter(e => e.assetId).map(e => [e.assetId as string, e.nodeId]))
  const rows = buildNodeRows(tenantAssets, tenantId, a => idByAsset.get(a.assetId))
  const upserts = insertNodes(db, rows, true)
  const keep = rawStatement(db, sql`
    DELETE FROM topology_nodes WHERE tenant_id = ${tenantId}
      AND node_id NOT IN (SELECT value FROM json_each(${JSON.stringify(rows.map(r => r.nodeId))}))`)
  const size = Math.max(1, cap - 1)
  for (let i = 0; i < upserts.length; i += size) {
    const part = upserts.slice(i, i + size)
    const last = i + size >= upserts.length
    await db.batch((last ? [...part, keep] : part) as unknown as Parameters<typeof db.batch>[0])
  }
  return rows.length
}

// ── Infer topology for a single tenant's assets ───────────────────
export async function inferForTenant(
  db: ReturnType<typeof getDb>,
  allAssets: (typeof assets.$inferSelect)[],
  tenantId: string | null,
): Promise<number> {
  const rows = buildNodeRows(allAssets, tenantId)
  if (rows.length === 0) return 0
  await db.batch(insertNodes(db, rows) as unknown as Parameters<typeof db.batch>[0])
  return rows.length
}

/** The rows to write for the assets that have an address (a listed-only asset has none yet). */
function buildNodeRows(
  allAssets: (typeof assets.$inferSelect)[], tenantId: string | null,
  idFor: (a: typeof assets.$inferSelect) => string | undefined = () => undefined,
): NodeRow[] {
  const tenantAssets = allAssets.filter((a): a is typeof a & { ipAddress: string } => !!a.ipAddress)
  if (tenantAssets.length === 0) return []

  // The nodes get their ids here, so each is written once with its parent (no insert, read back, update round trip)
  const nodes = tenantAssets.map(asset => {
    const { nodeType, layer } = classifyAsset(asset)
    return { nodeId: idFor(asset) ?? newId(), asset, nodeType, layer }
  })
  const flatNodes: FlatNode[] = nodes.map(n => ({
    nodeId: n.nodeId, nodeType: n.nodeType, layer: n.layer, ip: n.asset.ipAddress, subnet: getSubnet(n.asset.ipAddress),
  }))
  const parentOf = new Map<string, string>()
  for (const node of flatNodes) {
    if (node.layer === 1) continue // gateways have no parent
    const parentId = resolveParent(node, flatNodes.filter(n => n.nodeId !== node.nodeId))
    if (parentId) parentOf.set(node.nodeId, parentId)
  }

  // One INSERT ... SELECT per few hundred nodes, the rows as one JSON parameter each (D1 binds 100 values a statement and
  // counts every statement of a batch toward its 1000 queries a request): 560 nodes are two statements.
  return nodes.map(({ nodeId, asset, nodeType, layer }) => ({
    nodeId, assetId: asset.assetId, tenantId, parentNodeId: parentOf.get(nodeId) ?? null, nodeType, layer,
    label: asset.hostname ?? asset.ipAddress,
    metadata: JSON.stringify({
      ip_address: asset.ipAddress,
      device_type: asset.deviceType,
      criticality_score: asset.criticalityScore,
      is_internet_facing: asset.isInternetFacing,
    }),
  }))
}

interface NodeRow {
  nodeId: string; assetId: string | null; tenantId: string | null; parentNodeId: string | null
  nodeType: string; layer: number; label: string | null; metadata: string
}
function insertNodes(db: DB, rows: NodeRow[], upsert = false) {
  const onConflict = upsert ? sql.raw(`WHERE true ON CONFLICT(node_id) DO UPDATE SET asset_id = excluded.asset_id,
    tenant_id = excluded.tenant_id, parent_node_id = excluded.parent_node_id, node_type = excluded.node_type,
    layer = excluded.layer, label = excluded.label, metadata = excluded.metadata,
    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')`) : sql.raw('')
  return jsonChunks(rows).map((chunk) => rawStatement(db, sql`
    INSERT INTO topology_nodes (node_id, asset_id, tenant_id, parent_node_id, node_type, layer, label, metadata)
    SELECT ${jx('nodeId')}, ${jx('assetId')}, ${jx('tenantId')}, ${jx('parentNodeId')}, ${jx('nodeType')}, ${jx('layer')}, ${jx('label')}, ${jx('metadata')}
    FROM json_each(${chunk}) j ${onConflict}`))
}

// ── GET / — Topology tree for current user ────────────────────────
// Superadmin: returns { tenant_trees: [{tenant_id, tenant_name, tree, node_count}] }
//             or { tree: [...] } when ?tenant_id= is specified
// Regular user: { tree: [...] }
router.get('/', authMiddleware, requireAction('network.view'), async (c) => {
  const db = getDb(c.env)
  const user = c.get('user')
  const tenantIdFilter = c.req.query('tenant_id')

  if (!user.tenantId && user.role !== 'superadmin') return c.json({ tree: [] })

  // Single-tenant view (regular user or superadmin with filter)
  if (user.role !== 'superadmin' || tenantIdFilter) {
    // tenant_id is the platform superadmin's filter; everyone else gets their own tenant
    const scopedId = user.role === 'superadmin' ? tenantIdFilter! : user.tenantId!
    const rows = await db.select().from(topologyNodes).where(eq(topologyNodes.tenantId, scopedId))
    return c.json({ tree: buildTree(rows) })
  }

  // Superadmin all-tenant view
  const allRows = await db.select().from(topologyNodes)
  const allTenants = await db.select().from(tenants)
  const tenantNameMap = new Map(allTenants.map(t => [t.tenantId, t.name]))

  const byTenant = new Map<string, typeof allRows>()
  for (const row of allRows) {
    const key = row.tenantId ?? '__null__'
    if (!byTenant.has(key)) byTenant.set(key, [])
    byTenant.get(key)!.push(row)
  }

  const tenantTrees = []
  for (const [tid, rows] of byTenant.entries()) {
    if (tid === '__null__') continue // skip unassigned nodes
    const tree = buildTree(rows)
    function countNodes(nodes: TreeNode[]): number {
      return nodes.reduce((s, n) => s + 1 + countNodes(n.children), 0)
    }
    tenantTrees.push({
      tenant_id: tid,
      tenant_name: tenantNameMap.get(tid) ?? 'Unknown',
      node_count: countNodes(tree),
      tree,
    })
  }

  // Sort tenants alphabetically
  tenantTrees.sort((a, b) => a.tenant_name.localeCompare(b.tenant_name))

  return c.json({ tree: [], tenant_trees: tenantTrees })
})

// ── POST /nodes — Create topology nodes manually ──────────────────
const MAX_MANUAL_NODES = 5000

/** The first asset or parent node id in `nodes` that is not the tenant's (or does not exist), or null. */
async function foreignRefs(
  db: DB, tenantId: string, nodes: { asset_id?: string; parent_node_id?: string }[],
): Promise<string | null> {
  const owned = async (ids: string[], table: 'asset' | 'node'): Promise<string | null> => {
    const want = [...new Set(ids)]
    if (want.length === 0) return null
    // the ids travel as one JSON parameter (db/d1Sql.ts inJson), so a large request is still one statement
    const rows = table === 'asset'
      ? await db.select({ id: assets.assetId }).from(assets).where(and(inJson(assets.assetId, want), eq(assets.tenantId, tenantId)))
      : await db.select({ id: topologyNodes.nodeId }).from(topologyNodes)
        .where(and(inJson(topologyNodes.nodeId, want), eq(topologyNodes.tenantId, tenantId)))
    const found = new Set(rows.map((r) => r.id))
    return want.find((id) => !found.has(id)) ?? null
  }
  const asset = await owned(nodes.flatMap((n) => (n.asset_id ? [n.asset_id] : [])), 'asset')
  if (asset) return `device ${asset}`
  const parent = await owned(nodes.flatMap((n) => (n.parent_node_id ? [n.parent_node_id] : [])), 'node')
  return parent ? `parent node ${parent}` : null
}
router.post(
  '/nodes',
  authMiddleware,
  requireAction('topology.edit'),
  zValidator('json', z.object({
    nodes: z.array(z.object({
      asset_id:       z.string().uuid().optional(),
      parent_node_id: z.string().uuid().optional(),
      node_type:      z.enum(['gateway', 'router', 'switch', 'access_point', 'host']),
      layer:          z.number().int().min(1).max(7).default(4),
      label:          z.string().max(100).optional(),
      metadata:       z.record(z.unknown()).optional(),
    })).max(MAX_MANUAL_NODES),
  })),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { nodes } = c.req.valid('json')

    if (!user.tenantId && user.role !== 'superadmin') {
      return c.json({ detail: 'User has no tenant assigned' }, 400)
    }

    // Only the caller's own devices and nodes: an asset id is unique across all topology nodes, so another
    // tenant's asset placed here would block that tenant's rebuild (the collision described at rebuild below).
    if (user.role !== 'superadmin') {
      const foreign = await foreignRefs(db, user.tenantId!, nodes)
      if (foreign) return c.json({ detail: `Not found in your organisation: ${foreign}` }, 404)
    }

    // The ids are made here, so the response needs no read back; one INSERT ... SELECT per few hundred nodes
    const created = nodes.map(n => ({
      nodeId:       newId(),
      tenantId:     user.tenantId ?? null,
      assetId:      n.asset_id ?? null,
      parentNodeId: n.parent_node_id ?? null,
      nodeType:     n.node_type,
      layer:        n.layer,
      label:        n.label ?? null,
      metadata:     JSON.stringify(n.metadata ?? {}),
    }))
    if (created.length) await db.batch(insertNodes(db, created) as unknown as Parameters<typeof db.batch>[0])

    return c.json({ nodes: created.map(n => ({ node_id: n.nodeId, label: n.label })) }, 201)
  }
)

// ── DELETE /nodes/:nodeId ─────────────────────────────────────────
router.delete(
  '/nodes/:nodeId',
  authMiddleware,
  requireAction('topology.edit'),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')
    const { nodeId } = c.req.param()

    const [node] = await db.select().from(topologyNodes).where(eq(topologyNodes.nodeId, nodeId)).limit(1)
    if (!node) return c.json({ detail: 'Node not found' }, 404)
    if (user.role !== 'superadmin' && node.tenantId !== user.tenantId) {
      return c.json({ detail: 'Forbidden' }, 403)
    }

    await db.delete(topologyNodes).where(eq(topologyNodes.nodeId, nodeId))
    return c.json({ ok: true })
  }
)

/** Every tenant's topology rebuilt (each atomically, see rebuildTopology: a tenant with no addressable device ends empty).
 *  Rows of no tenant are removed FIRST: they are nobody's topology, so removing them cannot empty a tenant, and a legacy one holding
 *  a device's asset_id would otherwise violate the unique asset_id index when that device's tenant is rebuilt. If a rebuild then
 *  fails, only these orphans are gone: every tenant keeps its old topology. */
export async function rebuildAllTopologies(db: ReturnType<typeof getDb>): Promise<{ totalNodes: number; tenantsProcessed: number }> {
  let totalNodes = 0
  let tenantsProcessed = 0
  await db.delete(topologyNodes).where(isNull(topologyNodes.tenantId))
  for (const tenant of await db.select().from(tenants)) {
    const count = await rebuildTopology(db, tenant.tenantId)
    if (count > 0) tenantsProcessed++
    totalNodes += count
  }
  return { totalNodes, tenantsProcessed }
}

// ── POST /infer — Rebuild topology from assets ────────────────────
router.post(
  '/infer',
  authMiddleware,
  requireAction('topology.edit'),
  async (c) => {
    const db = getDb(c.env)
    const user = c.get('user')

    if (!user.tenantId && user.role !== 'superadmin') {
      return c.json({ detail: 'User has no tenant assigned' }, 400)
    }

    let totalNodes = 0
    let tenantsProcessed = 0

    if (user.role === 'superadmin') {
      ;({ totalNodes, tenantsProcessed } = await rebuildAllTopologies(db))
    } else {
      totalNodes = await rebuildTopology(db, user.tenantId!)
      tenantsProcessed = 1
    }

    return c.json({
      nodes_created: totalNodes,
      tenants_processed: tenantsProcessed,
      message: `Topology inferred: ${totalNodes} nodes across ${tenantsProcessed} tenant(s)`,
    })
  }
)

export default router
