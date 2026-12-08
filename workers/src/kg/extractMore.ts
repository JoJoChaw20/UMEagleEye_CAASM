/**
 * kg/extractMore.ts — extractors added for the chatbot knowledge expansion: where an asset was seen,
 * how it was identified, drift history and the discovery sensors. Pure functions, same rules as extract.ts
 * (a row with no tenant produces nothing; only the fields named here are read).
 */
import { clip, type GraphDelta, type KgNode, type Row } from './extract'
import { identify } from '../lib/identification'

const EMPTY: GraphDelta = { nodes: [], edges: [] }

function node(tenantId: string, key: string, type: string, title: string, body: string, props: Record<string, unknown>): KgNode {
  return { key, tenantId, visibility: 'company', roleGroup: 'analyst', type, title: clip(title, 300) || key, body, props }
}

const iso = (v: unknown): string | null => {
  if (v == null) return null
  const d = new Date(v as string)
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}

const KIND_LABEL: Record<string, string> = { azure: 'Azure', aws: 'AWS', snipeit: 'Snipe-IT', snipe_it: 'Snipe-IT' }
const kindLabel = (k: string) => KIND_LABEL[k.toLowerCase()] ?? k

/** Wraps the asset extractor: adds the "Seen by" sources and the identification result to an asset node. */
export function withAssetExtras(base: (r: Row) => GraphDelta): (r: Row) => GraphDelta {
  return (r) => {
    const d = base(r)
    if (!d.nodes.some(n => n.type === 'asset')) return d
    const seenBy = (Array.isArray(r.seen_by) ? r.seen_by as Row[] : []).slice(0, 20).map(s => ({
      kind: clip(s?.kind, 40), ref: clip(s?.ref, 100), lastSeen: iso(s?.last_seen),
    })).filter(s => s.kind)
    const idn = identify({
      hostname: r.hostname, mac: r.mac_address, macVendor: r.hardware_vendor, osInfo: r.os_info,
      deviceType: r.device_type, deviceTypeSource: r.device_type_source, inventory: r.id_inventory,
    })
    const identified = {
      type: idn.type?.value ?? null, vendor: idn.vendor?.value ?? null, model: idn.model_name?.value ?? null,
      os: idn.os?.value ?? null, confidence: idn.confidence ?? null,
    }
    const seenText = seenBy.length
      ? `Seen by: ${seenBy.map(s => (s.kind === 'agent' || !s.ref ? (s.kind === 'agent' ? 'agent' : kindLabel(s.kind)) : `${s.ref} (${kindLabel(s.kind)})`)).join(', ')}.`
      : ''
    const idText = identified.type || identified.vendor
      ? `Identified as ${identified.type ?? 'device'}${identified.vendor ? ` by ${identified.vendor}` : ''}${identified.model ? `, model ${identified.model}` : ''}, confidence ${identified.confidence ?? 'unknown'}.`
      : ''
    return {
      ...d,
      nodes: d.nodes.map(n => (n.type === 'asset'
        ? { ...n, body: [n.body, seenText, idText].filter(Boolean).join(' '), props: { ...n.props, seenBy, identified } }
        : n)),
    }
  }
}

export function extractDrift(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `drift:${r.drift_id}`
  const assetKey = `asset:${r.asset_id}`
  const at = iso(r.detected_at)
  const from = clip(r.from_value, 200)
  const to = clip(r.to_value, 200)
  const field = clip(r.field, 60)
  const source = clip(r.source, 60)
  const outcome = clip(r.outcome, 60)
  const body = `${r.hostname || r.ip_address || 'A device'} changed ${field} from "${from}" to "${to}". Source: ${source || 'unknown'}. Outcome: ${outcome || 'none'}.${at ? ` At ${at}.` : ''}`
  return {
    nodes: [node(r.tenant_id, key, 'drift', `${r.hostname || r.ip_address || 'unknown device'} ${field} changed`, body, { field, from, to, source, outcome, at, assetKey })],
    edges: [{ from: key, to: assetKey, relation: 'DRIFT_OF', tenantId: r.tenant_id }],
  }
}

export function extractSensors(r: Row): GraphDelta {
  const sensors: Row[] = Array.isArray(r.sensors) ? r.sensors : []
  if (!r.tenant_id || sensors.length === 0) return EMPTY
  const key = `sensors:${r.tenant_id}`
  const list = sensors.slice(0, 100)
  const body = list.map(s => `Network ${clip(s.network, 60)} is scanned by sensor ${clip(s.agent_name, 100) || 'unnamed'}${s.manual ? ' (set by hand)' : ''}.`).join('\n')
  return {
    nodes: [node(r.tenant_id, key, 'sensor', 'Discovery sensors', body, {
      sensors: list.map(s => ({ network: clip(s.network, 60), agentId: clip(s.agent_id, 60), agentName: clip(s.agent_name, 100), manual: Boolean(s.manual) })),
    })],
    edges: list.filter(s => s.agent_id).map(s => ({ from: key, to: `agent:${s.agent_id}`, relation: 'SENSOR_AGENT', tenantId: r.tenant_id })),
  }
}
