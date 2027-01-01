// FROZEN COPY of the Postgres graph SQL, taken verbatim from git 698cc2e~1 (the commit before the graph queries moved to D1):
// the SOURCES queries (kg/sync.ts), accessSql (kg/access.ts), keywordQuery and the keyword and semantic SELECTs (kg/retrieve.ts).
// FOR MEASUREMENT TOOLS ONLY (scripts/d1/kgParity.ts, scripts/d1/probe.ts): they run it on a read-only Neon snapshot to compare
// with the D1 port. Worker code must never import it, and it must not be edited to follow the Worker: it is the reference.
// Only the type names and the extract field of each SOURCES entry (a function, not SQL) differ from the originals.
export interface SourcePg { prefix: string; pk: string; sql: string }

const STOP = new Set(('a an and are as at be but by can could did do does for from had has have how i in is it its me my of on or our '
  + 'please show should tell than that the their them there these they this to us was we were what when where which who why will with would you your').split(' '))

/** A tsquery matching any meaningful word of the question, or null when there is none. */
export function keywordQueryPg(text: string): string | null {
  // A path such as /api/v1/assets is one token in the index, so it is searched whole, and word by word too.
  const words = [...new Set((text.toLowerCase().match(/[\w.\/-]+/g) ?? [])
    .map(w => w.replace(/^[.-]+|[.\/-]+$/g, ''))
    .flatMap(w => (w.includes('/') ? [w, ...w.split('/')] : [w]))
    .filter(w => w.length > 1 && !STOP.has(w)))].slice(0, 24)
  return words.length ? words.map(w => `'${w}'`).join(' | ') : null
}

const ASSET_JOIN = `JOIN assets a ON a.asset_id = t.asset_id`

// Each query names its columns: this list is the allowlist of what can enter the graph.
export const SOURCES_PG: Record<string, SourcePg> = {
  assets: {
    prefix: 'asset', pk: 'asset_id',
    sql: `SELECT asset_id, tenant_id, hostname, ip_address, mac_address, owner, device_type, hardware_vendor, os_info,
            endpoint_inventory -> 'os' AS inv_os, criticality_score, posture_score, security_baseline_percent,
            (SELECT t.security_baseline_target FROM tenants t WHERE t.tenant_id = assets.tenant_id) AS security_baseline_target,
            is_internet_facing, internet_facing_override,
            source, in_my_assets, last_scanned,
            serial_number, model, asset_tag, location, department, tags, lifecycle, archived_at, inventory_collected_at, network_location,
            device_type_source,
            jsonb_build_object('os', endpoint_inventory -> 'os', 'hardware', endpoint_inventory -> 'hardware') AS id_inventory,
            (SELECT json_agg(json_build_object('kind', s.source_kind, 'ref', COALESCE(i.name, s.source_ref), 'last_seen', s.last_seen) ORDER BY s.last_seen DESC)
             FROM asset_sources s LEFT JOIN integrations i ON i.integration_id::text = s.source_ref AND i.tenant_id = assets.tenant_id
             WHERE s.asset_id = assets.asset_id) AS seen_by
          FROM assets WHERE asset_id = ANY($1::uuid[])`,
  },
  asset_addresses: {
    prefix: 'address', pk: 'address_id',
    sql: `SELECT address_id, asset_id, tenant_id, ip_address, mac_address, first_seen, last_seen, ended_at FROM asset_addresses WHERE address_id = ANY($1::uuid[])`,
  },
  asset_software: {
    prefix: 'software', pk: 'software_id',
    sql: `SELECT t.software_id, t.asset_id, t.name, t.version, t.publisher, a.tenant_id, a.hostname, a.ip_address
          FROM asset_software t ${ASSET_JOIN} WHERE t.software_id = ANY($1::uuid[])`,
  },
  asset_identifiers: {
    prefix: 'identifier', pk: 'identifier_id',
    sql: `SELECT identifier_id, asset_id, tenant_id, kind, value FROM asset_identifiers WHERE identifier_id = ANY($1::uuid[])`,
  },
  asset_relationships: {
    prefix: 'relationship', pk: 'relationship_id',
    sql: `SELECT t.relationship_id, t.source_asset_id, t.target_asset_id, t.relationship_type, t.confidence, s.tenant_id, d.tenant_id AS target_tenant_id,
            COALESCE(s.hostname, s.ip_address) AS source_label, COALESCE(d.hostname, d.ip_address) AS target_label
          FROM asset_relationships t JOIN assets s ON s.asset_id = t.source_asset_id JOIN assets d ON d.asset_id = t.target_asset_id
          WHERE t.relationship_id = ANY($1::uuid[]) AND s.tenant_id IS NOT DISTINCT FROM d.tenant_id`,
  },
  sboms: {
    prefix: 'sbom', pk: 'sbom_id',
    sql: `SELECT t.sbom_id, t.asset_id, t.format, t.tool_used, t.generated_at, a.tenant_id, a.hostname, a.ip_address
          FROM sboms t ${ASSET_JOIN} WHERE t.sbom_id = ANY($1::uuid[])`,
  },
  dependencies: {
    prefix: 'dependency', pk: 'dependency_id',
    sql: `SELECT t.dependency_id, t.asset_id, t.name, t.version, t.package_manager, a.tenant_id, a.hostname, a.ip_address
          FROM dependencies t ${ASSET_JOIN} WHERE t.dependency_id = ANY($1::uuid[])`,
  },
  events: {
    prefix: 'event', pk: 'event_id',
    sql: `SELECT t.event_id, t.asset_id, t.event_type, t.severity, t.details, t.composite_risk_score, t.timestamp, t.status, t.occurrences,
            a.tenant_id, a.hostname, a.ip_address,
            (SELECT json_agg(json_build_object('indicator_id', c.indicator_id, 'indicator_type', c.indicator_type, 'value', c.value, 'source', c.source, 'malware_family', c.malware_family))
             FROM event_cti_indicators j JOIN cti_indicators c ON c.indicator_id = j.indicator_id WHERE j.event_id = t.event_id) AS indicators
          FROM events t ${ASSET_JOIN} WHERE t.event_id = ANY($1::uuid[])`,
  },
  advisories: {
    prefix: 'advisory', pk: 'advisory_id',
    sql: `SELECT t.advisory_id, t.event_id, t.summary, t.recommended_action, t.status, t.created_at, e.severity, e.event_type, e.asset_id,
            a.tenant_id, a.hostname, a.ip_address
          FROM advisories t JOIN events e ON e.event_id = t.event_id JOIN assets a ON a.asset_id = e.asset_id
          WHERE t.advisory_id = ANY($1::uuid[])`,
  },
  // Plan A (2027-01-01): added on D1 only; Neon is read-only, so this is the shape it would have had there.
  playbook_runs: {
    prefix: 'fix_check', pk: 'run_id',
    sql: `SELECT t.run_id, t.tenant_id, t.playbook_id, t.playbook_name, t.target_id, t.event_id, t.asset_id, t.status, t.outcome, t.auto_started,
            t.started_at, t.completed_at, t.resurfaced_at, e.event_type, e.severity, e.details->>'cve_id' AS cve_id, e.details->>'port' AS port,
            a.hostname, a.ip_address
          FROM playbook_runs t LEFT JOIN events e ON e.event_id = t.event_id LEFT JOIN assets a ON a.asset_id = t.asset_id
          WHERE t.target_type = 'advisory' AND t.playbook_id <> 'mcp-fix' AND t.run_id = ANY($1::uuid[])`,
  },
  ti_events: {
    prefix: 'ti_event', pk: 'ti_event_id',
    sql: `SELECT ti_event_id, tenant_id, title, description, threat_level, status, malware_family FROM ti_events WHERE ti_event_id = ANY($1::uuid[])`,
  },
  agents: {
    prefix: 'agent', pk: 'agent_id',
    sql: `SELECT agent_id, tenant_id, name, status, gateway_ip, version, retired_at, host_asset_id, kind FROM agents WHERE agent_id = ANY($1::uuid[])`,
  },
  topology_nodes: {
    prefix: 'topology', pk: 'node_id',
    sql: `SELECT node_id, asset_id, tenant_id, parent_node_id, node_type, layer, label FROM topology_nodes WHERE node_id = ANY($1::uuid[])`,
  },
  network_links: {
    prefix: 'link', pk: 'link_id',
    sql: `SELECT link_id, tenant_id, a_name, a_port, a_asset_id, b_name, b_port, b_asset_id FROM network_links WHERE link_id = ANY($1::uuid[])`,
  },
  scan_results: {
    prefix: 'scan', pk: 'scan_id',
    sql: `SELECT scan_id, agent_id, tenant_id, scan_type, subnet, status, hosts_discovered, failure_reason, started_at FROM scan_results WHERE scan_id = ANY($1::uuid[])`,
  },
  posture_metrics: {
    prefix: 'posture_row', pk: 'snapshot_id',
    sql: `SELECT snapshot_id, tenant_id, overall_score, total_assets, total_critical_assets, open_critical_events, timestamp
          FROM posture_metrics WHERE snapshot_id = ANY($1::uuid[]) ORDER BY timestamp`,
  },
  asset_drift: {
    prefix: 'drift', pk: 'drift_id',
    sql: `SELECT t.drift_id, a.tenant_id, t.asset_id, a.hostname, a.ip_address, t.field, t.from_value, t.to_value, t.source, t.outcome, t.at AS detected_at
          FROM asset_drift t ${ASSET_JOIN} WHERE t.drift_id = ANY($1::uuid[])`,
  },
  discovery_sensors: {
    prefix: 'sensors', pk: 'tenant_id',
    sql: `SELECT ds.tenant_id, json_agg(json_build_object('network', ds.network, 'agent_id', ds.agent_id, 'agent_name', g.name, 'manual', ds.manual_agent_id IS NOT NULL)) AS sensors
          FROM discovery_sensors ds JOIN agents g ON g.agent_id = ds.agent_id AND g.tenant_id IS NOT DISTINCT FROM ds.tenant_id
          WHERE ds.tenant_id = ANY($1::uuid[]) GROUP BY ds.tenant_id`,
  },
  // The narratives (root_cause, consequences, chronology, containment, no_notice_reason, commissioner_ref) and
  // created_by are never read: only whether a reason for not notifying was recorded. events has no tenant_id,
  // so an event is joined only when its device belongs to the breach's company.
  breach_register: {
    prefix: 'breach', pk: 'breach_id',
    sql: `SELECT b.breach_id, b.tenant_id, b.asset_id, b.event_id, b.title, b.aware_at, b.occurred_at, b.data_types, b.sensitive,
            b.people_affected, b.records_affected, b.system_involved, b.harm_criteria, b.commissioner_notified_at, b.subjects_notified_at,
            (b.no_notice_reason IS NOT NULL AND btrim(b.no_notice_reason) <> '') AS notice_reason_recorded,
            a.hostname, a.ip_address, e.event_type
          FROM breach_register b
          LEFT JOIN assets a ON a.asset_id = b.asset_id AND a.tenant_id = b.tenant_id
          LEFT JOIN events e ON e.event_id = b.event_id AND EXISTS (SELECT 1 FROM assets ea WHERE ea.asset_id = e.asset_id AND ea.tenant_id = b.tenant_id)
          WHERE b.breach_id = ANY($1::uuid[])`,
  },
  // How each device was identified. Reads the asset row only: never an integration or its secret, settings or SNMP communities.
  asset_identification: {
    prefix: 'identification', pk: 'asset_id',
    sql: `SELECT asset_id, tenant_id, hostname, ip_address, mac_address, hardware_vendor, os_info, device_type, device_type_source, device_type_hint,
            jsonb_build_object('os', endpoint_inventory -> 'os', 'hardware', endpoint_inventory -> 'hardware') AS id_inventory
          FROM assets WHERE asset_id = ANY($1::uuid[])`,
  },
}


export interface AccessPg { tenantId: string | null; platform: boolean; analyst: boolean; none: boolean; breach?: boolean }

/** accessSql exactly as it was on Postgres. Adds its one parameter to `params`. */
export function accessSqlPg(a: AccessPg, alias: string, params: unknown[]): string {
  if (a.none) return 'false'
  const scopes = [`(${alias}.tenant_id IS NULL AND ${alias}.visibility = 'all_staff')`]
  if (a.platform) scopes.push(`(${alias}.tenant_id IS NULL AND ${alias}.visibility = 'platform')`)
  if (a.tenantId) {
    params.push(a.tenantId)
    scopes.push(`${alias}.tenant_id = $${params.length}::uuid`)
  }
  const breach = a.breach === true ? '' : ` AND ${alias}.type <> 'breach'`
  return `((${scopes.join(' OR ')})${a.analyst ? '' : ` AND ${alias}.role_group = 'all'`}${breach})`
}

/** The keyword SELECT of searchGraphDetailed, as it was: `tsq` is keywordQueryPg's result; `types` (or null) a text[] filter. */
export function keywordSqlPg(a: AccessPg, tsq: string, types: string[] | null): { text: string; params: unknown[] } {
  const params: unknown[] = [tsq]
  const where = accessSqlPg(a, 'n', params)
  let typeSql = ''
  if (types?.length) { params.push(types); typeSql = ` AND n.type = ANY($${params.length}::text[])` }
  return {
    text: `SELECT n.key, n.type, n.title, n.body, n.props, n.source_ref FROM kg_nodes n
      WHERE ${where}${typeSql} AND n.tsv @@ to_tsquery('simple', $1)
      ORDER BY ts_rank(n.tsv, to_tsquery('simple', $1)) DESC LIMIT 40`,
    params,
  }
}

/**
 * The semantic SELECT of searchGraphDetailed, with the query vector read from the stored embedding of the node `selfKey`
 * (the original bound a vector literal as `$1::vector`): the same ORDER BY and LIMIT, under the same access.
 */
export function semanticSqlPg(a: AccessPg, selfKey: string, types: string[] | null): { text: string; params: unknown[] } {
  const params: unknown[] = [selfKey]
  const where = accessSqlPg(a, 'n', params)
  let typeSql = ''
  if (types?.length) { params.push(types); typeSql = ` AND n.type = ANY($${params.length}::text[])` }
  return {
    text: `SELECT n.key, n.type, n.title, n.body, n.props, n.source_ref FROM kg_nodes n
      WHERE ${where}${typeSql} AND n.embedding IS NOT NULL
      ORDER BY n.embedding <=> (SELECT embedding FROM kg_nodes WHERE key = $1) LIMIT 40`,
    params,
  }
}
