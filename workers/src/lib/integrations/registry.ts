// What each connector is (plan Part 1.8): one entry per tool, read by the sync, the cross-checks, the
// routes and the Integrations page (GET /integrations/kinds). A new connector is a file in this folder
// (its fetch and settings check) plus an entry here.
//
// category: what absence from it means and what it is trusted for
//   register  lists everything the company owns (Snipe-IT, GLPI): owner, location, asset tag and status
//             come from it; a device it does not list is "Not in any register"
//   mdm       company devices wherever they are (Intune, Google Workspace): signed-in user, compliance
//   cloud     servers that never appear on the office network (Azure, AWS): power state is not a lifecycle
import type { IntegrationKind, RecordStatus } from './types'

export type ConnectorCategory = 'register' | 'mdm' | 'cloud'

export interface ConnectorInfo {
  kind: IntegrationKind
  label: string
  category: ConnectorCategory
  /** An API token or key is stored (encrypted); Azure signs in with workload identity instead. */
  hasSecret: boolean
  /** Whether its record status says where the asset is in its life (a register's "Deployed", "Archived",
   *  "Lost/Stolen"), rather than only whether a server is switched on (a cloud's power state). */
  statusIsLifecycle: boolean
  /** Whose word its values are, for the trust order (lib/fieldTrust.ts) and "Seen by" (lib/assetSources.ts) */
  fieldSource: 'integration' | 'spreadsheet'
  /** Its records arrive by upload (a spreadsheet), not from an API: no nightly sync */
  uploaded: boolean
}

export const CONNECTORS: Record<IntegrationKind, ConnectorInfo> = {
  snipeit: { kind: 'snipeit', label: 'Snipe-IT', category: 'register', hasSecret: true, statusIsLifecycle: true, fieldSource: 'integration', uploaded: false },
  azure: { kind: 'azure', label: 'Microsoft Azure', category: 'cloud', hasSecret: false, statusIsLifecycle: false, fieldSource: 'integration', uploaded: false },
  aws: { kind: 'aws', label: 'Amazon Web Services', category: 'cloud', hasSecret: false, statusIsLifecycle: false, fieldSource: 'integration', uploaded: false },
  // The organisation's own list in Excel: a register like Snipe-IT, but trusted below a connected tool
  spreadsheet: { kind: 'spreadsheet', label: 'Spreadsheet', category: 'register', hasSecret: false, statusIsLifecycle: true, fieldSource: 'spreadsheet', uploaded: true },
}

/** Whose word a connector's values are ('integration' for an unknown kind). */
export const fieldSourceOf = (kind: string): 'integration' | 'spreadsheet' => connectorOf(kind)?.fieldSource ?? 'integration'

export const connectorOf = (kind: string): ConnectorInfo | null => CONNECTORS[kind as IntegrationKind] ?? null

/** The kinds whose absence means something ("Not in any register"). */
export const registerKinds = (): IntegrationKind[] =>
  (Object.values(CONNECTORS) as ConnectorInfo[]).filter((c) => c.category === 'register').map((c) => c.kind)

/** The asset lifecycle a record's status sets, for a connector whose status is one (else null). */
export function lifecycleOfStatus(kind: string, status: RecordStatus | null): 'in_use' | 'in_stock' | 'retired' | 'lost' | null {
  if (!connectorOf(kind)?.statusIsLifecycle || !status) return null
  return status === 'active' ? 'in_use' : status === 'inactive' ? 'in_stock' : status
}
