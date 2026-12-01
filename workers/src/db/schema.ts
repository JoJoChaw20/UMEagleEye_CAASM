import {
  pgTable, pgEnum, uuid, varchar, text, boolean, integer,
  smallint, bigint, char, timestamp, jsonb, numeric, index, uniqueIndex,
  primaryKey, date
} from 'drizzle-orm/pg-core'
import { sql } from 'drizzle-orm'

// ─── Helpers ───────────────────────────────────────────────────
const now = () => sql`now()`
const newUuid = () => sql`gen_random_uuid()`

// ─── Enums ─────────────────────────────────────────────────────
// 'mobile' (phones, tablets) added in Phase C; before that phones were filed under iot.
export const deviceTypeEnum = pgEnum('device_type', [
  'server', 'workstation', 'network', 'iot', 'unknown', 'mobile'
])
export const severityEnum = pgEnum('severity', [
  'low', 'medium', 'high', 'critical'
])
export const eventTypeEnum = pgEnum('event_type', [
  'port_opened', 'port_closed', 'version_downgrade', 'version_upgrade',
  'cve_detected', 'new_device', 'config_change', 'new_package',
  'removed_package', 'cti_match',
  // One per Windows machine missing fixes Microsoft released (services/windowsPatch.ts)
  'os_patch_missing',
  // A risky configuration an active scan sees now: one per device, rule and port (lib/exposureRules.ts)
  'exposure',
  // A product version with known CVEs, identified from its banner on a device without an SBOM:
  // one per device and product (lib/serviceIdentity.ts, services/serviceCves.ts)
  'vulnerable_service',
  // A computer below its tenant's security-baseline target: one per device (services/securityBaseline.ts)
  'security_baseline',
  // A device a connected asset register lists as retired / disposed / lost / stolen, still seen on the
  // network: one per device (services/sourceChecks.ts)
  'retired_active'
])
// Alert triage lifecycle. open/in_progress count as "open" everywhere
// (see lib/eventStatus.ts); the other three close the alert.
export const eventStatusEnum = pgEnum('event_status', [
  'open', 'in_progress', 'resolved', 'false_positive', 'accepted_risk'
])
// 'cve' = a vulnerability named by a threat feed (e.g. CISA KEV), matched against cve_detected events
// 'software' = a watchlist entry of an event ("MOVEit Transfer", "log4j-core@2.14.1"),
//              matched against installed programs and SBOM packages (services/iocMatch.ts R6)
export const indicatorTypeEnum = pgEnum('indicator_type', [
  'ip', 'domain', 'hash', 'url', 'email', 'cve', 'software'
])
// Threat-intel events (MISP-style), written by a tenant's analysts or, at platform level, by a superadmin.
export const tiEventStatusEnum = pgEnum('ti_event_status', ['draft', 'published'])
// organisation: the authoring tenant only · all_tenants: shared with every tenant ·
// platform: a superadmin's event for everyone (no authoring tenant)
export const tiDistributionEnum = pgEnum('ti_distribution', ['organisation', 'all_tenants', 'platform'])
export const tiThreatLevelEnum = pgEnum('ti_threat_level', ['low', 'medium', 'high'])
// Whether an asset holds personal data (PDPA 2010), set by a person (lib/personalData.ts suggests): NULL = not marked
export const personalDataEnum = pgEnum('personal_data', ['none', 'personal', 'sensitive'])
export const advisoryStatusEnum = pgEnum('advisory_status', [
  'open', 'acknowledged', 'in_progress', 'resolved'
])
export const userRoleEnum = pgEnum('user_role', [
  'superadmin', 'tenant_superadmin', 'tenant_user'
])
export const relationshipTypeEnum = pgEnum('relationship_type', [
  'connects_to', 'depends_on', 'same_subnet', 'authenticates_to', 'exposes_service'
])
export const sbomFormatEnum = pgEnum('sbom_format', ['cyclonedx', 'spdx'])
export const agentStatusEnum = pgEnum('agent_status', ['online', 'offline', 'degraded'])
// 'agent' = created from an EagleEye agent's endpoint inventory of its own machine.
// 'scan_network' = seen by a network agent in the routers' and switches' tables (SNMP).
export const assetSourceEnum = pgEnum('asset_source', ['manual', 'scan_active', 'scan_passive', 'agent', 'scan_network'])
// Where an asset is in its life. Retired, lost and disposed assets leave the scores and counts
// (lib/assetLifecycle.ts); if one is still seen on the network it raises "Retired but active".
export const assetLifecycleEnum = pgEnum('asset_lifecycle', ['in_use', 'in_stock', 'in_repair', 'retired', 'lost', 'disposed'])
export const topologyNodeTypeEnum = pgEnum('topology_node_type', [
  'gateway', 'router', 'switch', 'access_point', 'host'
])

// ─── Table 1: Tenants ───────────────────────────────────────────
export const tenants = pgTable('tenants', {
  tenantId: uuid('tenant_id').primaryKey().default(newUuid()),
  name: varchar('name', { length: 100 }).notNull(),
  slug: varchar('slug', { length: 50 }).notNull().unique(),
  isActive: boolean('is_active').notNull().default(true),
  // Criticality formula of this tenant. Historical: since Release 2 every tenant
  // scores with v2 (lib/rescore.ts ACTIVE_MODEL) and nothing switches it.
  criticalityModel: smallint('criticality_model').notNull().default(2),
  // A device first heard by passive listening gets a targeted active scan of its IP by the
  // agent that heard it (services/autoInvestigate.ts). On for new tenants (decision D8, migration
  // 0060); tenants made before it keep what they had: active probing of a company network is the
  // admin's call, and they never chose it.
  autoInvestigateNewDevices: boolean('auto_investigate_new_devices').notNull().default(true),
  // Discovery (lib/discoverySensor.ts, decisions D5 and D8): one agent per network chosen to listen,
  // and a full scan of each network every week by that agent. On for new tenants; off for tenants
  // made before migration 0060 until an admin switches them on (Settings), as with 0055.
  discoverySensor: boolean('discovery_sensor').notNull().default(true),
  weeklyNetworkScan: boolean('weekly_network_scan').notNull().default(true),
  // SNMP v2c communities (JSON array, at most 4) the discovery sensor tries on the devices it scans:
  // sysDescr, sysObjectID and sysName only. AES-GCM sealed (lib/secretBox.ts), never sent back to the
  // browser; added to an active scan job when it is handed to the agent (services/scanSecrets.ts).
  // Null = none: no SNMP v2c is sent.
  snmpCommunities: text('snmp_communities'),
  // Unused since 2.6 (every scan starts from the dashboard; scans POST /agent-start refuses).
  allowLocalScans: boolean('allow_local_scans').notNull().default(false),
  // Default agent settings of this tenant, per kind of agent ({host|network|mobile: {setting:
  // value}}, lib/agentPolicy.ts tenantDefaultsFor). A setting not here is the built-in default
  // (DEFAULTS) unless the agent has an override.
  agentPolicy: jsonb('agent_policy').notNull().default({}),
  // Fix-time targets in hours that differ from the defaults (lib/alertRank.ts SLA_DEFAULTS)
  slaPolicy: jsonb('sla_policy').notNull().default({}),
  // Threat-intel events other tenants share with all tenants raise alerts here too. Off by default:
  // a shared event is read-only context until this tenant opts in (here, or per event:
  // tiEventAlertChoices). services/threatIntel.ts matchableSql.
  sharedEventAlerts: boolean('shared_event_alerts').notNull().default(false),
  // Security-baseline target, % of checks passed (lib/baseline.ts); a computer below it gets an alert.
  securityBaselineTarget: smallint('security_baseline_target').notNull().default(95),
  // PDPA s.12A: the Data Protection Officer as the Tenant Superadmin records it (lib/breach.ts DpoRecord):
  // {status: 'appointed', name, email, registered_on} or {status: 'not_required', reason}. NULL = not recorded.
  dpo: jsonb('dpo'),
  // 'en' | 'ms': the language of the reports made automatically (Weekly on Monday, Monthly on the 1st)
  reportLanguage: varchar('report_language', { length: 2 }).notNull().default('en'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [uniqueIndex('idx_tenants_slug').on(t.slug)])

// ─── Table 2: Users ─────────────────────────────────────────────
export const users = pgTable('users', {
  userId: uuid('user_id').primaryKey().default(newUuid()),
  username: varchar('username', { length: 100 }).notNull().unique(),
  // NULL for an account created with a username and starting password; set when its owner connects
  // Google (POST /auth/google/connect), which also proves the address.
  email: varchar('email', { length: 255 }).unique(),
  passwordHash: varchar('password_hash', { length: 512 }).notNull(),
  // A starting password chosen by whoever created the account: every request outside /auth is
  // refused until the owner sets their own (lib/sessionGate.ts).
  passwordChangeRequired: boolean('password_change_required').notNull().default(false),
  role: userRoleEnum('role').notNull().default('tenant_user'),
  // Actions granted to a tenant_user (lib/actions.ts). Empty for a Tenant Superadmin and the
  // Platform Superadmin, which ignore it.
  actions: text('actions').array().notNull().default(sql`'{}'::text[]`),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'set null' }),
  googleId: varchar('google_id', { length: 255 }).unique(),
  totpSecret: varchar('totp_secret', { length: 64 }),
  mfaEnabled: boolean('mfa_enabled').notNull().default(false),
  // Secret of an MFA setup in progress; moves to totp_secret when the first code is confirmed.
  mfaPendingSecret: varchar('mfa_pending_secret', { length: 64 }),
  // Last accepted TOTP step (30 s counter); a step at or below it is refused (replay guard).
  totpLastStep: bigint('totp_last_step', { mode: 'number' }),
  // Sign out everywhere: a token issued before this instant is refused.
  sessionsValidAfter: timestamp('sessions_valid_after', { withTimezone: true }),
  // Set by an ownership transfer with deactivate_on: the account is deactivated at this instant.
  scheduledDeactivationAt: timestamp('scheduled_deactivation_at', { withTimezone: true }),
  isActive: boolean('is_active').notNull().default(true),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  lastLogin: timestamp('last_login', { withTimezone: true }),
  telegramChatId: varchar('telegram_chat_id', { length: 64 }),
  // 'en' | 'ms' (Bahasa Melayu): alert texts, AI advisories and the assistant, and reports this user makes
  language: varchar('language', { length: 2 }).notNull().default('en'),
}, (t) => [
  index('idx_users_username').on(t.username),
  index('idx_users_tenant').on(t.tenantId),
  // One Tenant Superadmin per tenant.
  uniqueIndex('uq_users_one_tenant_superadmin').on(t.tenantId).where(sql`${t.role} = 'tenant_superadmin'`),
])

// MFA recovery codes: only the SHA-256 hex of each code is stored; each works once.
export const mfaRecoveryCodes = pgTable('mfa_recovery_codes', {
  codeId: uuid('code_id').primaryKey().default(newUuid()),
  userId: uuid('user_id').notNull().references(() => users.userId, { onDelete: 'cascade' }),
  codeHash: char('code_hash', { length: 64 }).notNull(),
  usedAt: timestamp('used_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [uniqueIndex('uq_mfa_recovery_user_hash').on(t.userId, t.codeHash)])

// Break-glass MFA reset of a Platform Superadmin: hashes of the one-time secret and of the
// confirm and cancel links, with a hold between confirmation and effect.
export const platformMfaResets = pgTable('platform_mfa_resets', {
  resetId: uuid('reset_id').primaryKey().default(newUuid()),
  userId: uuid('user_id').notNull().references(() => users.userId, { onDelete: 'cascade' }),
  secretHash: char('secret_hash', { length: 64 }).notNull(),
  confirmHash: char('confirm_hash', { length: 64 }).notNull(),
  cancelHash: char('cancel_hash', { length: 64 }).notNull(),
  status: varchar('status', { length: 16 }).notNull().default('requested'),
  requestedAt: timestamp('requested_at', { withTimezone: true }).notNull().default(now()),
  confirmedAt: timestamp('confirmed_at', { withTimezone: true }),
  effectiveAt: timestamp('effective_at', { withTimezone: true }),
  completedAt: timestamp('completed_at', { withTimezone: true }),
}, (t) => [uniqueIndex('uq_platform_mfa_resets_secret').on(t.secretHash)])

// ─── Tenant ownership handover ──────────────────────────────────
// Path A: planned transfer from the current owner to an active user; one pending per tenant.
export const ownershipTransfers = pgTable('ownership_transfers', {
  transferId: uuid('transfer_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  fromUserId: uuid('from_user_id').notNull().references(() => users.userId, { onDelete: 'restrict' }),
  toUserId: uuid('to_user_id').notNull().references(() => users.userId, { onDelete: 'restrict' }),
  afterMode: varchar('after_mode', { length: 16 }).notNull(),
  afterActions: text('after_actions').array().notNull().default(sql`'{}'::text[]`),
  deactivateOn: timestamp('deactivate_on', { withTimezone: true }),
  status: varchar('status', { length: 16 }).notNull().default('pending'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  decidedAt: timestamp('decided_at', { withTimezone: true }),
}, (t) => [
  uniqueIndex('uq_ownership_transfers_one_pending').on(t.tenantId).where(sql`${t.status} = 'pending'`),
])

// Path B: the successor and two approvers the owner names in advance.
export const tenantRecoveryPlans = pgTable('tenant_recovery_plans', {
  tenantId: uuid('tenant_id').primaryKey().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  successorId: uuid('successor_id').references(() => users.userId, { onDelete: 'set null' }),
  approver1Id: uuid('approver1_id').references(() => users.userId, { onDelete: 'set null' }),
  approver2Id: uuid('approver2_id').references(() => users.userId, { onDelete: 'set null' }),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
})

// Path B request: two approvals within 72 hours; one open request per tenant.
export const ownershipRecoveries = pgTable('ownership_recoveries', {
  recoveryId: uuid('recovery_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  successorId: uuid('successor_id').notNull().references(() => users.userId, { onDelete: 'restrict' }),
  formerOwnerId: uuid('former_owner_id').notNull().references(() => users.userId, { onDelete: 'restrict' }),
  reason: varchar('reason', { length: 16 }).notNull(),
  status: varchar('status', { length: 20 }).notNull().default('awaiting_approval'),
  approver1At: timestamp('approver1_at', { withTimezone: true }),
  approver2At: timestamp('approver2_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  holdUntil: timestamp('hold_until', { withTimezone: true }),
  completedAt: timestamp('completed_at', { withTimezone: true }),
}, (t) => [
  uniqueIndex('uq_ownership_recoveries_one_open').on(t.tenantId).where(sql`${t.status} in ('awaiting_approval', 'on_hold')`),
])

// In-app notices; a null user_id means every user of the tenant.
export const tenantNotices = pgTable('tenant_notices', {
  noticeId: uuid('notice_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  // null = every user of the tenant, so deleting a user deletes their personal notices (never set null).
  userId: uuid('user_id').references(() => users.userId, { onDelete: 'cascade' }),
  kind: varchar('kind', { length: 32 }).notNull(),
  body: text('body').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  expiresAt: timestamp('expires_at', { withTimezone: true }),
  dismissedAt: timestamp('dismissed_at', { withTimezone: true }),
})

// ─── Table 3: Assets ────────────────────────────────────────────
export const assets = pgTable('assets', {
  assetId: uuid('asset_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  hostname: varchar('hostname', { length: 255 }),
  // Latest seen. NULL = no address known yet: an asset the organisation listed (by hand, a
  // spreadsheet or a register) before any sensor saw it on a network.
  ipAddress: varchar('ip_address', { length: 45 }),
  macAddress: varchar('mac_address', { length: 17 }),               // latest seen
  // Stable per-network device identifier: SMB computer name / SNMP sysName,
  // lowercased. Used by the identity resolver (matching rule 3).
  hostKey: varchar('host_key', { length: 255 }),
  owner: varchar('owner', { length: 255 }),
  deviceType: deviceTypeEnum('device_type').notNull().default('unknown'),
  // Who set device_type: 'auto' (inferred by a scan) or 'manual' (user via POST/CSV/
  // PATCH). A manual type is never changed by a scan; an auto type may be corrected by
  // a later active scan. Default 'auto' is a safety net — the code sets it explicitly.
  deviceTypeSource: text('device_type_source').notNull().default('auto'),
  // Classifier v2 hint (lib/deviceHints.ts): suggested type with rule, evidence and
  // confidence. High-confidence hints fill an unknown type; the rest wait for an analyst.
  deviceTypeHint: jsonb('device_type_hint'),
  hardwareVendor: varchar('hardware_vendor', { length: 255 }),
  osInfo: jsonb('os_info').default({}),
  criticalityScore: smallint('criticality_score').notNull().default(5),
  // Which formula produced criticality_score (2 = v2, 3 = v3, the active one; lib/rescore.ts).
  criticalityModel: smallint('criticality_model').notNull().default(2),
  // Importance set by hand (lib/importance.ts LEVEL_SCORE: 2, 5, 7 or 9), with why, who and when. While
  // set, a trigger (migration 0059) keeps criticality_score equal to it whatever a writer sends, and the
  // nightly rescore leaves the asset alone. NULL = automatic.
  criticalityOverride: smallint('criticality_override'),
  criticalityOverrideReason: varchar('criticality_override_reason', { length: 300 }),
  criticalityOverrideBy: uuid('criticality_override_by'),
  criticalityOverrideAt: timestamp('criticality_override_at', { withTimezone: true }),
  // Endpoint posture (weakness, kept apart from criticality = importance): 0-100 from
  // the security checks in the agent's inventory (lib/endpointPosture.ts). NULL =
  // unassessed (no agent, or too few checks readable), never "good".
  postureScore: smallint('posture_score'),
  postureModel: smallint('posture_model'),
  postureAssessedAt: timestamp('posture_assessed_at', { withTimezone: true }),
  postureChecks: jsonb('posture_checks'),
  // Security baseline (CIS-based checks, lib/baseline.ts; not the drift baseline below): % of judged
  // checks passed (NULL = not assessed), the compact result, and when the agent read the facts.
  securityBaselinePercent: numeric('security_baseline_percent', { precision: 4, scale: 1 }),
  securityBaseline: jsonb('security_baseline'),
  securityBaselineAt: timestamp('security_baseline_at', { withTimezone: true }),
  // PDPA: whether it holds personal data, and when a person said so (never set by a scan)
  personalData: personalDataEnum('personal_data'),
  personalDataAt: timestamp('personal_data_at', { withTimezone: true }),
  // What the organisation knows about the asset (its agent, its register, a spreadsheet or a person).
  // Which source set each of these, and the other multi-source fields, is in field_origin.
  serialNumber: varchar('serial_number', { length: 64 }),
  model: varchar('model', { length: 128 }),
  assetTag: varchar('asset_tag', { length: 64 }),
  location: varchar('location', { length: 128 }),
  department: varchar('department', { length: 128 }),
  tags: text('tags').array().notNull().default(sql`'{}'::text[]`),
  lifecycle: assetLifecycleEnum('lifecycle').notNull().default('in_use'),
  lifecycleAt: timestamp('lifecycle_at', { withTimezone: true }),
  // { <field>: { from: <source kind>, at: ISO time } } for the fields several sources can set
  // (lib/fieldTrust.ts): hostname, serial_number, model, owner, location, department, asset_tag,
  // lifecycle, tags. A field set by a person ('manual') is never overwritten by a sensor.
  fieldOrigin: jsonb('field_origin').notNull().default({}),
  baselineState: jsonb('baseline_state'),
  isInternetFacing: boolean('is_internet_facing').notNull().default(false),
  // Analyst-confirmed exposure. NULL = not confirmed, so scans keep inferring it.
  internetFacingOverride: boolean('internet_facing_override'),
  // source = the LAST observation method only (manual = created by hand/CSV and
  // never scanned since). My Assets membership is a separate flag below.
  source: assetSourceEnum('source').notNull().default('manual'),
  // My Assets membership: true = tracked in the user's inventory + relationship
  // graph. Decoupled from source so "remove from My Assets" never loses how the
  // asset was last observed, and a rescan can't flip membership.
  inMyAssets: boolean('in_my_assets').notNull().default(false),
  // Endpoint inventory reported by an agent running ON this asset (hardware, OS,
  // patches, security posture, interfaces, listening services; software lives in
  // asset_software). NULL = no agent has reported for this asset.
  endpointInventory: jsonb('endpoint_inventory'),
  inventoryCollectedAt: timestamp('inventory_collected_at', { withTimezone: true }),
  // What a network agent read from this device over SNMP (a router or switch it polled):
  // {name, os, version, vendor, object_id, interfaces, addresses, vlans, notes, agent_id,
  // seen_at}. NULL = never polled.
  networkDevice: jsonb('network_device'),
  // Where a network agent last saw this device plugged in: {switch, switch_asset_id, port,
  // vlan, ambiguous, router, interface, agent_id, seen_at}. switch/port come only from a
  // switch's edge port; vlan/router/interface from a router's ARP table
  // (lib/networkTopology.ts).
  networkLocation: jsonb('network_location'),
  lastScanned: timestamp('last_scanned', { withTimezone: true }),
  // A Discovered device nothing saw for ARCHIVE_DAYS is archived (lib/assetLifecycle.ts): hidden from the
  // lists and counts while no sensor has seen it since this time, deleted ARCHIVE_KEEP_DAYS later. A
  // sighting after it brings the device back by itself; Restore or Add to My Assets clears it.
  archivedAt: timestamp('archived_at', { withTimezone: true }),
  // When an active scan last checked this device's ports. Only it can open or close a port
  // alert: a passive upload also moves last_scanned but sees no ports (services/drift.ts).
  portsSeenAt: timestamp('ports_seen_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  // Identity is no longer IP-keyed: (ip_address, tenant_id) is a plain lookup
  // index, NOT unique. Address identity lives in asset_addresses.
  index('idx_assets_ip_tenant').on(t.tenantId, t.ipAddress),
  index('idx_assets_tenant').on(t.tenantId),
  index('idx_assets_host_key').on(t.tenantId, t.hostKey),
  // Partial index for My Assets list/graph filters (eq in_my_assets = true).
  index('idx_assets_in_my_assets').on(t.tenantId).where(sql`in_my_assets`),
])

// ─── Asset sources ("Seen by") ──────────────────────────────────
// Every source that has reported an asset, with first and last time: our sensors (agent,
// active_scan, passive, network_agent) and what the organisation told us (integration,
// spreadsheet, manual). source_ref = the agent, connection or upload it came through ('' when
// none). last_seen moves at most once an hour per row (services/assetSources.ts), so the table
// costs almost no writes. Replaces the single, overwritten assets.source for display.
export const assetSources = pgTable('asset_sources', {
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  sourceKind: varchar('source_kind', { length: 16 }).notNull(),
  sourceRef: varchar('source_ref', { length: 64 }).notNull().default(''),
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  primaryKey({ columns: [t.assetId, t.sourceKind, t.sourceRef] }),
  index('idx_asset_sources_tenant_kind').on(t.tenantId, t.sourceKind),
])

// ─── Table 3b: Asset Addresses (device/address split) ───────────
// One asset (device) can have many addresses over time (DHCP reuse, roaming).
// The current address of a device is the row with ended_at IS NULL.
export const assetAddresses = pgTable('asset_addresses', {
  addressId: uuid('address_id').primaryKey().default(newUuid()),
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  networkKey: varchar('network_key', { length: 64 }),              // nullable = unscoped (manual/CSV)
  ipAddress: varchar('ip_address', { length: 45 }).notNull(),
  macAddress: varchar('mac_address', { length: 17 }),              // normalized, nullable
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull().default(now()),
  endedAt: timestamp('ended_at', { withTimezone: true }),          // nullable = current
}, (t) => [
  index('idx_addr_tenant_mac').on(t.tenantId, t.macAddress),
  // Guards the check-then-insert race: at most one current scoped address per
  // (tenant, network, ip). Unscoped rows (network_key NULL) stay non-unique.
  uniqueIndex('idx_addr_current').on(t.tenantId, t.networkKey, t.ipAddress)
    .where(sql`ended_at IS NULL AND network_key IS NOT NULL`),
  index('idx_addr_asset').on(t.assetId),
])

// ─── Table 4: SBOMs ─────────────────────────────────────────────
export const sboms = pgTable('sboms', {
  sbomId: uuid('sbom_id').primaryKey().default(newUuid()),
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  format: sbomFormatEnum('format').notNull().default('cyclonedx'),
  formatVersion: varchar('format_version', { length: 10 }).notNull().default('1.5'),
  rawData: jsonb('raw_data').notNull().default({}),
  generatedAt: timestamp('generated_at', { withTimezone: true }).notNull().default(now()),
  toolUsed: varchar('tool_used', { length: 50 }).notNull().default('syft'),
  r2Path: varchar('r2_path', { length: 500 }),
})

// ─── Table 5: Dependencies ──────────────────────────────────────
export const dependencies = pgTable('dependencies', {
  dependencyId: uuid('dependency_id').primaryKey().default(newUuid()),
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  sbomId: uuid('sbom_id').references(() => sboms.sbomId, { onDelete: 'cascade' }),
  name: varchar('name', { length: 255 }).notNull(),
  version: varchar('version', { length: 100 }).notNull(),
  packageManager: varchar('package_manager', { length: 50 }),
  purl: varchar('purl', { length: 500 }),
  licenses: jsonb('licenses'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [index('idx_deps_name').on(t.name)])

// ─── Table 6: Events ────────────────────────────────────────────
export const events = pgTable('events', {
  eventId: uuid('event_id').primaryKey().default(newUuid()),
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  eventType: eventTypeEnum('event_type').notNull(),
  severity: severityEnum('severity').notNull(),
  details: jsonb('details').notNull().default({}),
  compositeRiskScore: numeric('composite_risk_score', { precision: 8, scale: 2 }),
  timestamp: timestamp('timestamp', { withTimezone: true }).notNull().default(now()),
  // ── Triage lifecycle ──
  status: eventStatusEnum('status').notNull().default('open'),
  assignedTo: uuid('assigned_to').references(() => users.userId, { onDelete: 'set null' }),
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull().default(now()),
  occurrences: integer('occurrences').notNull().default(1),
  resolvedAt: timestamp('resolved_at', { withTimezone: true }),
  resolvedBy: uuid('resolved_by').references(() => users.userId, { onDelete: 'set null' }),
  resolutionNote: text('resolution_note'),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
  // Set by the trigger events_reopen (migration 0042) whenever a closed alert becomes open again,
  // whichever producer reopened it: the fix-time clock restarts here (lib/alertRank.ts).
  reopenedAt: timestamp('reopened_at', { withTimezone: true }),
  reopenCount: integer('reopen_count').notNull().default(0),
}, (t) => [
  index('idx_events_timestamp').on(t.timestamp),
  index('idx_events_status').on(t.status),
  index('idx_events_asset_status').on(t.assetId, t.status),
])

// ─── Table 6b: CVE findings ─────────────────────────────────────
// Every CVE Grype reports for a package version on an asset, with no cap: the data behind
// the SBOM's alerts. The alert (events, type cve_detected) is one per asset and package
// (lib/packageAlerts.ts) and lists these; CVE search, KEV counts and threat-intel links
// read them. fixed_at is set when a later SBOM no longer reports the CVE; dismissed marks a
// CVE an analyst found not applicable inside an otherwise open alert.
export const cveFindings = pgTable('cve_findings', {
  findingId: uuid('finding_id').primaryKey().default(newUuid()),
  eventId: uuid('event_id').notNull().references(() => events.eventId, { onDelete: 'cascade' }),
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  cveId: varchar('cve_id', { length: 40 }).notNull(),
  advisoryId: varchar('advisory_id', { length: 64 }),
  packageType: varchar('package_type', { length: 40 }),
  packageName: varchar('package_name', { length: 255 }).notNull(),
  packageVersion: varchar('package_version', { length: 100 }).notNull().default(''),
  severity: severityEnum('severity').notNull(),
  cvss: numeric('cvss', { precision: 3, scale: 1 }).notNull().default('0'),
  // NULL until FIRST.org has been asked (ingest asks for at most 300 CVEs per upload; the nightly
  // refresh asks for the rest and re-asks every week, services/epss.ts). 0 is a real score.
  epss: numeric('epss', { precision: 6, scale: 5 }),
  epssCheckedAt: timestamp('epss_checked_at', { withTimezone: true }),
  fixVersions: text('fix_versions').array().notNull().default(sql`'{}'::text[]`),
  cweIds: text('cwe_ids').array().notNull().default(sql`'{}'::text[]`),
  description: varchar('description', { length: 500 }).notNull().default(''),
  kev: boolean('kev').notNull().default(false),
  hasCtiMatch: boolean('has_cti_match').notNull().default(false),
  tiEventTitles: jsonb('ti_event_titles').notNull().default([]),
  // No stored risk score: it depends on the asset's criticality, which changes on its own.
  dismissed: boolean('dismissed').notNull().default(false),
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull().default(now()),
  fixedAt: timestamp('fixed_at', { withTimezone: true }),
}, (t) => [
  uniqueIndex('uq_cve_findings_key').on(t.assetId, t.cveId, t.packageName, t.packageVersion),
  index('idx_cve_findings_event').on(t.eventId),
  index('idx_cve_findings_cve').on(t.cveId),
])

// ─── Table 7: CTI Indicators ────────────────────────────────────
// Two kinds of row: global feed entries (OTX, ThreatFox, CISA KEV; ti_event_id NULL,
// one row per value) and the attributes of a threat-intel event (ti_event_id set; one
// row per value per event; tenant_id copies the event's tenant, NULL for platform events).
export const ctiIndicators = pgTable('cti_indicators', {
  indicatorId: uuid('indicator_id').primaryKey().default(newUuid()),
  source: varchar('source', { length: 100 }).notNull().default('MyCERT'),
  indicatorType: indicatorTypeEnum('indicator_type').notNull(),
  value: varchar('value', { length: 512 }).notNull(),
  confidenceScore: numeric('confidence_score', { precision: 3, scale: 2 }),
  // The feed's malware family name, and its MITRE ATT&CK software id when ATT&CK documents
  // it; the family's techniques come from src/data/attack.json (lib/attack.ts).
  malwareFamily: varchar('malware_family', { length: 120 }),
  attackSoftware: varchar('attack_software', { length: 12 }),
  // Techniques the feed itself names (OTX pulse attack_ids), e.g. {T1071,T1059.001}
  attackTechniques: text('attack_techniques').array(),
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull().default(now()),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  tiEventId: uuid('ti_event_id').references(() => tiEvents.tiEventId, { onDelete: 'cascade' }),
  // MISP's to_ids: false = context only, never raises or ranks an alert
  toIds: boolean('to_ids').notNull().default(true),
  comment: text('comment'),
  // Name of the warninglist the value is on (public DNS, private range...): kept, never alerts
  warning: varchar('warning', { length: 60 }),
}, (t) => [
  // Feed upserts conflict on value; the same value may also appear in any number of events.
  uniqueIndex('idx_cti_feed_value').on(t.value).where(sql`${t.tiEventId} IS NULL`),
  uniqueIndex('idx_cti_event_value').on(t.tiEventId, t.value).where(sql`${t.tiEventId} IS NOT NULL`),
  // The agents' sightings list pages through feed entries by (last_seen, indicator_id) (routes/sightings.ts).
  index('idx_cti_feed_seen').on(t.lastSeen, t.indicatorId).where(sql`${t.tiEventId} IS NULL`),
  // Matching looks values up across feeds AND events (c.value = f.cve_id, = an IP, = a domain), which
  // neither partial index serves: without this every lookup read the whole table (37 ms each, about
  // 5 minutes for staging's 8,368 open CVE findings).
  index('idx_cti_type_value').on(t.indicatorType, t.value),
])

// ─── Threat-intel events (MISP-style) ───────────────────────────
export const tiEvents = pgTable('ti_events', {
  tiEventId: uuid('ti_event_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),  // NULL = platform
  title: varchar('title', { length: 200 }).notNull(),
  description: text('description'),
  threatLevel: tiThreatLevelEnum('threat_level').notNull().default('medium'),
  status: tiEventStatusEnum('status').notNull().default('draft'),
  distribution: tiDistributionEnum('distribution').notNull().default('organisation'),
  tags: jsonb('tags').notNull().default([]),
  // MITRE ATT&CK, copied to the event's attributes: the family the analyst names (with its
  // ATT&CK software id when ATT&CK documents it) and techniques picked from ATT&CK.
  malwareFamily: varchar('malware_family', { length: 120 }),
  attackSoftware: varchar('attack_software', { length: 12 }),
  attackTechniques: text('attack_techniques').array(),
  createdBy: uuid('created_by').references(() => users.userId, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
  publishedAt: timestamp('published_at', { withTimezone: true }),
  // An event loaded from an outside publisher (services/mycert.ts): who ('mycert') and its own id there
  // (the advisory number, MA-1506.112026). NULL for events people write here. Such events are
  // platform events nobody here edits; the nightly load updates them.
  origin: varchar('origin', { length: 20 }),
  externalId: varchar('external_id', { length: 40 }),
  // CVEs the publisher says are exploited in the wild: their findings rank like CISA KEV ones
  // (services/threatIntel.ts). Only loaded events set it.
  exploitedCves: text('exploited_cves').array(),
  // What the publisher says that has no column: its link, its own rating, the kind (advisory or alert),
  // the affected products. Shown, never matched.
  sourceMeta: jsonb('source_meta'),
}, (t) => [
  index('idx_ti_events_tenant').on(t.tenantId, t.status),
  uniqueIndex('idx_ti_events_origin').on(t.origin, t.externalId).where(sql`${t.origin} IS NOT NULL`),
])

// A receiving tenant's choice for one event another tenant shared with all tenants: raise alerts
// from it (true) or not (false), whatever tenants.shared_event_alerts says. No row = that setting.
export const tiEventAlertChoices = pgTable('ti_event_alert_choices', {
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  tiEventId: uuid('ti_event_id').notNull().references(() => tiEvents.tiEventId, { onDelete: 'cascade' }),
  alerts: boolean('alerts').notNull(),
  setBy: uuid('set_by').references(() => users.userId, { onDelete: 'set null' }),
  setAt: timestamp('set_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [primaryKey({ columns: [t.tenantId, t.tiEventId] })])

// ─── Table 8: Advisories ────────────────────────────────────────
export const advisories = pgTable('advisories', {
  advisoryId: uuid('advisory_id').primaryKey().default(newUuid()),
  eventId: uuid('event_id').notNull().references(() => events.eventId, { onDelete: 'cascade' }),
  summary: text('summary').notNull(),
  recommendedAction: text('recommended_action').notNull(),
  content: jsonb('content'),
  status: advisoryStatusEnum('status').notNull().default('open'),
  assignedTo: uuid('assigned_to').references(() => users.userId, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  resolvedAt: timestamp('resolved_at', { withTimezone: true }),
})

// ─── Table 9: Posture Metrics ────────────────────────────────────
export const postureMetrics = pgTable('posture_metrics', {
  snapshotId: uuid('snapshot_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  overallScore: smallint('overall_score').notNull(),
  totalAssets: integer('total_assets').notNull().default(0),
  totalCriticalAssets: integer('total_critical_assets').notNull().default(0),
  openCriticalEvents: integer('open_critical_events').notNull().default(0),
  topRisks: jsonb('top_risks'),
  timestamp: timestamp('timestamp', { withTimezone: true }).notNull().default(now()),
}, (t) => [index('idx_posture_timestamp').on(t.timestamp)])

// ─── Weekly history (services/weekly.ts) ─────────────────────────
// One record per tenant per week (Monday 00:00 to Monday 00:00, Malaysia time): devices, open alerts
// at the week's end by tier, severity and type, new and resolved that week, time to resolve, on-time
// share, KEV, sightings, posture score (lib/weekly.ts WeekMetrics). Written when the week ends;
// earlier weeks are reconstructed from alert dates (backfilled = true: alerts counted with their
// severity and tier of today, devices removed since not known).
export const weeklySnapshots = pgTable('weekly_snapshots', {
  snapshotId: uuid('snapshot_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  weekStart: date('week_start').notNull(),
  metrics: jsonb('metrics').notNull(),
  backfilled: boolean('backfilled').notNull().default(false),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [uniqueIndex('idx_weekly_tenant_week').on(t.tenantId, t.weekStart)])

// ─── Table 10: Asset Relationships ──────────────────────────────
export const assetRelationships = pgTable('asset_relationships', {
  relationshipId: uuid('relationship_id').primaryKey().default(newUuid()),
  sourceAssetId: uuid('source_asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  targetAssetId: uuid('target_asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  relationshipType: relationshipTypeEnum('relationship_type').notNull(),
  metadataJson: jsonb('metadata_json'),
  confidence: numeric('confidence', { precision: 3, scale: 2 }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  index('idx_rel_source').on(t.sourceAssetId),
  index('idx_rel_target').on(t.targetAssetId),
  uniqueIndex('idx_rel_unique').on(t.sourceAssetId, t.targetAssetId, t.relationshipType),
])

// ─── Table 11: Audit Logs ────────────────────────────────────────
export const auditLogs = pgTable('audit_logs', {
  logId: uuid('log_id').primaryKey().default(newUuid()),
  // NULL for what the system did on its own (e.g. threat-intel matching auto-resolving
  // or reopening an alert); the alert's activity shows those as "system".
  userId: uuid('user_id').references(() => users.userId, { onDelete: 'set null' }),
  // Set only when the user is deleted (DELETE /tenants/:id/users/:id, same transaction): user_id
  // becomes NULL, and this keeps the username so their past actions show as "<username> (deleted)".
  actorUsername: varchar('actor_username', { length: 100 }),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId),
  actionType: varchar('action_type', { length: 100 }).notNull(),
  targetEntity: varchar('target_entity', { length: 255 }),
  previousState: jsonb('previous_state'),
  newState: jsonb('new_state'),
  timestamp: timestamp('timestamp', { withTimezone: true }).notNull().default(now()),
}, (t) => [index('idx_audit_timestamp').on(t.timestamp)])

// ─── Table 12: Agents (EagleEye scanning agents) ─────────────────
export const agents = pgTable('agents', {
  agentId: uuid('agent_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  name: varchar('name', { length: 100 }).notNull(),
  apiKeyHash: varchar('api_key_hash', { length: 512 }).notNull(),
  status: agentStatusEnum('status').notNull().default('offline'),
  lastHeartbeat: timestamp('last_heartbeat', { withTimezone: true }),
  gatewayIp: varchar('gateway_ip', { length: 45 }),
  version: varchar('version', { length: 20 }),
  config: jsonb('config').notNull().default({}),
  // Set when the agent was retired (the 1.x agent, Phase D3): its key is revoked, so it
  // can no longer connect; the record and its Discovery history are kept.
  retiredAt: timestamp('retired_at', { withTimezone: true }),
  // The asset this agent runs on (bound by its endpoint inventory). Re-resolved when
  // the asset is deleted or merged away.
  hostAssetId: uuid('host_asset_id').references(() => assets.assetId, { onDelete: 'set null' }),
  // What kind of agent this is, from its installer (lib/agentPolicy.ts KIND_KEYS): 'host'
  // (a computer's own agent) or 'network' (reads routers and switches over SNMP).
  kind: varchar('kind', { length: 20 }).notNull().default('host'),
  // This agent's setting overrides ({setting: value}); the rest come from the tenant
  // defaults or are the agent's own (lib/agentPolicy.ts resolvePolicy).
  policy: jsonb('policy').notNull().default({}),
  // What the agent reports about itself in its heartbeat (2.4.0+): {settings, capabilities,
  // policy_version, reported_at}. Its own settings show where the admin set nothing.
  reported: jsonb('reported').notNull().default({}),
  // The public address its heartbeats come from (CF-Connecting-IP), when public; refreshed when it
  // changes or hourly (lib/publicAddress.ts), with a row in publicAddresses.
  publicIp: varchar('public_ip', { length: 45 }),
  publicIpAt: timestamp('public_ip_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [index('idx_agents_tenant').on(t.tenantId)])

// ─── Public addresses (D4) ──────────────────────────────────────
// The tenant's addresses on the internet: those its agents connect from, and ones added by hand
// (a server's or the office's static IP). Status: 'unconfirmed' (seen by agents: a laptop at home or
// a shared campus NAT also shows up), 'ours', 'not_ours'. What the blocklists say (rule R11) is kept on the row.
export const publicAddresses = pgTable('public_addresses', {
  publicAddressId: uuid('public_address_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  ip: varchar('ip', { length: 45 }).notNull(),
  source: varchar('source', { length: 16 }).notNull().default('agent'),        // agent | manual
  status: varchar('status', { length: 16 }).notNull().default('unconfirmed'),  // unconfirmed | ours | not_ours
  note: varchar('note', { length: 200 }),
  firstSeen: timestamp('first_seen', { withTimezone: true }),                  // by an agent; NULL = never
  lastSeen: timestamp('last_seen', { withTimezone: true }),
  lastAgentId: uuid('last_agent_id').references(() => agents.agentId, { onDelete: 'set null' }),
  blocklists: jsonb('blocklists'),
  checkedAt: timestamp('checked_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  uniqueIndex('idx_public_addr_tenant_ip').on(t.tenantId, t.ip),
  index('idx_public_addr_ip').on(t.ip),
])

// ─── Installed software (endpoint inventory) ────────────────────
// One row per installed application on an asset, as reported by the agent on that
// machine. Synced by diff on every inventory: new rows inserted, missing rows
// deleted, kept rows get last_seen refreshed. Independent of the SBOM tables.
export const assetSoftware = pgTable('asset_software', {
  softwareId: uuid('software_id').primaryKey().default(newUuid()),
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  name: varchar('name', { length: 255 }).notNull(),
  version: varchar('version', { length: 100 }),
  publisher: varchar('publisher', { length: 255 }),
  installDate: varchar('install_date', { length: 10 }),   // yyyy-mm-dd when known
  scope: varchar('scope', { length: 16 }),                // machine | user
  arch: varchar('arch', { length: 16 }),
  source: varchar('source', { length: 32 }).notNull().default('agent'),
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  index('idx_software_asset').on(t.assetId),
  index('idx_software_name').on(t.name),
])

// ─── Machine identifiers (endpoint inventory) ───────────────────
// Facts that identify one machine, as reported by the agent running ON it:
//   hardware_uuid  – SMBIOS system UUID (Windows/Linux) / IOPlatformUUID (macOS)
//   os_install_id  – Windows MachineGuid / Linux machine-id (one OS installation)
//   mac            – every physical NIC's burned-in MAC, not just the one a scan sees
// Kept as history (rows are never removed by a later inventory), so an asset keeps
// matching a MAC it had. The same value may sit on two assets (a cloned VM keeps its
// os_install_id), so only (asset, kind, value) is unique. See lib/machineIdentity.ts.
export const assetIdentifiers = pgTable('asset_identifiers', {
  identifierId: uuid('identifier_id').primaryKey().default(newUuid()),
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  kind: varchar('kind', { length: 16 }).notNull(),
  value: varchar('value', { length: 64 }).notNull(),
  source: varchar('source', { length: 16 }).notNull().default('agent'),
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  uniqueIndex('idx_identifier_asset_kind_value').on(t.assetId, t.kind, t.value),
  index('idx_identifier_lookup').on(t.tenantId, t.kind, t.value),
])

// ─── Duplicate dismissals ("Not a duplicate") ────────────────────
// An analyst's decision that two assets flagged as duplicates are different machines.
// One row per pair (asset_a < asset_b), with the evidence shown at the time: the pair
// stays apart until undone, or until NEW strong evidence links it (lib/duplicates.ts).
// Removed with either asset.
export const duplicateDismissals = pgTable('duplicate_dismissals', {
  dismissalId: uuid('dismissal_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  assetA: uuid('asset_a').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  assetB: uuid('asset_b').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  reasons: jsonb('reasons').notNull().default([]),
  dismissedBy: uuid('dismissed_by').references(() => users.userId, { onDelete: 'set null' }),
  dismissedAt: timestamp('dismissed_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  uniqueIndex('idx_dismissal_pair').on(t.assetA, t.assetB),
  index('idx_dismissal_tenant').on(t.tenantId),
])

// ─── Discovery sensors ───────────────────────────────────────────
// One row per network of a tenant: the agent that is its discovery sensor now (lib/discoverySensor.ts),
// and the agent a person chose, if any (kept while it is offline or away; the automatic choice stands
// in). Recomputed nightly, when an agent reports other networks, and when a person changes it.
export const discoverySensors = pgTable('discovery_sensors', {
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  network: varchar('network', { length: 18 }).notNull(),
  agentId: uuid('agent_id').notNull().references(() => agents.agentId, { onDelete: 'cascade' }),
  manualAgentId: uuid('manual_agent_id').references(() => agents.agentId, { onDelete: 'set null' }),
  chosenBy: uuid('chosen_by').references(() => users.userId, { onDelete: 'set null' }),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  primaryKey({ columns: [t.tenantId, t.network] }),
  index('idx_discovery_sensors_agent').on(t.agentId),
])

// ─── Drift history ───────────────────────────────────────────────
// Every change the drift check saw on an asset (services/drift.ts), with what happened to it: alerted (a
// drift alert opened or reopened), recorded (history only: an OS upgrade, software installed or removed,
// an administrator removed), accepted (a person moved the drift baseline), reverted (it changed back and
// its alert closed). Written only when something changes. Kept DRIFT_HISTORY_DAYS (services/retention.ts).
export const assetDrift = pgTable('asset_drift', {
  driftId: uuid('drift_id').primaryKey().default(newUuid()),
  assetId: uuid('asset_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  // port, agent_port, os_version, hostname, mac_address, internet_facing, device_type, firmware, local_admins, software
  field: varchar('field', { length: 24 }).notNull(),
  fromValue: text('from_value'),
  toValue: text('to_value'),
  // who saw it: scan, agent, network_agent, person
  source: varchar('source', { length: 16 }).notNull(),
  outcome: varchar('outcome', { length: 12 }).notNull(),
  eventId: uuid('event_id').references(() => events.eventId, { onDelete: 'set null' }),
  userId: uuid('user_id').references(() => users.userId, { onDelete: 'set null' }),
  at: timestamp('at', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  index('idx_drift_asset_at').on(t.assetId, t.at),
  index('idx_drift_tenant_at').on(t.tenantId, t.at),
])

// ─── Asset merges (Undo merge) ───────────────────────────────────
// One row per merge, kept MERGE_UNDO_DAYS (lib/mergeUndo.ts) so it can be undone: the merged copies'
// rows as they were (to_jsonb), every row the merge moved with the asset it came from, the rows it
// deleted, and the survivor before and after. Undo puts the copies back, moves their rows home and
// reverts each survivor field nobody has changed since. Removed with the survivor.
export const assetMerges = pgTable('asset_merges', {
  mergeId: uuid('merge_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  survivorId: uuid('survivor_id').notNull().references(() => assets.assetId, { onDelete: 'cascade' }),
  loserIds: uuid('loser_ids').array().notNull(),
  // the names the copies had, for the asset page ("Merged from jo-laptop, 192.168.0.12")
  loserNames: text('loser_names').array().notNull().default(sql`'{}'::text[]`),
  // the duplicate review's reasons, or the reason a person typed for a merge with no shared evidence
  evidence: jsonb('evidence').notNull().default([]),
  reason: text('reason'),
  journal: jsonb('journal').notNull(),
  survivorAfter: jsonb('survivor_after'),
  mergedBy: uuid('merged_by').references(() => users.userId, { onDelete: 'set null' }),
  mergedAt: timestamp('merged_at', { withTimezone: true }).notNull().default(now()),
  undoneAt: timestamp('undone_at', { withTimezone: true }),
  undoneBy: uuid('undone_by').references(() => users.userId, { onDelete: 'set null' }),
}, (t) => [
  index('idx_merges_survivor').on(t.survivorId),
  index('idx_merges_tenant').on(t.tenantId, t.mergedAt),
])

// ─── Table 13: Topology Nodes ────────────────────────────────────
export const topologyNodes = pgTable('topology_nodes', {
  nodeId: uuid('node_id').primaryKey().default(newUuid()),
  assetId: uuid('asset_id').references(() => assets.assetId, { onDelete: 'cascade' }),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  parentNodeId: uuid('parent_node_id'),  // self-reference handled in app logic
  nodeType: topologyNodeTypeEnum('node_type').notNull().default('host'),
  layer: smallint('layer').notNull().default(4),
  label: varchar('label', { length: 100 }),
  metadata: jsonb('metadata').notNull().default({}),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [index('idx_topology_tenant').on(t.tenantId)])

// ─── Install codes (enrolment tokens) ─────────────────────────────
// One code for many computers (Intune, GPO, a script, a container): each computer exchanges
// it once at POST /enrolment/enrol for an agent of its own (ID + API key), so no two
// computers share an agent. Only the token's SHA-256 is stored (routes/enrolment.ts).
export const enrolmentTokens = pgTable('enrolment_tokens', {
  tokenId: uuid('token_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  name: varchar('name', { length: 100 }).notNull(),
  tokenHash: varchar('token_hash', { length: 64 }).notNull(),
  kind: varchar('kind', { length: 20 }).notNull().default('host'),   // the agents it makes: host | network
  maxUses: integer('max_uses'),                                        // null: any number until it expires
  uses: integer('uses').notNull().default(0),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
  createdBy: uuid('created_by').references(() => users.userId, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  uniqueIndex('idx_enrol_token_hash').on(t.tokenHash),
  index('idx_enrol_tenant').on(t.tenantId),
])

// ─── Network links (network agent: CDP/LLDP) ─────────────────────
// One row per cable between two devices, as a network agent's crawl saw it. The ends are
// kept by device name and port (the far device may not be an asset: a neighbour outside the
// allowed ranges), with its asset when known. The ends are sorted (lib/networkTopology.ts),
// so a cable seen from both of its devices is one row.
export const networkLinks = pgTable('network_links', {
  linkId: uuid('link_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  agentId: uuid('agent_id').references(() => agents.agentId, { onDelete: 'set null' }),
  aName: varchar('a_name', { length: 255 }).notNull(),
  aPort: varchar('a_port', { length: 64 }).notNull(),
  aAssetId: uuid('a_asset_id').references(() => assets.assetId, { onDelete: 'set null' }),
  bName: varchar('b_name', { length: 255 }).notNull(),
  bPort: varchar('b_port', { length: 64 }).notNull(),
  bAssetId: uuid('b_asset_id').references(() => assets.assetId, { onDelete: 'set null' }),
  protocols: jsonb('protocols').notNull().default([]),     // ["cdp", "lldp"]
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull().default(now()),
}, (t) => [
  uniqueIndex('idx_links_ends').on(t.tenantId, t.aName, t.aPort, t.bName, t.bPort),
  index('idx_links_a_asset').on(t.aAssetId),
  index('idx_links_b_asset').on(t.bAssetId),
])

// ─── Junction: event_cti_indicators ─────────────────────────────
export const eventCtiIndicators = pgTable('event_cti_indicators', {
  eventId: uuid('event_id').notNull().references(() => events.eventId, { onDelete: 'cascade' }),
  indicatorId: uuid('indicator_id').notNull().references(() => ctiIndicators.indicatorId, { onDelete: 'cascade' }),
}, (t) => [primaryKey({ columns: [t.eventId, t.indicatorId] })])

// ─── Scan results (pushed by agents) ────────────────────────────
export const scanResults = pgTable('scan_results', {
  scanId: uuid('scan_id').primaryKey().default(newUuid()),
  agentId: uuid('agent_id').references(() => agents.agentId, { onDelete: 'cascade' }),
  tenantId: uuid('tenant_id').references(() => tenants.tenantId, { onDelete: 'cascade' }),
  scanType: varchar('scan_type', { length: 20 }).notNull().default('active'),
  subnet: varchar('subnet', { length: 50 }),
  status: varchar('status', { length: 20 }).notNull().default('completed'),
  hostsDiscovered: integer('hosts_discovered').notNull().default(0),
  rawResults: jsonb('raw_results').notNull().default([]),
  networkInfo: jsonb('network_info'),   // {subnet, gateway_ip, gateway_mac} from the agent (reference only)
  failureReason: text('failure_reason'),
  startedAt: timestamp('started_at', { withTimezone: true }).notNull().default(now()),
  completedAt: timestamp('completed_at', { withTimezone: true }),
}, (t) => [
  index('idx_scans_tenant').on(t.tenantId),
  // Every agent poll looks up its jobs (services/pendingJobs.ts); the nightly purge reads by age.
  index('idx_scans_agent_jobs').on(t.agentId, t.scanType, t.status),
  index('idx_scans_started').on(t.startedAt),
])

// ─── Integrations: other tools' inventories, read through their APIs ──
// One row per connection a tenant makes (Azure VMs, Snipe-IT; lib/integrations/). Read-only: nothing
// is ever written back. Azure signs in with a token UMEagleEye signs itself (lib/oidcIssuer.ts), so it
// keeps no secret; a tool that needs one (Snipe-IT's API token) has it AES-GCM encrypted
// (lib/secretBox.ts) and never sent back to the browser.
export const integrations = pgTable('integrations', {
  integrationId: uuid('integration_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  kind: varchar('kind', { length: 32 }).notNull(),              // 'azure' | 'snipeit'
  name: varchar('name', { length: 100 }).notNull(),
  // Non-secret connection settings: azure {directory_id, client_id, subscription_id}, snipeit {url}
  settings: jsonb('settings').notNull().default({}),
  secret: text('secret'),
  secretHint: varchar('secret_hint', { length: 8 }),            // last 4 characters, for the page
  enabled: boolean('enabled').notNull().default(true),
  // Add its devices to the inventory (D1): a record no asset matches becomes an asset in My Assets,
  // "listed, not seen yet" (no IP, not scored until a sensor sees it). Off: records only cross-check.
  createAssets: boolean('create_assets').notNull().default(true),
  lastSyncAt: timestamp('last_sync_at', { withTimezone: true }),
  lastSyncOk: boolean('last_sync_ok'),
  lastError: text('last_error'),
  // {records, matched, added, changed, removed} of the last sync
  lastCounts: jsonb('last_counts'),
  createdBy: uuid('created_by').references(() => users.userId, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [index('idx_integrations_tenant').on(t.tenantId)])

// One row per record an integration returned (lib/integrations/types.ts SourceRecord), kept apart
// from the asset so each source's view can be compared with what UMEagleEye sees. A record no asset
// matches is not made into an asset (it shows as "listed only"), so no score or count changes.
// removed_at: the tool stopped listing it; the row is deleted 30 days later (services/integrationSync.ts).
export const sourceRecords = pgTable('source_records', {
  recordId: uuid('record_id').primaryKey().default(newUuid()),
  integrationId: uuid('integration_id').notNull().references(() => integrations.integrationId, { onDelete: 'cascade' }),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  externalId: varchar('external_id', { length: 255 }).notNull(),
  data: jsonb('data').notNull(),
  hash: varchar('hash', { length: 64 }).notNull(),
  assetId: uuid('asset_id').references(() => assets.assetId, { onDelete: 'set null' }),
  matchedBy: varchar('matched_by', { length: 16 }),             // hardware_uuid | serial | mac
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull().default(now()),
  changedAt: timestamp('changed_at', { withTimezone: true }).notNull().default(now()),
  removedAt: timestamp('removed_at', { withTimezone: true }),
}, (t) => [
  uniqueIndex('idx_source_records_external').on(t.integrationId, t.externalId),
  index('idx_source_records_asset').on(t.tenantId, t.assetId),
])

// PDPA breach register (s.12B; Guideline on Data Breach Notification, para 14): every personal data breach,
// notified or not, with the guideline's minimum contents. Kept at least 2 years from the later of the breach
// and the notification (lib/breach.ts keepUntil), so it is its own table: closed alerts are deleted after 365
// days, and the alert and asset links are only set null when those go.
export const breachRegister = pgTable('breach_register', {
  breachId: uuid('breach_id').primaryKey().default(newUuid()),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.tenantId, { onDelete: 'cascade' }),
  eventId: uuid('event_id').references(() => events.eventId, { onDelete: 'set null' }),
  assetId: uuid('asset_id').references(() => assets.assetId, { onDelete: 'set null' }),
  title: varchar('title', { length: 200 }).notNull(),
  awareAt: timestamp('aware_at', { withTimezone: true }).notNull(),     // G 14.1.1: when the controller became aware
  occurredAt: timestamp('occurred_at', { withTimezone: true }),
  rootCause: text('root_cause'),
  dataTypes: text('data_types'),
  sensitive: boolean('sensitive').notNull().default(false),
  peopleAffected: integer('people_affected'),
  recordsAffected: integer('records_affected'),
  systemInvolved: text('system_involved'),
  consequences: text('consequences'),                                    // G 14.1.2
  chronology: text('chronology'),                                        // G 14.1.3
  containment: text('containment'),                                      // G 14.1.4
  // G 5.2 significant-harm criteria that apply (lib/breach.ts HARM_CRITERIA keys)
  harmCriteria: jsonb('harm_criteria').notNull().default([]),
  // G 14.1.5: notifications made, or why not
  commissionerNotifiedAt: timestamp('commissioner_notified_at', { withTimezone: true }),
  commissionerRef: varchar('commissioner_ref', { length: 100 }),
  subjectsNotifiedAt: timestamp('subjects_notified_at', { withTimezone: true }),
  noNoticeReason: text('no_notice_reason'),
  createdBy: uuid('created_by').references(() => users.userId, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().default(now()),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().default(now()),
}, (t) => [index('idx_breach_register_tenant').on(t.tenantId, t.awareAt)])
