/**
 * One standard for "is this the same device?" (plan docs/plans/2026-11-30-inventory-identity-discovery.md,
 * Part 2). PURE, no DB. Every way a device comes in (scan upload, agent inventory, phone, network agent,
 * integrations, manual add, CSV) and duplicate review use these definitions, so the answers can no longer
 * drift apart. Tested by identityEvidence.test.ts (the golden table: binding, integration matching and
 * duplicate review must agree on every row).
 *
 * Evidence, by strength:
 *   strong  hardware UUID (SMBIOS / cloud VM id), serial number, OS install id: one machine each
 *   medium  maker-assigned (global) MAC of a network card, an integration's own record id once linked
 *   weak    private MAC on the same network, host key or specific hostname on the same network, IP
 *
 * The rules every path follows:
 *   1. Conflict first: two devices whose recorded strong keys of one kind differ are different devices,
 *      and only stronger evidence may still join them (identityConflict + mayOverride).
 *   2. A match needs one strong key, or a medium key with no conflict, or weak keys together on one
 *      network (each path's own rules: host key + network, private MAC + name + network, IP + network).
 *   3. Never a hostname alone, never an IP alone when both sides know different MACs.
 *   4. A key that points to several assets is a duplicate for review, not a silent pick (duplicates.ts
 *      flags every such pair, since the same key is SAFE evidence there).
 */
import { differentHardware, normalizeOsInstallId } from './machineIdentity'

export type Strength = 'strong' | 'medium' | 'weak'
export type EvidenceKind =
  | 'hardware_uuid' | 'serial' | 'os_install_id'
  | 'mac' | 'cloud_mac' | 'asset_tag' | 'external_id'
  | 'private_mac' | 'host_key' | 'hostname' | 'ip'

/** Each key, its strength and the words the dashboard uses for it. */
export const EVIDENCE: Record<EvidenceKind, { strength: Strength; label: string }> = {
  hardware_uuid: { strength: 'strong', label: 'hardware ID' },
  serial:        { strength: 'strong', label: 'serial number' },
  os_install_id: { strength: 'strong', label: 'OS installation ID' },
  mac:           { strength: 'medium', label: 'network card address (MAC)' },
  // a locally administered MAC (EC2 and other clouds assign them to the instance), trusted only between
  // an agent and a cloud connector's record (lib/sourceMatch.ts)
  cloud_mac:     { strength: 'medium', label: 'cloud network card address' },
  // the organisation's own number for a device (a register, a spreadsheet, a person): one device each,
  // but typed by people, so medium (a different serial still keeps two devices apart)
  asset_tag:     { strength: 'medium', label: 'asset tag' },
  external_id:   { strength: 'medium', label: 'record in a connected tool' },
  private_mac:   { strength: 'weak',   label: 'private network address (changes over time)' },
  host_key:      { strength: 'weak',   label: 'computer name on the same network' },
  hostname:      { strength: 'weak',   label: 'device name' },
  ip:            { strength: 'weak',   label: 'IP address on the same network' },
}

// ── Serial numbers ────────────────────────────────────────────────
// Firmware placeholders, shared by unrelated machines, never identify one.
const JUNK_SERIALS = new Set([
  'TO BE FILLED BY O.E.M.', 'TO BE FILLED BY OEM', 'DEFAULT STRING', 'SYSTEM SERIAL NUMBER', 'CHASSIS SERIAL NUMBER',
  'NOT SPECIFIED', 'NOT APPLICABLE', 'NONE', 'N/A', 'NA', 'NULL', 'INVALID', 'UNKNOWN', 'OEM', 'O.E.M.',
  '123456789', '0123456789', '1234567890', 'SERIAL', 'SN', 'XXXXXXXX',
])

/** An asset tag as a key: trimmed, any case ("um-0042" is "UM-0042"); empty or over 64 characters: null. */
export function normalizeAssetTag(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const v = raw.trim().toLowerCase().replace(/\s+/g, ' ')
  return v && v.length <= 64 ? v : null
}

/** Upper-case, trimmed, placeholders and too-short values dropped; else null. Max 64 characters
 *  (asset_identifiers.value). */
export function normalizeSerial(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const v = raw.trim().toUpperCase().replace(/\s+/g, ' ')
  if (v.length < 4 || v.length > 64 || JUNK_SERIALS.has(v)) return null
  if (/^(.)\1+$/.test(v.replace(/[\s-]/g, ''))) return null   // 0000, XXXX
  return v
}

// ── Conflicts ────────────────────────────────────────────────────
/** The strong keys recorded for a device (by its agent, or by a connected tool). */
export interface IdentityFacts {
  hardwareUuids?: readonly string[] | null
  serials?: readonly string[] | null
  osInstallIds?: readonly string[] | null
}
export type Conflict = 'hardware_uuid' | 'serial' | 'os_install_id'

const disjoint = (a: readonly string[] | null | undefined, b: readonly string[] | null | undefined,
  norm: (v: string) => string | null): boolean => {
  const na = (a ?? []).map(v => norm(v) ?? v)
  const nb = new Set((b ?? []).map(v => norm(v) ?? v))
  return na.length > 0 && nb.size > 0 && !na.some(v => nb.has(v))
}

/**
 * The strongest proof that two devices are different: both have a value for one strong key and the
 * values never overlap. Unknown on either side proves nothing. Ordered by what it rules out:
 *   hardware_uuid  a cloned VM or another machine: nothing may join them;
 *   serial         another machine (a dock's MAC moves between laptops): only a strong key may join;
 *   os_install_id  another installation, which a reinstall also gives: a MAC may still join them
 *                  (the same cards), a name or address may not (two phones of one model share a name).
 */
export function identityConflict(a: IdentityFacts, b: IdentityFacts): Conflict | null {
  if (differentHardware(a.hardwareUuids ?? undefined, b.hardwareUuids ?? undefined)) return 'hardware_uuid'
  if (disjoint(a.serials, b.serials, normalizeSerial)) return 'serial'
  if (disjoint(a.osInstallIds, b.osInstallIds, normalizeOsInstallId)) return 'os_install_id'
  return null
}

const RANK: Record<Strength, number> = { strong: 3, medium: 2, weak: 1 }
const NEEDS: Record<Conflict, number> = { hardware_uuid: 4, serial: 3, os_install_id: 2 }

/** Whether evidence of this strength may still join two devices that have this conflict. */
export function mayOverride(conflict: Conflict | null, strength: Strength): boolean {
  return conflict === null || RANK[strength] >= NEEDS[conflict]
}

/** Shorthand: may `strength` evidence join devices a and b? */
export function mayJoin(a: IdentityFacts, b: IdentityFacts, strength: Strength): boolean {
  return mayOverride(identityConflict(a, b), strength)
}
