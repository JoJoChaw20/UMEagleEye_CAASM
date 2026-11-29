/**
 * USB storage on a computer (PDP Standard 2015 items 4.1(9), 4.1(10), 6.1(7)): PURE judgement of the facts each agent
 * reports in inventory.baseline.removable_media (Windows policy values, Linux driver and USBGuard settings, a Mac's
 * managed mount controls). Shown on the asset page and the Frameworks page's PDPA tab; never scored, because the
 * Standard allows removable media with written approval from top management, so "allowed" is not a failure by
 * itself. Tested by removableMedia.test.ts.
 */

export type RemovableState = 'blocked' | 'read_only' | 'encryption_required' | 'allowed' | 'unknown'

export const REMOVABLE_LABEL: Record<RemovableState, string> = {
  blocked: 'USB storage blocked',
  read_only: 'Copying to USB storage blocked (read only)',
  encryption_required: 'Only encrypted USB drives can be written to',
  allowed: 'USB storage allowed',
  unknown: 'Not reported yet',
}

type Facts = Record<string, unknown>
const on = (v: unknown) => v === 1 || v === '1' || v === true

/** The state, and what it rests on (for the asset page). */
export function removableMediaState(inventory: unknown): { state: RemovableState; basis: string | null } {
  const rm = (inventory as { baseline?: { removable_media?: Facts } } | null)?.baseline?.removable_media
  if (!rm || typeof rm !== 'object') return { state: 'unknown', basis: null }

  // Windows: Group Policy "Removable Storage Access", BitLocker To Go, the USB storage driver
  if ('deny_all' in rm || 'usbstor_start' in rm) {
    if (on(rm.deny_all)) return { state: 'blocked', basis: 'Policy: all removable storage classes denied' }
    if (on(rm.disk_deny_read) && on(rm.disk_deny_write)) return { state: 'blocked', basis: 'Policy: removable disks denied read and write' }
    if (Number(rm.usbstor_start) === 4) return { state: 'blocked', basis: 'The USB storage driver is disabled (USBSTOR Start = 4)' }
    if (on(rm.disk_deny_write)) return { state: 'read_only', basis: 'Policy: removable disks denied write access' }
    if (on(rm.bitlocker_deny_write) || on(rm.bitlocker_deny_write_applied)) {
      return { state: 'encryption_required', basis: 'Policy: write access denied to removable drives not protected by BitLocker' }
    }
    return { state: 'allowed', basis: 'No removable storage policy set' }
  }

  // Linux: the usb-storage module cannot load, or USBGuard refuses unknown devices
  if ('usb_storage_install' in rm || 'usbguard_active' in rm) {
    if (typeof rm.usb_storage_install === 'string' && /\/(false|true)$/.test(rm.usb_storage_install)) {
      return { state: 'blocked', basis: `usb-storage cannot load (install ${rm.usb_storage_install})` }
    }
    if (rm.usb_storage_blacklisted === true && rm.usb_storage_loaded === false) return { state: 'blocked', basis: 'usb-storage blacklisted and not loaded' }
    if (rm.usbguard_active === true && (rm.usbguard_implicit === 'block' || rm.usbguard_implicit === 'reject')) {
      return { state: 'blocked', basis: `USBGuard running, unknown devices ${rm.usbguard_implicit}ed` }
    }
    return { state: 'allowed', basis: rm.usb_storage_blacklisted === true ? 'usb-storage blacklisted but loaded' : 'usb-storage can load and USBGuard is not blocking' }
  }

  // macOS: a configuration profile's mount controls for external disks
  if ('external_disk' in rm) {
    const ext = Array.isArray(rm.external_disk) ? rm.external_disk.map(String) : []
    if (ext.includes('deny')) return { state: 'blocked', basis: 'Configuration profile: external disks denied' }
    if (ext.includes('read-only')) return { state: 'read_only', basis: 'Configuration profile: external disks read only' }
    return { state: 'allowed', basis: 'No configuration profile restricts external disks' }
  }
  return { state: 'unknown', basis: null }
}
