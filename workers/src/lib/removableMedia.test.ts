import { test } from 'node:test'
import assert from 'node:assert/strict'
import { removableMediaState } from './removableMedia'

const inv = (rm: unknown) => ({ baseline: { removable_media: rm } })
const WIN = { deny_all: null, disk_deny_read: null, disk_deny_write: null, bitlocker_deny_write: null, bitlocker_deny_write_applied: null, usbstor_start: 3 }

test('Windows: policy, BitLocker To Go and the driver, strongest first', () => {
  assert.equal(removableMediaState(inv(WIN)).state, 'allowed')
  assert.equal(removableMediaState(inv({ ...WIN, deny_all: 1 })).state, 'blocked')
  assert.equal(removableMediaState(inv({ ...WIN, disk_deny_read: 1, disk_deny_write: 1 })).state, 'blocked')
  assert.equal(removableMediaState(inv({ ...WIN, usbstor_start: 4 })).state, 'blocked')
  assert.equal(removableMediaState(inv({ ...WIN, disk_deny_write: 1 })).state, 'read_only')
  assert.equal(removableMediaState(inv({ ...WIN, bitlocker_deny_write_applied: 1 })).state, 'encryption_required')
  assert.equal(removableMediaState(inv({ ...WIN, deny_all: 1, bitlocker_deny_write: 1 })).state, 'blocked')
})

test('Linux: the module cannot load, is blacklisted and unloaded, or USBGuard blocks', () => {
  const base = { usb_storage_install: null, usb_storage_blacklisted: false, usb_storage_loaded: true, usbguard_active: false, usbguard_implicit: null }
  assert.equal(removableMediaState(inv(base)).state, 'allowed')
  assert.equal(removableMediaState(inv({ ...base, usb_storage_install: '/bin/false' })).state, 'blocked')
  assert.equal(removableMediaState(inv({ ...base, usb_storage_blacklisted: true, usb_storage_loaded: false })).state, 'blocked')
  // blacklisted but already loaded: blacklisting only stops automatic loading
  assert.equal(removableMediaState(inv({ ...base, usb_storage_blacklisted: true })).state, 'allowed')
  assert.equal(removableMediaState(inv({ ...base, usbguard_active: true, usbguard_implicit: 'block' })).state, 'blocked')
  assert.equal(removableMediaState(inv({ ...base, usbguard_active: false, usbguard_implicit: 'block' })).state, 'allowed')
})

test('macOS: mount controls from a configuration profile', () => {
  assert.equal(removableMediaState(inv({ profile_read: false, external_disk: null })).state, 'allowed')
  assert.equal(removableMediaState(inv({ profile_read: true, external_disk: ['deny'] })).state, 'blocked')
  assert.equal(removableMediaState(inv({ profile_read: true, external_disk: ['read-only'] })).state, 'read_only')
})

test('an agent before the update reports nothing: unknown, never "allowed"', () => {
  assert.deepEqual(removableMediaState({ baseline: { time_sync: {} } }), { state: 'unknown', basis: null })
  assert.equal(removableMediaState(null).state, 'unknown')
})
