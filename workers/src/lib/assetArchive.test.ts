import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ARCHIVE_DAYS, ARCHIVE_KEEP_DAYS, isArchived } from './assetLifecycle'

test('archived while nothing has seen it since; a sighting after the archive brings it back', () => {
  const archivedAt = '2026-11-01T00:00:00Z'
  assert.equal(isArchived({ archivedAt: null, lastScanned: '2026-09-01T00:00:00Z' }), false)
  assert.equal(isArchived({ archivedAt, lastScanned: '2026-09-01T00:00:00Z', inventoryCollectedAt: null }), true)
  assert.equal(isArchived({ archivedAt, lastScanned: null, inventoryCollectedAt: null }), true)        // never seen
  assert.equal(isArchived({ archivedAt, lastScanned: '2026-11-05T00:00:00Z' }), false)                 // back on the network
  assert.equal(isArchived({ archivedAt, lastScanned: null, inventoryCollectedAt: '2026-11-02T00:00:00Z' }), false)
  assert.equal(ARCHIVE_DAYS, 30)
  assert.equal(ARCHIVE_KEEP_DAYS, 90)
})

test('the job touches only Discovered devices nobody lists, no agent runs on, and nobody changed lately', () => {
  const src = readFileSync(join(process.cwd(), 'src/services/assetArchive.ts'), 'utf8')
  const archive = src.split('db.update(assets).set({ archivedAt')[1]!.split('.returning')[0]!
  assert.match(archive, /NOT assets\.in_my_assets/)
  assert.match(archive, /assets\.lifecycle NOT IN \('retired', 'lost', 'disposed'\)/)
  assert.match(archive, /source_records r WHERE r\.asset_id = assets\.asset_id AND r\.removed_at IS NULL/)
  assert.match(archive, /agents g WHERE g\.host_asset_id = assets\.asset_id/)
  assert.match(archive, /assets\.updated_at < \$\{unseenSince\}/)
  // deletes only what is still archived and in Discovered
  const del = src.split('const discoveredAndGone = sql`')[1]!.split('`')[0]!
  assert.match(del, /NOT assets\.in_my_assets AND \$\{sql\.raw\(HIDDEN\)\}/)
  assert.match(del, /assets\.archived_at < \$\{keepSince\}/)
  assert.match(src, /ARCHIVE_KEEP_DAYS/)
})

test('0057 only adds archived_at', () => {
  const code = readFileSync(join(process.cwd(), 'drizzle/0057_asset_archive.sql'), 'utf8')
  assert.match(code, /ALTER TABLE "assets" ADD COLUMN "archived_at" timestamp with time zone/)
  assert.doesNotMatch(code, /^\s*DELETE\b|\b(TRUNCATE|DROP)\b/im)
})
