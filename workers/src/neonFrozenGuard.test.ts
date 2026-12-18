import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { neonFrozenRefusal } from '../scripts/neon-frozen-lib.mjs'

test('the Neon guard refuses unless NEON_WRITES_OK=1', () => {
  assert.match(String(neonFrozenRefusal({})), /Neon is frozen/)
  assert.match(String(neonFrozenRefusal({ NEON_WRITES_OK: '0' })), /Refusing/)
  assert.match(String(neonFrozenRefusal({ NEON_WRITES_OK: 'true' })), /Refusing/)
  assert.equal(neonFrozenRefusal({ NEON_WRITES_OK: '1' }), null)
})

test('every script that can write to Neon imports the guard or checks it inline', () => {
  const files = ['scripts/db/backfill-attack.ts', 'scripts/evaluate-classifier.ts', 'scripts/sightings-eval.ts',
    'scripts/db/staging.mjs', 'scripts/db/db.mjs', 'import-csv.js', 'import-home.js']
  for (const f of files) {
    const src = readFileSync(join(process.cwd(), f), 'utf8')
    assert.ok(/neon-frozen-guard\.mjs|NEON_WRITES_OK/.test(src), `${f} must guard Neon writes`)
  }
})
