import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { deployRefusal } from '../scripts/deploy-guard-lib.mjs'

test('deploy guard refuses on d1-migration unless D1_SWITCH_APPROVED=1', () => {
  assert.match(String(deployRefusal('d1-migration', {})), /Refusing to deploy/)
  assert.match(String(deployRefusal('d1-migration', { D1_SWITCH_APPROVED: '0' })), /Refusing/)
  assert.match(String(deployRefusal('d1-migration', { D1_SWITCH_APPROVED: 'true' })), /Refusing/)
  assert.equal(deployRefusal('d1-migration', { D1_SWITCH_APPROVED: '1' }), null)
})

test('deploy guard leaves every other branch alone', () => {
  assert.equal(deployRefusal('main', {}), null)
  assert.equal(deployRefusal('feature/x', {}), null)
  assert.equal(deployRefusal('', {}), null)
})

test('every package.json script that runs `wrangler deploy` (not a dry run) runs the deploy guard first', () => {
  const scripts = (JSON.parse(readFileSync(join(process.cwd(), 'package.json'), 'utf8')) as { scripts: Record<string, string> }).scripts
  const deploys = Object.entries(scripts).filter(([, cmd]) => /wrangler deploy/.test(cmd) && !/--dry-run/.test(cmd))
  assert.ok(deploys.length >= 4, 'deploy, deploy:staging, deploy:noperf, deploy:noperf:staging')
  for (const [name, cmd] of deploys) assert.ok(cmd.startsWith('node scripts/deploy-guard.mjs && '), `${name} must run the guard first`)
  assert.match(scripts['deploy:noperf']!, /wrangler deploy -c wrangler\.prod-noperf\.toml$/)
  assert.match(scripts['deploy:noperf:staging']!, /wrangler deploy -c wrangler\.prod-noperf\.toml --env staging/)
})
