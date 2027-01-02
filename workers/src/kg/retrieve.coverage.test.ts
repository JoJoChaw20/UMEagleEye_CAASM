import test from 'node:test'
import assert from 'node:assert/strict'
import type { Access } from './access'
import { countNodes } from './retrieve'
import { TENANT_RULES, TENANT_TYPES } from './typeAccess'

const access: Access = { tenantId: '11111111-1111-4111-8111-111111111111', platform: false, analyst: true, none: false, types: TENANT_TYPES, rules: TENANT_RULES }
function fakeQ() {
  const seen: string[] = []
  const q = (async (text: string) => { seen.push(text); return [{ total: 3 }] }) as any
  return { q, seen }
}

test('countNodes: assets out of service (retired, lost, disposed, archived) are not counted, as on the dashboard', async () => {
  const { q, seen } = fakeQ()
  await countNodes(q, access, { type: 'asset', list: false })
  assert.match(seen[0]!, /json_type\(n\.props,'\$\.inService'\) IS NOT 'false'/)
})

test('countNodes: asking for out-of-service assets counts them', async () => {
  const { q, seen } = fakeQ()
  await countNodes(q, access, { type: 'asset', where: { inService: false }, list: false })
  assert.doesNotMatch(seen[0]!, /IS NOT 'false'/)
})

test('countNodes: other types are counted as before', async () => {
  const { q, seen } = fakeQ()
  await countNodes(q, access, { type: 'event', where: { open: true }, list: false })
  assert.doesNotMatch(seen[0]!, /inService/)
})
