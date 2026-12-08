import test from 'node:test'
import assert from 'node:assert/strict'
import { nameAssetGroups, plainCharacters, unknownGroupHint } from './agent'

// A model may write look-alike hyphens and narrow spaces (GPT-OSS 20B, 8 Dec 2026: "CVE‑2099‑77701" with
// U+2011, "Windows 11" with U+202F). Copied into search, such a name finds nothing, so the answer uses plain ones.
test('plain characters: look-alike hyphens become "-" and narrow or no-break spaces a space', () => {
  assert.equal(plainCharacters('CVE‑2099‑77701 on KGTEST‑alpha‑web‑01'), 'CVE-2099-77701 on KGTEST-alpha-web-01')
  assert.equal(plainCharacters('Windows 11, total 19, 9 alerts'), 'Windows 11, total 19, 9 alerts')
  assert.equal(plainCharacters('a‐b‒c－d﹣e'), 'a-b-c-d-e')
})

test('plain characters: other text, markdown and citations are unchanged', () => {
  const text = '## Assets\n\n| Host | IP |\n|---|---|\n| `web-01` | 10.0.0.1 |\n\n- **Critical** – 3 alerts [S1] — see “below”.'
  assert.equal(plainCharacters(text), text)
})

// GPT-OSS 20B grouped open alerts by "asset", which no alert has: one null group of 9, read as "no asset has alerts".
test('unknown group: every group without a value gives a hint naming the property to use', () => {
  const hint = unknownGroupHint('event', 'asset', [{ value: null, count: 9 }])
  assert.ok(hint)
  assert.match(hint!, /"asset"/)
  assert.match(hint!, /assetKey/)
})

test('unknown group: real groups, or some records lacking the property, give no hint', () => {
  assert.equal(unknownGroupHint('event', 'severity', [{ value: 'critical', count: 3 }, { value: 'high', count: 3 }]), null)
  assert.equal(unknownGroupHint('event', 'cve', [{ value: null, count: 5 }, { value: 'CVE-2099-77701', count: 1 }]), null)
  assert.equal(unknownGroupHint('event', 'asset', []), null)
  assert.equal(unknownGroupHint('event', 'asset', undefined), null)
})

// The same model then listed "asset:a51f…" keys as its answer: the top device groups carry their names.
test('asset groups: the top groups get the device name, the rest and unknown keys are left as they are', async () => {
  const names: Record<string, string> = { 'asset:1': 'KGTEST-alpha-web-01', 'asset:2': 'KGTEST-alpha-db-01', 'asset:4': 'KGTEST-alpha-ws-01' }
  const asked: string[] = []
  const lookup = async (key: string) => { asked.push(key); return names[key] ?? null }
  const groups = [{ value: 'asset:1', count: 2 }, { value: 'asset:2', count: 2 }, { value: 'asset:3', count: 1 }, { value: 'asset:4', count: 1 }, { value: null, count: 1 }]
  const out = await nameAssetGroups(groups, lookup, 3)
  assert.deepEqual(out, [
    { value: 'asset:1', name: 'KGTEST-alpha-web-01', count: 2 },
    { value: 'asset:2', name: 'KGTEST-alpha-db-01', count: 2 },
    { value: 'asset:3', count: 1 },
    { value: 'asset:4', count: 1 },
    { value: null, count: 1 },
  ])
  assert.deepEqual(asked, ['asset:1', 'asset:2', 'asset:3'])
})

test('asset groups: a failed lookup leaves the group without a name', async () => {
  const out = await nameAssetGroups([{ value: 'asset:1', count: 2 }], async () => { throw new Error('db down') }, 3)
  assert.deepEqual(out, [{ value: 'asset:1', count: 2 }])
})

test('unknown group: a type other than event gets the hint without the alert advice', () => {
  const hint = unknownGroupHint('asset', 'colour', [{ value: null, count: 19 }])
  assert.match(hint!, /"colour"/)
  assert.doesNotMatch(hint!, /assetKey/)
})
