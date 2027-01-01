// Plan B: is a newer MITRE ATT&CK or CWE release out than the copies bundled in src/data? (knowledge/releases.ts)
import test from 'node:test'
import assert from 'node:assert/strict'
import { BUNDLED, checkReleases, isNewer, parseAttackIndex, parseCweDownloads, readReleases } from './releases'

const INDEX = { collections: [
  { name: 'Mobile ATT&CK', versions: [{ version: '21.0' }] },
  { name: 'Enterprise ATT&CK', versions: [{ version: '9.0' }, { version: '90.1' }, { version: '18.0' }] },
] }
const CWE_HTML = '<h2>Current Version</h2><p>CWE List Version 90.2 was released on ...</p><p>CWE List Version 4.20</p>'

test('the release pages are read: highest Enterprise ATT&CK version, first CWE list version', () => {
  assert.equal(parseAttackIndex(INDEX), '90.1')
  assert.equal(parseAttackIndex({}), null)
  assert.equal(parseCweDownloads(CWE_HTML), '90.2')
  assert.equal(parseCweDownloads('<p>nothing</p>'), null)
})

test('checkReleases flags a newer release against the bundled copies and keeps the answer in KV', async () => {
  const store = new Map<string, string>()
  const kv = { get: async (k: string) => store.get(k) ?? null, put: async (k: string, v: string) => { store.set(k, v) } }
  const fetcher = (async (url: string) => String(url).includes('attack-stix-data')
    ? new Response(JSON.stringify(INDEX), { status: 200 })
    : new Response(CWE_HTML, { status: 200 })) as unknown as typeof fetch
  const r = await checkReleases(fetcher, kv)
  assert.deepEqual(r.bundled, BUNDLED)
  assert.equal(r.attack, '90.1')
  assert.equal(r.cwe, '90.2')
  assert.deepEqual(r.newer, { attack: true, cwe: true })
  assert.deepEqual(await readReleases(kv), r)
  const down = await checkReleases((async () => new Response('x', { status: 500 })) as unknown as typeof fetch, kv)
  assert.deepEqual(down.newer, { attack: false, cwe: false })
  assert.equal(down.attack, null)
})

test('the 6 AM Malaysia run drafts on Mondays and checks releases on the 1st', async () => {
  const { knowledgeStepsDue } = await import('./releases')
  // 22:00 UTC Sunday 3 Jan 2027 is 06:00 Monday 4 Jan in Malaysia
  assert.deepEqual(knowledgeStepsDue(Date.parse('2027-01-03T22:00:00Z')), { draft: true, releases: false })
  // 22:00 UTC 31 Jan 2027 (a Sunday) is 06:00 Monday 1 Feb in Malaysia
  assert.deepEqual(knowledgeStepsDue(Date.parse('2027-01-31T22:00:00Z')), { draft: true, releases: true })
  assert.deepEqual(knowledgeStepsDue(Date.parse('2027-01-05T22:00:00Z')), { draft: false, releases: false })
})

test('isNewer compares version by version', () => {
  assert.equal(isNewer('20.2', '20.0'), true)
  assert.equal(isNewer('5.1', '4.20'), true)
  assert.equal(isNewer('4.9', '4.10'), false)
  assert.equal(isNewer('20.2', '20.2'), false)
})
