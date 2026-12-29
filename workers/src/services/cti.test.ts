import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ACTIVE_FEEDS, CTI_STEPS, FEED_UNITS, batchUpsert, feedRefresh, fetchFeed, nextCtiStep, otxPulseAttack, planIngestRecord, threatFoxAttack } from './cti'
import { RETIRED_SOURCES } from './threatIntel'
import { purgeStaleCti } from './retention'
import { kevTechniques } from '../lib/kevAttack'
import { testDb } from '../db/testing/sqliteDb'
import { ctiIndicators } from '../db/schema.d1'

test('fetchFeed: a 5xx, a 429 or a network error is tried once more; a 4xx is final; the error names the feed', async () => {
  const stub = (answers: (number | Error)[]) => {
    const calls: number[] = []
    const get = (async () => {
      const a = answers[calls.length]!
      calls.push(1)
      if (a instanceof Error) throw a
      return new Response('{}', { status: a })
    }) as unknown as typeof fetch
    return { get, calls }
  }
  let s = stub([503, 200])
  assert.equal((await fetchFeed('u', {}, 'CISA KEV', 0, s.get)).status, 200)
  assert.equal(s.calls.length, 2)
  s = stub([new Error('connection reset'), 200])
  assert.equal((await fetchFeed('u', {}, 'CISA KEV', 0, s.get)).status, 200)
  s = stub([429, 502])
  await assert.rejects(fetchFeed('u', {}, 'CISA KEV', 0, s.get), /CISA KEV answered HTTP 502/)
  s = stub([404, 200])
  await assert.rejects(fetchFeed('u', {}, 'CISA KEV', 0, s.get), /CISA KEV answered HTTP 404/)
  assert.equal(s.calls.length, 1, 'a 4xx is not retried')
  s = stub([new Error('timed out'), new Error('timed out')])
  await assert.rejects(fetchFeed('u', {}, 'CISA KEV', 0, s.get), /CISA KEV could not be reached: timed out/)
})

test('planIngestRecord: a failed feed keeps its last good time and why it failed; loading again clears the reason', () => {
  const t1 = new Date('2026-12-27T22:01:00Z'), t2 = new Date('2026-12-28T22:01:00Z'), t3 = new Date('2026-12-29T22:01:00Z')
  const ok = planIngestRecord(null, { 'CISA KEV': { ok: true, count: 1872 } }, t1)
  const failed = planIngestRecord(ok, { 'CISA KEV': { ok: false, count: 0, error: 'CISA KEV answered HTTP 503' } }, t2)
  assert.deepEqual(failed.feeds['CISA KEV'], { ok: false, count: 0, last_ok_at: t1.toISOString(), error: 'CISA KEV answered HTTP 503' })
  const again = planIngestRecord(failed, { 'CISA KEV': { ok: true, count: 1873 } }, t3)
  assert.deepEqual(again.feeds['CISA KEV'], { ok: true, count: 1873, last_ok_at: t3.toISOString() })
})

test('feeds: on schedule in production and by hand too; by hand only on staging (no crons there)', () => {
  assert.deepEqual(feedRefresh('production'), { scheduled: true, manual: true })
  assert.deepEqual(feedRefresh(undefined), { scheduled: true, manual: true })
  assert.deepEqual(feedRefresh('staging'), { scheduled: false, manual: true })
})

test('an OTX pulse keeps the techniques its author tagged, as strings or objects, dropping unknown ids', () => {
  const r = otxPulseAttack({
    attack_ids: ['T1071', { id: 'T1566.001', name: 'Spearphishing Attachment' }, { display_name: 'T1059.001 - PowerShell' }, 'T9999'],
    malware_families: [],
  })
  assert.deepEqual(r.named, ['T1071', 'T1566.001', 'T1059.001'])
  assert.deepEqual([r.software, r.family], [null, null])
})

test('an OTX pulse prefers a family ATT&CK documents over the first one listed', () => {
  const r = otxPulseAttack({ malware_families: ['Unknown malware', { display_name: 'Some New Loader' }, { id: 'Emotet' }] })
  assert.deepEqual(r, { named: [], software: 'S0367', family: 'Emotet' })
  // no documented family: the first real name is kept, with no ATT&CK software
  assert.deepEqual(otxPulseAttack({ malware_families: ['Some New Loader'] }), { named: [], software: null, family: 'Some New Loader' })
})

test('a ThreatFox indicator resolves its family by printable name, alias or Malpedia key', () => {
  assert.deepEqual(threatFoxAttack({ malware: 'win.cobalt_strike', malware_printable: 'Cobalt Strike' }),
    { malwareFamily: 'Cobalt Strike', attackSoftware: 'S0154', attackTechniques: null })
  assert.equal(threatFoxAttack({ malware_printable: 'Heodo', malware_alias: 'Some Alias, Geodo' }).attackSoftware, 'S0367')
  assert.equal(threatFoxAttack({ malware: 'win.cobalt_strike', malware_printable: 'CS Beacon' }).attackSoftware, 'S0154')
  assert.deepEqual(threatFoxAttack({ malware: 'win.new_thing', malware_printable: 'New Thing' }),
    { malwareFamily: 'New Thing', attackSoftware: null, attackTechniques: null })
})

test('a ThreatFox indicator with an unknown family gets no family and no ATT&CK software', () => {
  assert.deepEqual(threatFoxAttack({ malware: 'win.cobalt_strike', malware_printable: 'Unknown malware' }),
    { malwareFamily: null, attackSoftware: null, attackTechniques: null })
  assert.deepEqual(threatFoxAttack({}), { malwareFamily: null, attackSoftware: null, attackTechniques: null })
  // its role still says something: a command-and-control server
  assert.deepEqual(threatFoxAttack({ threat_type: 'botnet_cc' }).attackTechniques, ['T1071'])
})

test('a family ATT&CK does not describe gets the techniques of its kind and role (inferred)', () => {
  assert.deepEqual(threatFoxAttack({ malware: 'osx.amos', malware_printable: 'AMOS', threat_type: 'payload_delivery' }).attackTechniques,
    ['T1555', 'T1539', 'T1005', 'T1041', 'T1105'])
  assert.deepEqual(threatFoxAttack({ malware_printable: 'IClickFix' }).attackTechniques, ['T1204.004', 'T1059'])
  assert.deepEqual(threatFoxAttack({ malware: 'elf.mirai', malware_printable: 'Mirai', threat_type: 'botnet_cc' }).attackTechniques, ['T1110', 'T1498', 'T1071'])
  assert.deepEqual(threatFoxAttack({ malware_printable: 'SalatStealer' }).attackTechniques, ['T1555', 'T1539', 'T1005', 'T1041'])
  assert.deepEqual(threatFoxAttack({ malware_printable: 'php.shin_webshell' }).attackTechniques, ['T1505.003', 'T1059'])
  // ATT&CK describes Cobalt Strike: its documented techniques are used, nothing is inferred from the kind
  assert.equal(threatFoxAttack({ malware: 'win.cobalt_strike', malware_printable: 'Cobalt Strike', threat_type: 'botnet_cc' }).attackTechniques?.join(), 'T1071')
})

test('a value a retired feed stored first becomes the listing feed\'s (source and confidence), instead of never matching', async () => {
  const t = testDb()
  try {
    await t.db.insert(ctiIndicators).values({ source: 'AlienVault OTX', indicatorType: 'ip', value: '203.0.113.9', confidenceScore: '0.70' })
    await batchUpsert(t.db, [{ source: 'ThreatFox', indicatorType: 'ip', value: '203.0.113.9', confidenceScore: '0.75' }])
    const [row] = await t.db.select().from(ctiIndicators)
    assert.deepEqual([row!.source, row!.confidenceScore], ['ThreatFox', '0.75'])
  } finally { t.close() }
})

test('retention deletes feed rows that can no longer alert (retired, safe-listed, expired), unless an alert references them', async () => {
  const t = testDb()
  try {
    const day = 86_400_000
    const add = (value: string, over: Record<string, unknown>) => t.db.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType: 'hash', value, ...over } as never)
    await add('fresh', {})
    await add('retired', { source: RETIRED_SOURCES[0] })
    await add('safe-listed', { warning: 'cdn' })
    await add('expired-ip', { indicatorType: 'ip', lastSeen: new Date(Date.now() - 31 * day) })
    await add('ip-in-window', { indicatorType: 'ip', lastSeen: new Date(Date.now() - 29 * day) })
    assert.equal(await purgeStaleCti(t.db), 3)
    const left = (await t.db.select().from(ctiIndicators)).map((r) => r.value).sort()
    assert.deepEqual(left, ['fresh', 'ip-in-window'])
  } finally { t.close() }
})

test('the nightly chain: MyCERT first, then CVE data, bulk indicators and the rest; URLhaus, Feodo and DROP gone', () => {
  assert.deepEqual(CTI_STEPS, ['mycert', 'kev', 'threatfox', 'epss', 'malpkg', 'finish'])
  assert.deepEqual(ACTIVE_FEEDS, ['MyCERT', 'CISA KEV', 'ThreatFox'])
  assert.deepEqual(ACTIVE_FEEDS.map((s) => FEED_UNITS[s]![1]), ['advisories', 'CVEs', 'indicators'])
  assert.equal(nextCtiStep('mycert'), 'kev')
  assert.equal(nextCtiStep('finish'), null)
  for (const s of ['AlienVault OTX', 'URLhaus', 'Feodo Tracker']) assert.ok(RETIRED_SOURCES.includes(s))
  assert.ok(!RETIRED_SOURCES.includes('MyCERT'))
})

test('KEV CVEs carry MITRE CTID\'s techniques: how exploited, what it leads to', () => {
  const t = kevTechniques('CVE-2024-34102')
  assert.ok(t.exploit.includes('T1190'))
  assert.ok(t.all.length >= t.exploit.length)
  assert.deepEqual(kevTechniques('CVE-1999-0001'), { exploit: [], primary: [], secondary: [], all: [] })
})
