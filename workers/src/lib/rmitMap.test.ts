import { test } from 'node:test'
import assert from 'node:assert/strict'
import { RMIT_GROUPS, RMIT_MAP, refText, rmitOf, type RmitGroup } from './rmitMap'
import { evaluateBaseline } from './baseline'

// Every rule ID, read from the baseline itself (an inventory per OS with an empty baseline section)
const idsOf = (platform: string) => evaluateBaseline({ platform, baseline: {} })!.checks.map((c) => c.id)
const OS = { windows: idsOf('windows'), linux: idsOf('linux'), macos: idsOf('darwin') }

test('every check of every OS is mapped, and the map names no check that does not exist', () => {
  const all = [...OS.windows, ...OS.linux, ...OS.macos]
  for (const id of all) assert.ok(RMIT_MAP[id], `${id} has no RMiT mapping`)
  for (const id of Object.keys(RMIT_MAP)) assert.ok(all.includes(id), `${id} is mapped but is not a check`)
})

test('group sizes per OS (plan §2: Windows 31, Linux 31, macOS 30)', () => {
  const count = (ids: string[]) => {
    const c: Partial<Record<RmitGroup, number>> = {}
    for (const id of ids) c[RMIT_MAP[id]!.group] = (c[RMIT_MAP[id]!.group] ?? 0) + 1
    return c
  }
  assert.deepEqual(count(OS.windows), { patches: 3, endpoint: 3, disk: 1, privilege: 5, passwords: 5, remote: 2, network: 5, logging: 4, hardening: 3 })
  assert.deepEqual(count(OS.linux), { patches: 3, endpoint: 1, disk: 1, privilege: 4, passwords: 3, remote: 4, network: 4, logging: 3, hardening: 8 })
  assert.deepEqual(count(OS.macos), { patches: 3, endpoint: 2, disk: 1, privilege: 6, passwords: 3, remote: 3, network: 5, logging: 3, hardening: 4 })
})

test('every group is used, and every entry has a reference', () => {
  const used = new Set(Object.values(RMIT_MAP).map((e) => e.group))
  for (const g of Object.keys(RMIT_GROUPS)) assert.ok(used.has(g as RmitGroup), `group ${g} unused`)
  for (const [id, e] of Object.entries(RMIT_MAP)) assert.ok(e.refs.length > 0, `${id} has no reference`)
})

test('NCII is marked exactly on the Appendix 12 paragraphs', () => {
  for (const [id, e] of Object.entries(RMIT_MAP)) {
    for (const r of e.refs) assert.equal(!!r.ncii, r.para.startsWith('App 12'), `${id}: ${r.para}`)
  }
})

test('references read as text; an unknown check falls back to the hardening paragraph', () => {
  assert.equal(refText(RMIT_MAP['win.local_admins']!.refs[0]!), 'RMiT 10.54(b)')
  assert.equal(refText(RMIT_MAP['win.pw_length']!.refs[0]!), 'NCII App 12 §15.3.2')
  assert.deepEqual(rmitOf('win.not_a_check'), { group: 'hardening', refs: [{ para: '10.17(a)', link: 'direct' }] })
})
