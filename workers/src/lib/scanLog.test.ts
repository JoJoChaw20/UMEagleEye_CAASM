import { test } from 'node:test'
import assert from 'node:assert/strict'
import { fitHostLog } from './scanLog'
import { D1_VALUE_LIMIT, D1_VALUE_TARGET, jsonBytes } from './valueSize'

const host = (i: number, over: Record<string, unknown> = {}) => ({
  ip: `10.0.${i >> 8}.${i & 255}`, hostname: `h${i}`, mac: `a4:bb:cc:00:00:${(i & 255).toString(16).padStart(2, '0')}`,
  ports: [{ port: 22, protocol: 'tcp', service: 'ssh', product: 'OpenSSH', version: '8.9' }], os: { name: 'linux' }, ...over,
})
const heavy = (i: number) => host(i, {
  ports: Array.from({ length: 1024 }, (_, p) => ({ port: p + 1, protocol: 'tcp', service: 'svc', banner: 'b'.repeat(150) })),
  snmp_interfaces: Array.from({ length: 1024 }, (_, p) => `Gi0/${p}`),
})

test('a Discovery log that fits is returned as the same array, untouched', () => {
  const hosts = Array.from({ length: 4096 }, (_, i) => host(i))
  const r = fitHostLog(hosts)
  assert.equal(r.hosts, hosts)
  assert.equal(r.trimmed, null)
  assert.ok(jsonBytes(hosts) < D1_VALUE_TARGET)
})

test('4,096 hosts with 20 heavy ones (5 MB of JSON) are cut by detail: every host stays, the heavy ones say what they lost', () => {
  const hosts = Array.from({ length: 4096 }, (_, i) => (i < 20 ? heavy(i) : host(i)))
  assert.ok(jsonBytes(hosts) > D1_VALUE_LIMIT)
  const r = fitHostLog(hosts)
  assert.ok(jsonBytes(r.hosts) <= D1_VALUE_TARGET)
  assert.equal(r.hosts.length, 4096)
  assert.equal(r.trimmed!.original_hosts, 4096); assert.equal(r.trimmed!.kept_hosts, 4096); assert.equal(r.trimmed!.original_bytes, jsonBytes(hosts))
  assert.ok(r.trimmed!.hosts_trimmed >= 1 && r.trimmed!.hosts_trimmed <= 20)      // the heaviest first, and no more than it takes
  assert.deepEqual(r.hosts.map((h) => h.ip), hosts.map((h) => h.ip))                  // identity untouched
  assert.equal(r.hosts[0]!.truncated, true)
  assert.equal((r.hosts[0]!.truncated_fields as any).ports.original, 1024)
  assert.equal(r.hosts[100], hosts[100])                                               // a normal entry is the same object
  assert.deepEqual(fitHostLog(hosts), r)                                               // deterministic
})

test('a log still over the target with every host at its identity fields loses its last hosts, and says how many stayed', () => {
  const hosts = Array.from({ length: 4000 }, (_, i) => host(i, { description: 'd'.repeat(60) }))
  const r = fitHostLog(hosts, 100_000)
  assert.ok(jsonBytes(r.hosts) <= 100_000)
  assert.ok(r.hosts.length < 4000 && r.hosts.length > 100)
  assert.equal(r.trimmed!.kept_hosts, r.hosts.length)
  assert.equal(r.trimmed!.original_hosts, 4000)
  assert.deepEqual(r.hosts.map((h) => h.ip), hosts.slice(0, r.hosts.length).map((h) => h.ip))
})
