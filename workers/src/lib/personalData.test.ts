import { test } from 'node:test'
import assert from 'node:assert/strict'
import { personalDataReasons, portsOf } from './personalData'

const asset = (over: Partial<Parameters<typeof personalDataReasons>[0]> = {}) =>
  ({ hostname: null, deviceType: 'workstation', vendor: null, ports: [], ...over })

test('databases, mail, file servers and storage boxes are suggested, each with its reason', () => {
  assert.deepEqual(personalDataReasons(asset({ deviceType: 'server', ports: [22, 3306, 5432] })), ['Runs a database (MySQL, PostgreSQL)'])
  assert.deepEqual(personalDataReasons(asset({ ports: [587] })), ['Runs a mail service'])
  assert.deepEqual(personalDataReasons(asset({ deviceType: 'server', ports: [445] })), ['Shares files on the network'])
  assert.deepEqual(personalDataReasons(asset({ deviceType: 'iot', vendor: 'Synology Inc.' })), ['Network storage (Synology Inc.)'])
})

test('a Windows PC answering on 445 is not a file server', () => {
  assert.deepEqual(personalDataReasons(asset({ deviceType: 'workstation', ports: [135, 139, 445] })), [])
})

test('names: a whole name part, not letters inside a word', () => {
  assert.deepEqual(personalDataReasons(asset({ hostname: 'HR-LAPTOP-02' })), ['Its name suggests it ("hr")'])
  assert.deepEqual(personalDataReasons(asset({ hostname: 'payroll.office.local' })), ['Its name suggests it ("payroll")'])
  assert.deepEqual(personalDataReasons(asset({ hostname: 'christine-pc' })), [])
  assert.deepEqual(personalDataReasons(asset({ hostname: 'shrimp' })), [])
})

test('nothing pointing at it: no suggestion', () => {
  assert.deepEqual(personalDataReasons(asset({ hostname: 'printer-2f', deviceType: 'iot', ports: [80, 631, 9100] })), [])
})

test('stored ports: numbers, "443/tcp" strings and {port} objects', () => {
  assert.deepEqual(portsOf([22, '3306/tcp', { port: 5432 }, 'x', null]), [22, 3306, 5432])
  assert.deepEqual(portsOf(undefined), [])
})
