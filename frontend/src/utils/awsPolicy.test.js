import { test } from 'node:test'
import assert from 'node:assert/strict'
import { trustPolicy, PERMISSIONS_POLICY, accountFromArn } from './awsPolicy.js'

const host = 'caasm.example.workers.dev'
const args = { providerHost: host, audience: 'sts.amazonaws.com', subject: 'tenant:abc', account: '123456789012' }

test('trustPolicy trusts the OIDC provider, limited by aud and sub', () => {
  const p = JSON.parse(trustPolicy(args))
  const s = p.Statement[0]
  assert.equal(s.Effect, 'Allow')
  assert.equal(s.Action, 'sts:AssumeRoleWithWebIdentity')
  assert.equal(s.Principal.Federated, `arn:aws:iam::123456789012:oidc-provider/${host}`)
  assert.equal(s.Condition.StringEquals[`${host}:aud`], 'sts.amazonaws.com')
  assert.equal(s.Condition.StringEquals[`${host}:sub`], 'tenant:abc')
})

test('trustPolicy uses a placeholder until the account is known', () => {
  assert.match(trustPolicy({ ...args, account: null }), /<ACCOUNT_ID>/)
})

test('PERMISSIONS_POLICY allows exactly the two read actions', () => {
  const s = JSON.parse(PERMISSIONS_POLICY).Statement
  assert.equal(s.length, 1)
  assert.deepEqual([...s[0].Action].sort(), ['ec2:DescribeInstances', 'ec2:DescribeRegions'])
  assert.equal(s[0].Resource, '*')
  assert.equal(s[0].Effect, 'Allow')
})

test('accountFromArn', () => {
  assert.equal(accountFromArn('arn:aws:iam::123456789012:role/umeagleeye-reader'), '123456789012')
  assert.equal(accountFromArn(' arn:aws:iam::123456789012:role/x '), '123456789012')
  assert.equal(accountFromArn('arn:aws:iam::12345:role/x'), null)
  assert.equal(accountFromArn('nonsense'), null)
  assert.equal(accountFromArn(undefined), null)
})
