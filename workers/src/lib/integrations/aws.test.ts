import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  accountOf, awsSettingsError, cleanRegions, instanceStatus, parseEc2Error, parseInstances, parseRegions,
  parseStsCredentials, stsErrorText, toAwsRecords,
} from './aws'
import { describeInstancesPage1, describeInstancesPage2, describeRegions, ec2Error, stsJson } from './fixtures/aws'

const ARN = 'arn:aws:iam::123456789012:role/umeagleeye-reader'

test('settings: role ARN checks', () => {
  assert.equal(awsSettingsError({ role_arn: ARN }), null)
  assert.match(awsSettingsError({ role_arn: 'arn:aws-cn:iam::123456789012:role/x' })!, /partition/)
  assert.ok(awsSettingsError({ role_arn: 'arn:aws:iam::12345:role/x' }))
  assert.ok(awsSettingsError({}))
  assert.ok(awsSettingsError({ role_arn: 'arn:aws:iam::123456789012:role/' + 'a'.repeat(513) }))
  assert.equal(awsSettingsError({ role_arn: 'arn:aws:iam::123456789012:role/' + 'a'.repeat(512) }), null)
  assert.equal(accountOf(ARN), '123456789012')
})

test('cleanRegions trims, lower-cases, dedupes, drops junk', () => {
  assert.deepEqual(cleanRegions([' AP-Southeast-5 ', 'ap-southeast-5', 'us-east-1', 'mars-1']), ['ap-southeast-5', 'us-east-1'])
  assert.deepEqual(cleanRegions(['us-gov-west-1', 'eu-central-2']), ['us-gov-west-1', 'eu-central-2'])
  assert.deepEqual(cleanRegions('us-east-1'), [])
})

test('parseInstances reads every reservation and the page token', () => {
  const p1 = parseInstances(describeInstancesPage1)
  assert.deepEqual(p1.instances.map((i) => i.instanceId), ['i-0aaaaaaaaaaaaaaa1', 'i-0bbbbbbbbbbbbbbb2', 'i-0ccccccccccccccc3'])
  assert.equal(p1.nextToken, 'token-page-2-example')
  const p2 = parseInstances(describeInstancesPage2)
  assert.equal(p2.instances.length, 1)   // single item set stays an array
  assert.equal(p2.nextToken, null)
})

test('toAwsRecords maps a running instance', () => {
  const [web] = toAwsRecords(parseInstances(describeInstancesPage1).instances, '123456789012', 'ap-southeast-5')
  assert.equal(web!.name, 'web-01')
  assert.deepEqual(web!.macs.slice().sort(), ['06:aa:bb:cc:dd:ee', '0a:1b:2c:3d:4e:5f'].sort())
  assert.deepEqual(web!.ips, ['10.0.1.5', '10.0.2.7'])
  assert.equal(web!.status, 'active')
  assert.equal(web!.status_label, 'running')
  assert.equal(web!.device_type, 'server')
  assert.equal(web!.os, 'Linux/UNIX')
  assert.equal(web!.owner, 'alice@example.com')
  assert.equal(web!.asset_tag, null)
  assert.equal(web!.hardware_uuid, null)
  assert.equal(web!.serial, null)
  assert.deepEqual(web!.cloud, {
    provider: 'aws', account: '123456789012', region: 'ap-southeast-5', availability_zone: 'ap-southeast-5a',
    vpc: 'vpc-0123456789abcdef0', size: 't3.micro',
  })
  assert.equal(web!.last_seen_external, '2026-11-20T03:14:15.000Z')
  assert.equal(web!.url, 'https://ap-southeast-5.console.aws.amazon.com/ec2/home?region=ap-southeast-5#InstanceDetails:instanceId=i-0aaaaaaaaaaaaaaa1')
})

test('states: stopped inactive, pending active, terminated left out', () => {
  assert.equal(instanceStatus('stopped'), 'inactive')
  assert.equal(instanceStatus('pending'), 'active')
  assert.equal(instanceStatus('terminated'), null)
  assert.equal(instanceStatus('shutting-down'), null)
  const recs = toAwsRecords(parseInstances(describeInstancesPage1).instances, '123456789012', 'ap-southeast-5')
  assert.equal(recs.length, 2)   // terminated one dropped
  assert.equal(recs[1]!.status, 'inactive')
})

test('name falls back to private DNS, then instance id', () => {
  const base = parseInstances(describeInstancesPage1).instances[1]!
  const [dns] = toAwsRecords([base], 'a', 'us-east-1')
  assert.equal(dns!.name, 'ip-10-0-1-9.ap-southeast-5.compute.internal')
  const [id] = toAwsRecords([{ ...base, privateDnsName: '' }], 'a', 'us-east-1')
  assert.equal(id!.name, 'i-0bbbbbbbbbbbbbbb2')
})

test('parseRegions, parseEc2Error', () => {
  assert.deepEqual(parseRegions(describeRegions), ['us-east-1', 'ap-southeast-5'])
  assert.deepEqual(parseEc2Error(ec2Error), { code: 'UnauthorizedOperation', message: 'You are not authorized to perform this operation.' })
  assert.equal(parseEc2Error('<html>nope</html>'), null)
})

test('parseStsCredentials turns epoch expiry into ISO', () => {
  const c = parseStsCredentials(stsJson)
  assert.equal(c.accessKeyId, 'ASIAEXAMPLEEXAMPLE12')
  assert.equal(c.sessionToken, 'exampleSessionToken')
  assert.equal(c.expiration, new Date(1796270400 * 1000).toISOString())
  assert.throws(() => parseStsCredentials('{}'))
})

test('stsErrorText', () => {
  assert.equal(stsErrorText('InvalidIdentityToken'), 'AWS could not verify UMEagleEye: check the identity provider URL and audience')
  assert.equal(stsErrorText('AccessDenied'), "The role does not trust this UMEagleEye account: check the trust policy's sub condition")
  assert.match(stsErrorText('Weird'), /Weird/)
})
