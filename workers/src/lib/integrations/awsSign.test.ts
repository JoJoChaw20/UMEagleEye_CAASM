import { test } from 'node:test'
import assert from 'node:assert/strict'
import { canonicalRequest, signRequest } from './awsSign'

const creds = { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' }
const now = new Date('2015-08-30T12:36:00Z')

test('get-vanilla matches the AWS SigV4 test suite', async () => {
  const h = await signRequest({ method: 'GET', url: 'https://example.amazonaws.com/' }, creds, 'us-east-1', 'service', now)
  assert.equal(h['host'], 'example.amazonaws.com')
  assert.equal(h['x-amz-date'], '20150830T123600Z')
  assert.equal(
    h['authorization'],
    'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31',
  )
})

test('canonical request sorts query keys and RFC 3986-encodes values', async () => {
  const c = await canonicalRequest(
    'GET', new URL('https://ec2.us-east-1.amazonaws.com/?Version=2016-11-15&Action=DescribeInstances&NextToken=a/b+c='),
    { host: 'ec2.us-east-1.amazonaws.com', 'x-amz-date': '20150830T123600Z' }, '',
  )
  assert.equal(c.split('\n')[2], 'Action=DescribeInstances&NextToken=a%2Fb%2Bc%3D&Version=2016-11-15')
})

test('session token is sent and signed', async () => {
  const h = await signRequest({ method: 'GET', url: 'https://example.amazonaws.com/' }, { ...creds, sessionToken: 'TOKEN' }, 'us-east-1', 'service', now)
  assert.equal(h['x-amz-security-token'], 'TOKEN')
  assert.match(h['authorization'], /SignedHeaders=host;x-amz-date;x-amz-security-token,/)
})

test('POST body is hashed and content-type is signed', async () => {
  const h = await signRequest(
    { method: 'POST', url: 'https://sts.amazonaws.com/', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'Action=GetCallerIdentity' },
    creds, 'us-east-1', 'sts', now,
  )
  assert.match(h['authorization'], /SignedHeaders=content-type;host;x-amz-date,/)
  assert.equal(h['content-type'], 'application/x-www-form-urlencoded')
})
