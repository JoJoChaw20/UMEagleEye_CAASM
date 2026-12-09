// AWS EC2 instances. Sign-in has no stored secret: UMEagleEye's OIDC token (lib/oidcIssuer.ts) is swapped
// at STS (AssumeRoleWithWebIdentity) for short-lived credentials of the customer's read-only role, and
// DescribeInstances is then called per region with SigV4 (awsSign.ts). This file is the pure part:
// settings checks and parsing of the XML / JSON answers. Tested in aws.test.ts.
import { XMLParser } from 'fast-xml-parser'
import { normalizeMac } from '../mac'
import type { AwsCredentials } from './awsSign'
import { emptyRecord, str, type SourceRecord } from './types'

export interface AwsSettings { role_arn: string; regions?: string[]; found_regions?: string[]; regions_checked_at?: string }

const ROLE_ARN = /^arn:aws:iam::\d{12}:role\/[\w+=,.@\/-]{1,512}$/
export function awsSettingsError(s: Partial<AwsSettings>): string | null {
  const arn = s.role_arn ?? ''
  if (!arn) return 'Role ARN is required'
  if (/^arn:aws-[a-z-]+:/.test(arn)) return 'Only standard AWS accounts are supported: China, GovCloud and other AWS partitions are not'
  if (!ROLE_ARN.test(arn)) return 'Role ARN must look like arn:aws:iam::123456789012:role/name'
  return null
}

/** The regions a sync reads: the person's list, else the search's. null = none known yet (Test must run);
 *  [] = the search found no instances anywhere (a sync succeeds with 0 records). */
export function regionsToRead(s: AwsSettings): string[] | null {
  if (s.regions?.length) return s.regions
  return Array.isArray(s.found_regions) ? s.found_regions : null
}

const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/
export function cleanRegions(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  const out = raw.filter((r): r is string => typeof r === 'string').map((r) => r.trim().toLowerCase()).filter((r) => REGION.test(r))
  return [...new Set(out)]
}

export function accountOf(roleArn: string): string {
  return ROLE_ARN.test(roleArn) ? roleArn.split(':')[4]! : ''
}

export interface Ec2Instance {
  instanceId: string
  state: string
  instanceType: string
  availabilityZone: string
  vpcId: string
  privateDnsName: string
  platformDetails: string
  launchTime: string
  tags: Record<string, string>
  macs: string[]
  privateIps: string[]
}
export interface Ec2Page { instances: Ec2Instance[]; nextToken: string | null }

type Node = Record<string, unknown>
const parser = new XMLParser({
  ignoreAttributes: true,
  parseTagValue: false,          // keep ids, ips and tokens as text
  isArray: (name) => name === 'item',
})
const node = (v: unknown): Node => (v && typeof v === 'object' ? (v as Node) : {})
const items = (v: unknown): Node[] => { const i = node(v)['item']; return Array.isArray(i) ? i.map(node) : [] }
const text = (v: unknown): string => (v == null || typeof v === 'object' ? '' : String(v).trim())

export function parseInstances(xml: string): Ec2Page {
  const root = node(node(parser.parse(xml))['DescribeInstancesResponse'])
  const instances: Ec2Instance[] = []
  for (const res of items(root['reservationSet'])) {
    for (const i of items(res['instancesSet'])) {
      const instanceId = text(i['instanceId'])
      if (!instanceId) continue
      const tags: Record<string, string> = {}
      for (const t of items(i['tagSet'])) if (text(t['key'])) tags[text(t['key'])] = text(t['value'])
      const nics = items(i['networkInterfaceSet'])
      instances.push({
        instanceId,
        state: text(node(i['instanceState'])['name']),
        instanceType: text(i['instanceType']),
        availabilityZone: text(node(i['placement'])['availabilityZone']),
        vpcId: text(i['vpcId']),
        privateDnsName: text(i['privateDnsName']),
        platformDetails: text(i['platformDetails']),
        launchTime: text(i['launchTime']),
        tags,
        macs: nics.map((n) => text(n['macAddress'])).filter(Boolean),
        privateIps: nics.flatMap((n) => items(n['privateIpAddressesSet']).map((p) => text(p['privateIpAddress']))).filter(Boolean),
      })
    }
  }
  return { instances, nextToken: text(root['nextToken']) || null }
}

/** Instance id → its public IPv4 (DescribeInstances `ipAddress`: "The public IPv4 address, or the Carrier IP
 *  address assigned to the instance"). Instances without one are left out. */
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/
export function parsePublicIps(xml: string): Record<string, string> {
  const root = node(node(parser.parse(xml))['DescribeInstancesResponse'])
  const out: Record<string, string> = {}
  for (const res of items(root['reservationSet'])) {
    for (const i of items(res['instancesSet'])) {
      const id = text(i['instanceId'])
      const ip = text(i['ipAddress'])
      if (id && IPV4.test(ip)) out[id] = ip
    }
  }
  return out
}

export function parseRegions(xml: string): string[] {
  const root = node(node(parser.parse(xml))['DescribeRegionsResponse'])
  return items(root['regionInfo']).map((r) => text(r['regionName'])).filter(Boolean)
}

export function parseEc2Error(xml: string): { code: string; message: string } | null {
  try {
    const err = node(node(node(parser.parse(xml))['Response'])['Errors'])['Error']
    const first = node(Array.isArray(err) ? err[0] : err)
    const code = text(first['Code'])
    return code ? { code, message: text(first['Message']) } : null
  } catch { return null }
}

export function parseStsCredentials(json: string): AwsCredentials & { expiration: string } {
  const c = node(node(node(JSON.parse(json))['AssumeRoleWithWebIdentityResponse'])['AssumeRoleWithWebIdentityResult'])['Credentials'] as Node | undefined
  if (!c || !c['AccessKeyId'] || !c['SecretAccessKey'] || !c['SessionToken']) throw new Error('STS returned no credentials')
  const exp = c['Expiration']
  const date = typeof exp === 'number' ? new Date(exp * 1000) : new Date(String(exp))
  if (Number.isNaN(date.getTime())) throw new Error('STS returned no expiry')
  return {
    accessKeyId: String(c['AccessKeyId']),
    secretAccessKey: String(c['SecretAccessKey']),
    sessionToken: String(c['SessionToken']),
    expiration: date.toISOString(),
  }
}

export function stsErrorText(code: string): string {
  if (code === 'InvalidIdentityToken') return 'AWS could not verify UMEagleEye: check the identity provider URL and audience'
  if (code === 'AccessDenied') return "The role does not trust this UMEagleEye account: check the trust policy's sub condition"
  return `AWS sign-in failed (${code})`
}

/** running / pending → active; stopped / stopping → inactive (still the company's); gone instances are left out. */
export function instanceStatus(state: string): 'active' | 'inactive' | null {
  switch (state) {
    case 'running': case 'pending': return 'active'
    case 'stopped': case 'stopping': return 'inactive'
    default: return null
  }
}

export function toAwsRecords(instances: Ec2Instance[], account: string, region: string): SourceRecord[] {
  const out: SourceRecord[] = []
  for (const i of instances) {
    const status = instanceStatus(i.state)
    if (!status) continue
    const r = emptyRecord(i.instanceId)
    r.name = str(i.tags['Name']) ?? str(i.privateDnsName) ?? i.instanceId
    r.model = str(i.instanceType)
    r.macs = [...new Set(i.macs.map((m) => normalizeMac(m)).filter((m): m is string => !!m))]
    r.ips = [...new Set(i.privateIps)]
    r.os = str(i.platformDetails)
    r.device_type = 'server'
    r.owner = str(i.tags['Owner'])
    r.status = status
    r.status_label = i.state
    r.cloud = { provider: 'aws', account, region, availability_zone: str(i.availabilityZone), vpc: str(i.vpcId), size: str(i.instanceType) }
    r.last_seen_external = str(i.launchTime)
    r.url = `https://${region}.console.aws.amazon.com/ec2/home?region=${region}#InstanceDetails:instanceId=${i.instanceId}`
    out.push(r)
  }
  return out
}
