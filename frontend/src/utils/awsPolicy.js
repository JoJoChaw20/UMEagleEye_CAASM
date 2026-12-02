// Pieces of the AWS connect steps (Integrations page): the IAM trust policy with the customer's own values
// filled in, and the read-only permissions policy. Pure, so they can be tested without the page.

// The 12-digit account id of a role ARN (standard partition only, like the server), or null
export function accountFromArn(arn) {
  const m = /^arn:aws:iam::(\d{12}):role\/\S+$/.exec((arn ?? '').trim())
  return m ? m[1] : null
}

// The role's trust policy: only UMEagleEye's token issuer, for this audience and this subject (tenant)
export function trustPolicy({ providerHost, audience, subject, account }) {
  return JSON.stringify({
    Version: '2012-10-17',
    Statement: [{
      Effect: 'Allow',
      Principal: { Federated: `arn:aws:iam::${account || '<ACCOUNT_ID>'}:oidc-provider/${providerHost}` },
      Action: 'sts:AssumeRoleWithWebIdentity',
      Condition: { StringEquals: { [`${providerHost}:aud`]: audience, [`${providerHost}:sub`]: subject } },
    }],
  }, null, 2)
}

// Read only: list regions and describe instances
export const PERMISSIONS_POLICY = JSON.stringify({
  Version: '2012-10-17',
  Statement: [{ Effect: 'Allow', Action: ['ec2:DescribeRegions', 'ec2:DescribeInstances'], Resource: '*' }],
}, null, 2)
