// Sample AWS responses, built from the shapes in the EC2 API reference (DescribeInstances,
// DescribeRegions, error format) and the STS JSON query response. Ids are made up.
// Embedded as strings (not .xml files) because the test runner bundles each test to a temp dir.
// Task 9 replaces these with real staging captures.

const NS = 'http://ec2.amazonaws.com/doc/2016-11-15/'

export const describeInstancesPage1 = `<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="${NS}">
  <requestId>8f7724cf-496f-496e-8fe3-example</requestId>
  <reservationSet>
    <item>
      <reservationId>r-0123456789abcdef0</reservationId>
      <ownerId>123456789012</ownerId>
      <instancesSet>
        <item>
          <instanceId>i-0aaaaaaaaaaaaaaa1</instanceId>
          <imageId>ami-0123456789abcdef0</imageId>
          <instanceState><code>16</code><name>running</name></instanceState>
          <privateDnsName>ip-10-0-1-5.ap-southeast-5.compute.internal</privateDnsName>
          <instanceType>t3.micro</instanceType>
          <launchTime>2026-11-20T03:14:15.000Z</launchTime>
          <placement><availabilityZone>ap-southeast-5a</availabilityZone><tenancy>default</tenancy></placement>
          <platformDetails>Linux/UNIX</platformDetails>
          <subnetId>subnet-0123456789abcdef0</subnetId>
          <vpcId>vpc-0123456789abcdef0</vpcId>
          <privateIpAddress>10.0.1.5</privateIpAddress>
          <ipAddress>203.0.113.25</ipAddress>
          <tagSet>
            <item><key>Name</key><value>web-01</value></item>
            <item><key>Owner</key><value>alice@example.com</value></item>
          </tagSet>
          <networkInterfaceSet>
            <item>
              <networkInterfaceId>eni-0aaaaaaaaaaaaaaa1</networkInterfaceId>
              <macAddress>0a:1b:2c:3d:4e:5f</macAddress>
              <privateIpAddress>10.0.1.5</privateIpAddress>
              <privateIpAddressesSet>
                <item><privateIpAddress>10.0.1.5</privateIpAddress><primary>true</primary>
                  <association><publicIp>203.0.113.25</publicIp></association></item>
              </privateIpAddressesSet>
            </item>
            <item>
              <networkInterfaceId>eni-0aaaaaaaaaaaaaaa2</networkInterfaceId>
              <macAddress>06:aa:bb:cc:dd:ee</macAddress>
              <privateIpAddress>10.0.2.7</privateIpAddress>
              <privateIpAddressesSet>
                <item><privateIpAddress>10.0.2.7</privateIpAddress><primary>true</primary></item>
              </privateIpAddressesSet>
            </item>
          </networkInterfaceSet>
        </item>
        <item>
          <instanceId>i-0bbbbbbbbbbbbbbb2</instanceId>
          <instanceState><code>80</code><name>stopped</name></instanceState>
          <privateDnsName>ip-10-0-1-9.ap-southeast-5.compute.internal</privateDnsName>
          <instanceType>t3.small</instanceType>
          <launchTime>2026-10-01T00:00:00.000Z</launchTime>
          <placement><availabilityZone>ap-southeast-5b</availabilityZone></placement>
          <platformDetails>Windows</platformDetails>
          <vpcId>vpc-0123456789abcdef0</vpcId>
          <tagSet/>
          <networkInterfaceSet>
            <item>
              <macAddress>06:11:22:33:44:55</macAddress>
              <privateIpAddressesSet><item><privateIpAddress>10.0.1.9</privateIpAddress></item></privateIpAddressesSet>
            </item>
          </networkInterfaceSet>
        </item>
      </instancesSet>
    </item>
    <item>
      <reservationId>r-0123456789abcdef1</reservationId>
      <ownerId>123456789012</ownerId>
      <instancesSet>
        <item>
          <instanceId>i-0ccccccccccccccc3</instanceId>
          <instanceState><code>48</code><name>terminated</name></instanceState>
          <instanceType>t3.micro</instanceType>
          <placement><availabilityZone>ap-southeast-5a</availabilityZone></placement>
        </item>
      </instancesSet>
    </item>
  </reservationSet>
  <nextToken>token-page-2-example</nextToken>
</DescribeInstancesResponse>`

export const describeInstancesPage2 = `<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="${NS}">
  <requestId>1a2b3c4d-example</requestId>
  <reservationSet>
    <item>
      <reservationId>r-0123456789abcdef2</reservationId>
      <ownerId>123456789012</ownerId>
      <instancesSet>
        <item>
          <instanceId>i-0ddddddddddddddd4</instanceId>
          <instanceState><code>0</code><name>pending</name></instanceState>
          <instanceType>m5.large</instanceType>
          <placement><availabilityZone>ap-southeast-5c</availabilityZone></placement>
          <platformDetails>Linux/UNIX</platformDetails>
          <vpcId>vpc-0123456789abcdef0</vpcId>
        </item>
      </instancesSet>
    </item>
  </reservationSet>
</DescribeInstancesResponse>`

export const describeRegions = `<?xml version="1.0" encoding="UTF-8"?>
<DescribeRegionsResponse xmlns="${NS}">
  <requestId>59dbff89-35bd-4eac-99ed-be587EXAMPLE</requestId>
  <regionInfo>
    <item><regionName>us-east-1</regionName><regionEndpoint>ec2.us-east-1.amazonaws.com</regionEndpoint><optInStatus>opt-in-not-required</optInStatus></item>
    <item><regionName>ap-southeast-5</regionName><regionEndpoint>ec2.ap-southeast-5.amazonaws.com</regionEndpoint><optInStatus>opted-in</optInStatus></item>
  </regionInfo>
</DescribeRegionsResponse>`

export const ec2Error = `<?xml version="1.0" encoding="UTF-8"?>
<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>You are not authorized to perform this operation.</Message></Error></Errors><RequestID>0e1f2a3b-example</RequestID></Response>`

export const stsJson = JSON.stringify({
  AssumeRoleWithWebIdentityResponse: {
    AssumeRoleWithWebIdentityResult: {
      Credentials: {
        AccessKeyId: 'ASIAEXAMPLEEXAMPLE12',
        SecretAccessKey: 'exampleSecretAccessKey0000000000000000000000',
        SessionToken: 'exampleSessionToken',
        Expiration: 1796270400,
      },
    },
  },
})

export const stsErrorJson = (code: string): string => JSON.stringify({
  ErrorResponse: { Error: { Code: code, Message: `${code} example`, Type: 'Sender' }, RequestId: 'example' },
})

export const ec2ErrorCode = (code: string): string =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<Response><Errors><Error><Code>${code}</Code><Message>${code} example</Message></Error></Errors><RequestID>example</RequestID></Response>`

export const describeInstancesEmpty = `<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="${NS}"><requestId>example</requestId><reservationSet/></DescribeInstancesResponse>`
