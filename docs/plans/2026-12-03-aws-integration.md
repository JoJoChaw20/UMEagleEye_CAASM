# AWS EC2 integration: design

Date: 2026-12-03. Status: design, not built. Extends the integrations framework in
[2026-11-28-inventory-integrations.md](2026-11-28-inventory-integrations.md) (Part 1.8, connectors table row
"AWS EC2"), which already scoped AWS as EC2 read with `ec2:DescribeRegions` and `ec2:DescribeInstances` only.

## 1. Intent

A company's cloud servers never appear on the office network, so agents and network scans miss them. Azure
VMs are already read from Azure; this adds the same for AWS EC2, so a customer's EC2 instances appear in the
inventory (as records, and as assets when the connection has *Add devices to the inventory* on), are matched
to the assets agents and scans already know, and feed the same cross-checks (No agent, Not seen, Listed only).
The product is aimed at Malaysian SMEs and, later, industry customers, so the setup must suit an AWS admin at
a company, not only a student account.

## 2. Goals, non-goals, anti-goals

**Goals**
- Connect one AWS account per connection: list its EC2 instances in every enabled region, nightly and on
  *Sync now*, through the existing sync (`services/integrationSync.ts`): only differences written.
- **No stored secret.** Sign in exactly like Azure: AWS trusts UMEagleEye's existing OIDC token issuer.
- Read-only, least privilege: the customer's role has only `ec2:DescribeRegions` and `ec2:DescribeInstances`.
- An instance that also runs the host agent is one asset, not two.
- The connect form tells an AWS admin exactly what to create, with links and copy-ready JSON.

**Non-goals (this version)**
- Other AWS services (RDS, Lambda, Lightsail, ECS, S3), AWS Organizations auto-discovery of member accounts
  (a customer with several accounts adds one connection per account), writing anything to AWS, installing
  the agent on instances, public IPs into *Public addresses* (stays the manual *mark as ours* flow).
- Sign-in with an access key or a cross-account role with External ID (both considered, see §4).

**Anti-goals** (it would be a failure even if it technically works)
- Any long-lived AWS credential stored by UMEagleEye or asked of the customer.
- A role policy broader than the two read actions, or setup text telling customers to attach
  `ReadOnlyAccess` / `AmazonEC2ReadOnlyAccess`.
- One tenant able to assume a role another tenant's AWS account trusts.
- Stopped instances reported as *Not seen* noise, or terminated ones lingering as live records.

## 3. Constraints (checked)

- The issuer is live and public: `https://umeagleeye-api.syntaxch404.workers.dev/oidc` (staging:
  `umeagleeye-api-staging…/oidc`), serving `/.well-known/openid-configuration` and `/jwks`, RS256, `kid` set
  (`lib/oidcIssuer.ts`, `OIDC_ISSUER` var, `OIDC_SIGNING_KEY` secret). `signAssertion()` already takes the
  audience as a parameter; the subject stays `umeagleeye:tenant:<tenant id>`, signed only for the caller's
  own tenant.
- AWS `AssumeRoleWithWebIdentity` is an **unsigned** STS call that accepts that JWT. Its temporary keys then
  sign every EC2 call with **SigV4**. Neither an AWS SDK nor an XML parser is in `workers/package.json` today.
- **Use a regional STS endpoint** (`https://sts.us-east-1.amazonaws.com`), never the global
  `sts.amazonaws.com`: tokens from the global endpoint are by default valid only in regions enabled by
  default, and Malaysia (`ap-southeast-5`) is an opt-in region. us-east-1 is always enabled and is where the
  API Worker is placed (`[placement] region = "aws:us-east-1"`).
- `DescribeRegions` (without `AllRegions`) returns only the regions the account has enabled, so opt-in
  regions the customer never turned on are skipped without errors.
- EC2's Query API answers in **XML** only (STS can answer JSON with `Accept: application/json`).
- **The API Worker is on the Cloudflare Free plan: 50 subrequests per run** (`src/kg/agent.ts`), and every
  Neon query and KV call counts. The existing sync already spends about 20 to 25 (row, lock, match index,
  stored records, write batches, `recordSources`, status, `syncRetiredAlerts`, unlock; plus auth and audit on
  *Sync now*), and the nightly cron runs every integration in one run (`cron/triggers.ts` →
  `syncAllIntegrations`). Reading every enabled region (17 default + opt-in) at each sync does not fit, so the
  design reads only the regions that have instances (§5.3). Decided by the user: **stay on Free**.
- **EC2 network interface MACs are locally administered** (first byte has bit `0x02` set: `02:`, `06:`, `0a:`
  …). Today both sides drop such MACs: agent check-ins keep only `global` MACs as identifiers
  (`physicalMacs()`, `lib/machineIdentity.ts`) and the matcher keeps only `global` MACs (`recordMacs()` /
  `addToIndex`, `lib/sourceMatch.ts`). The agent's other keys miss too: on EC2 the DMI `product_uuid` and
  `product_serial` are `ec2…` values, not the instance id, and the EC2 API does not return the SMBIOS UUID.
  Without §5.6, an EC2 instance running the agent would become **two assets**.
- `asset_identifiers.kind` is `varchar(16)`, no CHECK constraint: a new kind needs no migration.
- Production config: `wrangler.prod-noperf.toml` has no `OIDC_ISSUER` (and no `[placement]`), while the live
  production issuer answers, so the last production deploy used `wrangler.toml`. Either file must keep the
  issuer working (§5.7).
- Existing caps apply: `MAX_RESPONSE_BYTES` per answer, `MAX_RECORDS` per connection (`lib/integrations/types.ts`).
- `integrations.kind` is `varchar(32)` and `settings` is `jsonb`: **no migration** is needed.
- The shared Neon DB and manual migrations are unaffected (no schema change).

## 4. Approaches (sign-in)

| Approach | Trade-off | Decision |
|---|---|---|
| **1. Web identity federation** (AWS IAM OIDC provider trusts UMEagleEye's issuer; customer's role trusts it; `AssumeRoleWithWebIdentity`) | No secret anywhere, reuses the Azure issuer and subject, per-tenant isolation via the `sub` condition. A few more setup clicks for the customer (identity provider + role). | **Chosen** by the user ("same as Azure"). |
| 2. Cross-account role with External ID (the Datadog / Wiz pattern) | Familiar to AWS admins, but UMEagleEye would need its own AWS account and a permanent access key in the Worker. | Rejected: a long-lived credential on our side. |
| 3. Customer's IAM user access key, stored encrypted | Simplest setup, but a long-lived key AWS itself discourages; hard to sell to industry. | Rejected: anti-goal. |

## 5. Design

### 5.1 Customer setup (what the form tells them)

1. **IAM → Identity providers → Add provider** → *OpenID Connect*: Provider URL = our issuer
   (`https://umeagleeye-api.syntaxch404.workers.dev/oidc`), Audience = `sts.amazonaws.com`.
2. **IAM → Roles → Create role** → *Web identity* → that provider and audience. Trust policy (shown in the
   form, filled in, with a copy button):
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": { "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/umeagleeye-api.syntaxch404.workers.dev/oidc" },
       "Action": "sts:AssumeRoleWithWebIdentity",
       "Condition": { "StringEquals": {
         "umeagleeye-api.syntaxch404.workers.dev/oidc:aud": "sts.amazonaws.com",
         "umeagleeye-api.syntaxch404.workers.dev/oidc:sub": "umeagleeye:tenant:<TENANT_ID>"
       } }
     }]
   }
   ```
   The **`sub` condition is mandatory** (the form says so): without it any UMEagleEye tenant could assume the
   role. `<ACCOUNT_ID>` is the customer's 12-digit account, filled in once they type the role ARN.
3. Permissions: an inline policy (shown with a copy button) allowing only `ec2:DescribeRegions` and
   `ec2:DescribeInstances` on `"Resource": "*"` (these actions do not support resource-level scoping).
4. Paste the **role ARN** (`arn:aws:iam::123456789012:role/umeagleeye-reader`) into UMEagleEye → Connect →
   Test → Sync now.

Form links (AWS console, open in a new tab): create identity provider, create role, IAM roles list. The
issuer, audience and subject are copy fields, as in the Azure trust box.

### 5.2 Settings

`settings = { role_arn: string, regions?: string[] }` (set by the person) plus, written by the server,
`found_regions: string[]` and `regions_checked_at: ISO date` (§5.3).
- `role_arn` must match `^arn:aws:iam::\d{12}:role\/[\w+=,.@\/-]{1,512}$` (also `arn:aws-cn` /
  `arn:aws-us-gov` rejected with a clear message: other partitions are out of scope).
- `regions` optional: when set, exactly those regions are read and no region search runs.
- No secret stored (`hasSecret: false`).
- A person's settings edit must not wipe `found_regions` / `regions_checked_at` (`cleanSettings` keeps them);
  changing `role_arn` clears them so the next Test or sync searches again.

### 5.3 Sign-in and fetch (`workers/src/lib/integrations/aws.ts`)

1. `signAssertion({ issuer, subject: tenantSubject(tenantId), audience: 'sts.amazonaws.com' })` (new
   constant `AWS_AUDIENCE` in `oidcIssuer.ts`).
2. `POST https://sts.us-east-1.amazonaws.com/` with `Action=AssumeRoleWithWebIdentity`, `RoleArn`,
   `RoleSessionName=umeagleeye-<short tenant id>`, `WebIdentityToken`, `DurationSeconds=900`,
   `Version=2011-06-15`, `Accept: application/json`. Map STS errors to actionable text
   (`InvalidIdentityToken` → "AWS could not verify UMEagleEye: check the identity provider URL and
   audience"; `AccessDenied` → "The role does not trust this UMEagleEye account: check the trust policy's sub
   condition"; etc.).
3. **Which regions** (Free plan budget, §3):
   - `regions` set by the person → read exactly those.
   - Otherwise a **region search**: `DescribeRegions` (us-east-1), then one `DescribeInstances` per enabled
     region with `MaxResults=5` and a filter excluding `terminated`, only to learn whether the region has
     instances. The regions that do are saved as `found_regions` with `regions_checked_at`. The search runs
     on **Test**, when `found_regions` is missing, and when `regions_checked_at` is older than 7 days, and
     **in a run of its own**: it never shares a run with a sync's database work. The nightly cron does at
     most one AWS region search per run (oldest first) and syncs AWS connections whose regions are known.
   - Sync → read `found_regions` only. A customer with instances in 1 to 3 regions costs 1 STS + 1 to 3
     calls (+ pages), inside the budget.
   - Known limit, stated in the form: an instance launched in a new region appears after the next weekly
     search (or at once after *Test*).
4. Per region, `DescribeInstances` (`Version=2016-11-15`, `MaxResults=1000`, follow `NextToken`), SigV4
   signed with the session keys. A guard counts AWS calls per run and stops with a clear error ("too many
   regions or pages for one run: list the regions to read") before the Worker's limit is hit.
5. **A region the customer's policy blocks** (`UnauthorizedOperation` / `AccessDenied`, for example an SCP
   region-deny from AWS Control Tower) is **skipped with a warning** shown on the connection ("Skipped
   ap-northeast-1: access denied"), and the region search drops it. The records already stored for a
   skipped region are **kept as they are, not marked removed** (needs per-region "removed" handling in
   `integrationSync.ts`, which today marks every missing record removed). Any other region error (network,
   throttling) fails the whole fetch, so a partial list never marks instances removed. *(Builder's call,
   made in review.)*

### 5.4 Record mapping (`SourceRecord`)

| Field | From |
|---|---|
| `external_id` | instance id (`i-…`) |
| `name` | `Name` tag, else private DNS name |
| `macs` | every network interface's `macAddress` (locally administered: matched only through §5.6) |
| `ips` | private IPs of every interface (public IPs not stored, consistent with Azure) |
| `os` | `platformDetails` (for example *Linux/UNIX*, *Windows*), `os_version` null |
| `device_type` | `server` |
| `status` / `status_label` | `running`, `pending` → active; `stopped`, `stopping` → inactive; label = `instanceState.name` |
| `shutting-down`, `terminated` | **left out**, so the sync marks them *removed* |
| `owner` | `Owner` tag if present, else null |
| `cloud` | `{ provider: 'aws', account, region, availability_zone, vpc, size: instanceType }` |
| `last_seen_external` | `launchTime` |
| `url` | EC2 console link for the instance in its region |
| `hardware_uuid`, `serial`, `asset_tag` | null (EC2's SMBIOS UUID is not the instance id) |

The `cloud` type in `types.ts` becomes a union (`azure` keeps its shape), and
`frontend/src/components/assets/ListedOnly.jsx` renders it per provider (account · region · size for AWS).

### 5.5 Registry, routes, sync, UI

- `types.ts`: `IntegrationKind` and `INTEGRATION_KINDS` gain `'aws'`.
- `registry.ts`: `aws: { label: 'Amazon Web Services', category: 'cloud', hasSecret: false, statusIsLifecycle: false, … }`.
- `integrationSync.ts` `fetchRecords`: an `aws` branch beside Azure's (same "issuer missing" message).
- `routes/integrations.ts`: `cleanSettings` for `aws`; the list response gains `aws_trust
  { issuer, audience, subject, provider_host }` next to `azure_trust`; create refuses `aws` when the issuer
  is not configured.
- `IntegrationsPage.jsx`: an *Amazon EC2* kind card, an `AwsTrust` box (steps with links, copy fields, the
  trust and permissions policy JSON filled in), a *Role ARN* field and an optional *Regions* field; the
  detail panel shows the account and the trust values, as for Azure.
- README integrations bullet and the 2026-11-28 plan's connector table updated.

### 5.6 Matching an EC2 record to its agent (decided by the user: server-side MAC match)

No agent release. Agent check-ins already carry every network interface with its MAC and a `physical` flag.
- **Ingest:** besides today's `global` MACs (kind `mac`), the server stores each **physical** interface's
  **locally administered** MAC as a new identifier kind **`cloud_mac`** (`asset_identifiers`, source
  `agent`). Existing agents need no update: the key appears at each agent's next check-in.
- **Matching:** `cloud_mac` is used **only for records of `cloud` connectors** (`registry.ts` category). The
  match index loads `cloud_mac` beside `mac`; for a cloud record, its locally administered MACs are looked up
  in `cloud_mac` and count as a strong key. Every other path (scans, registers, spreadsheets, duplicate
  review, `lib/identityEvidence.ts` rules) keeps ignoring locally administered MACs, because randomised
  phone and VM MACs would merge unrelated devices.
- Why it is safe for cloud records: an EC2 interface MAC comes from AWS's own API for that instance, and the
  agent's `cloud_mac` comes from the same interface seen from inside it.
- Azure is unchanged (its MACs are global).
- To check on staging: the agent marks the EC2 ENA interface `physical` on Linux and Windows (Linux:
  `collectors/linux.py`, `physical = not virtual and mac …`).

### 5.7 Production config (builder's call, made in review)

Add `OIDC_ISSUER = "https://umeagleeye-api.syntaxch404.workers.dev/oidc"` to `wrangler.prod-noperf.toml` too,
so a production deploy with either config keeps Azure and AWS working.

## 6. Testing

- **Unit** (`aws.test.ts`, node:test like `azure.test.ts`): SigV4 signer against AWS's published SigV4 test
  vectors; `DescribeInstances` / `DescribeRegions` / STS parsing against saved real answers (running,
  stopped, terminated, multi-interface, no Name tag, pagination); role ARN validation; STS error mapping.
- **Staging** with a real AWS account (the plan's AWS Free Tier test source): t-family instances in
  `ap-southeast-1` and the opt-in `ap-southeast-5` (enabled), one with the host agent, one stopped, one
  terminated between two syncs. Expected: agent instance = one asset matched by `cloud_mac`; stopped =
  inactive, not *Not seen*; terminated = *removed*; a role without the `sub` condition is flagged in the form
  text but the test also proves a wrong `sub` is refused by AWS.
- **Budget:** a test counts subrequests for Test (region search) and for a sync of 1 and 3 found regions,
  and asserts each stays under 50 together with the sync's database calls.
- **Region skip:** a region answering `UnauthorizedOperation` is skipped with a warning and its stored
  records are not marked removed (unit test on the sync's per-region removal).
- **Matching guard:** a locally administered MAC from a scan, a register or a spreadsheet still matches
  nothing (regression test).

## 7. Decided vs left to the builder

**Decided by the user:** sign-in approach 1 (web identity federation, same as Azure); stay on the Workers
Free plan; match agents server-side through the new `cloud_mac` identifier (no agent release).

**Decided in design:** EC2 only; one AWS account per connection; regions = the person's list, else the
regions found by a weekly region search; regional STS in us-east-1; audience `sts.amazonaws.com`; private IPs
only; terminated instances left out; the two-action permissions policy; no migration.

**Calls made in review (check these):** policy-blocked regions skipped with a warning, their records kept
(§5.3 step 5); `OIDC_ISSUER` added to `wrangler.prod-noperf.toml` (§5.7); the nightly cron does at most one
AWS region search per run (§5.3).

**Left to the builder:** SigV4 by hand with WebCrypto vs the small `aws4fetch` package; XML parsing by a
small dependency (for example `fast-xml-parser`) vs a minimal hand parser for the fields used; region
concurrency; exact error wording; the form's layout within the existing Azure pattern.
