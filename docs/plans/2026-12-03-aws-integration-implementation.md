# AWS EC2 Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Read a customer's AWS EC2 instances into UMEagleEye as a third connected tool, signed in with no stored secret, matched to agent assets, within the Workers Free plan.

**Architecture:** A new connector (`workers/src/lib/integrations/aws*.ts`) swaps a UMEagleEye-signed OIDC assertion for temporary AWS keys (`AssumeRoleWithWebIdentity`, regional STS), SigV4-signs EC2 Query API calls, and parses the XML into `SourceRecord`s. Which regions to read is learned by a region search that runs on *Test* and from a dedicated daily cron (one connection per run), and saved in the connection's settings. Agent check-ins start storing locally administered MACs as `cloud_mac` identifiers, matched only against cloud connectors' records.

**Tech Stack:** TypeScript on Cloudflare Workers (Hono, Drizzle, Neon), WebCrypto, `fast-xml-parser`, node:test via `npm test` (esbuild bundle per `*.test.ts`), React + Vite frontend.

**Spec:** [docs/plans/2026-12-03-aws-integration.md](2026-12-03-aws-integration.md) (approved 2026-12-03). Read it first; section numbers below (§) refer to it.

## Global Constraints

- No long-lived AWS credential stored or requested anywhere. `hasSecret: false`.
- Role permissions shown to customers: exactly `ec2:DescribeRegions` and `ec2:DescribeInstances`, `"Resource": "*"`. Never suggest `ReadOnlyAccess` / `AmazonEC2ReadOnlyAccess`.
- OIDC audience for AWS: `sts.amazonaws.com`. Subject: `tenantSubject(tenantId)` = `umeagleeye:tenant:<tenant id>`, only ever the caller's own tenant.
- STS endpoint: `https://sts.us-east-1.amazonaws.com/` (never `sts.amazonaws.com`). `DurationSeconds=900`, `Version=2011-06-15`.
- EC2 API: `Version=2016-11-15`, `MaxResults=1000`, follow `NextToken`.
- Role ARN regex: `^arn:aws:iam::\d{12}:role\/[\w+=,.@\/-]{1,512}$`.
- AWS-call caps per run (Free plan, 50 subrequests incl. DB and KV): region search ≤ 36 AWS calls; sync ≤ 12 AWS calls. Exceeding → error "Too many regions or pages for one run: list the regions to read in the connection's settings".
- Private IPs only; `terminated` / `shutting-down` instances left out; `device_type: 'server'`.
- Settings keys written by people: `role_arn`, `regions`. Written only by the server: `found_regions`, `regions_checked_at`. A person's edit never wipes the server keys unless `role_arn` changes.
- `cloud_mac` matches only records of connectors whose `category === 'cloud'`. Every other path keeps ignoring locally administered MACs.
- No DB migration (`integrations.kind` varchar(32), `asset_identifiers.kind` varchar(16), no CHECK constraints).
- Frontend deploys: unset shell `VITE_*` first; Worker: `wrangler.toml` must not break on the PERF binding (see memory note / §5.7).

## Review Focus

1. **Role trust policy without the `sub` condition** — AWS accepts it, and any tenant's assertion could assume that role. Expected: UMEagleEye cannot detect this from its side, so the form's trust policy always includes the `sub` condition and says it is required (Task 7 copy test).
2. **Regions list typed by a person with spaces, upper case or an unknown region (`ap-southeast-55`)** — expected: trimmed, lower-cased, deduplicated; an unknown region fails *Test* with "Region ap-southeast-55 is not enabled for this account" rather than a raw XML error (Task 3 + Task 6 tests).
3. **Instance with no `Name` tag and no private DNS name (IPv6-only subnet)** — expected: `name` falls back to the instance id, never null (Task 3 test).
4. **Connection whose `found_regions` is empty (account with no instances)** — expected: sync succeeds with 0 records and does not error, and the region search reruns weekly (Task 3 + Task 6 tests).
5. **Two EC2 assets with the same locally administered MAC in one tenant (copied AMI with a hard-coded MAC, or two accounts)** — expected: `matchRecord` finds two candidates and matches neither (Task 4 test).

---

### Task 1: SigV4 signer

**Files:**
- Create: `workers/src/lib/integrations/awsSign.ts`
- Test: `workers/src/lib/integrations/awsSign.test.ts`

**Interfaces:**
- Produces:
  ```ts
  export interface AwsCredentials { accessKeyId: string; secretAccessKey: string; sessionToken?: string }
  export async function signRequest(req: { method: 'GET' | 'POST'; url: string; headers?: Record<string, string>; body?: string },
    creds: AwsCredentials, region: string, service: string, now?: Date): Promise<Record<string, string>>
  // returns the headers to send: host, x-amz-date, x-amz-security-token (when sessionToken), authorization (+ input headers)
  ```

Decision: hand-rolled with WebCrypto (HMAC-SHA256, SHA-256), no `aws4fetch` dependency: one consumer, and the AWS test suite pins it.

- [ ] **Step 1: Write the failing tests**
  - `get-vanilla` from the AWS SigV4 test suite: `GET https://example.amazonaws.com/`, creds `AKIDEXAMPLE` / `wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY`, region `us-east-1`, service `service`, `now = 2015-08-30T12:36:00Z` → `authorization` equals
    `AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31`.
    (Confirm the expected string against the suite's `get-vanilla.authz` before relying on it.)
  - Query string canonicalisation: `?Version=2016-11-15&Action=DescribeInstances&NextToken=a/b+c=` signs with keys sorted and values RFC 3986-encoded (`a%2Fb%2Bc%3D`); assert the canonical request (export `canonicalRequest` for the test).
  - With `sessionToken`, `x-amz-security-token` is present and listed in `SignedHeaders`.
- [ ] **Step 2: Run** `cd workers && npm test` — Expected: the new tests FAIL (module not found).
- [ ] **Step 3: Implement `signRequest` and `canonicalRequest`** in `awsSign.ts`.
- [ ] **Step 4: Run** `npm test` — Expected: all PASS.
- [ ] **Step 5: Commit** `feat(aws): SigV4 request signing`.

### Task 2: OIDC audience, types, registry

**Files:**
- Modify: `workers/src/lib/oidcIssuer.ts` (add constant), `workers/src/lib/integrations/types.ts:5-7,35`, `workers/src/lib/integrations/registry.ts:30-35`, `frontend/src/components/assets/ListedOnly.jsx:14,49`
- Test: `workers/src/lib/integrations/registry.test.ts` (create if absent)

**Interfaces:**
- Produces:
  ```ts
  export const AWS_AUDIENCE = 'sts.amazonaws.com'                       // oidcIssuer.ts
  export type IntegrationKind = 'azure' | 'aws' | 'snipeit' | 'spreadsheet'
  export const INTEGRATION_KINDS = ['azure', 'aws', 'snipeit'] as const
  type AzureCloud = { provider: 'azure'; subscription: string; resource_group: string; region: string; size: string | null }
  type AwsCloud = { provider: 'aws'; account: string; region: string; availability_zone: string | null; vpc: string | null; size: string | null }
  // SourceRecord.cloud: AzureCloud | AwsCloud | null
  // CONNECTORS.aws = { kind: 'aws', label: 'Amazon Web Services', category: 'cloud', hasSecret: false, statusIsLifecycle: false, fieldSource: 'integration', uploaded: false }
  ```

- [ ] **Step 1: Failing test:** `connectorOf('aws')?.category === 'cloud'`, `hasSecret === false`, `registerKinds()` excludes `'aws'`, `lifecycleOfStatus('aws', 'inactive') === null`.
- [ ] **Step 2: Run** `npm test` — FAIL.
- [ ] **Step 3: Implement** the constant, types, registry entry. `ListedOnly.jsx`: add `aws: { label: 'AWS', icon: Cloud }` and render `cloud` per provider (AWS: `aws · <account> · <region> · <size>`; Azure unchanged).
- [ ] **Step 4: Run** `npm test` and `cd workers && npx tsc --noEmit` — PASS, no type errors (the `azure.ts` cloud literal still type-checks).
- [ ] **Step 5: Commit** `feat(aws): connector kind, audience and cloud record type`.

### Task 3: EC2 parsing and settings (pure)

**Files:**
- Create: `workers/src/lib/integrations/aws.ts`, `workers/src/lib/integrations/aws.test.ts`, fixtures `workers/src/lib/integrations/fixtures/aws/{describe-instances.xml,describe-instances-page2.xml,describe-regions.xml,sts.json,ec2-error.xml}`
- Modify: `workers/package.json` (add `fast-xml-parser` `4.5.0`, exact version)

**Interfaces:**
- Produces:
  ```ts
  export interface AwsSettings { role_arn: string; regions?: string[]; found_regions?: string[]; regions_checked_at?: string }
  export function awsSettingsError(s: Partial<AwsSettings>): string | null
  export function cleanRegions(raw: unknown): string[]              // trim, lower-case, dedupe, keep /^[a-z]{2}(-[a-z]+)+-\d$/
  export function accountOf(roleArn: string): string                // 12 digits
  export interface Ec2Page { instances: Ec2Instance[]; nextToken: string | null }
  export function parseInstances(xml: string): Ec2Page
  export function parseRegions(xml: string): string[]
  export function parseEc2Error(xml: string): { code: string; message: string } | null
  export function parseStsCredentials(json: string): AwsCredentials & { expiration: string }   // AwsCredentials from Task 1
  export function stsErrorText(code: string): string
  export function instanceStatus(state: string): 'active' | 'inactive' | null   // null = leave out
  export function toAwsRecords(instances: Ec2Instance[], account: string, region: string): SourceRecord[]
  ```

Fixtures: start from the documented example responses in the EC2 API reference (DescribeInstances, DescribeRegions) and the STS JSON shape; Task 9 replaces them with real staging captures. Parse with `fast-xml-parser` using `isArray` for every `item` element so single-item sets stay arrays.

- [ ] **Step 1: Failing tests**, `aws.test.ts`:
  - `awsSettingsError({ role_arn: 'arn:aws:iam::123456789012:role/umeagleeye-reader' }) === null`; `'arn:aws-cn:iam::123456789012:role/x'` → error mentioning other AWS partitions; `'arn:aws:iam::12345:role/x'` → error; missing → error.
  - `cleanRegions([' AP-Southeast-5 ', 'ap-southeast-5', 'us-east-1', 'mars-1'])` → `['ap-southeast-5', 'us-east-1']`.
  - `parseInstances(page1)` returns every instance across reservations and `nextToken` from `<nextToken>`; page 2 has `nextToken === null`.
  - `toAwsRecords`: running instance with `Name` tag `web-01`, two ENIs (`0a:1b:2c:3d:4e:5f`, `06:aa:bb:cc:dd:ee`), private IPs `10.0.1.5`, `10.0.2.7`, public IP present → `name 'web-01'`, `macs` both (normalized), `ips ['10.0.1.5','10.0.2.7']` (no public IP), `status 'active'`, `status_label 'running'`, `device_type 'server'`, `os` = `platformDetails`, `owner` from `Owner` tag, `cloud = { provider: 'aws', account: '123456789012', region: 'ap-southeast-5', availability_zone: 'ap-southeast-5a', vpc: 'vpc-…', size: 't3.micro' }`, `last_seen_external` = `launchTime`, `url` = `https://ap-southeast-5.console.aws.amazon.com/ec2/home?region=ap-southeast-5#InstanceDetails:instanceId=i-…`, `hardware_uuid`, `serial`, `asset_tag` null.
  - `stopped` → `inactive`; `pending` → `active`; `terminated` and `shutting-down` → not in the output.
  - No `Name` tag → private DNS name; no tag and no DNS name → the instance id (Review Focus 3).
  - `parseRegions` returns region names; `parseEc2Error` reads `<Code>` / `<Message>` (`UnauthorizedOperation`).
  - `stsErrorText('InvalidIdentityToken')` → "AWS could not verify UMEagleEye: check the identity provider URL and audience"; `'AccessDenied'` → "The role does not trust this UMEagleEye account: check the trust policy's sub condition"; unknown code → generic text that includes the code.
- [ ] **Step 2: Run** `npm test` — FAIL.
- [ ] **Step 3: Install** `npm install fast-xml-parser@4.5.0 --save-exact` in `workers/`; implement the functions.
- [ ] **Step 4: Run** `npm test` — PASS.
- [ ] **Step 5: Commit** `feat(aws): EC2, STS parsing and settings checks`.

### Task 4: `cloud_mac` identifiers and matching

**Files:**
- Modify: `workers/src/lib/machineIdentity.ts:20,67-88`, `workers/src/lib/identityEvidence.ts:25-42`, `workers/src/lib/sourceMatch.ts:19-100`, `workers/src/services/integrationSync.ts:54-70,187`
- Test: `workers/src/lib/machineIdentity.test.ts`, `workers/src/lib/sourceMatch.test.ts`, `workers/src/lib/identityEvidence.test.ts` (golden table) — extend existing files

**Interfaces:**
- Consumes: `connectorOf(kind).category` (Task 2).
- Produces:
  ```ts
  export type IdentifierKind = 'hardware_uuid' | 'os_install_id' | 'serial' | 'mac' | 'cloud_mac'
  export function cloudMacs(inv: InventoryPayload): string[]     // physical NICs, macClass === 'local', normalized
  // machineIdentifiers(inv) also returns { kind: 'cloud_mac', value } for each
  export type MatchKey = 'hardware_uuid' | 'serial' | 'asset_tag' | 'mac' | 'cloud_mac' | 'ip'
  // MatchIndex gains cloud_mac: Map<string, Set<string>>
  export function matchRecord(record: SourceRecord, index: MatchIndex, opts?: { cloud?: boolean }): MatchResult | null
  // EVIDENCE.cloud_mac = { strength: 'medium', label: 'cloud network card address' }
  ```

`addToIndex(index, 'cloud_mac', v, id)` keeps only `local` MACs (the opposite filter of `mac`). `matchRecord` tries `cloud_mac` after `mac` and only when `opts.cloud`. Agent binding in `routes/agents.ts` reads explicit kinds, and `lib/duplicates.ts` filters by kind, so neither changes (verify, do not edit).

- [ ] **Step 1: Failing tests:**
  - `machineIdentifiers` for an inventory with a physical NIC `0a:1b:2c:3d:4e:5f` and a global physical NIC → one `mac` and one `cloud_mac`; a virtual NIC with a local MAC → no `cloud_mac`.
  - `matchRecord(awsRecord, index, { cloud: true })` with the agent's `cloud_mac` in the index → `{ assetId, matchedBy: 'cloud_mac' }`.
  - Same record, `{ cloud: false }` (a scan, register or spreadsheet) → `null`.
  - Two assets with the same `cloud_mac` → `null` (Review Focus 5).
  - `identityEvidence` golden table includes `cloud_mac` as medium.
- [ ] **Step 2: Run** `npm test` — FAIL.
- [ ] **Step 3: Implement**; in `loadMatchIndex` load kinds `['hardware_uuid', 'serial', 'mac', 'cloud_mac']`; in `syncIntegration` call `matchRecord(rec, index, { cloud: connectorOf(row.kind)?.category === 'cloud' })`.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit` — PASS.
- [ ] **Step 5: Commit** `feat(identity): cloud_mac identifiers matched only against cloud records`.

### Task 5: AWS client (STS, region search, instance read)

**Files:**
- Create: `workers/src/lib/integrations/awsClient.ts`, `workers/src/lib/integrations/awsClient.test.ts`

**Interfaces:**
- Consumes: `signRequest` (Task 1); parsers and `AwsSettings` (Task 3); `readCapped`, `MAX_RECORDS`, `FetchResult` (`types.ts`).
- Produces:
  ```ts
  export const SEARCH_MAX_CALLS = 36
  export const SYNC_MAX_CALLS = 12
  export async function assumeRole(roleArn: string, assertion: string, tenantId: string, fetcher?: typeof fetch): Promise<{ ok: true; creds: AwsCredentials } | { ok: false; error: string }>
  export async function searchRegions(creds: AwsCredentials, fetcher?: typeof fetch): Promise<{ ok: true; regions: string[]; skipped: string[] } | { ok: false; error: string }>
  export async function readInstances(creds: AwsCredentials, account: string, regions: string[], limit?: number, fetcher?: typeof fetch):
    Promise<{ ok: true; records: SourceRecord[]; skipped: string[] } | { ok: false; error: string }>
  ```

`RoleSessionName = 'umeagleeye-' + tenantId.slice(0, 8)`. `searchRegions`: `DescribeRegions` in us-east-1, then per region `DescribeInstances` with `MaxResults=5` and filter `instance-state-name` = `pending,running,stopping,stopped`; a region with ≥ 1 instance goes in `regions`. Regions concurrently, at most 4 at a time. `UnauthorizedOperation` / `AccessDenied` / `AuthFailure` for a region → `skipped`; any other error → `{ ok: false }` naming the region. Each function counts its `fetcher` calls and stops at its cap with the Global Constraints error text. `fetcher` defaults to `fetch` (tests inject a fake).

- [ ] **Step 1: Failing tests** with a fake `fetcher` serving the Task 3 fixtures by URL:
  - `assumeRole` posts to `https://sts.us-east-1.amazonaws.com/` with `Action=AssumeRoleWithWebIdentity` and `DurationSeconds=900`, sends no `authorization` header, returns creds; an STS `AccessDenied` body → the Task 3 text.
  - `searchRegions` over 3 regions where one has instances, one has none, one answers `UnauthorizedOperation` → `regions: [that one]`, `skipped: [the denied one]`; calls made = 1 + 3.
  - `readInstances` over 2 regions with page 2 in one → all records, `nextToken` followed, calls = 3; every EC2 request carries `x-amz-security-token`.
  - A region answering HTTP 500 → `{ ok: false }` with the region name in the error.
  - 13 regions to read → stops at `SYNC_MAX_CALLS` with the "Too many regions or pages" error.
  - An unknown region in `regions` (fetch fails DNS / `AuthFailure`) → error "Region <r> is not enabled for this account" (Review Focus 2).
- [ ] **Step 2: Run** `npm test` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npm test` — PASS.
- [ ] **Step 5: Commit** `feat(aws): STS sign-in, region search and instance read`.

### Task 6: Sync, routes and the region-search cron

**Files:**
- Create: `workers/src/services/awsRegions.ts`, `workers/src/services/awsRegions.test.ts`
- Modify: `workers/src/services/integrationSync.ts:32-52,165-215,240-275`, `workers/src/lib/integrations/types.ts` (`FetchResult`), `workers/src/routes/integrations.ts:36-50,61-72,88-100,118-135` and the `/:id/test` route, `workers/src/cron/triggers.ts` (name map + new case), `workers/wrangler.toml` and `workers/wrangler.prod-noperf.toml` (`[triggers] crons`), `workers/src/types.ts` (no change expected; `OIDC_ISSUER` already optional)

**Interfaces:**
- Consumes: Tasks 2, 3, 5.
- Produces:
  ```ts
  // types.ts
  export type FetchResult = { ok: true; records: SourceRecord[]; skippedRegions?: string[] } | { ok: false; error: string }
  // awsRegions.ts
  export const REGION_SEARCH_DAYS = 7
  export function needsRegionSearch(settings: AwsSettings, now: Date): boolean   // no person regions AND (no found_regions OR checked_at older than 7 days)
  export async function refreshAwsRegions(env: Env, db: DB, row: IntegrationRow, creds?: AwsCredentials): Promise<{ ok: true; regions: string[]; skipped: string[] } | { ok: false; error: string }>
  export async function searchOneStaleAwsConnection(env: Env, db: DB, now?: Date): Promise<string>   // cron step summary
  // integrationSync.ts: removal rule (pure, exported for test)
  export function goneRecordIds(stored: { recordId: string; externalId: string; removedAt: Date | null; region: string | null }[],
    present: Set<string>, skippedRegions: string[]): string[]
  ```

Behaviour:
- `fetchRecords` `aws` branch: issuer check (same message as Azure, "AWS integrations are not set up on this server (token issuer missing)"), `signAssertion` with `AWS_AUDIENCE`, `assumeRole`, regions = `settings.regions` if non-empty else `settings.found_regions`; if neither exists → `{ ok: false, error: 'Run Test to find the regions with servers' }`; `found_regions: []` → `{ ok: true, records: [] }` (Review Focus 4). Returns `skippedRegions`.
- `syncIntegration`: stored-record select adds `region: sql\`${sourceRecords.data} #>> '{cloud,region}'\``; uses `goneRecordIds`; `lastCounts.warnings = skippedRegions.map(r => \`Skipped ${r}: access denied\`)` when any.
- `cleanSettings('aws', raw, previous)`: takes the stored settings as a third argument; returns `{ role_arn, regions? }` plus `found_regions` / `regions_checked_at` copied from `previous` only when `role_arn` is unchanged.
- `GET /integrations` adds `aws_trust: { issuer, audience: AWS_AUDIENCE, subject, provider_host }` (`provider_host` = issuer without `https://`), `null` without issuer/key. `POST` refuses `aws` without the issuer like Azure.
- `POST /:id/test` for `aws`: one `assumeRole`, `refreshAwsRegions(env, db, row, creds)`, then `readInstances(creds, …, 50)` with the creds reused; response adds `regions` and `skipped`.
- Cron: new trigger `"30 15 * * *"` named `aws-regions` (11:30 PM MYT, its own run); `case 'aws-regions'` runs `searchOneStaleAwsConnection` (oldest `regions_checked_at` first, connections with person-set regions skipped). Add the same cron line to `wrangler.prod-noperf.toml`. Staging keeps `crons = []`. The Free plan allows 5 cron triggers per account; if the production deploy is refused for the trigger count, run `searchOneStaleAwsConnection` as the **first** step of the existing `drift-audit` case (every 6 h) instead of a new trigger, and say so in the commit.

- [ ] **Step 1: Failing tests:**
  - `goneRecordIds`: a record missing from a skipped region is kept; missing from a read region is gone; already-removed is not repeated.
  - `needsRegionSearch`: person regions set → false; no `found_regions` → true; checked 8 days ago → true; 2 days ago → false.
  - `cleanSettings` (export it for the test): role unchanged keeps `found_regions`; role changed drops them; `regions` cleaned via `cleanRegions`.
- [ ] **Step 2: Run** `npm test` — FAIL.
- [ ] **Step 3: Implement** the behaviour above.
- [ ] **Step 4: Run** `npm test` and `npx tsc --noEmit` — PASS. Run `npx wrangler deploy --dry-run --env staging` — Expected: builds; no cron count error.
- [ ] **Step 5: Commit** `feat(aws): sync, Test region search, daily region-search cron`.

### Task 7: Connect form

**Files:**
- Modify: `frontend/src/pages/IntegrationsPage.jsx` (KINDS, `IntegrationForm`, `IntegrationDetail`, `where()`, `ready`)
- Create: `frontend/src/utils/awsPolicy.js`, `frontend/src/utils/awsPolicy.test.js` (node:test, like `seenBy.test.js`)

**Interfaces:**
- Consumes: `aws_trust` from `GET /integrations` (Task 6), `ExtLink` / `CopyField` / `Section` already in the page.
- Produces:
  ```js
  export function trustPolicy({ providerHost, audience, subject, account }) // → pretty JSON string (§5.1 step 2), account placeholder '<ACCOUNT_ID>' when unknown
  export const PERMISSIONS_POLICY // JSON string: Allow ec2:DescribeRegions, ec2:DescribeInstances on "*"
  export function accountFromArn(arn) // 12 digits or null
  ```

Form (`kind: 'aws'`, label *Amazon EC2*, hint *Your cloud servers, from the EC2 API*): an `AwsTrust` box with the four steps of §5.1, AWS console links opening in a new tab —
`https://console.aws.amazon.com/iam/home#/identity_providers/create`, `https://console.aws.amazon.com/iam/home#/roles/create`, `https://console.aws.amazon.com/iam/home#/roles` —
copy fields for Provider URL (issuer), Audience, Subject, the trust policy and the permissions policy (account filled once the ARN is typed), the line "The sub condition is required: without it, other UMEagleEye organisations could use this role", then *Role ARN* and optional *Regions* (comma separated; "Leave empty to find them automatically"). The detail panel shows account, regions read, last region check and `last_counts.warnings`. *Test* toast lists regions found and skipped.

- [ ] **Step 1: Failing tests:** `trustPolicy` output parses as JSON, has `Federated` = `arn:aws:iam::123456789012:oidc-provider/<providerHost>`, and both `StringEquals` keys `<providerHost>:aud` / `<providerHost>:sub` (Review Focus 1); `PERMISSIONS_POLICY` has exactly the two actions; `accountFromArn` cases.
- [ ] **Step 2: Run** `cd frontend && node --test src/utils/awsPolicy.test.js` — FAIL.
- [ ] **Step 3: Implement** the helpers and the form.
- [ ] **Step 4: Run** the test — PASS; `npx vite build` (shell `VITE_*` unset) — `✓ built`.
- [ ] **Step 5: Commit** `feat(integrations): AWS connect form with filled-in IAM policies`.

### Task 8: Config and docs

**Files:**
- Modify: `workers/wrangler.prod-noperf.toml` (`[vars]` add `OIDC_ISSUER = "https://umeagleeye-api.syntaxch404.workers.dev/oidc"`), `README.md` (integrations bullet: AWS EC2), `docs/plans/2026-11-28-inventory-integrations.md` (connector table row: built, web identity instead of signed keys)

- [ ] **Step 1:** Edit the three files.
- [ ] **Step 2: Verify** `Select-String workers/wrangler.prod-noperf.toml -Pattern OIDC_ISSUER` finds the line; `git diff --stat` shows only these files.
- [ ] **Step 3: Commit** `docs(aws): README, integrations plan; issuer in prod-noperf config`.

### Task 9: Staging verification with a real AWS account (manual, needs the user)

**Needs:** an AWS account the user controls (Free Tier is enough), `ap-southeast-5` enabled, a staging tenant with Tenant Superadmin.

- [ ] **Step 1:** Deploy Worker and frontend to staging (`npm run deploy:staging` in `workers/` and `frontend/`, shell `VITE_*` unset).
- [ ] **Step 2:** In AWS: identity provider for `https://umeagleeye-api-staging.syntaxch404.workers.dev/oidc`, role from the form's trust policy, permissions policy from the form. Launch t-family instances: one in `ap-southeast-1` running the Linux host agent (enrolled to staging), one stopped in `ap-southeast-5`, one to terminate later.
- [ ] **Step 3:** Connect, *Test* — Expected: both regions found, records listed.
- [ ] **Step 4:** *Sync now* — Expected: agent instance is one asset (`matched_by = cloud_mac`, after the agent's next check-in); stopped = inactive, not *Not seen*.
- [ ] **Step 5:** Terminate one instance, *Sync now* — Expected: that record *removed*.
- [ ] **Step 6:** Remove the `sub` condition's value (set a wrong tenant) — Expected: *Test* fails with the AccessDenied text. Restore it.
- [ ] **Step 7:** Save the real STS/EC2 answers (credentials and account id redacted) over the Task 3 fixtures; `npm test` — PASS. Commit `test(aws): fixtures from real staging answers`.
- [ ] **Step 8:** Check the Worker log for one sync: total subrequests under 50.
