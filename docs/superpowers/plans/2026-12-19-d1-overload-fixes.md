# D1 overload fixes (matching, topology rebuild, indexes) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Stop the threat-feed asset matching from exceeding D1's CPU limit, stop `rebuildTopology` from leaving a tenant empty, and add three missing indexes, without changing any result users see.

**Architecture:** Rewrite only the SQL shape of the URL and domain branches of `matchIocs` (same matches, cheaper plan) and run it in chunks of assets. Make the topology delete+insert one `db.batch`. Add the indexes with an additive migration.

**Tech Stack:** Cloudflare Workers, drizzle-orm/d1, D1 (SQLite), node:test with the D1 test harness.

**Spec / evidence:** `.superpowers/sdd/2026-12-19-advisory-solve-phase0-1/d1-overload-findings.md` (findings 1, 4, 5). Owner approval: "fix it but make sure don't affect any other features" (19 Dec).

## Global Constraints

- Results must not change: `matchIocs` must produce exactly the same events/links as today for the same data. Prove it with a differential test (old query text kept in the test as the oracle, run both on the same seeded data, assert equal match sets) for URL, domain, IP, hash and package branches.
- D1 rules: no BEGIN/COMMIT (use `db.batch`), ISO strings for dates, ≤100 bound parameters and ≤100 KB per statement, ≤1000 statements per invocation, expression tree depth ≤100, additive migrations only (`CREATE INDEX IF NOT EXISTS`), no table rebuild.
- **Never run a heavy query against a real D1.** The earlier investigation reset staging with one count query. Measure only on tiny slices (≤ 50 assets) or with `EXPLAIN QUERY PLAN`. Deploys and migrations on staging only, only after review; production is not touched in this plan.
- Stage files by name. Never stage `docs/plans/`, `docs/presentation/`, `log.txt`, `workers/tmp/`, `*.stackdump`, `workers/src/kg/*` (line-ending noise, teammate files). Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.

## Review Focus

1. Same matches as before for a tenant with no match, one match, many matches, and a URL whose host is an IP or has a port/userinfo/uppercase (differential test).
2. A chunk boundary must not drop or duplicate a match (assets 199/200/201, empty scope, one asset).
3. A scoped call (one tenant or one host list) must stay scoped: never match or write rows for another tenant.
4. `rebuildTopology` interrupted between its two steps must leave the old topology intact (batch atomicity), and a tenant with zero devices must still end with an empty topology.
5. The migration is idempotent (run twice) and does not block writes on a table with tens of thousands of rows.

---

### Task 1: matchIocs URL and domain branches (finding 1)

**Files:** Modify `workers/src/services/iocMatch.ts` (lines ~109-206, esp. 145-148 and 175-176), `workers/src/services/ctiSql.ts:32` only if required. Test: `workers/src/services/iocMatch.d1.test.ts` (extend; keep existing tests green).

**Interfaces:** `matchIocs` keeps its exported signature and return value. Produces: internal helper that processes assets in chunks of 200 and returns the combined result.

- [ ] Write the differential test first: seed assets, indicators (url/domain/ip/hash/package incl. the edge cases in Review Focus), run the OLD query text (copied into the test as `oldMatchSql`) and the new `matchIocs`, assert identical match sets. Run: expect it to pass against the old query only.
- [ ] Rewrite the URL branch so the URL host list is built once (`WITH urls AS MATERIALIZED (...)`) and the join is driven from the assets in scope, so SQLite does not evaluate the host subquery per (URL, asset) pair. Verify with `EXPLAIN QUERY PLAN` in a test that asserts the plan contains no `SCAN a` nested inside the URL loop (or whatever the harness can assert), and the differential test passes.
- [ ] Domain branch: give the suffix expansion an indexed lookup, same result set.
- [ ] Process assets in chunks of 200 (`all:true` and large scoped calls); each chunk is its own set of statements; combined result identical.
- [ ] Run `node scripts/test/one.mjs src/services/iocMatch.d1.test.ts` (or the repo's runner), then full `npm test` and `npx tsc --noEmit -p tsconfig.json` in workers/. Expected: 0 fail.
- [ ] Commit `fix(cti): asset matching builds the URL host list once and runs in chunks so it stays inside D1's CPU limit`.

### Task 2: rebuildTopology as one batch (finding 4)

**Files:** Modify `workers/src/routes/topology.ts:182-184`. Test: `workers/src/routes/topology.d1.test.ts` (or nearest existing test).

- [ ] Test first: a failing second statement (force an error via a bad row / a mocked batch failure) leaves the previous topology rows intact; a tenant with zero devices ends empty; normal rebuild unchanged.
- [ ] Put the DELETE and the INSERT(s) in one `db.batch` (respect 100-param/statement limits by chunking the INSERT; if the delete+inserts exceed the per-batch limits, keep the delete in the same batch as the first insert chunk only if atomicity for the whole set cannot be had; report the limit instead of weakening atomicity silently).
- [ ] Full `npm test`, `tsc`. Commit `fix(topology): rebuild deletes and re-inserts in one batch so a reset cannot leave a tenant with no topology`.

### Task 3: three indexes (finding 5)

**Files:** Create `workers/drizzle-d1/0002_overload_indexes.sql` (+ `meta/0002_snapshot.json`, journal entry as in `0001`), modify `workers/src/db/schema.d1.ts`. Test: existing migration/dialect tests.

- [ ] `CREATE INDEX IF NOT EXISTS idx_dependencies_asset ON dependencies(asset_id)`, `idx_dependencies_sbom ON dependencies(sbom_id)`, `idx_event_cti_indicator ON event_cti_indicators(indicator_id)`; matching schema entries; `npm run d1:dialect`, `drizzle-kit generate` shows no pending diff, full `npm test`. Commit `perf(d1): indexes for dependencies and event_cti_indicators lookups`.

### Task 4: staging apply and check (owner approved staging)

- [ ] Apply 0002 to the staging D1 with `wrangler d1 execute --file`, deploy staging Worker (noperf copy), run the playbook and Solve smokes, then read a 5-minute `wrangler tail` while triggering `POST /cti/ingest`? **Do not trigger the full ingest**; instead run `matchIocs` through a scan-ingest smoke or a scoped tenant action on a small tenant, and watch for D1 errors. Report numbers (statement counts / durations) before and after.
