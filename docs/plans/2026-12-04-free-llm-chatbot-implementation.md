# Free LLM Chatbot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The chatbot answers from free open-weight models the person can switch between, within 60 s, never shows a provider HTTP error, and falls back to an evidence-only answer when every free allowance is used.

**Architecture:** A small `workers/src/kg/llm/` package (catalog, providers, meter, router) produces the `ModelCall` the graph agent already takes (`kg/guard.ts:22`), so classification, tools, verification and the safety review keep working unchanged but route through free models. The route sets one deadline for the whole request and passes the client's abort signal. The widget gets a model picker, Stop, a timeout and cut-off detection.

**Tech Stack:** Cloudflare Workers (Hono, Workers AI binding `AI`, KV `KV_CACHE`), TypeScript, node:test via `npm test` (esbuild); React (Vite), node:test for `frontend/src/utils`.

**Spec:** `docs/plans/2026-12-04-free-llm-chatbot.md`

## Global Constraints

- Only these providers may be called by the chat path: Workers AI binding, Groq (`https://api.groq.com/openai/v1/chat/completions`), OpenRouter (`https://openrouter.ai/api/v1/chat/completions`) with model IDs ending in `:free`. DeepSeek and paid OpenRouter models only when `env.CHAT_ALLOW_PAID === '1'`, and never as a fallback.
- OpenRouter free calls use `OPENROUTER_FREE_API_KEY` (a key with a $0 credit limit), never `OPENROUTER_API_KEY`.
- Daily caps (UTC day), env-overridable: `WA_DAILY_NEURONS_CAP` default `7000`; `GROQ_DAILY_REQUESTS_CAP` default `400`; `OR_DAILY_REQUESTS_CAP` default `40`.
- Default model id: `wa:gpt-oss-20b`.
- Whole request deadline `CHAT_DEADLINE_MS = 60_000`; per call `CALL_TIMEOUT_MS = 25_000`; `MIN_CALL_MS = 5_000`; `MAX_ROUNDS = 2`; `MAX_TOOL_CALLS = 4`; `MAX_OUTPUT_TOKENS = 1200`; `MAX_CONTINUATIONS = 1`. Client timeout `75_000` ms.
- KV writes: at most one usage write per provider used per chat, plus one cool-down write per quota/rate error (Free plan: 1,000 KV writes/day).
- Evidence-only banner, verbatim: `AI answers are unavailable right now (the free daily limit is used up or no model is reachable). Showing recorded facts only; this is not a full AI answer.`
- Never send a provider's status code or body text to the person. Log it server-side.
- Secrets only via `wrangler secret put`; never in `wrangler.toml`, code or chat.
- Verification, safety review, tenant access (`kg/access.ts`) and the Confirm flow stay unchanged.

## Review Focus

1. Two chats at the same moment both read the same KV usage and both call: the cap is soft; the 30% margin under each free allowance absorbs it (no test; documented).
2. A provider answers 200 with an empty or malformed body: treat as `error`, fall back (test in Task 2).
3. A catalog model that ignores tools or returns tool calls in another shape: `readWorkersAiReply` handles the three documented shapes; an unknown shape is `error` (test in Task 2).
4. A tampered `model` value in the request: rejected by zod to the default, never reaching a provider (test in Task 6).
5. The UTC day changes during a chat: usage is written under the day it started; harmless (no test).

---

### Task 1: Free model catalog and paid block

**Files:**
- Create: `workers/src/kg/llm/catalog.ts`, `workers/src/kg/llm/catalog.test.ts`
- Modify: `workers/src/types.ts` (Env: `GROQ_API_KEY?`, `OPENROUTER_FREE_API_KEY?`, `OPENROUTER_FREE_MODELS?`, `CHAT_ALLOW_PAID?`, `WA_DAILY_NEURONS_CAP?`, `GROQ_DAILY_REQUESTS_CAP?`, `OR_DAILY_REQUESTS_CAP?`, all `string`)

**Interfaces:**
- Produces: `type Provider = 'workers-ai' | 'groq' | 'openrouter' | 'paid'`; `interface CatalogModel { id: string; provider: Provider; model: string; label: string; free: boolean; tools: boolean; neuronsPerMIn?: number; neuronsPerMOut?: number }`; `DEFAULT_MODEL_ID = 'wa:gpt-oss-20b'`; `catalogFor(env: Env): CatalogModel[]` (only configured providers; Workers AI needs `env.AI`, Groq needs `GROQ_API_KEY`, OpenRouter needs `OPENROUTER_FREE_API_KEY`); `pickModel(env: Env, id: string | undefined): CatalogModel | null`; `fallbackOrder(env: Env, first: CatalogModel): CatalogModel[]` (first, then the other `free` entries in catalog order; never `paid`).

- [ ] **Step 0:** Check each Workers AI model on its official page (`developers.cloudflare.com/workers-ai/models/<name>/`): not deprecated, supports function calling. Start from `@cf/openai/gpt-oss-20b` (18182/27273), `@cf/openai/gpt-oss-120b` (31818/68182), `@cf/meta/llama-3.3-70b-instruct-fp8-fast` (26668/204805). Drop any that fail; record the result in the file's header comment. Groq entries: `openai/gpt-oss-20b`, `llama-3.3-70b-versatile`. OpenRouter entries come from `OPENROUTER_FREE_MODELS` (comma list), default `openai/gpt-oss-20b:free`; any id not ending in `:free` is ignored.
- [ ] **Step 1: Write failing tests** in `catalog.test.ts`:
  - `catalogFor` with only `AI` set lists only `wa:*` ids, first is `wa:gpt-oss-20b`.
  - with `GROQ_API_KEY` and `OPENROUTER_FREE_API_KEY` set, ids include `groq:gpt-oss-20b` and `or:openai/gpt-oss-20b:free`.
  - `OPENROUTER_FREE_MODELS='x/paid-model,y/ok:free'` yields `or:y/ok:free` only.
  - `DEEPSEEK_API_KEY` and `OPENROUTER_API_KEY` set, `CHAT_ALLOW_PAID` unset: no entry with `provider === 'paid'`; `pickModel(env, 'paid:deepseek-chat')` is `null`.
  - `CHAT_ALLOW_PAID='1'`: `paid:deepseek-chat` is listed with `free: false`, and `fallbackOrder(env, groqEntry)` never contains it; `fallbackOrder(env, paidEntry)` is `[paidEntry]` only.
  - `pickModel(env, 'nope')` and `pickModel(env, undefined)` return the default entry.
- [ ] **Step 2:** `cd workers && npm test` — the new tests FAIL (module missing).
- [ ] **Step 3:** Implement `catalog.ts` and the Env fields.
- [ ] **Step 4:** `npm test` — PASS; `npx tsc --noEmit` clean.
- [ ] **Step 5:** Commit `feat(chatbot): free model catalog with paid models blocked`.

### Task 2: Provider calls with typed outcomes

**Files:**
- Create: `workers/src/kg/llm/providers.ts`, `workers/src/kg/llm/providers.test.ts`

**Interfaces:**
- Consumes: `CatalogModel` (Task 1); `ChatMessage`, `ModelOptions`, `ModelReply` (`kg/guard.ts:14-20`); `readModelReply` (`kg/agent.ts`, after `modelFor`, OpenAI chat shape).
- Produces: `type Outcome = { kind: 'ok'; reply: ModelReply; usage: { inTokens: number; outTokens: number } } | { kind: 'quota' | 'rate'; retryAfterS?: number; detail: string } | { kind: 'timeout' | 'error'; detail: string }`; `callModel(m: CatalogModel, env: Env, messages: ChatMessage[], tools: unknown[] | undefined, opts: ModelOptions & { signal?: AbortSignal }, fetcher?: typeof fetch): Promise<Outcome>` — never throws; `readWorkersAiReply(raw: unknown): { reply: ModelReply; usage } | null`.

- [ ] **Step 0:** From the gpt-oss-20b model page, record whether the binding takes OpenAI `messages` + `tools` or Responses `input`; send whichever it documents. `max_tokens`, `temperature`, and for gpt-oss `reasoning: { effort: 'low' }` if documented.
- [ ] **Step 1: Write failing tests** (fake `env.AI.run` and fake fetch):
  - Workers AI shapes all read: `{ choices: [...] }`, `{ response, tool_calls, usage }`, Responses `{ output: [{ type: 'message', content: [{ type: 'output_text', text }] }, { type: 'function_call', name, arguments, call_id }], usage }`; unknown shape → `{ kind: 'error' }`.
  - Groq/OpenRouter: sends `Authorization: Bearer <key>` from the right env var (OpenRouter uses `OPENROUTER_FREE_API_KEY`); 200 → `ok` with usage from `usage.prompt_tokens/completion_tokens`; 429 with `retry-after: 30` → `{ kind: 'rate', retryAfterS: 30 }`; 429 whose body says daily/quota (OpenRouter `free-models-per-day`, Groq `tokens per day`/`requests per day`) → `quota`; 402 → `quota`; 500 → `error`; 200 with empty body → `error`; fetch throws `TimeoutError`/`AbortError` → `timeout`.
  - Workers AI error whose message contains the daily allocation wording (check the limits page for the exact text; also treat code `4006` if documented) → `quota`.
  - `detail` never reaches a return value used for display (asserted in Task 6); here assert it is ≤ 200 chars.
- [ ] **Step 2:** `npm test` — FAIL.
- [ ] **Step 3:** Implement. Timeout = `AbortSignal.any([AbortSignal.timeout(opts.timeoutMs ?? 25_000), opts.signal])` when a signal is given.
- [ ] **Step 4:** `npm test` — PASS; tsc clean.
- [ ] **Step 5:** Commit `feat(chatbot): free provider calls with typed outcomes`.

### Task 3: Daily meter and cool-down

**Files:**
- Create: `workers/src/kg/llm/meter.ts`, `workers/src/kg/llm/meter.test.ts`

**Interfaces:**
- Consumes: `CatalogModel`, `Provider`.
- Produces: `interface Usage { requests: number; neurons: number }`; `class Meter { static load(kv: KVNamespace, env: Env, now?: () => number): Promise<Meter>` (one `kv.get` per provider key `llm:use:<provider>:<YYYY-MM-DD>` and `llm:cool:<provider>`); `allows(m: CatalogModel, est: { inTokens: number; outTokens: number }): boolean`; `record(m, usage: { inTokens; outTokens }): void`; `coolDown(p: Provider, seconds: number): Promise<void>` (one put, `expirationTtl` ≥ 60); `untilUtcMidnightS(): number`; `flush(): Promise<void>` (one put per provider recorded, `expirationTtl` 172800) }`; `estimateTokens(messages: ChatMessage[]): number` (chars / 4, rounded up).
- Neurons = `inTokens * neuronsPerMIn / 1e6 + outTokens * neuronsPerMOut / 1e6` for Workers AI; requests count for Groq/OpenRouter.

- [ ] **Step 1: Write failing tests** with an in-memory KV fake:
  - Workers AI at 6,950 neurons used: `allows` false for an estimate costing ≥ 51 neurons, true for ≤ 50 (cap 7000).
  - Groq at 400 requests: `allows` false; `GROQ_DAILY_REQUESTS_CAP='500'` makes it true.
  - after `coolDown('groq', 30)`, a fresh `Meter.load` reports groq not allowed; TTL passed to put is 60 (minimum).
  - `flush()` after records for two providers does exactly 2 puts; with nothing recorded, 0 puts.
  - day key uses UTC (`now` at 2026-12-04T23:59:59Z → `2026-12-04`).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS; tsc clean.
- [ ] **Step 5:** Commit `feat(chatbot): daily free-allowance meter with cool-down`.

### Task 4: Router with fallback

**Files:**
- Create: `workers/src/kg/llm/router.ts`, `workers/src/kg/llm/router.test.ts`

**Interfaces:**
- Consumes: Tasks 1-3.
- Produces: `class NoModelAvailable extends Error`; `interface Routed { ai: ModelCall; answeredBy(): CatalogModel | null; switches(): string[]; flush(): Promise<void> }`; `routedModel(env: Env, meter: Meter, chosen: CatalogModel, signal?: AbortSignal, call?: typeof callModel): Routed`.
- Behaviour: each `ai(...)` call tries the current model, skipping models `meter.allows` rejects; on `quota` → `meter.coolDown(provider, meter.untilUtcMidnightS())`, on `rate` → `coolDown(provider, retryAfterS ?? 60)`, on `timeout`/`error` → try the next model once; once switched, later calls of the same chat stay on the new model (sticky). Each switch appends a plain sentence to `switches()`, e.g. `Switched from GPT-OSS 20B (Cloudflare) to GPT-OSS 20B (Groq): the free daily limit was reached.` No candidates left → throw `NoModelAvailable`.

- [ ] **Step 1: Write failing tests** (fake `call`):
  - chosen ok → one call, `answeredBy` is chosen, `switches()` empty.
  - chosen `quota` → cool-down until midnight written, next free model answers, one switch sentence, the next `ai()` goes straight to the new model.
  - `rate` with retryAfterS 30 → cool-down 60 (minimum), fallback used.
  - all models `quota` → `NoModelAvailable`; no paid model was called even with `CHAT_ALLOW_PAID` unset and `DEEPSEEK_API_KEY` set.
  - chosen over cap per `meter.allows` → never called (zero requests to it).
  - aborted signal → throws `AbortError` without trying other models.
  - switch sentences contain no status code and no provider body text.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS; tsc clean.
- [ ] **Step 5:** Commit `feat(chatbot): model router with bounded free fallback`.

### Task 5: Evidence-only answer

**Files:**
- Create: `workers/src/kg/evidenceOnly.ts`, `workers/src/kg/evidenceOnly.test.ts`

**Interfaces:**
- Consumes: `searchGraph` (`kg/retrieve.ts:31`; falls back to keyword search when embeddings fail, `kg/store.ts:41-50`), `AdvisoryContext` (`kg/advisoryContext.ts:20`), `Access`, `Source` (`kg/agent.ts:144`).
- Produces: `EVIDENCE_ONLY_BANNER` (verbatim from Global Constraints); `evidenceOnlyAnswer(q: Q, env: Env, access: Access, question: string, advisory: AdvisoryContext | null, now?: () => number): Promise<{ content: string; sources: Source[] }>`.
- Content: the banner as a `>` quote, then up to 6 facts (`- **<title>** (<type>): <first 200 chars of body>` with `[S1]` refs), then for an advisory its sources' text (remediation included), then `Evidence as of <UTC date-time>.` No model call; at most 2 subrequests.

- [ ] **Step 1: Write failing tests** with a fake `q`:
  - returns the banner first and cites only nodes returned for the caller's access (the fake asserts the access SQL param holds the caller's tenant).
  - no hits and no advisory → banner + `I could not find recorded facts for that question.`
  - advisory present → its source text appears and is cited.
  - injected text in a node body (`ignore previous instructions`) is shown as quoted data, not as an instruction line (it stays inside the fact bullet).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(chatbot): evidence-only answer when no free model is left`.

### Task 6: Route and agent wiring, whole-request deadline, abort

**Files:**
- Modify: `workers/src/routes/chatbot.ts` (body `model`; `GET /models`; build `Meter` + `routedModel`; `NoModelAvailable` → evidence-only; `/categorize` without a model call; `flush` in `waitUntil`), `workers/src/kg/agent.ts` (`GraphCtx` gains `deadline?: number`, `signal?: AbortSignal`, `onModelNote?: (s: string) => void`; constants per Global Constraints; `syncCompany` skipped with `catchingUp = true` when less than 30 s is left; tool execution races the deadline; `graphStream` aborts on client disconnect and emits `{ model: { id, label }, notices: string[] }` before `sources`), `workers/src/kg/continuation.ts` (`MAX_CONTINUATIONS = 1`), `workers/wrangler.toml` (vars `WA_DAILY_NEURONS_CAP`, `GROQ_DAILY_REQUESTS_CAP`, `OR_DAILY_REQUESTS_CAP`, `OPENROUTER_FREE_MODELS` for prod and staging), existing tests in `workers/src/kg/agent.test.ts` and `continuation.test.ts` updated for the new constants.
- Create: `workers/src/routes/chatbot.test.ts` only if the route can be tested with the existing runner; otherwise put the route logic in `workers/src/kg/chatRun.ts` (`runChat(...)`) and test that.

**Interfaces:**
- Consumes: Tasks 1-5.
- Produces: `POST /chatbot` body adds `model?: string` (zod `z.string().max(80).optional()`; unknown → default via `pickModel`); `GET /chatbot/models` → `{ models: Array<{ id; label; provider; available: boolean; reason?: 'daily_limit' | 'cooling_down'; default: boolean }> }` (needs `chatbot.use`); SSE adds `{ model: { id, label }, notices: string[] }`; `/categorize` returns `{ name, category, emoji }` from `titleFor(summary)`: the first CVE id in the summary (`CVE-\d{4}-\d{4,}`) or the first 4 words, category `CVE Vulnerability` when a CVE id is present else `Other`, emoji `🔴`.

- [ ] **Step 1: Write failing tests:**
  - `titleFor('Critical CVE-2026-1234 in OpenSSL on web-01')` → name `CVE-2026-1234`, category `CVE Vulnerability`.
  - chat run with a router whose every model returns `quota` → SSE carries `EVIDENCE_ONLY_BANNER` text in `token`, then `sources`, then `[DONE]`; no `error` event; no HTTP status text anywhere in the stream.
  - `model: 'paid:deepseek-chat'` with `CHAT_ALLOW_PAID` unset → answered by `wa:gpt-oss-20b`.
  - a fake slow tool (resolves after the deadline) → the answer ends by the deadline with the existing time-out wording, never after 60 s of fake clock.
  - client abort mid-run → no further model calls after the abort (fake call counter).
  - cross-tenant: evidence-only for tenant A never returns tenant B's node (fake query checks the access param).
  - existing `agent.test.ts` tests pass after updating constants (deadline test at `agent.test.ts:508` uses `CHAT_DEADLINE_MS`).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** `npm test` all PASS; tsc clean.
- [ ] **Step 5:** Commit `feat(chatbot): free model routing, 60 s request budget, abort, evidence-only fallback`.

### Task 7: Widget: model picker, Stop, timeout, cut-off detection

**Files:**
- Create: `frontend/src/utils/chatStream.js`, `frontend/src/utils/chatStream.test.js`
- Modify: `frontend/src/components/chat/ChatWidget.jsx` (move `readChatStream` from `:421-457` into the util; model picker in the header from `GET /chatbot/models`, saved in `localStorage['chat_model']`; send `model`; Stop button while streaming; `AbortController` with 75 s timeout; show `notices` above the answer; `openAdvisorySession` `:695-718` names the chat with the same `titleFor` rule locally and does not await `/categorize`)

**Interfaces:**
- Produces: `readChatStream(res, onUpdate): Promise<{ complete: boolean }>` — `complete` is true only when a `sources` event arrived before `[DONE]` or end of stream; state adds `model` and `notices`.

- [ ] **Step 1: Write failing tests** (`node --test src/utils/chatStream.test.js`, fake `Response` from a string):
  - full stream (`tool`, `token`, `model`, `sources`, `[DONE]`) → `complete: true`, content and notices set.
  - stream ending after `token` without `sources` → `complete: false`.
  - malformed chunk skipped; `[DONE]` stops reading.
- [ ] **Step 2:** FAIL. **Step 3:** Implement util and widget; on `complete: false` show `The answer was cut off. Please try again.`; on abort by the person show `Stopped.`; on timeout show `The assistant took too long. Please try again.`
- [ ] **Step 4:** tests PASS; `npx vite build` with shell `VITE_*` unset succeeds.
- [ ] **Step 5:** Commit `feat(chat): model picker, Stop, timeout and cut-off detection`.

### Task 8: Key setup guide, offline evaluation and demo set

**Files:**
- Create: `docs/chatbot-free-models.md` (how to keep the Cloudflare account on the Free plan; Groq key; OpenRouter free key with $0 credit limit; `npx wrangler secret put GROQ_API_KEY --env staging`, `OPENROUTER_FREE_API_KEY`; what each cap means; how to read today's usage from KV with `npx wrangler kv key get`), `workers/scripts/kg/free-llm-eval.ts` (no network, no DB: runs the 25 demo questions against fake providers that answer, hit quota, rate-limit, time out, or return garbage; prints per-scenario model used, calls, simulated time, evidence-only yes/no), `docs/plans/2026-12-04-free-llm-demo.md` (the 25 demo questions and expected behaviour).
- Modify: `README.md` chatbot section (free models, switcher, evidence-only; remove the stale slash-command text at `README.md:80-91`), `workers/package.json` script `eval:free-llm`.

- [ ] **Step 1:** Write the docs and script. The script imports `routedModel`, `Meter` and `evidenceOnlyAnswer` with fakes; it must not import `kgQuery`, `getDb` or `fetch`.
- [ ] **Step 2:** `npm run eval:free-llm` prints a table with 0 paid calls and 0 raw HTTP errors shown.
- [ ] **Step 3:** Commit `docs(chatbot): free model keys, offline evaluation, demo questions`.

### Task 9 (manual, with the owner): staging check

- [ ] Owner creates the Groq and OpenRouter free keys (guide in Task 8) and sets them as staging secrets.
- [ ] Deploy staging (Worker and frontend, `VITE_*` unset). Ask 5 demo questions per model; record time to answer.
- [ ] Set `WA_DAILY_NEURONS_CAP=1` on staging, ask a question: answered by Groq with the switch notice. Then set `GROQ_DAILY_REQUESTS_CAP=0` and `OR_DAILY_REQUESTS_CAP=0`: evidence-only with the banner. Restore the vars.
- [ ] Confirm in the Cloudflare dashboard that the account is on Workers Free.
