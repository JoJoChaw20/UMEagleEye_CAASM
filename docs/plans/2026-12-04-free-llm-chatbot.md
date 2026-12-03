# Free LLM chatbot (design)

Date: 4 Dec 2026. Status: approved by the owner in chat (model switcher; Workers AI default, Groq and
OpenRouter `:free` switchable; stay on free plans; avoid user-facing HTTP errors). The chatbot is the
teammate's module (`docs/plans/2026-11-16-package-cve-alerts.md:122`): the branch is reviewed with them
before merge.

## Why

The chatbot calls DeepSeek (paid) and an answer can take 3-5 minutes, time out or end incomplete. The
project's API budget is RM0, including demos. The chatbot must run on recurring free allowances of
open-weight models, let a person switch model, stay bounded in time, and keep answering (with reduced
functionality) when every free allowance is used up.

## Goals

- Answers bounded at 60 s for the whole request; the widget can be stopped and shows cut-off answers.
- A model switcher listing free open-weight models only: Workers AI (default, no key), Groq free,
  OpenRouter `:free`. Paid models (DeepSeek, OpenRouter paid) are never selectable or used as fallback.
- No user ever sees a provider's HTTP error: daily caps below each free allowance are checked before a
  call; a quota or rate error switches to the next free model; when none is left the answer is
  evidence-only.
- Evidence-only mode: recorded facts and saved remediation from the tenant's own graph and advisory,
  with a banner saying it is not a full AI answer.

## Non-goals and anti-goals

- Not unlimited: about 40-50 Workers AI answers a day (shared account allowance), plus Groq and
  OpenRouter free quotas.
- No new paid plan, card or credits. No second accounts or rotated keys to stretch limits.
- No automatic remediation on endpoints (closing an advisory stays a DB update behind Confirm).
- Not changing the other AI users (`services/aiIdentify.ts`, `queues/consumer.ts`, `routes/assets.ts`):
  they still use the paid OpenRouter/DeepSeek path and are listed as a follow-up.
- Anti-goal: an answer that skips verification or the safety review to save time.

## Constraints (verified 4 Dec 2026, official docs)

- Workers AI Free plan: 10,000 neurons/day per account, reset 00:00 UTC; over the limit requests fail;
  the Free plan cannot be billed. Shared with embeddings (bge-base), KG builds, staging and production.
  gpt-oss-20b: 18,182 neurons per M input tokens, 27,273 per M output tokens.
- Groq free plan: limits only in the console (Settings, Limits); 429 with retry-after; paying needs a card.
- OpenRouter `:free`: 50 requests/day (1,000 if 10+ credits ever bought), 20/min; 429. The existing key
  can call paid models, so a separate key with a $0 credit limit is used for free models.
- Gemini free tier is excluded: prompts may be used to improve Google products.
- Cloudflare Workers Free: 50 subrequests per request (the agent budgets 45), KV 1,000 writes/day.

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| Keep DeepSeek, only add timeouts | Still paid; breaks the RM0 budget | Rejected |
| One free provider (Workers AI) only | Simplest; one daily limit then evidence-only | Kept as the default |
| Free model catalog + switcher + proactive caps + fallback chain + evidence-only | More code; most available, never shows HTTP errors | **Chosen** |
| Local Ollama on the laptop | 12 GB RAM, no GPU, 1 GB disk free: ~1 min per call, only while the laptop is on | Later, optional |

## Design

- `kg/llm/catalog.ts`: the allow-list of free models (id, provider, model, label, neuron rates, tools).
  Paid entries exist only when `CHAT_ALLOW_PAID=1`, which is never set; they are never in a fallback.
- `kg/llm/providers.ts`: one call per provider (Workers AI binding; OpenAI-compatible fetch for Groq and
  OpenRouter) returning a typed outcome (`ok`, `quota`, `rate`, `timeout`, `error`) with token usage.
- `kg/llm/meter.ts`: daily usage per provider in KV (one read per chat, one write per provider used),
  caps below each free allowance (Workers AI 7,000 neurons; Groq 400 requests; OpenRouter 40 requests),
  and a cool-down key after a quota/rate error.
- `kg/llm/router.ts`: a `ModelCall` that tries the chosen model, then the other free models, skipping
  any over cap or cooling down; it reports which model answered; with none left it throws
  `NoModelAvailable`.
- The agent keeps its verification and safety review, with fewer calls: 2 tool rounds, 4 tools,
  1,200 output tokens, 1 continuation, 25 s per call, 60 s for the whole request (route entry to last
  event), stopped when the client disconnects.
- `kg/evidenceOnly.ts`: with `NoModelAvailable`, a fixed-template answer from `searchGraph` (keyword
  search when embeddings fail) and the advisory sources, with dates and the banner.
- Route: `model` in the chat body, `GET /chatbot/models` (availability per model), SSE `model` event.
  `/categorize` no longer calls a model.
- Widget: model picker, Stop button, 75 s client timeout, "cut off" message when the final event is
  missing, advisory chats open without waiting for a title.

## Left to the builder

Exact Workers AI request/response schema for each catalog model (check the model page), exact OpenRouter
`:free` IDs available today, Groq's console limits (set the cap var to 80% of them).
