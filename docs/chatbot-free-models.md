# Chatbot on free models: keys, limits and checks

The chatbot answers with free models only. Cloudflare Workers AI is the default. Groq and OpenRouter's
`:free` models are optional fallbacks. Paid DeepSeek stays in the code for reference only. It is used
only when `CHAT_ALLOW_PAID` is `"1"`, and it is never a fallback. Leave `CHAT_ALLOW_PAID` unset.

When every free model has reached its daily limit, the chat still answers. It shows the company's
recorded facts under a banner, and makes no model call.

## How the free limits work

| Provider | Free allowance | Resets | The chatbot's own cap (var) | About how many answers |
|---|---|---|---|---|
| Cloudflare Workers AI | 10,000 neurons a day per account | 00:00 UTC (08:00 Malaysia) | `WA_DAILY_NEURONS_CAP` = 7000 neurons | 30-45 |
| Groq (free plan) | per model, shown in the Groq console | daily, per Groq's limits page | `GROQ_DAILY_REQUESTS_CAP` = 400 requests | 80-130 |
| OpenRouter `:free` models | 50 requests a day (1,000 if you ever bought $10 of credits), 20 a minute | 00:00 UTC | `OR_DAILY_REQUESTS_CAP` = 40 requests | 8-13 |

- One answer is usually 3-5 model calls: sorting the question, lookups, the answer, and sometimes a check.
  A long question or a long answer uses more neurons, but the cap is checked **before** each call.
  An answer is never cut off halfway because a limit was reached.
- The caps sit below each free allowance. The chatbot moves to the next free model before the
  provider would refuse. That model can be another provider, or, last, the recorded-facts answer.
- The picker shows "about N AI answers left today" for each model. N is an estimate, not a promise.
- On the Workers **Free** plan, Cloudflare stops Workers AI at the daily allowance. It does not bill.
  Keep the account on Workers Free: on Workers Paid, use beyond the allowance is charged.
- One provider key per provider, one account each. Do not create extra accounts or rotate keys to get
  more free use.

## Workers AI (default, no key)

Nothing to set up. The `[ai]` binding in `workers/wrangler.toml` is already there.

To check the plan, open the Cloudflare dashboard, then **Workers & Pages > Plans**. It must say
**Free**. Do not add a payment method for Workers.

## Groq (optional)

1. Sign in at <https://console.groq.com> (Google or GitHub sign-in is fine). Do **not** add a card or
   upgrade to a paid tier.
2. Open **API Keys**, then **Create API Key**, and name it `umeagleeye-staging`.
3. Copy the key once. Paste it only into the command below, never into chat, files or tickets:

   ```bash
   cd workers
   npx wrangler secret put GROQ_API_KEY --env staging
   ```

4. Check the per-model limits under **Settings > Limits** in the Groq console.

## OpenRouter free models (optional)

1. Sign in at <https://openrouter.ai>. Do not buy credits.
2. Open **Keys**, then **Create Key**. Name it `umeagleeye-free` and set **Credit limit** to `0`. With
   a $0 limit, the key can never spend money, even if a paid model is named by mistake.
3. Store it as its own secret. It is separate from the old paid `OPENROUTER_API_KEY`:

   ```bash
   npx wrangler secret put OPENROUTER_FREE_API_KEY --env staging
   ```

4. Pick free models that support tool calls. The list changes over time, so check it on the day:

   ```bash
   curl -s https://openrouter.ai/api/v1/models \
     | jq -r '.data[] | select(.id | endswith(":free")) | select(.supported_parameters | index("tools")) | .id'
   ```

5. Put one to three of those ids in `[env.staging.vars]` in `workers/wrangler.toml`, comma-separated:

   ```toml
   OPENROUTER_FREE_MODELS = "meta-llama/llama-3.3-70b-instruct:free"
   ```

   Only ids ending in `:free` are accepted. Other ids are ignored.

6. Some free endpoints may log prompts. The chat sends your company's asset and alert facts to the
   model. Read the model's provider policy on OpenRouter before you list it. If OpenRouter answers that
   no endpoint matches your data policy, choose a different model. Do not relax the policy.

## Deploy and check

```bash
cd workers
npm run deploy:staging
```

Then open the chat on staging:

- The **Model** list above the input shows the configured free models, with about how many AI answers
  each has left today.
- Ask a question. "Answered by …" under the answer names the model that answered.

To try the fallback without waiting a day, set a cap to `0` in `[env.staging.vars]` and deploy again.
For example, set `WA_DAILY_NEURONS_CAP = "0"`. The next answer says "Switched from … to …: the free
daily limit was reached." Put the cap back afterwards.

## Reading today's usage

Each provider has one KV key per UTC day, kept for two days:

```bash
npx wrangler kv key get "llm:use:workers-ai:2026-12-04" --binding KV_CACHE --env staging --remote
npx wrangler kv key get "llm:use:groq:2026-12-04" --binding KV_CACHE --env staging --remote
```

The value is `{"requests":…, "neurons":…, "coolUntil":…}`. `coolUntil` is set when a provider refused
or was busy: the chatbot skips that provider until then.

## Optional settings

| Var | Default | Meaning |
|---|---|---|
| `CHAT_DEADLINE_MS` | unset (180 s) | Time limit for a whole answer, 20000-180000 ms. A shorter limit gives faster "I don't know" answers on slow free models. The browser waits 190 s. |
| `WA_DAILY_NEURONS_CAP`, `GROQ_DAILY_REQUESTS_CAP`, `OR_DAILY_REQUESTS_CAP` | 7000, 400, 40 | The chatbot's own daily caps. `0` turns that provider off. |
| `CHAT_ALLOW_PAID` | unset | `"1"` lists paid DeepSeek in the picker. Never a fallback. Keep it unset for the RM0 budget. |

## Offline check

```bash
cd workers
npm run eval:free-llm
```

This runs the 25 demo questions (`docs/plans/2026-12-04-free-llm-demo.md`) against fake providers.
The fakes answer, reach their daily limit, are busy, time out or reply with nothing useful. It makes no
network or database calls. It must end with `OK: 0 paid calls, 0 raw errors shown`.
