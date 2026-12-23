import type { Ai, AnalyticsEngineDataset, DurableObjectNamespace, Queue, R2Bucket, KVNamespace } from '@cloudflare/workers-types'

export interface Env {
  // ── Secrets ──
  DB: D1Database
  JWT_SECRET_KEY: string
  GOOGLE_CLIENT_ID: string
  OPENROUTER_API_KEY: string
  DEEPSEEK_API_KEY: string
  OTX_API_KEY: string
  THREATFOX_API_KEY: string
  NVD_API_KEY?: string     // NVD's CVE search for services identified on devices without an agent (services/serviceCves.ts)
  CF_ACCOUNT_ID?: string   // with CF_ANALYTICS_TOKEN: reads performance history (kg/perf.ts)
  CF_ANALYTICS_TOKEN?: string
  PLATFORM_MFA_RESET?: string  // one-time break-glass secret for the Platform Superadmin's MFA
  INTEGRATION_KEY?: string     // 32 bytes base64: encrypts integrations' API tokens (lib/secretBox.ts)
  OIDC_SIGNING_KEY?: string    // private RSA JWK: signs the assertions clouds trust (lib/oidcIssuer.ts)
  SOLVE_GRANT_PRIVATE_KEY?: string // Ed25519 PKCS8 PEM: signs Solve grants (routes/solve.ts); absent = Solve routes answer 503
  SOLVE_GRANT_PUBLIC_KEY?: string  // its SPKI PEM, served to the dashboard for the local tool; set together with the private key
  GROQ_API_KEY?: string            // Groq free plan: chatbot models (kg/llm/catalog.ts)
  OPENROUTER_FREE_API_KEY?: string // OpenRouter key with a $0 credit limit: ":free" chatbot models only
  CHAT_DEFAULT_MODEL?: string      // the picker's default model id; "paid:deepseek-chat" (with CHAT_ALLOW_PAID=1) makes DeepSeek the base, free models its fallbacks
  CHAT_PAID_MODELS?: string        // extra paid OpenRouter model ids for the picker (with CHAT_ALLOW_PAID=1 and OPENROUTER_API_KEY)
  CHAT_HIDDEN_MODELS?: string      // model ids taken out of the picker and the fallbacks
  CHAT_FREE_STAYS_FREE?: string    // "1": a chat on a free model never falls back to a paid model; unset keeps free-to-paid fallback
  CHAT_ALLOW_PAID?: string         // "1" lists DeepSeek in the chatbot's picker; never a fallback. Unset on every instance
  // ── Vars ──
  APP_ENV: string
  MFA_EXEMPT_USERNAMES?: string
  MFA_EXEMPT_SUPERADMINS?: string  // "true": Platform Superadmins sign in without MFA (lib/mfaFlow.ts isMfaExempt)
  OPENROUTER_MODEL: string
  SCAN_DEFAULT_SUBNET: string
  JWT_EXPIRE_MINUTES: string
  FRONTEND_URL: string
  MAIL_FROM?: string       // sender address; with EMAIL, turns email on (services/mailer.ts)
  OIDC_ISSUER?: string     // this Worker's token issuer URL, <api>/oidc; absent = Azure integrations off
  OPENROUTER_FREE_MODELS?: string   // comma list of OpenRouter ids ending in ":free" (chatbot picker)
  CHAT_DEADLINE_MS?: string         // whole chat answer time limit in ms (20000-180000); unset keeps 180 s
  WA_DAILY_NEURONS_CAP?: string     // chatbot's daily Workers AI neurons (default 7000 of the free 10,000)
  GROQ_DAILY_REQUESTS_CAP?: string  // chatbot's daily Groq requests (default 400)
  OR_DAILY_REQUESTS_CAP?: string    // chatbot's daily OpenRouter free requests (default 40 of 50)
  MAINTENANCE_READONLY?: string     // "1": the HTTP middleware answers every non-read method 503 (lib/maintenance.ts); cron and queue are paused separately; only for the D1 switch

  // ── Bindings ──
  REPORTS_BUCKET: R2Bucket
  KV_CACHE: KVNamespace
  ADVISORY_QUEUE: Queue
  REPORT_QUEUE: Queue
  PLAYBOOK_QUEUE?: Queue  // one playbook step per message (queues/playbooks.ts); staging only for now
  AI?: Ai                  // embeddings for the knowledge graph
  VECTORIZE?: VectorizeIndex  // the graph's vector index (kg/vectors.ts); absent = no semantic index
  EMAIL?: { send(msg: unknown): Promise<unknown> }  // Cloudflare Email binding; absent = email off
  PERF?: AnalyticsEngineDataset  // request and job timings
  // Routine agent check-ins answered without the database (durable/agentHub.ts); absent = always the database
  AGENT_HUB?: DurableObjectNamespace<import('./durable/agentHub').AgentHub>
}

export interface JWTPayload {
  sub: string        // user_id
  role: string
  username: string
  tenant_id?: string
  iat: number
  exp: number
  purpose?: unknown  // set only on MFA step tokens, never on access tokens
}

export interface AuthUser {
  userId: string
  role: string
  username: string
  tenantId?: string
  actions: string[]
}
