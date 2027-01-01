# Plan B: the knowledge base learns what it does not know (design)

Date: 2027-01-01. Status: awaiting approval. Built on staging first. Follows Plan A (learning playbooks).

## Why

The owner wants the chatbot's knowledge to keep itself up to date and grow: when a question about attack-surface
security is not covered, the chatbot should research it from official sources, answer, and learn it. Today the
security knowledge base (291 entries) and product help (25) are hand-edited JSON. Nobody sees what the chatbot could not
answer. `lookup_cve` already fetches live facts for one CVE id (NVD, OSV, CISA KEV, EPSS).

## Goals

1. **It notes what it could not answer.** When `search_knowledge` finds nothing, the search words are kept (general
   words only, as the tool already requires; IP addresses, e-mail addresses and the tenant's own host names are
   removed), counted per phrase, kept 90 days. Users can press thumbs up or down on an answer; only the rating, the
   tools used and the knowledge refs cited are stored, never the question or the answer text.
2. **It researches official sources now.** A new chat tool `research_official` runs when the knowledge base has nothing:
   - NVD CVE keyword search (live; only the general words are sent),
   - the CISA KEV list and EPSS scores UMEagleEye already holds,
   - MITRE ATT&CK techniques and CWE weaknesses already bundled in UMEagleEye.
   The answer labels this part "From official data, not yet reviewed" with links. The result is saved as a draft.
3. **A person approves what it learns.** Each week (and by a "Draft from gaps now" button, since staging has no cron)
   the AI drafts knowledge entries for the most asked gaps. Each draft is grounded on a page fetched from an allowed
   official site (the existing `ALLOWED_SOURCE_HOSTS` list) and cites it. The platform superadmin reviews drafts on a
   new "Knowledge review" page: approve (optionally edit), or reject with a reason. Approved entries are searched by
   `search_knowledge` straight away, with no redeploy, marked with their review date and reviewer.
4. **It notices new ATT&CK and CWE releases.** Monthly, the published ATT&CK and CWE version numbers are compared with
   the bundled ones (ATT&CK 20.0, CWE 4.20). A newer release shows as a platform notice telling the team to re-run the
   build scripts. (A full refresh inside the Worker is not practical: the ATT&CK file is tens of megabytes.)

## Non-goals and anti-goals

- No general web search; official sources only (owner's choice).
- Nothing the AI writes reaches the knowledge base without a person approving it (Plan C rejected).
- No question or answer text stored; no company data sent to any outside service (only general words and CVE ids).
- Anti-goal: a draft that cites a page it was not grounded on, or a site outside the allowed list.
- Anti-goal: tenants seeing each other's gaps or ratings (gaps and ratings are platform-level counts, no tenant names).

## Constraints

- AI calls on the lecturer's key are kept small: drafting at most 5 gaps a week, 1 call each; the research tool
  makes no AI call of its own (it returns data the chat model already reads).
- NVD without a key allows 5 requests per 30 seconds: the research tool makes at most 1 NVD call per question and
  caches results in KV for a day.
- Staging has no cron: every scheduled job also has a button.
- D1 migration 0009: `kb_gaps`, `kb_feedback`, `kb_drafts`, `kb_learned` tables.

## Approaches considered

1. **Learned entries in D1, reviewed by the platform superadmin (chosen).** Live without a deploy, audit trail, the
   existing JSON stays the curated base.
2. **Drafts as pull requests to the JSON file.** Reviewed in git like today's entries, but needs a GitHub token in
   the Worker and a deploy per entry; the owner wanted it to update itself.
3. **Auto-publish drafts that pass automatic checks.** Faster, but this is Plan C's risk (wrong advice, planted text).

## Design

- `kb_gaps (phrase, count, first_seen, last_seen)`: upsert per normalised phrase; purge after 90 days (nightly on
  prod, and on each write).
- `kb_feedback (message_id, rating, tools, refs, tenant_id, created_at)`: tenant kept only for counting, never shown.
- `kb_drafts (draft_id, phrase, title, tags, guidance, source_url, source_name, status open|approved|rejected,
  reason, created_at, decided_by, decided_at)`.
- `kb_learned`: the approved entries, same shape as `KbEntry` plus `reviewed_by`; `search_knowledge` merges them with
  the JSON (cached in memory per Worker, refreshed on approve).
- Draft job: top gaps with no open draft → ask the model for one allowed-host page URL and the entry, fetch that page
  (allowed host, 200, text mentions the key words), then ask the model to write the entry from the page text; anything
  failing a check is dropped (logged as "no official source found").
- Routes: `POST /chatbot/feedback`, `GET/POST /knowledge/drafts...` (platform superadmin only), `POST
  /knowledge/drafts/generate`.
- UI: thumbs under each chat answer; "Knowledge review" page for the platform superadmin (drafts with source link,
  edit, approve, reject; top gaps; feedback counts).
- Product help entry explaining how the chatbot learns and that a person approves everything.

## Left to the builder

Phrase normalisation details, page text extraction, review page layout, exact notice wording.

## Change, 2 January 2027: learns by itself, no review

The user asked that new knowledge should not wait for a person. The drafter no longer rewrites a page with AI.
For each of the most asked gaps (at most 5 each Monday, or "Learn from gaps now") it reads one page on an allowed
official site and saves that page's own paragraphs about the question, word for word (at most 900 characters), with
the link. The entry is searched at once. search_knowledge marks it "quoted word for word from the official page and
saved automatically; not checked by a person". Text that suggests switching a safeguard off (kg/safety.ts) is never
saved. A model call is made only to name a page for a gap that has no link, so at most 5 calls a week.

The Knowledge review page lists what was learned, with Remove. A removed entry's phrase is not learned again for 90
days. Approve, edit and reject are gone. Code: workers/src/knowledge/autoLearn.ts (replaces drafts.ts).

Also on 2 January 2027: the bundled MITRE ATT&CK copy went to 20.2 and CWE to 5.1. CWE 5.x moved each weakness's
common name into its alternate terms and dropped the categories from the catalogue file; scripts/cwe/build-cwe.mjs
adds the common name back in brackets and keeps retired ids under their last name (listed as retired).
