# Knowledge learns and corrects itself, with no review page (design)

Date: 2 January 2027. Small change. Follows the "Change, 2 January 2027" auto-learn work in 2027-01-01-learning-knowledge-design.md.

## Why

The user: a professional chatbot on the market does not have people review its knowledge one entry at a time. It is not convenient. The model should learn by itself, and the knowledge must follow the rules. Learning is already automatic (verbatim paragraphs from official pages, no approval). What is left is the Knowledge review page for the Platform Superadmin. Today it is also the only way to remove a wrongly learned entry.

Market chatbots with retrieved knowledge (enterprise help bots, search-backed assistants) handle this without people:
- they take content only from allowed sources, under fixed rules;
- they re-sync each source and drop what the source no longer says;
- they use users' thumbs-down to demote or drop bad content.

This design does the same.

## Goals

- Remove the Knowledge review page, its menu item and its API routes.
- Every learned entry keeps passing the existing automatic rules: official domains only, word-for-word text, length caps, unsafe-text check, entry checks, redirect checks.
- Bad entries leave by themselves:
  1. **Thumbs-down.** A learned entry is removed when at least 3 different users rated answers citing it down, and its downs outnumber its ups.
  2. **Source recheck.** Each weekly learning run also rechecks up to 5 learned entries not checked in 90 days. An entry is removed when its page is gone (404/410), when the page now redirects off the official list, or when the quoted text is no longer on the page.
- A removed entry's question may be learned again later, from the page as it stands then. The existing 90-day block after a removal stays.
- Every automatic removal is written to the audit log (`kb_learned_auto_removed`, reason `feedback` or `source_changed`), with no user id.

## Non-goals

- No new page or screen. Thumbs buttons in the chat stay as they are.
- No change to how entries are learned or to the monthly ATT&CK/CWE release check (it already runs on the cron; only its page view goes).

## Approaches

1. **Automatic rules plus self-correction (picked):** thumbs-down removal and source recheck. Hands-off, and still fixes its own mistakes.
2. **Remove the page with no safety net.** A wrong entry would stay until a developer edits the database. Rejected: the knowledge could drift from the rules over time.
3. **Keep a hidden delete route for developers.** Still a manual review path. Rejected by the user's "should not review by human".

## Details

- Migration 0011: `kb_learned.checked_at` (text, nullable). NULL means never rechecked; it counts from `created_at`.
- Thumbs-down check runs in the same weekly job, before learning. It counts distinct `user_id` per `kl-N` in `kb_feedback.sources`, reading `json_each`.
- Source recheck reuses autoLearn's fetch path: hop-by-hop redirect check, 400 KB cap, `pageParts`. "Text still there" means every passage of the stored excerpt, with " …" cuts removed, still appears in the page's passages after the same whitespace clean-up. A network error or 5xx keeps the entry and does not set `checked_at`, so it is tried next week.
- Removal reuses `removeLearned` without a user (draft marked 'rejected', learned row deleted), then calls `clearLearnedCache`.
- Removed: frontend `KnowledgeReviewPage.jsx`, `utils/knowledgeReview.js` except what ChatWidget's thumbs still use (`feedbackBody`, `canRate` move to a chat util), the nav item, the App route. Backend `routes/knowledge.ts` and its mount, and its test. ph-026 product help is reworded: no review page, self-correcting.
- Tests: 3 different users' downs remove an entry; 3 downs from one user do not; downs not outnumbering ups do not. Recheck removes on 404, off-list redirect and missing text; keeps on 5xx and network error and on unchanged text; at most 5 per run; only entries not checked for 90 days.
