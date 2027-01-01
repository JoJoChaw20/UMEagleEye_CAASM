-- Plan A (playbooks/learn.ts): a run started by the learning sweep, a problem it closed that came back, and when the sweep
-- read the outcome. The outbox triggers that bring runs into the knowledge graph are D1-only, in scripts/d1/postload.sql
-- (src/db/d1copy/postload.ts FIX_CHECK_SQL), applied after this migration.
ALTER TABLE `playbook_runs` ADD `auto_started` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `playbook_runs` ADD `resurfaced_at` text;--> statement-breakpoint
ALTER TABLE `playbook_runs` ADD `learned_at` text;
