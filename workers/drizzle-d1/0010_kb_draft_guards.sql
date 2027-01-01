ALTER TABLE `kb_gaps` ADD `tried_at` text;--> statement-breakpoint
ALTER TABLE `kb_gaps` ADD `tries` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX `idx_kb_drafts_live` ON `kb_drafts` (`phrase`) WHERE status IN ('open', 'approved');