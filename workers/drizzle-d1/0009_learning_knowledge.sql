CREATE TABLE `kb_drafts` (
	`draft_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`phrase` text NOT NULL,
	`title` text NOT NULL,
	`tags` text DEFAULT '[]' NOT NULL,
	`guidance` text NOT NULL,
	`source_url` text NOT NULL,
	`source_name` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`reason` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`decided_by` text,
	`decided_at` text,
	FOREIGN KEY (`decided_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "kb_drafts_status_check" CHECK(status IN ('open', 'approved', 'rejected'))
);
--> statement-breakpoint
CREATE INDEX `idx_kb_drafts_phrase` ON `kb_drafts` (`phrase`,`status`);--> statement-breakpoint
CREATE TABLE `kb_feedback` (
	`feedback_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`user_id` text NOT NULL,
	`tenant_id` text,
	`answer_key` text NOT NULL,
	`rating` text NOT NULL,
	`tools` text DEFAULT '[]' NOT NULL,
	`sources` text DEFAULT '[]' NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "kb_feedback_rating_check" CHECK(rating IN ('up', 'down'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_kb_feedback_answer` ON `kb_feedback` (`user_id`,`answer_key`);--> statement-breakpoint
CREATE TABLE `kb_gaps` (
	`phrase` text PRIMARY KEY NOT NULL,
	`count` integer DEFAULT 1 NOT NULL,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`source_url` text,
	`source_name` text
);
--> statement-breakpoint
CREATE INDEX `idx_kb_gaps_seen` ON `kb_gaps` (`last_seen`);--> statement-breakpoint
CREATE TABLE `kb_learned` (
	`entry_id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`draft_id` text,
	`title` text NOT NULL,
	`tags` text DEFAULT '[]' NOT NULL,
	`guidance` text NOT NULL,
	`source_url` text NOT NULL,
	`source_name` text NOT NULL,
	`reviewed` text NOT NULL,
	`reviewed_by` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`draft_id`) REFERENCES `kb_drafts`(`draft_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`reviewed_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
