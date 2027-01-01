-- A tenant superadmin's request to extend the contract: the ask only (price and paperwork are agreed outside the
-- system); the platform superadmin approves (setting the new last day) or declines. At most one open per tenant.
CREATE TABLE `contract_requests` (
	`request_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`requested_by` text,
	`requested_end` text NOT NULL,
	`current_end` text,
	`message` text,
	`status` text DEFAULT 'open' NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`decided_by` text,
	`decided_at` text,
	`approved_end` text,
	`decision_note` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`requested_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`decided_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "contract_requests_status_check" CHECK(status IN ('open', 'approved', 'declined', 'withdrawn'))
);
--> statement-breakpoint
CREATE INDEX `idx_contract_requests_tenant` ON `contract_requests` (`tenant_id`,`created_at`);--> statement-breakpoint
CREATE UNIQUE INDEX `idx_contract_requests_open` ON `contract_requests` (`tenant_id`) WHERE status = 'open';