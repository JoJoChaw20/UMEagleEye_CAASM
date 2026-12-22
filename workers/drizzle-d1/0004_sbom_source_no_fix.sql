-- SBOM alerts per source package, and findings without an alert (docs/plans/2026-12-21-ai-alert-triage.md, steps 1 and 3).
-- cve_findings.event_id becomes nullable (a package with no fix yet and nothing exploited has findings but no alert) and
-- gains source_name. SQLite cannot drop NOT NULL in place, so the table is rebuilt; nothing references cve_findings and it
-- has no triggers. D1 runs a migration in one transaction with foreign keys on; the copied rows already satisfy them.
PRAGMA defer_foreign_keys = on;--> statement-breakpoint
CREATE TABLE `__new_cve_findings` (
	`finding_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`event_id` text,
	`asset_id` text NOT NULL,
	`cve_id` text NOT NULL,
	`advisory_id` text,
	`package_type` text,
	`package_name` text NOT NULL,
	`source_name` text,
	`package_version` text DEFAULT '' NOT NULL,
	`severity` text NOT NULL,
	`cvss` real DEFAULT 0 NOT NULL,
	`epss` real,
	`fix_versions` text DEFAULT '[]' NOT NULL,
	`cwe_ids` text DEFAULT '[]' NOT NULL,
	`description` text DEFAULT '' NOT NULL,
	`kev` integer DEFAULT 0 NOT NULL,
	`has_cti_match` integer DEFAULT 0 NOT NULL,
	`ti_event_titles` text DEFAULT '[]' NOT NULL,
	`dismissed` integer DEFAULT 0 NOT NULL,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`fixed_at` text,
	`epss_checked_at` text,
	FOREIGN KEY (`event_id`) REFERENCES `events`(`event_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "cve_findings_severity_enum" CHECK("severity" IN ('low', 'medium', 'high', 'critical'))
);
--> statement-breakpoint
INSERT INTO `__new_cve_findings`("finding_id", "event_id", "asset_id", "cve_id", "advisory_id", "package_type", "package_name", "source_name", "package_version", "severity", "cvss", "epss", "fix_versions", "cwe_ids", "description", "kev", "has_cti_match", "ti_event_titles", "dismissed", "first_seen", "last_seen", "fixed_at", "epss_checked_at") SELECT "finding_id", "event_id", "asset_id", "cve_id", "advisory_id", "package_type", "package_name", NULL, "package_version", "severity", "cvss", "epss", "fix_versions", "cwe_ids", "description", "kev", "has_cti_match", "ti_event_titles", "dismissed", "first_seen", "last_seen", "fixed_at", "epss_checked_at" FROM `cve_findings`;--> statement-breakpoint
DROP TABLE `cve_findings`;--> statement-breakpoint
ALTER TABLE `__new_cve_findings` RENAME TO `cve_findings`;--> statement-breakpoint
CREATE INDEX `idx_cve_findings_cve` ON `cve_findings` (`cve_id`);--> statement-breakpoint
CREATE INDEX `idx_cve_findings_event` ON `cve_findings` (`event_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_cve_findings_key` ON `cve_findings` (`asset_id`,`cve_id`,`package_name`,`package_version`);--> statement-breakpoint
-- Findings without an alert are looked up per asset (lib/packageAlerts.ts, services/threatIntel.ts)
CREATE INDEX `idx_cve_findings_asset_present` ON `cve_findings` (`asset_id`, `fixed_at`);--> statement-breakpoint
ALTER TABLE `tenants` ADD `no_fix_alerts` integer DEFAULT 0 NOT NULL;
