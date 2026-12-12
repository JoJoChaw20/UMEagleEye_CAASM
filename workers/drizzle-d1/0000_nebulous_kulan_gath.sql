CREATE TABLE `advisories` (
	`advisory_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`event_id` text NOT NULL,
	`summary` text NOT NULL,
	`recommended_action` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`assigned_to` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`resolved_at` text,
	`content` text,
	FOREIGN KEY (`event_id`) REFERENCES `events`(`event_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`assigned_to`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "advisories_status_enum" CHECK("advisories"."status" IN ('open', 'acknowledged', 'in_progress', 'resolved'))
);
--> statement-breakpoint
CREATE TABLE `agents` (
	`agent_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text,
	`name` text NOT NULL,
	`api_key_hash` text NOT NULL,
	`status` text DEFAULT 'offline' NOT NULL,
	`last_heartbeat` text,
	`gateway_ip` text,
	`version` text,
	`config` text DEFAULT '{}' NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`host_asset_id` text,
	`retired_at` text,
	`kind` text DEFAULT 'host' NOT NULL,
	`policy` text DEFAULT '{}' NOT NULL,
	`reported` text DEFAULT '{}' NOT NULL,
	`public_ip` text,
	`public_ip_at` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`host_asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "agents_status_enum" CHECK("agents"."status" IN ('online', 'offline', 'degraded'))
);
--> statement-breakpoint
CREATE INDEX `idx_agents_tenant` ON `agents` (`tenant_id`);--> statement-breakpoint
CREATE TABLE `asset_addresses` (
	`address_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`asset_id` text NOT NULL,
	`tenant_id` text,
	`network_key` text,
	`ip_address` text NOT NULL,
	`mac_address` text,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`ended_at` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `idx_addr_asset` ON `asset_addresses` (`asset_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `idx_addr_current` ON `asset_addresses` (`tenant_id`,`network_key`,`ip_address`) WHERE (ended_at IS NULL) AND (network_key IS NOT NULL);--> statement-breakpoint
CREATE INDEX `idx_addr_tenant_mac` ON `asset_addresses` (`tenant_id`,`mac_address`);--> statement-breakpoint
CREATE TABLE `asset_drift` (
	`drift_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`asset_id` text NOT NULL,
	`tenant_id` text,
	`field` text NOT NULL,
	`from_value` text,
	`to_value` text,
	`source` text NOT NULL,
	`outcome` text NOT NULL,
	`event_id` text,
	`user_id` text,
	`at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`event_id`) REFERENCES `events`(`event_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_drift_asset_at` ON `asset_drift` (`asset_id`,`at`);--> statement-breakpoint
CREATE INDEX `idx_drift_tenant_at` ON `asset_drift` (`tenant_id`,`at`);--> statement-breakpoint
CREATE TABLE `asset_identifiers` (
	`identifier_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`asset_id` text NOT NULL,
	`tenant_id` text,
	`kind` text NOT NULL,
	`value` text NOT NULL,
	`source` text DEFAULT 'agent' NOT NULL,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_identifier_asset_kind_value` ON `asset_identifiers` (`asset_id`,`kind`,`value`);--> statement-breakpoint
CREATE INDEX `idx_identifier_lookup` ON `asset_identifiers` (`tenant_id`,`kind`,`value`);--> statement-breakpoint
CREATE TABLE `asset_merges` (
	`merge_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text,
	`survivor_id` text NOT NULL,
	`loser_ids` text NOT NULL,
	`loser_names` text DEFAULT '[]' NOT NULL,
	`evidence` text DEFAULT '[]' NOT NULL,
	`reason` text,
	`journal` text NOT NULL,
	`survivor_after` text,
	`merged_by` text,
	`merged_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`undone_at` text,
	`undone_by` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`survivor_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`merged_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`undone_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_merges_survivor` ON `asset_merges` (`survivor_id`);--> statement-breakpoint
CREATE INDEX `idx_merges_tenant` ON `asset_merges` (`tenant_id`,`merged_at`);--> statement-breakpoint
CREATE TABLE `asset_relationships` (
	`relationship_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`source_asset_id` text NOT NULL,
	`target_asset_id` text NOT NULL,
	`relationship_type` text NOT NULL,
	`metadata_json` text,
	`confidence` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`source_asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`target_asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "asset_relationships_relationship_type_enum" CHECK("asset_relationships"."relationship_type" IN ('connects_to', 'depends_on', 'same_subnet', 'authenticates_to', 'exposes_service'))
);
--> statement-breakpoint
CREATE INDEX `idx_rel_source` ON `asset_relationships` (`source_asset_id`);--> statement-breakpoint
CREATE INDEX `idx_rel_target` ON `asset_relationships` (`target_asset_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `idx_rel_unique` ON `asset_relationships` (`source_asset_id`,`target_asset_id`,`relationship_type`);--> statement-breakpoint
CREATE TABLE `asset_software` (
	`software_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`asset_id` text NOT NULL,
	`name` text NOT NULL,
	`version` text,
	`publisher` text,
	`install_date` text,
	`scope` text,
	`arch` text,
	`source` text DEFAULT 'agent' NOT NULL,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `idx_software_asset` ON `asset_software` (`asset_id`);--> statement-breakpoint
CREATE INDEX `idx_software_name` ON `asset_software` (`name`);--> statement-breakpoint
CREATE TABLE `asset_sources` (
	`asset_id` text NOT NULL,
	`tenant_id` text,
	`source_kind` text NOT NULL,
	`source_ref` text DEFAULT '' NOT NULL,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	PRIMARY KEY(`asset_id`, `source_kind`, `source_ref`),
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `idx_asset_sources_tenant_kind` ON `asset_sources` (`tenant_id`,`source_kind`);--> statement-breakpoint
CREATE TABLE `assets` (
	`asset_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text,
	`hostname` text,
	`ip_address` text,
	`mac_address` text,
	`owner` text,
	`device_type` text DEFAULT 'unknown' NOT NULL,
	`hardware_vendor` text,
	`os_info` text DEFAULT '{}',
	`criticality_score` integer DEFAULT 5 NOT NULL,
	`baseline_state` text,
	`is_internet_facing` integer DEFAULT 0 NOT NULL,
	`last_scanned` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`source` text DEFAULT 'manual' NOT NULL,
	`host_key` text,
	`internet_facing_override` integer,
	`in_my_assets` integer DEFAULT 0 NOT NULL,
	`device_type_source` text DEFAULT 'auto' NOT NULL,
	`endpoint_inventory` text,
	`inventory_collected_at` text,
	`criticality_model` integer DEFAULT 2 NOT NULL,
	`posture_score` integer,
	`posture_model` integer,
	`posture_assessed_at` text,
	`posture_checks` text,
	`device_type_hint` text,
	`network_device` text,
	`network_location` text,
	`ports_seen_at` text,
	`security_baseline_percent` text,
	`security_baseline` text,
	`security_baseline_at` text,
	`personal_data` text,
	`personal_data_at` text,
	`serial_number` text,
	`model` text,
	`asset_tag` text,
	`location` text,
	`department` text,
	`tags` text DEFAULT '[]' NOT NULL,
	`lifecycle` text DEFAULT 'in_use' NOT NULL,
	`lifecycle_at` text,
	`field_origin` text DEFAULT '{}' NOT NULL,
	`archived_at` text,
	`criticality_override` integer,
	`criticality_override_reason` text,
	`criticality_override_by` text,
	`criticality_override_at` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "assets_device_type_enum" CHECK("assets"."device_type" IN ('server', 'workstation', 'network', 'iot', 'unknown', 'mobile')),
	CONSTRAINT "assets_source_enum" CHECK("assets"."source" IN ('manual', 'scan_active', 'scan_passive', 'agent', 'scan_network')),
	CONSTRAINT "assets_personal_data_enum" CHECK("assets"."personal_data" IN ('none', 'personal', 'sensitive')),
	CONSTRAINT "assets_lifecycle_enum" CHECK("assets"."lifecycle" IN ('in_use', 'in_stock', 'in_repair', 'retired', 'lost', 'disposed'))
);
--> statement-breakpoint
CREATE INDEX `idx_assets_host_key` ON `assets` (`tenant_id`,`host_key`);--> statement-breakpoint
CREATE INDEX `idx_assets_in_my_assets` ON `assets` (`tenant_id`) WHERE in_my_assets;--> statement-breakpoint
CREATE INDEX `idx_assets_ip_tenant` ON `assets` (`tenant_id`,`ip_address`);--> statement-breakpoint
CREATE INDEX `idx_assets_tenant` ON `assets` (`tenant_id`);--> statement-breakpoint
CREATE TABLE `audit_logs` (
	`log_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`user_id` text,
	`tenant_id` text,
	`action_type` text NOT NULL,
	`target_entity` text,
	`previous_state` text,
	`new_state` text,
	`timestamp` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`actor_username` text,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE no action
);
--> statement-breakpoint
CREATE INDEX `idx_audit_timestamp` ON `audit_logs` (`timestamp`);--> statement-breakpoint
CREATE TABLE `backup_users_pre_0036` (
	`user_id` text,
	`role` text,
	`actions` text,
	`saved_at` text
);
--> statement-breakpoint
CREATE TABLE `breach_register` (
	`breach_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`event_id` text,
	`asset_id` text,
	`title` text NOT NULL,
	`aware_at` text NOT NULL,
	`occurred_at` text,
	`root_cause` text,
	`data_types` text,
	`sensitive` integer DEFAULT 0 NOT NULL,
	`people_affected` integer,
	`records_affected` integer,
	`system_involved` text,
	`consequences` text,
	`chronology` text,
	`containment` text,
	`harm_criteria` text DEFAULT '[]' NOT NULL,
	`commissioner_notified_at` text,
	`commissioner_ref` text,
	`subjects_notified_at` text,
	`no_notice_reason` text,
	`created_by` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`event_id`) REFERENCES `events`(`event_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`created_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_breach_register_tenant` ON `breach_register` (`tenant_id`,`aware_at`);--> statement-breakpoint
CREATE TABLE `cti_indicators` (
	`indicator_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`source` text DEFAULT 'MyCERT' NOT NULL,
	`indicator_type` text NOT NULL,
	`value` text NOT NULL,
	`confidence_score` text,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`tenant_id` text,
	`ti_event_id` text,
	`to_ids` integer DEFAULT 1 NOT NULL,
	`comment` text,
	`warning` text,
	`malware_family` text,
	`attack_software` text,
	`attack_techniques` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ti_event_id`) REFERENCES `ti_events`(`ti_event_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "cti_indicators_indicator_type_enum" CHECK("cti_indicators"."indicator_type" IN ('ip', 'domain', 'hash', 'url', 'email', 'cve', 'software'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_cti_event_value` ON `cti_indicators` (`ti_event_id`,`value`) WHERE ti_event_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `idx_cti_feed_seen` ON `cti_indicators` (`last_seen`,`indicator_id`) WHERE ti_event_id IS NULL;--> statement-breakpoint
CREATE UNIQUE INDEX `idx_cti_feed_value` ON `cti_indicators` (`value`) WHERE ti_event_id IS NULL;--> statement-breakpoint
CREATE INDEX `idx_cti_type_value` ON `cti_indicators` (`indicator_type`,`value`);--> statement-breakpoint
CREATE TABLE `cve_findings` (
	`finding_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`event_id` text NOT NULL,
	`asset_id` text NOT NULL,
	`cve_id` text NOT NULL,
	`advisory_id` text,
	`package_type` text,
	`package_name` text NOT NULL,
	`package_version` text DEFAULT '' NOT NULL,
	`severity` text NOT NULL,
	`cvss` text DEFAULT '0' NOT NULL,
	`epss` text,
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
	CONSTRAINT "cve_findings_severity_enum" CHECK("cve_findings"."severity" IN ('low', 'medium', 'high', 'critical'))
);
--> statement-breakpoint
CREATE INDEX `idx_cve_findings_cve` ON `cve_findings` (`cve_id`);--> statement-breakpoint
CREATE INDEX `idx_cve_findings_event` ON `cve_findings` (`event_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_cve_findings_key` ON `cve_findings` (`asset_id`,`cve_id`,`package_name`,`package_version`);--> statement-breakpoint
CREATE TABLE `dependencies` (
	`dependency_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`asset_id` text NOT NULL,
	`sbom_id` text,
	`name` text NOT NULL,
	`version` text NOT NULL,
	`package_manager` text,
	`purl` text,
	`licenses` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`sbom_id`) REFERENCES `sboms`(`sbom_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `idx_deps_name` ON `dependencies` (`name`);--> statement-breakpoint
CREATE TABLE `discovery_sensors` (
	`tenant_id` text NOT NULL,
	`network` text NOT NULL,
	`agent_id` text NOT NULL,
	`manual_agent_id` text,
	`chosen_by` text,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	PRIMARY KEY(`tenant_id`, `network`),
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`agent_id`) REFERENCES `agents`(`agent_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`manual_agent_id`) REFERENCES `agents`(`agent_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`chosen_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_discovery_sensors_agent` ON `discovery_sensors` (`agent_id`);--> statement-breakpoint
CREATE TABLE `duplicate_dismissals` (
	`dismissal_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text,
	`asset_a` text NOT NULL,
	`asset_b` text NOT NULL,
	`reasons` text DEFAULT '[]' NOT NULL,
	`dismissed_by` text,
	`dismissed_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`asset_a`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`asset_b`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`dismissed_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_dismissal_pair` ON `duplicate_dismissals` (`asset_a`,`asset_b`);--> statement-breakpoint
CREATE INDEX `idx_dismissal_tenant` ON `duplicate_dismissals` (`tenant_id`);--> statement-breakpoint
CREATE TABLE `enrolment_tokens` (
	`token_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`name` text NOT NULL,
	`token_hash` text NOT NULL,
	`kind` text DEFAULT 'host' NOT NULL,
	`max_uses` integer,
	`uses` integer DEFAULT 0 NOT NULL,
	`expires_at` text NOT NULL,
	`revoked_at` text,
	`last_used_at` text,
	`created_by` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`created_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_enrol_tenant` ON `enrolment_tokens` (`tenant_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `idx_enrol_token_hash` ON `enrolment_tokens` (`token_hash`);--> statement-breakpoint
CREATE TABLE `event_cti_indicators` (
	`event_id` text NOT NULL,
	`indicator_id` text NOT NULL,
	PRIMARY KEY(`event_id`, `indicator_id`),
	FOREIGN KEY (`event_id`) REFERENCES `events`(`event_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`indicator_id`) REFERENCES `cti_indicators`(`indicator_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `events` (
	`event_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`asset_id` text NOT NULL,
	`event_type` text NOT NULL,
	`severity` text NOT NULL,
	`details` text DEFAULT '{}' NOT NULL,
	`composite_risk_score` text,
	`timestamp` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`assigned_to` text,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`occurrences` integer DEFAULT 1 NOT NULL,
	`resolved_at` text,
	`resolved_by` text,
	`resolution_note` text,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`reopened_at` text,
	`reopen_count` integer DEFAULT 0 NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`assigned_to`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`resolved_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "events_event_type_enum" CHECK("events"."event_type" IN ('port_opened', 'port_closed', 'version_downgrade', 'version_upgrade', 'cve_detected', 'new_device', 'config_change', 'new_package', 'removed_package', 'cti_match', 'os_patch_missing', 'exposure', 'vulnerable_service', 'security_baseline', 'retired_active')),
	CONSTRAINT "events_severity_enum" CHECK("events"."severity" IN ('low', 'medium', 'high', 'critical')),
	CONSTRAINT "events_status_enum" CHECK("events"."status" IN ('open', 'in_progress', 'resolved', 'false_positive', 'accepted_risk'))
);
--> statement-breakpoint
CREATE INDEX `idx_events_asset_status` ON `events` (`asset_id`,`status`);--> statement-breakpoint
CREATE INDEX `idx_events_status` ON `events` (`status`);--> statement-breakpoint
CREATE INDEX `idx_events_timestamp` ON `events` (`timestamp`);--> statement-breakpoint
CREATE TABLE `integrations` (
	`integration_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`kind` text NOT NULL,
	`name` text NOT NULL,
	`settings` text DEFAULT '{}' NOT NULL,
	`secret` text,
	`secret_hint` text,
	`enabled` integer DEFAULT 1 NOT NULL,
	`last_sync_at` text,
	`last_sync_ok` integer,
	`last_error` text,
	`last_counts` text,
	`created_by` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`create_assets` integer DEFAULT 1 NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`created_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_integrations_tenant` ON `integrations` (`tenant_id`);--> statement-breakpoint
CREATE TABLE `kg_edges` (
	`from_key` text NOT NULL,
	`to_key` text NOT NULL,
	`relation` text NOT NULL,
	`tenant_id` text,
	PRIMARY KEY(`from_key`, `to_key`, `relation`),
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `idx_kg_edges_to` ON `kg_edges` (`to_key`);--> statement-breakpoint
CREATE TABLE `kg_nodes` (
	`key` text PRIMARY KEY NOT NULL,
	`tenant_id` text,
	`visibility` text NOT NULL,
	`role_group` text DEFAULT 'analyst' NOT NULL,
	`type` text NOT NULL,
	`title` text NOT NULL,
	`body` text DEFAULT '' NOT NULL,
	`props` text DEFAULT '{}' NOT NULL,
	`source_ref` text,
	`embedding` text,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "kg_nodes_check" CHECK((visibility = 'company') = (tenant_id IS NOT NULL)),
	CONSTRAINT "kg_nodes_role_group_check" CHECK(role_group IN ('all', 'analyst')),
	CONSTRAINT "kg_nodes_visibility_check" CHECK(visibility IN ('company', 'all_staff', 'platform'))
);
--> statement-breakpoint
CREATE INDEX `idx_kg_nodes_scope` ON `kg_nodes` (`tenant_id`,`type`);--> statement-breakpoint
CREATE INDEX `idx_kg_nodes_unembedded` ON `kg_nodes` (`updated_at`) WHERE embedding IS NULL;--> statement-breakpoint
CREATE TABLE `kg_outbox` (
	`table_name` text NOT NULL,
	`row_pk` text NOT NULL,
	`changed_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`claimed_until` text,
	`attempts` integer DEFAULT 0 NOT NULL,
	`tenant_id` text,
	PRIMARY KEY(`table_name`, `row_pk`)
);
--> statement-breakpoint
CREATE INDEX `idx_kg_outbox_changed` ON `kg_outbox` (`changed_at`);--> statement-breakpoint
CREATE INDEX `idx_kg_outbox_tenant` ON `kg_outbox` (`tenant_id`,`changed_at`);--> statement-breakpoint
CREATE TABLE `mfa_recovery_codes` (
	`code_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`user_id` text NOT NULL,
	`code_hash` text NOT NULL,
	`used_at` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_mfa_recovery_user_hash` ON `mfa_recovery_codes` (`user_id`,`code_hash`);--> statement-breakpoint
CREATE TABLE `network_links` (
	`link_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`agent_id` text,
	`a_name` text NOT NULL,
	`a_port` text NOT NULL,
	`a_asset_id` text,
	`b_name` text NOT NULL,
	`b_port` text NOT NULL,
	`b_asset_id` text,
	`protocols` text DEFAULT '[]' NOT NULL,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`agent_id`) REFERENCES `agents`(`agent_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`a_asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`b_asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_links_a_asset` ON `network_links` (`a_asset_id`);--> statement-breakpoint
CREATE INDEX `idx_links_b_asset` ON `network_links` (`b_asset_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `idx_links_ends` ON `network_links` (`tenant_id`,`a_name`,`a_port`,`b_name`,`b_port`);--> statement-breakpoint
CREATE TABLE `ownership_recoveries` (
	`recovery_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`successor_id` text NOT NULL,
	`former_owner_id` text NOT NULL,
	`reason` text NOT NULL,
	`status` text DEFAULT 'awaiting_approval' NOT NULL,
	`approver1_at` text,
	`approver2_at` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`expires_at` text NOT NULL,
	`hold_until` text,
	`completed_at` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`successor_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE restrict,
	FOREIGN KEY (`former_owner_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE restrict
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_ownership_recoveries_one_open` ON `ownership_recoveries` (`tenant_id`) WHERE status IN ('awaiting_approval', 'on_hold');--> statement-breakpoint
CREATE TABLE `ownership_transfers` (
	`transfer_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`from_user_id` text NOT NULL,
	`to_user_id` text NOT NULL,
	`after_mode` text NOT NULL,
	`after_actions` text DEFAULT '[]' NOT NULL,
	`deactivate_on` text,
	`status` text DEFAULT 'pending' NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`expires_at` text NOT NULL,
	`decided_at` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`from_user_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE restrict,
	FOREIGN KEY (`to_user_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE restrict
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_ownership_transfers_one_pending` ON `ownership_transfers` (`tenant_id`) WHERE status = 'pending';--> statement-breakpoint
CREATE TABLE `platform_mfa_resets` (
	`reset_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`user_id` text NOT NULL,
	`secret_hash` text NOT NULL,
	`confirm_hash` text NOT NULL,
	`cancel_hash` text NOT NULL,
	`status` text DEFAULT 'requested' NOT NULL,
	`requested_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`confirmed_at` text,
	`effective_at` text,
	`completed_at` text,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_platform_mfa_resets_secret` ON `platform_mfa_resets` (`secret_hash`);--> statement-breakpoint
CREATE TABLE `playbook_run_steps` (
	`run_id` text NOT NULL,
	`step_index` integer NOT NULL,
	`kind` text NOT NULL,
	`name` text NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`output` text DEFAULT '{}' NOT NULL,
	`scan_id` text,
	`attempts` integer DEFAULT 0 NOT NULL,
	`approval_by` text,
	`approval_at` text,
	`approval_note` text,
	`started_at` text,
	`finished_at` text,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	PRIMARY KEY(`run_id`, `step_index`),
	FOREIGN KEY (`run_id`) REFERENCES `playbook_runs`(`run_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`approval_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE TABLE `playbook_runs` (
	`run_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`playbook_id` text NOT NULL,
	`playbook_name` text NOT NULL,
	`steps_snapshot` text DEFAULT '[]' NOT NULL,
	`target_type` text NOT NULL,
	`target_id` text NOT NULL,
	`event_id` text,
	`asset_id` text,
	`status` text DEFAULT 'running' NOT NULL,
	`outcome` text,
	`current_step` integer DEFAULT 0 NOT NULL,
	`context` text,
	`error` text,
	`started_by` text,
	`started_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`completed_at` text,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`event_id`) REFERENCES `events`(`event_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`started_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_playbook_runs_event` ON `playbook_runs` (`event_id`);--> statement-breakpoint
CREATE INDEX `idx_playbook_runs_tenant_started` ON `playbook_runs` (`tenant_id`,`started_at`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_playbook_runs_active` ON `playbook_runs` (`tenant_id`,`playbook_id`,`target_type`,`target_id`) WHERE status IN ('running', 'waiting_approval');--> statement-breakpoint
CREATE TABLE `posture_metrics` (
	`snapshot_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text,
	`overall_score` integer NOT NULL,
	`total_assets` integer DEFAULT 0 NOT NULL,
	`total_critical_assets` integer DEFAULT 0 NOT NULL,
	`open_critical_events` integer DEFAULT 0 NOT NULL,
	`top_risks` text,
	`timestamp` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `idx_posture_timestamp` ON `posture_metrics` (`timestamp`);--> statement-breakpoint
CREATE TABLE `public_addresses` (
	`public_address_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`ip` text NOT NULL,
	`source` text DEFAULT 'agent' NOT NULL,
	`status` text DEFAULT 'unconfirmed' NOT NULL,
	`note` text,
	`first_seen` text,
	`last_seen` text,
	`last_agent_id` text,
	`blocklists` text,
	`checked_at` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`last_agent_id`) REFERENCES `agents`(`agent_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_public_addr_ip` ON `public_addresses` (`ip`);--> statement-breakpoint
CREATE UNIQUE INDEX `idx_public_addr_tenant_ip` ON `public_addresses` (`tenant_id`,`ip`);--> statement-breakpoint
CREATE TABLE `sboms` (
	`sbom_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`asset_id` text NOT NULL,
	`format` text DEFAULT 'cyclonedx' NOT NULL,
	`format_version` text DEFAULT '1.5' NOT NULL,
	`raw_data` text DEFAULT '{}' NOT NULL,
	`generated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`tool_used` text DEFAULT 'syft' NOT NULL,
	`r2_path` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "sboms_format_enum" CHECK("sboms"."format" IN ('cyclonedx', 'spdx'))
);
--> statement-breakpoint
CREATE TABLE `scan_results` (
	`scan_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`agent_id` text,
	`tenant_id` text,
	`scan_type` text DEFAULT 'active' NOT NULL,
	`subnet` text,
	`status` text DEFAULT 'completed' NOT NULL,
	`hosts_discovered` integer DEFAULT 0 NOT NULL,
	`raw_results` text DEFAULT '[]' NOT NULL,
	`started_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`completed_at` text,
	`failure_reason` text,
	`network_info` text,
	FOREIGN KEY (`agent_id`) REFERENCES `agents`(`agent_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `idx_scans_agent_jobs` ON `scan_results` (`agent_id`,`scan_type`,`status`);--> statement-breakpoint
CREATE INDEX `idx_scans_started` ON `scan_results` (`started_at`);--> statement-breakpoint
CREATE INDEX `idx_scans_tenant` ON `scan_results` (`tenant_id`);--> statement-breakpoint
CREATE TABLE `source_records` (
	`record_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`integration_id` text NOT NULL,
	`tenant_id` text NOT NULL,
	`external_id` text NOT NULL,
	`data` text NOT NULL,
	`hash` text NOT NULL,
	`asset_id` text,
	`matched_by` text,
	`first_seen` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`changed_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`removed_at` text,
	FOREIGN KEY (`integration_id`) REFERENCES `integrations`(`integration_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `idx_source_records_asset` ON `source_records` (`tenant_id`,`asset_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `idx_source_records_external` ON `source_records` (`integration_id`,`external_id`);--> statement-breakpoint
CREATE TABLE `staging_marker` (
	`value` text PRIMARY KEY NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `tenant_notices` (
	`notice_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`user_id` text,
	`kind` text NOT NULL,
	`body` text NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`expires_at` text,
	`dismissed_at` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `tenant_recovery_plans` (
	`tenant_id` text PRIMARY KEY NOT NULL,
	`successor_id` text,
	`approver1_id` text,
	`approver2_id` text,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`successor_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`approver1_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`approver2_id`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE TABLE `tenants` (
	`tenant_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`name` text NOT NULL,
	`slug` text NOT NULL,
	`is_active` integer DEFAULT 1 NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`criticality_model` integer DEFAULT 2 NOT NULL,
	`auto_investigate_new_devices` integer DEFAULT 1 NOT NULL,
	`allow_local_scans` integer DEFAULT 0 NOT NULL,
	`agent_policy` text DEFAULT '{}' NOT NULL,
	`sla_policy` text DEFAULT '{}' NOT NULL,
	`shared_event_alerts` integer DEFAULT 0 NOT NULL,
	`security_baseline_target` integer DEFAULT 95 NOT NULL,
	`dpo` text,
	`report_language` text DEFAULT 'en' NOT NULL,
	`discovery_sensor` integer DEFAULT 1 NOT NULL,
	`weekly_network_scan` integer DEFAULT 1 NOT NULL,
	`snmp_communities` text
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_tenants_slug` ON `tenants` (`slug`);--> statement-breakpoint
CREATE UNIQUE INDEX `tenants_slug_unique` ON `tenants` (`slug`);--> statement-breakpoint
CREATE TABLE `ti_event_alert_choices` (
	`tenant_id` text NOT NULL,
	`ti_event_id` text NOT NULL,
	`alerts` integer NOT NULL,
	`set_by` text,
	`set_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	PRIMARY KEY(`tenant_id`, `ti_event_id`),
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ti_event_id`) REFERENCES `ti_events`(`ti_event_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`set_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE TABLE `ti_events` (
	`ti_event_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text,
	`title` text NOT NULL,
	`description` text,
	`threat_level` text DEFAULT 'medium' NOT NULL,
	`status` text DEFAULT 'draft' NOT NULL,
	`distribution` text DEFAULT 'organisation' NOT NULL,
	`tags` text DEFAULT '[]' NOT NULL,
	`created_by` text,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`published_at` text,
	`malware_family` text,
	`attack_software` text,
	`attack_techniques` text,
	`origin` text,
	`external_id` text,
	`exploited_cves` text,
	`source_meta` text,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`created_by`) REFERENCES `users`(`user_id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "ti_events_threat_level_enum" CHECK("ti_events"."threat_level" IN ('low', 'medium', 'high')),
	CONSTRAINT "ti_events_status_enum" CHECK("ti_events"."status" IN ('draft', 'published')),
	CONSTRAINT "ti_events_distribution_enum" CHECK("ti_events"."distribution" IN ('organisation', 'all_tenants', 'platform'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_ti_events_origin` ON `ti_events` (`origin`,`external_id`) WHERE origin IS NOT NULL;--> statement-breakpoint
CREATE INDEX `idx_ti_events_tenant` ON `ti_events` (`tenant_id`,`status`);--> statement-breakpoint
CREATE TABLE `topology_nodes` (
	`node_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`asset_id` text,
	`tenant_id` text,
	`parent_node_id` text,
	`node_type` text DEFAULT 'host' NOT NULL,
	`layer` integer DEFAULT 4 NOT NULL,
	`label` text,
	`metadata` text DEFAULT '{}' NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`updated_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`asset_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "topology_nodes_node_type_enum" CHECK("topology_nodes"."node_type" IN ('gateway', 'router', 'switch', 'access_point', 'host'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_topology_nodes_asset_unique` ON `topology_nodes` (`asset_id`) WHERE asset_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `idx_topology_tenant` ON `topology_nodes` (`tenant_id`);--> statement-breakpoint
CREATE TABLE `users` (
	`user_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`username` text NOT NULL,
	`email` text,
	`password_hash` text NOT NULL,
	`role` text DEFAULT 'tenant_user' NOT NULL,
	`tenant_id` text,
	`google_id` text,
	`totp_secret` text,
	`mfa_enabled` integer DEFAULT 0 NOT NULL,
	`is_active` integer DEFAULT 1 NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	`last_login` text,
	`telegram_chat_id` text,
	`totp_pending_secret` text,
	`actions` text DEFAULT '[]' NOT NULL,
	`mfa_pending_secret` text,
	`totp_last_step` integer,
	`sessions_valid_after` text,
	`scheduled_deactivation_at` text,
	`password_change_required` integer DEFAULT 0 NOT NULL,
	`language` text DEFAULT 'en' NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "users_role_enum" CHECK("users"."role" IN ('superadmin', 'tenant_superadmin', 'tenant_user'))
);
--> statement-breakpoint
CREATE INDEX `idx_users_tenant` ON `users` (`tenant_id`);--> statement-breakpoint
CREATE INDEX `idx_users_username` ON `users` (`username`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_users_one_tenant_superadmin` ON `users` (`tenant_id`) WHERE role = 'tenant_superadmin';--> statement-breakpoint
CREATE UNIQUE INDEX `users_email_unique` ON `users` (`email`);--> statement-breakpoint
CREATE UNIQUE INDEX `users_google_id_unique` ON `users` (`google_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `users_username_unique` ON `users` (`username`);--> statement-breakpoint
CREATE TABLE `weekly_snapshots` (
	`snapshot_id` text PRIMARY KEY DEFAULT (lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))) NOT NULL,
	`tenant_id` text NOT NULL,
	`week_start` text NOT NULL,
	`metrics` text NOT NULL,
	`backfilled` integer DEFAULT 0 NOT NULL,
	`created_at` text DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')) NOT NULL,
	FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`tenant_id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_weekly_tenant_week` ON `weekly_snapshots` (`tenant_id`,`week_start`);