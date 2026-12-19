CREATE INDEX IF NOT EXISTS `idx_dependencies_asset` ON `dependencies` (`asset_id`);--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `idx_dependencies_sbom` ON `dependencies` (`sbom_id`);--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `idx_event_cti_indicator` ON `event_cti_indicators` (`indicator_id`);
