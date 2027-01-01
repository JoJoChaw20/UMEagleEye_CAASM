-- A tenant's contract and its end: the contract's dates, why it is suspended (the contract, or by hand), when it was
-- deactivated, and its deletion (asked for by the platform superadmin or planned by the contract rule; deleted_at once
-- its data is removed, the row kept as the record). All nullable: every existing tenant has no contract end date and
-- nothing happens to it by itself. See services/tenantLifecycle.ts and frontend/src/utils/tenantContract.js.
ALTER TABLE `tenants` ADD `deletion_due_at` text;--> statement-breakpoint
ALTER TABLE `tenants` ADD `deletion_requested_by` text;--> statement-breakpoint
ALTER TABLE `tenants` ADD `deletion_reason` text;--> statement-breakpoint
ALTER TABLE `tenants` ADD `deleted_at` text;--> statement-breakpoint
ALTER TABLE `tenants` ADD `contract_start` text;--> statement-breakpoint
ALTER TABLE `tenants` ADD `contract_end` text;--> statement-breakpoint
ALTER TABLE `tenants` ADD `suspension_reason` text;--> statement-breakpoint
ALTER TABLE `tenants` ADD `deactivated_at` text;