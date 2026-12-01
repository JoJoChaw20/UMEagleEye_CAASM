ALTER TABLE "integrations" ADD COLUMN "create_assets" boolean DEFAULT true NOT NULL;--> statement-breakpoint
-- Connections made before this switch existed keep cross-checking only, so no inventory fills up with
-- a register's records (the staging Snipe-IT lab lists 2,547) until a person turns it on. New ones
-- start with it on.
UPDATE "integrations" SET "create_assets" = false;
