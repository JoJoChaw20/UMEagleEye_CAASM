CREATE TYPE "public"."asset_lifecycle" AS ENUM('in_use', 'in_stock', 'in_repair', 'retired', 'lost', 'disposed');--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "asset_sources" (
	"asset_id" uuid NOT NULL,
	"tenant_id" uuid,
	"source_kind" varchar(16) NOT NULL,
	"source_ref" varchar(64) DEFAULT '' NOT NULL,
	"first_seen" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "asset_sources_asset_id_source_kind_source_ref_pk" PRIMARY KEY("asset_id","source_kind","source_ref")
);
--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "serial_number" varchar(64);--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "model" varchar(128);--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "asset_tag" varchar(64);--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "location" varchar(128);--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "department" varchar(128);--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "tags" text[] DEFAULT '{}'::text[] NOT NULL;--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "lifecycle" "asset_lifecycle" DEFAULT 'in_use' NOT NULL;--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "lifecycle_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "field_origin" jsonb DEFAULT '{}'::jsonb NOT NULL;--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_sources" ADD CONSTRAINT "asset_sources_asset_id_assets_asset_id_fk" FOREIGN KEY ("asset_id") REFERENCES "public"."assets"("asset_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_sources" ADD CONSTRAINT "asset_sources_tenant_id_tenants_tenant_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("tenant_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_asset_sources_tenant_kind" ON "asset_sources" USING btree ("tenant_id","source_kind");--> statement-breakpoint
-- Backfill. Serial and model from the agent's last inventory (firmware placeholders left out, as
-- lib/identityEvidence.ts normalizeSerial does), each marked as coming from the agent.
UPDATE "assets" SET
  "serial_number" = upper(btrim("endpoint_inventory" #>> '{identity,serial_number}')),
  "field_origin" = "field_origin" || jsonb_build_object('serial_number', jsonb_build_object('from', 'agent', 'at', "inventory_collected_at"))
WHERE length(btrim(coalesce("endpoint_inventory" #>> '{identity,serial_number}', ''))) BETWEEN 4 AND 64
  AND upper(btrim("endpoint_inventory" #>> '{identity,serial_number}')) NOT IN (
    'TO BE FILLED BY O.E.M.', 'TO BE FILLED BY OEM', 'DEFAULT STRING', 'SYSTEM SERIAL NUMBER', 'CHASSIS SERIAL NUMBER',
    'NOT SPECIFIED', 'NOT APPLICABLE', 'NONE', 'NULL', 'INVALID', 'UNKNOWN', 'O.E.M.', '123456789', '0123456789',
    '1234567890', 'SERIAL', 'XXXXXXXX')
  AND regexp_replace(upper(btrim("endpoint_inventory" #>> '{identity,serial_number}')), '[ -]', '', 'g') !~ '^(.)\1+$';--> statement-breakpoint
UPDATE "assets" SET
  "model" = left(btrim("endpoint_inventory" #>> '{hardware,model}'), 128),
  "field_origin" = "field_origin" || jsonb_build_object('model', jsonb_build_object('from', 'agent', 'at', "inventory_collected_at"))
WHERE btrim(coalesce("endpoint_inventory" #>> '{hardware,model}', '')) <> '';--> statement-breakpoint
-- An owner was only ever typed by a person (form, edit or CSV)
UPDATE "assets" SET "field_origin" = "field_origin" || jsonb_build_object('owner', jsonb_build_object('from', 'manual', 'at', "updated_at"))
WHERE btrim(coalesce("owner", '')) <> '';--> statement-breakpoint
-- "Seen by", from what the assets already record. The single assets.source kept only the last
-- method, so an older passive sighting of a device scanned since is not recoverable.
INSERT INTO "asset_sources" ("asset_id", "tenant_id", "source_kind", "source_ref", "first_seen", "last_seen")
SELECT a."asset_id", a."tenant_id", 'agent', coalesce((SELECT ag."agent_id"::text FROM "agents" ag WHERE ag."host_asset_id" = a."asset_id" ORDER BY ag."created_at" DESC LIMIT 1), ''),
  a."created_at", coalesce(a."inventory_collected_at", a."created_at")
FROM "assets" a WHERE a."endpoint_inventory" IS NOT NULL
ON CONFLICT DO NOTHING;--> statement-breakpoint
INSERT INTO "asset_sources" ("asset_id", "tenant_id", "source_kind", "source_ref", "first_seen", "last_seen")
SELECT a."asset_id", a."tenant_id", 'active_scan', '', a."created_at", coalesce(a."ports_seen_at", a."last_scanned", a."created_at")
FROM "assets" a WHERE a."ports_seen_at" IS NOT NULL OR a."source" = 'scan_active'
ON CONFLICT DO NOTHING;--> statement-breakpoint
INSERT INTO "asset_sources" ("asset_id", "tenant_id", "source_kind", "source_ref", "first_seen", "last_seen")
SELECT a."asset_id", a."tenant_id", 'passive', '', a."created_at", coalesce(a."last_scanned", a."created_at")
FROM "assets" a WHERE a."source" = 'scan_passive'
ON CONFLICT DO NOTHING;--> statement-breakpoint
INSERT INTO "asset_sources" ("asset_id", "tenant_id", "source_kind", "source_ref", "first_seen", "last_seen")
SELECT a."asset_id", a."tenant_id", 'network_agent', '', a."created_at", coalesce(a."last_scanned", a."created_at")
FROM "assets" a WHERE a."source" = 'scan_network' OR a."network_device" IS NOT NULL OR a."network_location" IS NOT NULL
ON CONFLICT DO NOTHING;--> statement-breakpoint
INSERT INTO "asset_sources" ("asset_id", "tenant_id", "source_kind", "source_ref", "first_seen", "last_seen")
SELECT a."asset_id", a."tenant_id", 'manual', '', a."created_at", a."created_at"
FROM "assets" a WHERE a."source" = 'manual'
ON CONFLICT DO NOTHING;--> statement-breakpoint
INSERT INTO "asset_sources" ("asset_id", "tenant_id", "source_kind", "source_ref", "first_seen", "last_seen")
SELECT sr."asset_id", sr."tenant_id", 'integration', sr."integration_id"::text, min(sr."first_seen"), max(sr."changed_at")
FROM "source_records" sr WHERE sr."asset_id" IS NOT NULL AND sr."removed_at" IS NULL
GROUP BY sr."asset_id", sr."tenant_id", sr."integration_id"
ON CONFLICT DO NOTHING;