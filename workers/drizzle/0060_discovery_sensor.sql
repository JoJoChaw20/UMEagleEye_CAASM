CREATE TABLE IF NOT EXISTS "discovery_sensors" (
	"tenant_id" uuid NOT NULL,
	"network" varchar(18) NOT NULL,
	"agent_id" uuid NOT NULL,
	"manual_agent_id" uuid,
	"chosen_by" uuid,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "discovery_sensors_tenant_id_network_pk" PRIMARY KEY("tenant_id","network")
);
--> statement-breakpoint
ALTER TABLE "tenants" ALTER COLUMN "auto_investigate_new_devices" SET DEFAULT true;--> statement-breakpoint
ALTER TABLE "tenants" ADD COLUMN "discovery_sensor" boolean DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE "tenants" ADD COLUMN "weekly_network_scan" boolean DEFAULT true NOT NULL;--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "discovery_sensors" ADD CONSTRAINT "discovery_sensors_tenant_id_tenants_tenant_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("tenant_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "discovery_sensors" ADD CONSTRAINT "discovery_sensors_agent_id_agents_agent_id_fk" FOREIGN KEY ("agent_id") REFERENCES "public"."agents"("agent_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "discovery_sensors" ADD CONSTRAINT "discovery_sensors_manual_agent_id_agents_agent_id_fk" FOREIGN KEY ("manual_agent_id") REFERENCES "public"."agents"("agent_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "discovery_sensors" ADD CONSTRAINT "discovery_sensors_chosen_by_users_user_id_fk" FOREIGN KEY ("chosen_by") REFERENCES "public"."users"("user_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_discovery_sensors_agent" ON "discovery_sensors" USING btree ("agent_id");--> statement-breakpoint
-- Tenants made before this switch keep discovery as it was (agents listen and scan only as set) until an
-- admin turns these on in Settings; new tenants start with both on (decisions D5 and D8), as with 0055.
UPDATE "tenants" SET "discovery_sensor" = false, "weekly_network_scan" = false;
