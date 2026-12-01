CREATE TABLE IF NOT EXISTS "asset_drift" (
	"drift_id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"asset_id" uuid NOT NULL,
	"tenant_id" uuid,
	"field" varchar(24) NOT NULL,
	"from_value" text,
	"to_value" text,
	"source" varchar(16) NOT NULL,
	"outcome" varchar(12) NOT NULL,
	"event_id" uuid,
	"user_id" uuid,
	"at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_drift" ADD CONSTRAINT "asset_drift_asset_id_assets_asset_id_fk" FOREIGN KEY ("asset_id") REFERENCES "public"."assets"("asset_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_drift" ADD CONSTRAINT "asset_drift_tenant_id_tenants_tenant_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("tenant_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_drift" ADD CONSTRAINT "asset_drift_event_id_events_event_id_fk" FOREIGN KEY ("event_id") REFERENCES "public"."events"("event_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_drift" ADD CONSTRAINT "asset_drift_user_id_users_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("user_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_drift_asset_at" ON "asset_drift" USING btree ("asset_id","at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_drift_tenant_at" ON "asset_drift" USING btree ("tenant_id","at");