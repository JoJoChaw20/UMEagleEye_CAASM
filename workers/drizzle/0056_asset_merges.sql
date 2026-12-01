CREATE TABLE IF NOT EXISTS "asset_merges" (
	"merge_id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" uuid,
	"survivor_id" uuid NOT NULL,
	"loser_ids" uuid[] NOT NULL,
	"loser_names" text[] DEFAULT '{}'::text[] NOT NULL,
	"evidence" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"reason" text,
	"journal" jsonb NOT NULL,
	"survivor_after" jsonb,
	"merged_by" uuid,
	"merged_at" timestamp with time zone DEFAULT now() NOT NULL,
	"undone_at" timestamp with time zone,
	"undone_by" uuid
);
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_merges" ADD CONSTRAINT "asset_merges_tenant_id_tenants_tenant_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("tenant_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_merges" ADD CONSTRAINT "asset_merges_survivor_id_assets_asset_id_fk" FOREIGN KEY ("survivor_id") REFERENCES "public"."assets"("asset_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_merges" ADD CONSTRAINT "asset_merges_merged_by_users_user_id_fk" FOREIGN KEY ("merged_by") REFERENCES "public"."users"("user_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "asset_merges" ADD CONSTRAINT "asset_merges_undone_by_users_user_id_fk" FOREIGN KEY ("undone_by") REFERENCES "public"."users"("user_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_merges_survivor" ON "asset_merges" USING btree ("survivor_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_merges_tenant" ON "asset_merges" USING btree ("tenant_id","merged_at");