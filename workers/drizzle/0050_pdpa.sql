CREATE TYPE "public"."personal_data" AS ENUM('none', 'personal', 'sensitive');--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "breach_register" (
	"breach_id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" uuid NOT NULL,
	"event_id" uuid,
	"asset_id" uuid,
	"title" varchar(200) NOT NULL,
	"aware_at" timestamp with time zone NOT NULL,
	"occurred_at" timestamp with time zone,
	"root_cause" text,
	"data_types" text,
	"sensitive" boolean DEFAULT false NOT NULL,
	"people_affected" integer,
	"records_affected" integer,
	"system_involved" text,
	"consequences" text,
	"chronology" text,
	"containment" text,
	"harm_criteria" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"commissioner_notified_at" timestamp with time zone,
	"commissioner_ref" varchar(100),
	"subjects_notified_at" timestamp with time zone,
	"no_notice_reason" text,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "personal_data" "personal_data";--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "personal_data_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "tenants" ADD COLUMN "dpo" jsonb;--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "breach_register" ADD CONSTRAINT "breach_register_tenant_id_tenants_tenant_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("tenant_id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "breach_register" ADD CONSTRAINT "breach_register_event_id_events_event_id_fk" FOREIGN KEY ("event_id") REFERENCES "public"."events"("event_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "breach_register" ADD CONSTRAINT "breach_register_asset_id_assets_asset_id_fk" FOREIGN KEY ("asset_id") REFERENCES "public"."assets"("asset_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "breach_register" ADD CONSTRAINT "breach_register_created_by_users_user_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("user_id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_breach_register_tenant" ON "breach_register" USING btree ("tenant_id","aware_at");