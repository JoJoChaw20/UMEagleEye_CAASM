ALTER TABLE "assets" ADD COLUMN "criticality_override" smallint;--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "criticality_override_reason" varchar(300);--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "criticality_override_by" uuid;--> statement-breakpoint
ALTER TABLE "assets" ADD COLUMN "criticality_override_at" timestamp with time zone;--> statement-breakpoint
-- Importance set by hand (lib/importance.ts): while criticality_override is set, criticality_score is
-- kept equal to it whatever a writer sends (scan ingest, agent upload, edit, rescore, merge), so no
-- code path can overwrite a person's level by forgetting to check.
CREATE OR REPLACE FUNCTION keep_criticality_override() RETURNS trigger AS $$
BEGIN
  IF NEW.criticality_override IS NOT NULL THEN
    NEW.criticality_score := NEW.criticality_override;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;--> statement-breakpoint
DROP TRIGGER IF EXISTS assets_keep_criticality_override ON "assets";--> statement-breakpoint
CREATE TRIGGER assets_keep_criticality_override BEFORE INSERT OR UPDATE ON "assets"
  FOR EACH ROW EXECUTE FUNCTION keep_criticality_override();
