-- Knowledge graph: "seen by" sources, drift history and discovery sensors.
-- A change to a device's sources re-reads the device itself (table alias 'assets').
CREATE TRIGGER kg_asset_sources AFTER INSERT OR DELETE ON asset_sources FOR EACH ROW EXECUTE FUNCTION kg_capture('asset_id', 'assets');
--> statement-breakpoint
CREATE TRIGGER kg_asset_drift AFTER INSERT OR DELETE ON asset_drift FOR EACH ROW EXECUTE FUNCTION kg_capture('drift_id');
--> statement-breakpoint
-- One node per company holds all its sensors, so any change re-reads the company's row.
CREATE TRIGGER kg_discovery_sensors AFTER INSERT OR UPDATE OR DELETE ON discovery_sensors FOR EACH ROW EXECUTE FUNCTION kg_capture('tenant_id', 'discovery_sensors');
--> statement-breakpoint
-- First fill: every existing asset (for its sources), drift row and company with sensors is queued once.
INSERT INTO kg_outbox (table_name, row_pk)
  SELECT 'assets', asset_id::text FROM assets
  UNION ALL SELECT 'asset_drift', drift_id::text FROM asset_drift
  UNION ALL SELECT DISTINCT 'discovery_sensors', tenant_id::text FROM discovery_sensors
ON CONFLICT (table_name, row_pk) DO NOTHING;
