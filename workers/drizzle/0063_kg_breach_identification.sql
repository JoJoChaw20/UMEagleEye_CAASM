-- Knowledge graph: PDPA breach register entries and device identification evidence.
-- Written, not applied: applied by hand to staging only, after the user and the teammate confirm.
-- Every trigger reuses the error-safe kg_capture() from 0030 (not redefined here). The queue key is
-- (table_name, row_pk): 'breach_register' + breach_id and 'asset_identification' + asset_id, the
-- SOURCES names in src/kg/sync.ts.
--
-- breach_register: every write re-reads the entry. Deleting its device or alert sets asset_id or
-- event_id to NULL (FK ON DELETE SET NULL). Postgres runs that referential action as an UPDATE on
-- breach_register, which fires this row trigger, so the entry is re-queued and its stale edge dropped.
CREATE TRIGGER kg_breach_register AFTER INSERT OR UPDATE OR DELETE ON breach_register FOR EACH ROW EXECUTE FUNCTION kg_capture('breach_id');
--> statement-breakpoint
-- assets: a device's identification node. INSERT queues it; DELETE queues it so the stale
-- identification: node is removed (the drain finds no row and drops the node).
-- Cost: every asset INSERT or DELETE now writes two outbox rows ('assets' and 'asset_identification').
CREATE TRIGGER kg_asset_identification_write AFTER INSERT OR DELETE ON assets FOR EACH ROW EXECUTE FUNCTION kg_capture('asset_id', 'asset_identification');
--> statement-breakpoint
-- An UPDATE queues the identification node only when a column it reads changes, so most asset
-- updates (last_seen, risk scores, ...) still write one outbox row, not two. ip_address is listed
-- because the node's title falls back to it when the device has no hostname.
CREATE TRIGGER kg_asset_identification_change AFTER UPDATE ON assets FOR EACH ROW
  WHEN (OLD.device_type IS DISTINCT FROM NEW.device_type OR OLD.device_type_source IS DISTINCT FROM NEW.device_type_source
     OR OLD.device_type_hint IS DISTINCT FROM NEW.device_type_hint OR OLD.hardware_vendor IS DISTINCT FROM NEW.hardware_vendor
     OR OLD.os_info IS DISTINCT FROM NEW.os_info OR OLD.endpoint_inventory IS DISTINCT FROM NEW.endpoint_inventory
     OR OLD.hostname IS DISTINCT FROM NEW.hostname OR OLD.mac_address IS DISTINCT FROM NEW.mac_address OR OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
     OR OLD.ip_address IS DISTINCT FROM NEW.ip_address)
  EXECUTE FUNCTION kg_capture('asset_id', 'asset_identification');
--> statement-breakpoint
-- First fill: every device and every breach entry is queued once (no embedding: neither type is embedded).
-- DO NOTHING keeps a row already queued as it is.
INSERT INTO kg_outbox (table_name, row_pk)
  SELECT 'asset_identification', asset_id::text FROM assets
  UNION ALL SELECT 'breach_register', breach_id::text FROM breach_register
ON CONFLICT (table_name, row_pk) DO NOTHING;
