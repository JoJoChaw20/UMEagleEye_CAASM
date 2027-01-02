ALTER TABLE `kb_gaps` ADD `source` text DEFAULT 'question' NOT NULL;--> statement-breakpoint
ALTER TABLE `kb_gaps` ADD `tier` integer;--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS kg_sla_requeue AFTER UPDATE OF sla_policy ON tenants FOR EACH ROW WHEN OLD.sla_policy IS NOT NEW.sla_policy BEGIN
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'events', e.event_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'), NEW.tenant_id
    FROM events e JOIN assets a ON a.asset_id = e.asset_id WHERE a.tenant_id = NEW.tenant_id AND e.status IN ('open','in_progress') ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'advisories', v.advisory_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'), NEW.tenant_id
    FROM advisories v JOIN events e ON e.event_id = v.event_id JOIN assets a ON a.asset_id = e.asset_id
    WHERE a.tenant_id = NEW.tenant_id AND e.status IN ('open','in_progress') AND v.status IN ('open','acknowledged','in_progress') ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS kg_asset_priority_requeue AFTER UPDATE OF is_internet_facing, criticality_score ON assets FOR EACH ROW
  WHEN OLD.is_internet_facing IS NOT NEW.is_internet_facing OR OLD.criticality_score IS NOT NEW.criticality_score BEGIN
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'events', e.event_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'), NEW.tenant_id
    FROM events e WHERE e.asset_id = NEW.asset_id AND e.status IN ('open','in_progress') ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'advisories', v.advisory_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'), NEW.tenant_id
    FROM advisories v JOIN events e ON e.event_id = v.event_id
    WHERE e.asset_id = NEW.asset_id AND e.status IN ('open','in_progress') AND v.status IN ('open','acknowledged','in_progress') ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS kg_event_advisories_requeue AFTER UPDATE OF status, severity, details, composite_risk_score, reopened_at ON events FOR EACH ROW
  WHEN OLD.status IS NOT NEW.status OR OLD.severity IS NOT NEW.severity OR OLD.details IS NOT NEW.details
    OR OLD.composite_risk_score IS NOT NEW.composite_risk_score OR OLD.reopened_at IS NOT NEW.reopened_at BEGIN
  INSERT INTO kg_outbox (table_name,row_pk,changed_at,tenant_id) SELECT 'advisories', v.advisory_id, strftime('%Y-%m-%dT%H:%M:%fZ','now'),
    (SELECT tenant_id FROM assets WHERE asset_id = NEW.asset_id) FROM advisories v WHERE v.event_id = NEW.event_id ON CONFLICT(table_name,row_pk) DO UPDATE SET changed_at=excluded.changed_at, tenant_id=COALESCE(excluded.tenant_id,kg_outbox.tenant_id), attempts=0, claimed_until=NULL;
END;
