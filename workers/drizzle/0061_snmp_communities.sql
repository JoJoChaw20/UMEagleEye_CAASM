-- SNMP v2c communities the discovery sensor tries on the devices it scans (step 8b): AES-GCM sealed
-- JSON array, null = none (no SNMP v2c is sent). Every tenant starts with none.
ALTER TABLE "tenants" ADD COLUMN "snmp_communities" text;
