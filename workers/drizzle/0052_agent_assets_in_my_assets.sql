-- Data only. Computers and phones with the agent were created in Discovered
-- (routes/agents.ts set in_my_assets false), although an agent is installed by IT and its
-- device is managed by definition. From now on an agent's asset goes to My Assets when the
-- agent first binds to it; this moves the ones that exist already: every asset an agent is
-- bound to (any kind, retired or not) or that holds an agent's inventory.
UPDATE "assets"
SET "in_my_assets" = true, "updated_at" = now()
WHERE "in_my_assets" = false
  AND ("endpoint_inventory" IS NOT NULL
    OR EXISTS (SELECT 1 FROM "agents" ag WHERE ag."host_asset_id" = "assets"."asset_id"));
