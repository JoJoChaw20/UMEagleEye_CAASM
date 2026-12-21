ALTER TABLE `events` ADD `acknowledged_at` text;--> statement-breakpoint
-- Back-fill: the first change a person made to the alert (audit log alert_update) since its SLA clock started.
-- One pass over the audit log joined on the events key, not a subquery per alert.
UPDATE `events` SET `acknowledged_at` = x.`first_at`
FROM (
  SELECT e.`event_id` AS `id`, min(l.`timestamp`) AS `first_at`
  FROM `audit_logs` l JOIN `events` e ON e.`event_id` = l.`target_entity`
  WHERE l.`action_type` = 'alert_update' AND l.`user_id` IS NOT NULL
    AND l.`timestamp` >= COALESCE(e.`reopened_at`, e.`first_seen`)
  GROUP BY e.`event_id`
) x
WHERE `events`.`event_id` = x.`id`;