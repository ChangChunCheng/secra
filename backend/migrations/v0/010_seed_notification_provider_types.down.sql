-- Conservative rollback: only delete rows that are still empty placeholders,
-- so any admin-supplied configuration survives a rollback.
DELETE FROM notification_providers
WHERE type IN ('email', 'slack', 'discord', 'telegram', 'line', 'teams', 'webhook')
  AND config = '{}'::jsonb
  AND enabled = false;
