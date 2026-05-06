-- Seed one disabled placeholder row per provider type so admins can configure
-- them via the WebUI. Existing rows with non-empty config are preserved by
-- ON CONFLICT (type) DO NOTHING.
INSERT INTO notification_providers (type, name, enabled, config)
VALUES
    ('email',    'Email',           false, '{}'::jsonb),
    ('slack',    'Slack',           false, '{}'::jsonb),
    ('discord',  'Discord',         false, '{}'::jsonb),
    ('telegram', 'Telegram',        false, '{}'::jsonb),
    ('line',     'LINE',            false, '{}'::jsonb),
    ('teams',    'Microsoft Teams', false, '{}'::jsonb),
    ('webhook',  'Webhook',         false, '{}'::jsonb)
ON CONFLICT (type) DO NOTHING;
