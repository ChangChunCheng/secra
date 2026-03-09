-- migrations/v0/009_notification_providers.up.sql

-- Admin-managed notification providers (email, slack, discord, etc.)
CREATE TABLE IF NOT EXISTS notification_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type VARCHAR(20) NOT NULL,
    name VARCHAR(100) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT false,
    config JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_notification_providers_type ON notification_providers(type);

COMMENT ON TABLE notification_providers IS 'Admin-managed notification providers (email, slack, discord, telegram, line, teams, webhook)';
COMMENT ON COLUMN notification_providers.type IS 'Provider type: email, slack, discord, telegram, line, teams, webhook';
COMMENT ON COLUMN notification_providers.config IS 'Provider-specific configuration (SMTP settings, webhook URLs, API tokens, etc.)';

-- Seed: insert default email provider (disabled, empty config)
INSERT INTO notification_providers (type, name, enabled, config)
VALUES ('email', 'Email', false, '{}')
ON CONFLICT DO NOTHING;

-- User-managed notification channels (links a user to a provider)
CREATE TABLE IF NOT EXISTS notification_channels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id UUID NOT NULL REFERENCES notification_providers(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT true,
    config JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_notification_channels_user_id ON notification_channels(user_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_notification_channels_user_provider ON notification_channels(user_id, provider_id);

COMMENT ON TABLE notification_channels IS 'User-managed notification channels linking users to notification providers';
COMMENT ON COLUMN notification_channels.user_id IS 'Foreign key to users table';
COMMENT ON COLUMN notification_channels.provider_id IS 'Foreign key to notification_providers table';
COMMENT ON COLUMN notification_channels.config IS 'User-specific channel configuration (recipient address, webhook overrides, etc.)';

-- Notification send history / logs
CREATE TABLE IF NOT EXISTS notification_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id UUID NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 3,
    error TEXT,
    payload JSONB,
    sent_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_notification_logs_channel_id ON notification_logs(channel_id);
CREATE INDEX IF NOT EXISTS idx_notification_logs_status_sent_at ON notification_logs(status, sent_at DESC);

COMMENT ON TABLE notification_logs IS 'Tracks notification send history and retry status';
COMMENT ON COLUMN notification_logs.status IS 'Delivery status: pending, sending, sent, failed';
COMMENT ON COLUMN notification_logs.attempts IS 'Number of send attempts made so far';
COMMENT ON COLUMN notification_logs.max_attempts IS 'Maximum number of send attempts before giving up';
COMMENT ON COLUMN notification_logs.payload IS 'Notification payload (subject, body, metadata)';
