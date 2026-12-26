CREATE TABLE devices (
    id TEXT NOT NULL PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('windows', 'macos', 'linux', 'ios', 'android')),
    can_host INTEGER NOT NULL CHECK (can_host IN (0, 1)),
    identity_pubkey_hex TEXT NOT NULL UNIQUE,
    created_at_ms BIGINT NOT NULL,
    last_seen_at_ms BIGINT NOT NULL,
    revoked_at_ms BIGINT NULL,
    CHECK (NOT (platform IN ('ios', 'android') AND can_host = 1))
);

CREATE INDEX idx_devices_user_id ON devices(user_id);
