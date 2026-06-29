-- MFA Service Schema
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS mfa_secrets (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     VARCHAR(255) NOT NULL UNIQUE,
    secret_enc  TEXT NOT NULL,
    algorithm   VARCHAR(10) NOT NULL DEFAULT 'SHA256',
    digits      INT NOT NULL DEFAULT 6,
    period      INT NOT NULL DEFAULT 30,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_mfa_secrets_user_id ON mfa_secrets(user_id);

CREATE TABLE IF NOT EXISTS backup_codes (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     VARCHAR(255) NOT NULL,
    code_hash   VARCHAR(255) NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_backup_codes_user_id ON backup_codes(user_id);

CREATE TABLE IF NOT EXISTS mfa_audit_log (
    id          BIGSERIAL,
    user_id     VARCHAR(255) NOT NULL,
    action      VARCHAR(50) NOT NULL,
    success     BOOLEAN NOT NULL,
    ip_address  INET,
    user_agent  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
) PARTITION BY RANGE (created_at);
CREATE TABLE IF NOT EXISTS mfa_audit_log_default PARTITION OF mfa_audit_log DEFAULT;
CREATE INDEX IF NOT EXISTS idx_audit_user_id ON mfa_audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_created_at ON mfa_audit_log(created_at);
