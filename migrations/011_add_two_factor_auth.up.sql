ALTER TABLE users
    ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS two_factor_secret VARCHAR(255);

CREATE TABLE IF NOT EXISTS two_factor_recovery_codes (
    id         VARCHAR(50) PRIMARY KEY,
    user_id    VARCHAR(50) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  VARCHAR(255) NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_recovery_codes_user_id ON two_factor_recovery_codes(user_id);

-- Login challenges: the "waiting for a second factor" state, between
-- password check and final token issuance.
CREATE TABLE IF NOT EXISTS login_challenges (
    id         VARCHAR(50) PRIMARY KEY,
    user_id    VARCHAR(50) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(255) UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_login_challenges_token_hash ON login_challenges(token_hash);