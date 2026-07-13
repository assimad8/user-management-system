ALTER TABLE refresh_tokens
    DROP COLUMN IF EXISTS user_agent,
    DROP COLUMN IF EXISTS ip_address;