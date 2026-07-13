DROP TABLE IF EXISTS login_challenges;
DROP TABLE IF EXISTS two_factor_recovery_codes;

ALTER TABLE users
    DROP COLUMN IF EXISTS two_factor_enabled,
    DROP COLUMN IF EXISTS two_factor_secret;