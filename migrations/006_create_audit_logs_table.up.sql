CREATE TABLE IF NOT EXISTS audit_logs (
    id           VARCHAR(50) PRIMARY KEY,
    actor_id     VARCHAR(50) REFERENCES users(id) ON DELETE SET NULL,
    actor_email  VARCHAR(255) NOT NULL,
    action       VARCHAR(100) NOT NULL,
    target_id    VARCHAR(50),
    target_type  VARCHAR(50),
    details      TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_id ON audit_logs(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);