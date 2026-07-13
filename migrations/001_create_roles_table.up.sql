CREATE TABLE IF NOT EXISTS roles (
    id          VARCHAR(50) PRIMARY KEY,
    name        VARCHAR(50) UNIQUE NOT NULL,
    description TEXT,
    permissions TEXT[] NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO roles (id, name, description, permissions) VALUES
    ('admin', 'admin', 'Full system access',
        ARRAY['users:read', 'users:write', 'users:delete', 'roles:manage']),
    ('user', 'user', 'Standard user access',
        ARRAY['users:read'])
ON CONFLICT (id) DO NOTHING;