UPDATE roles
SET permissions = array_remove(permissions, 'audit:read')
WHERE id = 'admin';