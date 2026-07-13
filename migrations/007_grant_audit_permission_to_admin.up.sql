UPDATE roles
SET permissions = array_append(permissions, 'audit:read')
WHERE id = 'admin' AND NOT ('audit:read' = ANY(permissions));