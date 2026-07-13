UPDATE roles
SET permissions = array_append(permissions, 'webhooks:manage')
WHERE id = 'admin' AND NOT ('webhooks:manage' = ANY(permissions));