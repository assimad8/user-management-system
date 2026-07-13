package domain

import (
	"slices"
	"time"
)

// Permission represents a permission in the system
type Permission string

const (
	PermissionReadUsers      Permission = "users:read"
	PermissionWriteUsers     Permission = "users:write"
	PermissionDeleteUsers    Permission = "users:delete"
	PermissionManageRoles    Permission = "roles:manage"
	PermissionReadAuditLog   Permission = "audit:read"
	PermissionManageWebhooks Permission = "webhooks:manage"
)

// Role represents a user role
type Role struct {
	ID          string
	Name        string
	Description string
	Permissions []Permission
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// HasPermission checks if role has a specific permission
func (u *Role) HasPermission(p Permission) bool {
	return slices.Contains(u.Permissions, p)
}

func IsProtectedRoleID(id string) bool {
	return id == RoleIDAdmin || id == RoleIDUser
}

// Common roles
var (
	RoleAdmin = &Role{
		ID:   RoleIDAdmin,
		Name: "Administrator",
		Permissions: []Permission{
			PermissionReadUsers,
			PermissionWriteUsers,
			PermissionDeleteUsers,
			PermissionManageRoles,
		},
	}
	RoleUser = &Role{
		ID:   RoleIDUser,
		Name: "user",
		Permissions: []Permission{
			PermissionReadUsers,
		},
	}
)

const (
	RoleIDAdmin = "admin"
	RoleIDUser  = "user"
)
