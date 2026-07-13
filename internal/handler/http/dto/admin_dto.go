package dto

type AdminUserSummaryResponse struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	FullName  string `json:"full_name"`
	Role      string `json:"role"`
	IsActive  bool   `json:"is_active"`
	CreatedAt string `json:"created_at"`
}

type AdminUserDetailResponse struct {
	ID                  string  `json:"id"`
	Email               string  `json:"email"`
	FirstName           string  `json:"first_name"`
	LastName            string  `json:"last_name"`
	Role                string  `json:"role"`
	RoleID              string  `json:"role_id"`
	IsActive            bool    `json:"is_active"`
	EmailVerified       bool    `json:"email_verified"`
	FailedLoginAttempts int     `json:"failed_login_attempts"`
	IsLocked            bool    `json:"is_locked"`
	CreatedAt           string  `json:"created_at"`
	UpdatedAt           string  `json:"updated_at"`
	LastLoginAt         *string `json:"last_login_at,omitempty"`
}

type CreateUserRequest struct {
	Email     string `json:"email"`
	Password  string `json:"password"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	RoleID    string `json:"role_id"`
}

type CreateUserResponse struct {
	UserID string `json:"user_id"`
	Email  string `json:"email"`
}

// UpdateUserRequest fields are all pointers so JSON decoding correctly
// distinguishes "field omitted" (nil) from "field explicitly set to
// its zero value" (non-nil pointer to "" / false). Fields NOT listed
// here (id, created_at, password_hash, etc.) have no way to be sent
// through this DTO at all — they're simply not fields on this struct.
type UpdateUserRequest struct {
	Email         *string `json:"email"`
	FirstName     *string `json:"first_name"`
	LastName      *string `json:"last_name"`
	RoleID        *string `json:"role_id"`
	IsActive      *bool   `json:"is_active"`
	EmailVerified *bool   `json:"email_verified"`
}

type ChangeUserRoleRequest struct {
	RoleID string `json:"role_id"`
}

type AuditLogEntryResponse struct {
	ID         string `json:"id"`
	ActorID    string `json:"actor_id"`
	ActorEmail string `json:"actor_email"`
	Action     string `json:"action"`
	TargetID   string `json:"target_id,omitempty"`
	TargetType string `json:"target_type,omitempty"`
	Details    string `json:"details,omitempty"`
	CreatedAt  string `json:"created_at"`
}
