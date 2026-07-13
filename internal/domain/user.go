package domain

import (
	"regexp"
	"time"
)

const (
	maxFailedLoginAttemps = 5
	lockoutDuration       = 15 * time.Minute
)

var (
	emailPattern   = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	htmlTagPattern = regexp.MustCompile(`[<>]`)
)

// User respresents  user in the system
type User struct {
	ID                  string
	Email               string
	PasswordHash        string
	FirstName           string
	LastName            string
	RoleID              string
	IsActive            bool
	EmailVerified       bool
	EmailVerifiedAt     *time.Time
	FailedLoginAttempts int
	TwoFactorEnabled    bool
	TwoFactorSecret     string
	LockedUntil         *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
	LastLoginAt         *time.Time
}

type UserFilter struct {
	RoleID   string
	IsActive *bool
	Search   string
}

// NewUser creates a new user with validation
func NewUser(email, firstName, lastName string) (*User, error) {
	now := time.Now()
	user := &User{
		Email:         email,
		FirstName:     firstName,
		LastName:      lastName,
		IsActive:      true,
		EmailVerified: false,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if err := user.Validate(); err != nil {
		return nil, err
	}
	return user, nil
}

func (u *User) Validate() error {
	if !emailPattern.MatchString(u.Email) {
		return ErrInvalidEmail
	}
	if u.FirstName == "" || u.LastName == "" {
		return ErrMissingName
	}
	return nil
}

func (u *User) FullName() string {
	return u.FirstName + " " + u.LastName
}
func (u *User) Deactivate() {
	u.IsActive = false
	u.UpdatedAt = time.Now()
}
func (u *User) Activate() {
	u.IsActive = true
	u.UpdatedAt = time.Now()
}
func (u *User) RecordLogin() {
	now := time.Now()
	u.LastLoginAt = &now
	u.UpdatedAt = now
}

func (u *User) UpdateName(firstName, lastName string) error {
	if firstName != "" {
		u.FirstName = firstName
	}
	if lastName != "" {
		u.LastName = lastName
	}
	if htmlTagPattern.MatchString(u.FirstName) || htmlTagPattern.MatchString(u.LastName) {
		return ErrInvalidName
	}
	u.UpdatedAt = time.Now()
	return u.Validate()
}

func (u *User) VerifyEmail() {
	now := time.Now()
	u.EmailVerified = true
	u.EmailVerifiedAt = &now
	u.UpdatedAt = now
}

func (u *User) IsLocked() bool {
	return u.LockedUntil != nil && time.Now().Before(*u.LockedUntil)
}
func (u *User) RecordFailedLogin() (justLocked bool) {
	u.FailedLoginAttempts++
	u.UpdatedAt = time.Now()

	if u.FailedLoginAttempts >= maxFailedLoginAttemps && !u.IsLocked() {
		lockUntil := time.Now().Add(lockoutDuration)
		u.LockedUntil = &lockUntil
		return true
	}
	return false
}

func (u *User) ResetFailedLogins() {
	u.FailedLoginAttempts = 0
	u.LockedUntil = nil
	u.UpdatedAt = time.Now()
}
func (u *User) EnableTwoFactor(secret string) {
	u.TwoFactorSecret = secret
	u.TwoFactorEnabled = true
	u.UpdatedAt = time.Now()
}
func (u *User) DisableTwoFactor() {
	u.TwoFactorSecret = ""
	u.TwoFactorEnabled = false
	u.UpdatedAt = time.Now()
}
