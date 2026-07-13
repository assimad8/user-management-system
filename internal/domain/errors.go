package domain

import "errors"

var (
	ErrUserNotFound       = errors.New("user not found")
	ErrUserAlreadyExists  = errors.New("user already exists")
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrUserNotActive      = errors.New("user account is not active")

	ErrInvalidEmail     = errors.New("invalid email format")
	ErrPasswordTooShort = errors.New("password must be at least 8 characters")
	ErrMissingName      = errors.New("first name and last name are required")
	ErrInvalidName      = errors.New("invalid first name or last name")
	ErrCannotDeleteSelf = errors.New("you cannot delete your own account")

	ErrRoleNotFound = errors.New("role not found")
	ErrUnauthorized = errors.New("unauthorized: missing permission")

	ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")

	ErrSetupAlreadyCompleted = errors.New("initial admin setup has already been completed")
	ErrInvalidSetupToken     = errors.New("invalid setup token")

	ErrInvalidResetToken = errors.New("invalid or expired reset token")

	ErrEmailNotVerified         = errors.New("email address has not been verified")
	ErrInvalidVerificationToken = errors.New("invalid or expired verification token")

	ErrRoleAlreadyExists = errors.New("role already exists")
	ErrRoleInUse         = errors.New("role cannot be deleted because it is still assigned to users")
	ErrProtectedRole     = errors.New("this role is protected and cannot bo modified or deleted")

	ErrAccountLocked = errors.New("account is temporarily locked due to too many failed login attempts")

	ErrTwoFactorRequired       = errors.New("two-factor authentication code required")
	ErrInvalidTwoFactorCode    = errors.New("invalid two-factor authentication code")
	ErrTwoFactorAlreadyEnabled = errors.New("two-factor authentication is already enabled")
	ErrTwoFactorNotEnabled     = errors.New("two-factor authentication is not enabled")
	ErrInvalidLoginChallenge   = errors.New("invalid or expired login challenge")

	ErrWebhookNotFound   = errors.New("webhook subscription not found")
	ErrInvalidWebhookURL = errors.New("invalid webhook URL")
	ErrInvalidEventType  = errors.New("invalid event type")
)
