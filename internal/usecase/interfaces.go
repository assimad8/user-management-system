package usecase

import (
	"context"
	"manage/internal/domain"
	"time"
)

// TxManager lets a usecase run several repository calls atomically.
// Usecases depend on this interface only — never on *sql.DB or *sql.Tx
// directly — keeping them fully ignorant of which database (or whether
// SQL at all) sits behind the repositories that implement it.
type TxManager interface {
	Execute(ctx context.Context, fn func(ctx context.Context) error) error
}

// UserRepository defines the interface for user data access
type UserRepository interface {
	Save(ctx context.Context, user *domain.User) error
	FindByID(ctx context.Context, id string) (*domain.User, error)
	FindByEmail(ctx context.Context, email string) (*domain.User, error)
	Update(ctx context.Context, user *domain.User) error
	Delete(ctx context.Context, id string) error
	List(ctx context.Context, limit, offset int) ([]*domain.User, error)
	ExistsWithRole(ctx context.Context, roleID string) (bool, error)
	Count(ctx context.Context) (int, error)
	ListFiltered(ctx context.Context, filter domain.UserFilter, limit, offset int) ([]*domain.User, error)
	CountFiltered(ctx context.Context, filter domain.UserFilter) (int, error)
}

// RoleRepository defines the interface for role data access
type RoleRepository interface {
	Save(ctx context.Context, role *domain.Role) error
	FindByID(ctx context.Context, id string) (*domain.Role, error)
	FindByName(ctx context.Context, name string) (*domain.Role, error)
	Update(ctx context.Context, role *domain.Role) error
	Delete(ctx context.Context, id string) error
	List(ctx context.Context) ([]*domain.Role, error)
	CountUsersWithRole(ctx context.Context, roleID string) (int, error)
	Count(ctx context.Context) (int, error)
}

// PasswordHasher defines the interface for pasword hashing
type PasswordHasher interface {
	Hash(password string) (string, error)
	Compare(hashedPassword, password string) error
}

// TokenGenerator defines the interface for token generator
type TokenGenerator interface {
	Generate(userID string, email string) (string, error)
	Validate(token string) (userID string, err error)
}

// IDGenerator defines the interface for ID generation
type IDGenerator interface {
	Generate() string
}

// RefreshToken is the usecase-level respresentation of a stored refresh token
type RefreshToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	RevokedAt *time.Time
	UserAgent string
	IPAddress string
	CreatedAt time.Time
}

// RefreshTokenRepository is the contract the usecase layer needs for storing/looking up/revoking refresh tokens
type RefreshTokenRepository interface {
	Save(ctx context.Context, token *RefreshToken) error
	FindByHash(ctx context.Context, tokenHash string) (*RefreshToken, error)
	Revoke(ctx context.Context, id string) error
	RevokeAllForUser(ctx context.Context, userID string) error
	ListActiveForUser(ctx context.Context, userID string) ([]*RefreshToken, error)
}

type TokenHasher interface {
	Hash(token string) string
}

// PasswordResetToken is the usecase-level respresentation of a
// stored reset token, same pattern as refreshToken
type PasswordResetToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	UsedAt    *time.Time
}

type PasswordResetTokenRepository interface {
	Save(ctx context.Context, token *PasswordResetToken) error
	FindByHash(ctx context.Context, tokenHash string) (*PasswordResetToken, error)
	MarkUsed(ctx context.Context, id string) error
}

// EmailSender abstracts "notify the user somehow." A console-logging
// implementation is fine for local dev;swapping to SES/SenderGrid
// etc.later means writting one new implementation of this interface - zero changes to the usecase
type EmailSender interface {
	SendPassswordResetEmail(ctx context.Context, toEmail, resetToken string) error
	SendVerificationEmail(ctx context.Context, toEmail, verificationToken string) error // new
}

type EmailVerificationToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	UsedAt    *time.Time
}

type EmailVerificationTokenRepository interface {
	Save(ctx context.Context, token *EmailVerificationToken) error
	FindByHash(ctx context.Context, tokenHash string) (*EmailVerificationToken, error)
	MarkUsed(ctx context.Context, id string) error
}

// AuditLogEntry is what gets recorded for one action.
type AuditLogEntry struct {
	ID         string
	ActorID    string
	ActorEmail string
	Action     string
	TargetID   string
	TargetType string
	Details    string
	CreatedAt  time.Time
}

// AuditLogRepository is the persistence contract.
type AuditLogRepository interface {
	Save(ctx context.Context, entry *AuditLogEntry) error
	List(ctx context.Context, limit, offset int) ([]*AuditLogEntry, error)
	Count(ctx context.Context) (int, error)
}

// AuditLogger is a thin usecase-facing wrapper — usecases call
// Record(...) with just the pieces that matter to them (actor, action,
// target), and the ID/timestamp get filled in centrally. Keeping this
// separate from AuditLogRepository means a usecase never has to build
// an AuditLogEntry by hand or generate its own ID for it.
type AuditLogger interface {
	Record(ctx context.Context, actorID, actorEmail, action, targetID, targetType, details string) error
}

// TOTPProvider abstracts TOTP secret generation and code validation —
// the usecase layer never imports the otp library directly.
type TOTPProvider interface {
	GenerateSecret() (string, error)
	ProvisioningURI(secret, accountEmail, issuer string) string
	Validate(code, secret string) bool
}

type RecoveryCode struct {
	ID       string
	UserID   string
	CodeHash string
	UsedAt   *time.Time
}

type RecoveryCodeRepository interface {
	SaveAll(ctx context.Context, codes []*RecoveryCode) error
	FindUnusedByHash(ctx context.Context, userID, codeHash string) (*RecoveryCode, error)
	MarkUsed(ctx context.Context, id string) error
	DeleteAllForUser(ctx context.Context, userID string) error
}

type LoginChallenge struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	UsedAt    *time.Time
}

type LoginChallengeRepository interface {
	Save(ctx context.Context, challenge *LoginChallenge) error
	FindByHash(ctx context.Context, tokenHash string) (*LoginChallenge, error)
	MarkUsed(ctx context.Context, id string) error
}

// RevocationChecker lets the auth middleware ask "has this user been
// explicitly revoked since their current access token was issued?"
// Backed by Redis so revocation is visible instantly across every
// running instance of the app, not just the one that performed the
// deactivation.
type RevocationChecker interface {
	Revoke(ctx context.Context, userID string, ttl time.Duration) error
	IsRevoked(ctx context.Context, userID string) (bool, error)
	Unrevoke(ctx context.Context, userID string) error
}

type WebhookRepository interface {
	Save(ctx context.Context, sub *domain.WebhookSubscription) error
	FindByID(ctx context.Context, id string) (*domain.WebhookSubscription, error)
	Update(ctx context.Context, sub *domain.WebhookSubscription) error
	Delete(ctx context.Context, id string) error
	List(ctx context.Context, limit, offset int) ([]*domain.WebhookSubscription, error)
	Count(ctx context.Context) (int, error)
	// FindActiveSubscribers returns every active subscription that
	// wants a specific event — this is what the dispatcher calls each
	// time an event fires, so it only ever loads the relevant rows.
	FindActiveSubscribers(ctx context.Context, event domain.EventType) ([]*domain.WebhookSubscription, error)
}

type WebhookDeliveryLog struct {
	ID             string
	SubscriptionID string
	EventType      string
	Payload        string
	StatusCode     int
	Success        bool
	Attempt        int
	ErrorMessage   string
}

type WebhookDeliveryRepository interface {
	Save(ctx context.Context, log *WebhookDeliveryLog) error
	ListForSubscription(ctx context.Context, subscriptionID string, limit int) ([]*WebhookDeliveryLog, error)
}

// EventPublisher is what OTHER usecases (registration, admin management,
// etc.) depend on to announce that something happened. They never touch
// WebhookRepository or the HTTP delivery mechanism directly — Publish
// is fire-and-forget from their point of view, keeping webhook delivery
// completely decoupled from the business operation that triggered it.
type EventPublisher interface {
	Publish(ctx context.Context, event domain.Event)
}
