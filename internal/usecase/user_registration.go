package usecase

import (
	"context"
	"errors"
	"time"

	"manage/internal/domain"
)

// RegisterUserRequest represents user registration input
type RegisterUserRequest struct {
	Email     string
	Password  string
	FirstName string
	LastName  string
}

// RegisterUserResponse represents user registration response
type RegisterUserResponse struct {
	UserID string
	Email  string
}

// UserRegistrationUseCase handle user registration
type UserRegistrationUseCase struct {
	userRepo              UserRepository
	roleRepo              RoleRepository
	eventPublisher        EventPublisher
	verificationTokenRepo EmailVerificationTokenRepository
	txManager             TxManager
	hasher                PasswordHasher
	tokenHasher           TokenHasher
	idGen                 IDGenerator
	emailSender           EmailSender
	verificationLifetime  time.Duration
}

// NewUserRegistrationUseCase creates a new user registration use case
func NewUserRegistrationUseCase(
	userRepo UserRepository,
	roleRepo RoleRepository,
	eventPublisher EventPublisher,
	verificationTokenRepo EmailVerificationTokenRepository,
	txManager TxManager,
	hasher PasswordHasher,
	tokenHasher TokenHasher,
	idGen IDGenerator,
	emailSender EmailSender,
	verificationLifetime time.Duration,
) *UserRegistrationUseCase {
	return &UserRegistrationUseCase{
		userRepo:              userRepo,
		roleRepo:              roleRepo,
		eventPublisher:        eventPublisher,
		verificationTokenRepo: verificationTokenRepo,
		txManager:             txManager,
		hasher:                hasher,
		tokenHasher:           tokenHasher,
		idGen:                 idGen,
		emailSender:           emailSender,
		verificationLifetime:  verificationLifetime,
	}
}

func (uc *UserRegistrationUseCase) Execute(ctx context.Context, req RegisterUserRequest) (*RegisterUserResponse, error) {
	// validate password length
	if len(req.Password) < 8 {
		return nil, domain.ErrPasswordTooShort
	}

	// check if user already exists
	existingUser, err := uc.userRepo.FindByEmail(ctx, req.Email)
	if err != nil && !errors.Is(err, domain.ErrUserNotFound) {
		return nil, err
	}
	if existingUser != nil {
		return nil, domain.ErrUserAlreadyExists
	}

	// create new user
	user, err := domain.NewUser(req.Email, req.FirstName, req.LastName)
	if err != nil {
		return nil, err
	}

	// Generate unique ID
	user.ID = uc.idGen.Generate()

	// hash password
	hashedPassword, err := uc.hasher.Hash(req.Password)
	if err != nil {
		return nil, err
	}
	user.PasswordHash = hashedPassword

	// Assgin default Role
	defaultRole, err := uc.roleRepo.FindByName(ctx, "user")
	if err != nil {
		return nil, err
	}

	user.RoleID = defaultRole.ID

	rawToken := uc.idGen.Generate() + uc.idGen.Generate()
	verificationToken := &EmailVerificationToken{
		ID:        uc.idGen.Generate(),
		UserID:    user.ID,
		TokenHash: uc.tokenHasher.Hash(rawToken),
		ExpiresAt: time.Now().Add(uc.verificationLifetime),
	}
	// Both writes succeed together or neither does — no more risk of a
	// user existing with zero way to ever verify their account because
	// the second write happened to fail after the first one landed.
	err = uc.txManager.Execute(ctx, func(txCtx context.Context) error {
		if err := uc.userRepo.Save(txCtx, user); err != nil {
			return err
		}
		return uc.verificationTokenRepo.Save(txCtx, verificationToken)
	})
	if err != nil {
		return nil, err
	}

	// Sending the actual email happens OUTSIDE the transaction, on
	// purpose — an external email provider can't be rolled back by a
	// database transaction anyway, and a flaky provider shouldn't be
	// able to fail an otherwise fully-persisted registration.
	_ = uc.emailSender.SendVerificationEmail(ctx, user.Email, rawToken)
	uc.eventPublisher.Publish(ctx, domain.Event{
		Type:       domain.EventUserRegistered,
		Data:       map[string]any{"user_id": user.ID, "email": user.Email},
		OccurredAt: time.Now(),
	})
	return &RegisterUserResponse{
		UserID: user.ID,
		Email:  user.Email,
	}, nil
}
