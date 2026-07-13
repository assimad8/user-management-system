package usecase

import (
	"context"
	"errors"
	"time"

	"manage/internal/domain"
)

type RequestPasswordResetRequest struct {
	Email string
}
type ConfirmPasswordResetRequest struct {
	Token       string
	NewPassword string
}

type PasswordResetUseCase struct {
	userRepo         UserRepository
	resetTokenRepo   PasswordResetTokenRepository
	refreshTokenRepo RefreshTokenRepository
	tokenHasher      TokenHasher
	hasher           PasswordHasher
	idGen            IDGenerator
	emailSender      EmailSender
	resetLifetime    time.Duration
}

func NewPasswordResetUseCase(
	userRepo UserRepository,
	resetTokenRepo PasswordResetTokenRepository,
	refreshTokenRepo RefreshTokenRepository,
	tokenHasher TokenHasher,
	hasher PasswordHasher,
	idGen IDGenerator,
	emailSender EmailSender,
	resetLifetime time.Duration,
) *PasswordResetUseCase {
	return &PasswordResetUseCase{
		userRepo:         userRepo,
		resetTokenRepo:   resetTokenRepo,
		refreshTokenRepo: refreshTokenRepo,
		tokenHasher:      tokenHasher,
		hasher:           hasher,
		idGen:            idGen,
		emailSender:      emailSender,
		resetLifetime:    resetLifetime,
	}
}

// RequestReset ALWAYS returns nil on the "email not found" case
// the handler will show the same generic success message either way.
// This is deliberate: revealing "no account with that email" lets
// an attacker enumerate registerd users one guess at a time
func (uc *PasswordResetUseCase) RequestReset(ctx context.Context, req RequestPasswordResetRequest) error {
	user, err := uc.userRepo.FindByEmail(ctx, req.Email)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			// silently succeed
			return nil
		}
		return err
	}

	rawToken := uc.idGen.Generate() + uc.idGen.Generate()

	token := &PasswordResetToken{
		ID:        uc.idGen.Generate(),
		UserID:    user.ID,
		TokenHash: uc.tokenHasher.Hash(rawToken),
		ExpiresAt: time.Now().Add(uc.resetLifetime),
	}

	if err := uc.resetTokenRepo.Save(ctx, token); err != nil {
		return err
	}

	_ = uc.emailSender.SendPassswordResetEmail(ctx, req.Email, rawToken)

	return nil
}

func (uc *PasswordResetUseCase) ConfirmReset(ctx context.Context, req ConfirmPasswordResetRequest) error {
	if len(req.NewPassword) < 8 {
		return domain.ErrPasswordTooShort
	}
	hash := uc.tokenHasher.Hash(req.Token)

	stored, err := uc.resetTokenRepo.FindByHash(ctx, hash)
	if err != nil {
		return domain.ErrInvalidResetToken
	}

	if stored.UsedAt != nil || time.Now().After(stored.ExpiresAt) {
		return domain.ErrInvalidResetToken
	}

	user, err := uc.userRepo.FindByID(ctx, stored.UserID)
	if err != nil {
		return err
	}

	newHash, err := uc.hasher.Hash(req.NewPassword)
	if err != nil {
		return err
	}

	user.PasswordHash = newHash
	if err := uc.userRepo.Update(ctx, user); err != nil {
		return err
	}
	// Mark used AFTER the password update succeeds — if Update failed,
	// we want the token to still be valid so the user can retry with
	// the same link instead of being locked out by a transient DB error.
	if err := uc.resetTokenRepo.MarkUsed(ctx, stored.ID); err != nil {
		return err
	}

	return uc.refreshTokenRepo.RevokeAllForUser(ctx, user.ID)
}
