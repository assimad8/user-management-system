package usecase

import (
	"context"
	"errors"
	"time"

	"manage/internal/domain"
)

type ResendVerificationRequest struct {
	Email string
}

type ResendVerificationUseCase struct {
	userRepo              UserRepository
	verificationTokenRepo EmailVerificationTokenRepository
	tokenHasher           TokenHasher
	idGen                 IDGenerator
	emailSender           EmailSender
	verificationLifetime  time.Duration
}

func NewResendVerificationUseCase(
	userRepo UserRepository,
	verificationTokenRepo EmailVerificationTokenRepository,
	tokenHasher TokenHasher,
	idGen IDGenerator,
	emailSender EmailSender,
	verificationLifetime time.Duration,
) *ResendVerificationUseCase {
	return &ResendVerificationUseCase{
		userRepo:              userRepo,
		verificationTokenRepo: verificationTokenRepo,
		tokenHasher:           tokenHasher,
		idGen:                 idGen,
		emailSender:           emailSender,
		verificationLifetime:  verificationLifetime,
	}
}

// Execute ALWAYS returns nil for "email not found" AND "already verified" —
// same enumeration-prevention principle as password reset. The handler
// shows one generic message regardless of which case actually happened,
// so an attacker can't use this endpoint to check who's registered or
// who's already verified.
func (uc *ResendVerificationUseCase) Execute(ctx context.Context, req ResendVerificationRequest) error {
	user, err := uc.userRepo.FindByEmail(ctx, req.Email)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			return nil
		}
		return err
	}

	if user.EmailVerified {
		return nil // nothing to do, but don't reveal that distinction to the caller
	}

	rawToken := uc.idGen.Generate() + uc.idGen.Generate()

	token := &EmailVerificationToken{
		ID:        uc.idGen.Generate(),
		UserID:    user.ID,
		TokenHash: uc.tokenHasher.Hash(rawToken),
		ExpiresAt: time.Now().Add(uc.verificationLifetime),
	}

	if err := uc.verificationTokenRepo.Save(ctx, token); err != nil {
		return err
	}

	_ = uc.emailSender.SendVerificationEmail(ctx, user.Email, rawToken)

	return nil
}
