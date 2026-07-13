package usecase

import (
	"context"
	"time"

	"manage/internal/domain"
)

type ConfirmEmailVerificationRequest struct {
	Token string
}

type EmailVerificationUseCase struct {
	userRepo              UserRepository
	verificationTokenRepo EmailVerificationTokenRepository
	tokenHasher           TokenHasher
}

func NewEmailVerificationUseCase(
	userRepo UserRepository,
	verificationTokenRepo EmailVerificationTokenRepository,
	tokenHasher TokenHasher,
) *EmailVerificationUseCase {
	return &EmailVerificationUseCase{
		userRepo:              userRepo,
		verificationTokenRepo: verificationTokenRepo,
		tokenHasher:           tokenHasher,
	}
}

func (uc *EmailVerificationUseCase) Confirm(ctx context.Context, req ConfirmEmailVerificationRequest) error {
	hash := uc.tokenHasher.Hash(req.Token)

	stored, err := uc.verificationTokenRepo.FindByHash(ctx, hash)
	if err != nil {
		return domain.ErrInvalidVerificationToken
	}

	if stored.UsedAt != nil || time.Now().After(stored.ExpiresAt) {
		return domain.ErrInvalidVerificationToken
	}

	user, err := uc.userRepo.FindByID(ctx, stored.UserID)
	if err != nil {
		return err
	}

	user.VerifyEmail()
	if err := uc.userRepo.Update(ctx, user); err != nil {
		return err
	}

	return uc.verificationTokenRepo.MarkUsed(ctx, stored.ID)
}
