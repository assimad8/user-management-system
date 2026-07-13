package usecase

import (
	"context"

	"manage/internal/domain"
)

type ChangePasswordRequest struct {
	UserID          string
	CurrentPassword string
	NewPassword     string
}
type ChangePasswordUseCase struct {
	userRepo         UserRepository
	refreshTokenRepo RefreshTokenRepository
	hasher           PasswordHasher
}

func NewChangePasswordUseCase(
	userRepo UserRepository,
	refreshTokenRepo RefreshTokenRepository,
	hasher PasswordHasher,
) *ChangePasswordUseCase {
	return &ChangePasswordUseCase{
		userRepo:         userRepo,
		refreshTokenRepo: refreshTokenRepo,
		hasher:           hasher,
	}
}

func (uc *ChangePasswordUseCase) Execute(ctx context.Context, req ChangePasswordRequest) error {
	if len(req.NewPassword) < 8 {
		return domain.ErrPasswordTooShort
	}

	user, err := uc.userRepo.FindByID(ctx, req.UserID)
	if err != nil {
		return err
	}

	// Require the CURRENT password even though the caller is already
	// authenticated via JWT — this guards against the scenario where
	// someone gets temporary access to a logged-in device/browser tab
	// but doesn't know the actual password; without this check they
	// could silently take over the account by just changing the password.
	if err := uc.hasher.Compare(user.PasswordHash, req.CurrentPassword); err != nil {
		return domain.ErrInvalidCredentials
	}

	newHash, err := uc.hasher.Hash(req.NewPassword)
	if err != nil {
		return err
	}
	user.PasswordHash = newHash

	if err := uc.userRepo.Update(ctx, user); err != nil {
		return err
	}
	// Same reasoning as password reset: a password change should
	// invalidate all existing sessions, not just leave old refresh
	// tokens quietly still valid.
	return uc.refreshTokenRepo.RevokeAllForUser(ctx, user.ID)
}
