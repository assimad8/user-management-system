package usecase

import (
	"context"

	"manage/internal/domain"
)

type DeleteOwnAccountRequest struct {
	UserID          string
	CurrentPassword string
}

type SelfAccountDeletionUseCase struct {
	userRepo         UserRepository
	refreshTokenRepo RefreshTokenRepository
	hasher           PasswordHasher
}

func NewSelfAccountDeletionUseCase(
	userRepo UserRepository,
	refreshTokenRepo RefreshTokenRepository,
	hasher PasswordHasher,
) *SelfAccountDeletionUseCase {
	return &SelfAccountDeletionUseCase{
		userRepo: userRepo, refreshTokenRepo: refreshTokenRepo, hasher: hasher,
	}
}

func (uc *SelfAccountDeletionUseCase) Execute(ctx context.Context, req DeleteOwnAccountRequest) error {
	user, err := uc.userRepo.FindByID(ctx, req.UserID)
	if err != nil {
		return err
	}

	if err := uc.hasher.Compare(user.PasswordHash, req.CurrentPassword); err != nil {
		return domain.ErrInvalidCredentials
	}

	_ = uc.refreshTokenRepo.RevokeAllForUser(ctx, user.ID)

	return uc.userRepo.Delete(ctx, user.ID)
}
