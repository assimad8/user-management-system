package usecase

import (
	"context"
	"manage/internal/domain"
)

type AuthorizationUseCase struct {
	userRepo UserRepository
	roleRepo RoleRepository
}

func NewAuthorizationUseCase(userRepo UserRepository, roleRepo RoleRepository) *AuthorizationUseCase {
	return &AuthorizationUseCase{
		userRepo: userRepo,
		roleRepo: roleRepo,
	}
}

func (uc *AuthorizationUseCase) HasPermission(ctx context.Context, userID string, permission domain.Permission) (bool, error) {
	user, err := uc.userRepo.FindByID(ctx, userID)
	if err != nil {
		return false, err
	}

	role, err := uc.roleRepo.FindByID(ctx, user.RoleID)
	if err != nil {
		return false, err
	}
	return role.HasPermission(permission), nil
}
