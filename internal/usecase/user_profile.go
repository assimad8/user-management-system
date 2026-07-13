package usecase

import (
	"context"
	"time"
)

type GetUserProfileRequest struct {
	UserID string
}

type UserProfile struct {
	ID          string
	Email       string
	FirstName   string
	LastName    string
	FullName    string
	IsActive    bool
	Role        string
	CreatedAt   string
	UpdatedAt   string
	LastLoginAt *string
}

type UpdateUserProfileRequest struct {
	UserId    string
	FirstName string
	LastName  string
}

type UserProfileUseCase struct {
	userRepo UserRepository
	roleRepo RoleRepository
}

func NewUserProfileUseCase(userRepo UserRepository, roleRepo RoleRepository) *UserProfileUseCase {
	return &UserProfileUseCase{
		userRepo: userRepo,
		roleRepo: roleRepo,
	}
}

const timeFormat = time.RFC3339

func (u *UserProfileUseCase) GetProfile(ctx context.Context, req GetUserProfileRequest) (*UserProfile, error) {
	user, err := u.userRepo.FindByID(ctx, req.UserID)
	if err != nil {
		return nil, err
	}

	role, err := u.roleRepo.FindByID(ctx, user.RoleID)
	if err != nil {
		return nil, err
	}

	profile := &UserProfile{
		ID:        user.ID,
		Email:     user.Email,
		FirstName: user.FirstName,
		LastName:  user.LastName,
		FullName:  user.FullName(),
		IsActive:  user.IsActive,
		Role:      role.Name,
		CreatedAt: user.CreatedAt.Format(timeFormat),
		UpdatedAt: user.UpdatedAt.Format(timeFormat),
	}

	if user.LastLoginAt != nil {
		s := user.LastLoginAt.Format(timeFormat)
		profile.LastLoginAt = &s
	}

	return profile, nil
}

func (u *UserProfileUseCase) UpdateProfile(ctx context.Context, req UpdateUserProfileRequest) error {
	user, err := u.userRepo.FindByID(ctx, req.UserId)
	if err != nil {
		return err
	}

	if err := user.UpdateName(req.FirstName, req.LastName); err != nil {
		return err
	}
	return u.userRepo.Update(ctx, user)
}
