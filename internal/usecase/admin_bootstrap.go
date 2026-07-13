package usecase

import (
	"context"
	"time"

	"manage/internal/domain"
)

type BootstrapAdminRequest struct {
	Email      string
	Password   string
	FirstName  string
	LastName   string
	SetupToken string
}

type BootstrapAdminResponse struct {
	UserID string
	Email  string
}

// AdminBootstrapUseCase creates the very first admin account. It's kept
// entirely separate from UserRegistrationUseCase — registration always
// assigns the default "user" role and never lets a caller choose their
// own role (that would be a privilege escalation bug), so bootstrap
// needs its own, more restricted, one-time path.
type AdminBootstrapUseCase struct {
	userRepo   UserRepository
	roleRepo   RoleRepository
	hasher     PasswordHasher
	idGen      IDGenerator
	setupToken string
}

func NewAdminBootstrapUseCase(
	userRepo UserRepository,
	roleRepo RoleRepository,
	hasher PasswordHasher,
	idGen IDGenerator,
	setupToken string,
) *AdminBootstrapUseCase {
	return &AdminBootstrapUseCase{
		userRepo:   userRepo,
		roleRepo:   roleRepo,
		hasher:     hasher,
		idGen:      idGen,
		setupToken: setupToken,
	}
}

func (uc *AdminBootstrapUseCase) Execute(ctx context.Context, req BootstrapAdminRequest) (*BootstrapAdminResponse, error) {
	// Constant-time-ish check isn't critical here (this isn't a
	// per-request auth check happening thousands of times a second),
	// but the token check happens BEFORE the admin-exists check so that
	// an attacker without the token can't even use response timing/
	// behavior to learn whether setup has already run.
	if uc.setupToken == "" || req.SetupToken != uc.setupToken {
		return nil, domain.ErrInvalidSetupToken
	}

	adminExists, err := uc.userRepo.ExistsWithRole(ctx, domain.RoleIDAdmin)
	if err != nil {
		return nil, err
	}
	if adminExists {
		return nil, domain.ErrSetupAlreadyCompleted
	}

	if len(req.Password) < 8 {
		return nil, domain.ErrPasswordTooShort
	}

	user, err := domain.NewUser(req.Email, req.FirstName, req.LastName)
	if err != nil {
		return nil, err
	}

	existing, err := uc.userRepo.FindByEmail(ctx, req.Email)
	if err != nil && err != domain.ErrUserNotFound {
		return nil, err
	}
	if existing != nil {
		return nil, domain.ErrUserAlreadyExists
	}

	user.ID = uc.idGen.Generate()

	hashedPassword, err := uc.hasher.Hash(req.Password)
	if err != nil {
		return nil, err
	}
	user.PasswordHash = hashedPassword

	adminRole, err := uc.roleRepo.FindByID(ctx, domain.RoleIDAdmin)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	user.RoleID = adminRole.ID
	user.EmailVerified = true
	user.EmailVerifiedAt = &now

	if err := uc.userRepo.Save(ctx, user); err != nil {
		return nil, err
	}

	return &BootstrapAdminResponse{UserID: user.ID, Email: user.Email}, nil
}
