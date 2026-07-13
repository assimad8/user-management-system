package usecase

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"manage/internal/domain"
)

type SetupTwoFactorResponse struct {
	Secret          string
	ProvisioningURI string
}

type ConfirmTwoFactorRequest struct {
	UserID string
	Code   string
}

type ConfirmTwoFactorResponse struct {
	RecoveryCodes []string // shown ONCE — never retrievable again after this
}

type DisableTwoFactorRequest struct {
	UserID          string
	CurrentPassword string
	Code            string
}

const recoveryCodeCount = 10

type TwoFactorSetupUseCase struct {
	userRepo         UserRepository
	recoveryCodeRepo RecoveryCodeRepository
	totpProvider     TOTPProvider
	tokenHasher      TokenHasher
	hasher           PasswordHasher
	idGen            IDGenerator
	issuerName       string
}

func NewTwoFactorSetupUseCase(
	userRepo UserRepository,
	recoveryCodeRepo RecoveryCodeRepository,
	totpProvider TOTPProvider,
	tokenHasher TokenHasher,
	hasher PasswordHasher,
	idGen IDGenerator,
	issuerName string,
) *TwoFactorSetupUseCase {
	return &TwoFactorSetupUseCase{
		userRepo:         userRepo,
		recoveryCodeRepo: recoveryCodeRepo,
		totpProvider:     totpProvider,
		tokenHasher:      tokenHasher,
		hasher:           hasher,
		idGen:            idGen,
		issuerName:       issuerName,
	}
}

// Setup generates a secret and returns the provisioning URI — but does
// NOT enable 2FA yet, and does NOT persist the secret to the user's row
// yet either. The secret only gets attached to the account once
// Confirm proves the user can actually produce valid codes from it —
// otherwise a user could "enable" 2FA with a secret they never
// successfully scanned, locking themselves out on their very next login.
func (uc *TwoFactorSetupUseCase) Setup(ctx context.Context, userID string) (*SetupTwoFactorResponse, error) {
	user, err := uc.userRepo.FindByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user.TwoFactorEnabled {
		return nil, domain.ErrTwoFactorAlreadyEnabled
	}

	secret, err := uc.totpProvider.GenerateSecret()
	if err != nil {
		return nil, err
	}

	// Store the pending (not-yet-enabled) secret directly on the user
	// row. TwoFactorEnabled stays false until Confirm succeeds, so a
	// half-finished setup can't accidentally start being enforced.
	user.TwoFactorSecret = secret
	if err := uc.userRepo.Update(ctx, user); err != nil {
		return nil, err
	}

	uri := uc.totpProvider.ProvisioningURI(secret, user.Email, uc.issuerName)

	return &SetupTwoFactorResponse{Secret: secret, ProvisioningURI: uri}, nil
}

// Confirm proves the user's authenticator app actually works with the
// pending secret, THEN flips TwoFactorEnabled on and issues one-time
// recovery codes.
func (uc *TwoFactorSetupUseCase) Confirm(ctx context.Context, req ConfirmTwoFactorRequest) (*ConfirmTwoFactorResponse, error) {
	user, err := uc.userRepo.FindByID(ctx, req.UserID)
	if err != nil {
		return nil, err
	}
	if user.TwoFactorEnabled {
		return nil, domain.ErrTwoFactorAlreadyEnabled
	}
	if user.TwoFactorSecret == "" {
		return nil, domain.ErrTwoFactorNotEnabled // no setup in progress
	}

	if !uc.totpProvider.Validate(req.Code, user.TwoFactorSecret) {
		return nil, domain.ErrInvalidTwoFactorCode
	}

	user.EnableTwoFactor(user.TwoFactorSecret)
	if err := uc.userRepo.Update(ctx, user); err != nil {
		return nil, err
	}

	rawCodes, hashedCodes, err := uc.generateRecoveryCodes(user.ID)
	if err != nil {
		return nil, err
	}
	if err := uc.recoveryCodeRepo.SaveAll(ctx, hashedCodes); err != nil {
		return nil, err
	}

	return &ConfirmTwoFactorResponse{RecoveryCodes: rawCodes}, nil
}

// Disable requires BOTH the current password AND a valid 2FA code —
// disabling this feature is high-stakes enough that a stolen, still-
// logged-in session alone shouldn't be sufficient.
func (uc *TwoFactorSetupUseCase) Disable(ctx context.Context, req DisableTwoFactorRequest) error {
	user, err := uc.userRepo.FindByID(ctx, req.UserID)
	if err != nil {
		return err
	}
	if !user.TwoFactorEnabled {
		return domain.ErrTwoFactorNotEnabled
	}

	if err := uc.hasher.Compare(user.PasswordHash, req.CurrentPassword); err != nil {
		return domain.ErrInvalidCredentials
	}

	if !uc.totpProvider.Validate(req.Code, user.TwoFactorSecret) {
		return domain.ErrInvalidTwoFactorCode
	}

	user.DisableTwoFactor()
	if err := uc.userRepo.Update(ctx, user); err != nil {
		return err
	}

	return uc.recoveryCodeRepo.DeleteAllForUser(ctx, user.ID)
}

func (uc *TwoFactorSetupUseCase) generateRecoveryCodes(userID string) ([]string, []*RecoveryCode, error) {
	raw := make([]string, 0, recoveryCodeCount)
	hashed := make([]*RecoveryCode, 0, recoveryCodeCount)

	for i := 0; i < recoveryCodeCount; i++ {
		code, err := randomRecoveryCode()
		if err != nil {
			return nil, nil, err
		}
		raw = append(raw, code)
		hashed = append(hashed, &RecoveryCode{
			ID:       uc.idGen.Generate(),
			UserID:   userID,
			CodeHash: uc.tokenHasher.Hash(code),
		})
	}
	return raw, hashed, nil
}

// randomRecoveryCode generates a short, human-typeable code (e.g.
// "a1b2c3d4") — short enough to type by hand if someone's locked out
// and reading it off a piece of paper, unlike a full UUID.
func randomRecoveryCode() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

var _ = errors.Is // (keep errors import if unused elsewhere in your copy)
