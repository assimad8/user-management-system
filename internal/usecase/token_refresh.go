package usecase

import (
	"context"
	"errors"
	"time"

	"manage/internal/domain"
)

type RefreshRequest struct {
	RefreshToken string
	UserAgent    string
	IPAddress    string
}

type RefreshResponse struct {
	AccessToken  string
	RefreshToken string
}

type LogoutRequest struct {
	RefreshToken string
}

type TokenRefreshUseCase struct {
	userRepo         UserRepository
	refreshTokenRepo RefreshTokenRepository
	tokenHasher      TokenHasher
	tokenGen         TokenGenerator
	idGen            IDGenerator
	refreshLifetime  time.Duration
}

func NewTokenRefreshUseCase(
	userRepo UserRepository,
	refreshTokenRepo RefreshTokenRepository,
	tokenHasher TokenHasher,
	tokenGen TokenGenerator,
	idGen IDGenerator,
	refreshLifetime time.Duration,
) *TokenRefreshUseCase {
	return &TokenRefreshUseCase{
		userRepo:         userRepo,
		refreshTokenRepo: refreshTokenRepo,
		tokenHasher:      tokenHasher,
		tokenGen:         tokenGen,
		idGen:            idGen,
		refreshLifetime:  refreshLifetime,
	}
}

// Execute validates the presented refresh token, then ROTATES it:
// the old one is revoked and a brand new access+refresh pair is issued.
// If a stolen refresh token is ever used by an attacker, the legitimate
// user's next refresh attempt will fail (their token was already
// consumed), which is a detectable signal — not silent.
func (uc *TokenRefreshUseCase) Execute(ctx context.Context, req RefreshRequest) (*RefreshResponse, error) {
	hash := uc.tokenHasher.Hash(req.RefreshToken)

	stored, err := uc.refreshTokenRepo.FindByHash(ctx, hash)
	if err != nil {
		return nil, domain.ErrInvalidRefreshToken
	}

	if stored.RevokedAt != nil || time.Now().After(stored.ExpiresAt) {
		return nil, domain.ErrInvalidRefreshToken
	}

	user, err := uc.userRepo.FindByID(ctx, stored.UserID)
	if err != nil {
		return nil, err
	}
	if !user.IsActive {
		return nil, domain.ErrUserNotActive
	}

	// Rotate: revoke the one just used, issue a fresh pair.
	if err := uc.refreshTokenRepo.Revoke(ctx, stored.ID); err != nil {
		return nil, err
	}

	newAccessToken, err := uc.tokenGen.Generate(user.ID, user.Email)
	if err != nil {
		return nil, err
	}

	rawRefreshToken := uc.idGen.Generate() + uc.idGen.Generate()
	newToken := &RefreshToken{
		ID:        uc.idGen.Generate(),
		UserID:    user.ID,
		TokenHash: uc.tokenHasher.Hash(rawRefreshToken),
		ExpiresAt: time.Now().Add(uc.refreshLifetime),
		UserAgent: req.UserAgent,
		IPAddress: req.IPAddress,
	}
	if err := uc.refreshTokenRepo.Save(ctx, newToken); err != nil {
		return nil, err
	}

	return &RefreshResponse{AccessToken: newAccessToken, RefreshToken: rawRefreshToken}, nil
}

// Logout revokes a single refresh token — the device/session that
// presents this token can no longer refresh, but other logged-in
// devices for the same user are unaffected. (RevokeAllForUser, wired
// up but not called here, is available for a "log out everywhere" flow.)
func (uc *TokenRefreshUseCase) Logout(ctx context.Context, req LogoutRequest) error {
	hash := uc.tokenHasher.Hash(req.RefreshToken)

	stored, err := uc.refreshTokenRepo.FindByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidRefreshToken) {
			return nil // already invalid/gone — logout is idempotent, not an error
		}
		return err
	}

	return uc.refreshTokenRepo.Revoke(ctx, stored.ID)
}
