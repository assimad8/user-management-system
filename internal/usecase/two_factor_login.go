package usecase

import (
	"context"
	"time"

	"manage/internal/domain"
)

type CompleteTwoFactorLoginRequest struct {
	LoginChallenge string
	Code           string
	UserAgent      string
	IPAddress      string
}

// TwoFactorLoginUseCase handles ONLY the second step of a 2FA login —
// exchanging a valid challenge + code for real tokens. Kept separate
// from UserAuthenticationUseCase since this step has entirely
// different inputs (no email/password at all) and a different
// identity proof (challenge token + TOTP, not credentials).
type TwoFactorLoginUseCase struct {
	userRepo           UserRepository
	loginChallengeRepo LoginChallengeRepository
	recoveryCodeRepo   RecoveryCodeRepository
	refreshTokenRepo   RefreshTokenRepository
	totpProvider       TOTPProvider
	tokenHasher        TokenHasher
	tokenGen           TokenGenerator
	idGen              IDGenerator
	refreshLifetime    time.Duration
}

func NewTwoFactorLoginUseCase(
	userRepo UserRepository,
	loginChallengeRepo LoginChallengeRepository,
	recoveryCodeRepo RecoveryCodeRepository,
	refreshTokenRepo RefreshTokenRepository,
	totpProvider TOTPProvider,
	tokenHasher TokenHasher,
	tokenGen TokenGenerator,
	idGen IDGenerator,
	refreshLifetime time.Duration,
) *TwoFactorLoginUseCase {
	return &TwoFactorLoginUseCase{
		userRepo: userRepo, loginChallengeRepo: loginChallengeRepo,
		recoveryCodeRepo: recoveryCodeRepo, refreshTokenRepo: refreshTokenRepo,
		totpProvider: totpProvider, tokenHasher: tokenHasher, tokenGen: tokenGen,
		idGen: idGen, refreshLifetime: refreshLifetime,
	}
}

func (uc *TwoFactorLoginUseCase) Complete(ctx context.Context, req CompleteTwoFactorLoginRequest) (*LoginResponse, error) {
	hash := uc.tokenHasher.Hash(req.LoginChallenge)

	challenge, err := uc.loginChallengeRepo.FindByHash(ctx, hash)
	if err != nil {
		return nil, domain.ErrInvalidLoginChallenge
	}
	if challenge.UsedAt != nil || time.Now().After(challenge.ExpiresAt) {
		return nil, domain.ErrInvalidLoginChallenge
	}

	user, err := uc.userRepo.FindByID(ctx, challenge.UserID)
	if err != nil {
		return nil, err
	}

	// Accept EITHER a live TOTP code OR a one-time recovery code —
	// whichever the user has available (phone in hand vs. phone lost).
	validCode := uc.totpProvider.Validate(req.Code, user.TwoFactorSecret)

	if !validCode {
		codeHash := uc.tokenHasher.Hash(req.Code)
		recovery, recErr := uc.recoveryCodeRepo.FindUnusedByHash(ctx, user.ID, codeHash)
		if recErr == nil {
			validCode = true
			_ = uc.recoveryCodeRepo.MarkUsed(ctx, recovery.ID) // burn it — single use
		}
	}

	if !validCode {
		return nil, domain.ErrInvalidTwoFactorCode
	}

	_ = uc.loginChallengeRepo.MarkUsed(ctx, challenge.ID)

	accessToken, err := uc.tokenGen.Generate(user.ID, user.Email)
	if err != nil {
		return nil, err
	}

	rawRefreshToken := uc.idGen.Generate() + uc.idGen.Generate()
	refreshToken := &RefreshToken{
		ID: uc.idGen.Generate(), UserID: user.ID,
		TokenHash: uc.tokenHasher.Hash(rawRefreshToken),
		ExpiresAt: time.Now().Add(uc.refreshLifetime),
		UserAgent: req.UserAgent, IPAddress: req.IPAddress,
	}
	if err := uc.refreshTokenRepo.Save(ctx, refreshToken); err != nil {
		return nil, err
	}

	user.RecordLogin()
	_ = uc.userRepo.Update(ctx, user)

	return &LoginResponse{
		AccessToken: accessToken, RefreshToken: rawRefreshToken,
		UserID: user.ID, Email: user.Email,
	}, nil
}
