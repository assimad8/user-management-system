package usecase

import (
	"context"
	"errors"
	"time"

	"manage/internal/domain"
)

const dummyPasswordHash = "$2a$10$CwTycUXWue0Thq9StjUM0uJ8Q5FEQe3JJPvPTHFDe0/QpRuNn0hVK"

type LoginRequest struct {
	Email     string
	Password  string
	UserAgent string
	IPAddress string
}

type LoginResponse struct {
	AccessToken       string
	RefreshToken      string
	UserID            string
	Email             string
	RequiresTwoFactor bool
	LoginChallenge    string
}

type UserAuthenticationUseCase struct {
	userRepo            UserRepository
	refreshTokenRepo    RefreshTokenRepository
	loginChallengeRepo  LoginChallengeRepository
	revokationChecker   RevocationChecker
	hasher              PasswordHasher
	tokenHasher         TokenHasher
	tokenGen            TokenGenerator
	idGen               IDGenerator
	refreshLifetime     time.Duration
	challengeLifetime   time.Duration
	accessTokenLifetime time.Duration
}

func NewUserAuthenticationUseCase(
	userRepo UserRepository,
	refreshTokenRepo RefreshTokenRepository,
	loginChallengeRepo LoginChallengeRepository,
	revokationChecker RevocationChecker,
	hasher PasswordHasher,
	tokenHasher TokenHasher,
	tokenGen TokenGenerator,
	idGen IDGenerator,
	refreshLifetime time.Duration,
	challengeLifetime time.Duration,
	accessTokenLifetime time.Duration,
) *UserAuthenticationUseCase {
	return &UserAuthenticationUseCase{
		userRepo: userRepo, refreshTokenRepo: refreshTokenRepo,
		loginChallengeRepo: loginChallengeRepo, revokationChecker: revokationChecker, hasher: hasher,
		tokenHasher: tokenHasher, tokenGen: tokenGen, idGen: idGen,
		refreshLifetime: refreshLifetime, challengeLifetime: challengeLifetime,
		accessTokenLifetime: accessTokenLifetime,
	}
}

func (uc *UserAuthenticationUseCase) Execute(ctx context.Context, req LoginRequest) (*LoginResponse, error) {
	user, err := uc.userRepo.FindByEmail(ctx, req.Email)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			_ = uc.hasher.Compare(dummyPasswordHash, req.Password)
			return nil, domain.ErrInvalidCredentials
		}
		return nil, err
	}

	if !user.IsActive {
		return nil, domain.ErrUserNotActive
	}
	if !user.EmailVerified {
		return nil, domain.ErrEmailNotVerified
	}
	if user.IsLocked() {
		return nil, domain.ErrAccountLocked
	}

	if err := uc.hasher.Compare(user.PasswordHash, req.Password); err != nil {
		justLocked := user.RecordFailedLogin()
		_ = uc.userRepo.Update(ctx, user)
		if justLocked {
			_ = uc.revokationChecker.Revoke(ctx, user.ID, uc.accessTokenLifetime)
			return nil, domain.ErrAccountLocked
		}
		return nil, domain.ErrInvalidCredentials
	}

	user.ResetFailedLogins()

	// Password is correct. If 2FA is enabled, STOP here — don't issue
	// real tokens yet. Instead, hand back an opaque challenge the
	// client must exchange (along with a TOTP/recovery code) at
	// POST /login/2fa for the actual tokens.
	if user.TwoFactorEnabled {
		_ = uc.userRepo.Update(ctx, user) // persist the ResetFailedLogins() above

		rawChallenge := uc.idGen.Generate() + uc.idGen.Generate()
		challenge := &LoginChallenge{
			ID:        uc.idGen.Generate(),
			UserID:    user.ID,
			TokenHash: uc.tokenHasher.Hash(rawChallenge),
			ExpiresAt: time.Now().Add(uc.challengeLifetime),
		}
		if err := uc.loginChallengeRepo.Save(ctx, challenge); err != nil {
			return nil, err
		}

		return &LoginResponse{RequiresTwoFactor: true, LoginChallenge: rawChallenge}, nil
	}

	accessToken, err := uc.tokenGen.Generate(user.ID, user.Email)
	if err != nil {
		return nil, err
	}
	refreshToken, err := uc.issueRefreshToken(ctx, user.ID, req.UserAgent, req.IPAddress)
	if err != nil {
		return nil, err
	}

	user.RecordLogin()
	_ = uc.userRepo.Update(ctx, user)

	return &LoginResponse{
		AccessToken: accessToken, RefreshToken: refreshToken,
		UserID: user.ID, Email: user.Email,
	}, nil
}

// issueRefreshToken generates a random opaque token, stores its HASH
// (never the raw value), and returns the raw value to hand back to the
// client. This is the only place the raw token exists outside the
// client's hands — even our own database never sees it.
func (uc *UserAuthenticationUseCase) issueRefreshToken(ctx context.Context, userID string, userAgent, ipAddress string) (string, error) {
	rawToken := uc.idGen.Generate() + uc.idGen.Generate() // extra entropy, two UUIDs concatenated

	token := &RefreshToken{
		ID:        uc.idGen.Generate(),
		UserID:    userID,
		TokenHash: uc.tokenHasher.Hash(rawToken),
		ExpiresAt: time.Now().Add(uc.refreshLifetime),
		UserAgent: userAgent,
		IPAddress: ipAddress,
	}

	if err := uc.refreshTokenRepo.Save(ctx, token); err != nil {
		return "", err
	}

	return rawToken, nil
}
