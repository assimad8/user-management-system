package usecase_test

import (
	"context"
	"testing"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

func newAuthUseCase(userRepo *fakeUserRepo, refreshRepo *fakeRefreshTokenRepo, challengeRepo usecase.LoginChallengeRepository) *usecase.UserAuthenticationUseCase {
	return usecase.NewUserAuthenticationUseCase(
		userRepo, refreshRepo, challengeRepo, &FakeRevocationChecker{},
		fakeHasher{}, fakeTokenHasher{}, fakeTokenGen{}, &fakeIDGen{},
		time.Hour, 5*time.Minute, 5*time.Minute,
	)
}

type fakeLoginChallengeRepo struct {
	byHash map[string]*usecase.LoginChallenge
}

func newFakeLoginChallengeRepo() *fakeLoginChallengeRepo {
	return &fakeLoginChallengeRepo{byHash: make(map[string]*usecase.LoginChallenge)}
}
func (f *fakeLoginChallengeRepo) Save(ctx context.Context, c *usecase.LoginChallenge) error {
	f.byHash[c.TokenHash] = c
	return nil
}
func (f *fakeLoginChallengeRepo) FindByHash(ctx context.Context, hash string) (*usecase.LoginChallenge, error) {
	if c, ok := f.byHash[hash]; ok {
		return c, nil
	}
	return nil, domain.ErrInvalidLoginChallenge
}
func (f *fakeLoginChallengeRepo) MarkUsed(ctx context.Context, id string) error { return nil }

func TestLogin_Success(t *testing.T) {
	userRepo := newFakeUserRepo()
	userRepo.put(newVerifiedActiveUser("u1", "jane@test.com", "password123"))

	uc := newAuthUseCase(userRepo, newFakeRefreshTokenRepo(), newFakeLoginChallengeRepo())

	resp, err := uc.Execute(context.Background(), usecase.LoginRequest{
		Email: "jane@test.com", Password: "password123",
	})

	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
	if resp.AccessToken == "" || resp.RefreshToken == "" {
		t.Error("expected both tokens to be issued")
	}
	if resp.RequiresTwoFactor {
		t.Error("did not expect 2FA to be required for this user")
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	userRepo := newFakeUserRepo()
	userRepo.put(newVerifiedActiveUser("u1", "jane@test.com", "password123"))

	uc := newAuthUseCase(userRepo, newFakeRefreshTokenRepo(), newFakeLoginChallengeRepo())

	_, err := uc.Execute(context.Background(), usecase.LoginRequest{
		Email: "jane@test.com", Password: "wrongpassword",
	})

	if err != domain.ErrInvalidCredentials {
		t.Errorf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestLogin_UnknownEmail_ReturnsGenericError(t *testing.T) {
	// Deliberately checking this returns the SAME error as wrong password —
	// this is the enumeration-prevention behavior: an attacker shouldn't
	// be able to tell "wrong password" apart from "no such account" by
	// the error message alone.
	uc := newAuthUseCase(newFakeUserRepo(), newFakeRefreshTokenRepo(), newFakeLoginChallengeRepo())

	_, err := uc.Execute(context.Background(), usecase.LoginRequest{
		Email: "nobody@test.com", Password: "whatever123",
	})

	if err != domain.ErrInvalidCredentials {
		t.Errorf("expected ErrInvalidCredentials for unknown email, got %v", err)
	}
}

func TestLogin_LocksAccountAfterFiveFailures(t *testing.T) {
	userRepo := newFakeUserRepo()
	userRepo.put(newVerifiedActiveUser("u1", "jane@test.com", "password123"))
	uc := newAuthUseCase(userRepo, newFakeRefreshTokenRepo(), newFakeLoginChallengeRepo())

	var lastErr error
	for i := 0; i < 5; i++ {
		_, lastErr = uc.Execute(context.Background(), usecase.LoginRequest{
			Email: "jane@test.com", Password: "wrongpassword",
		})
	}

	if lastErr != domain.ErrAccountLocked {
		t.Fatalf("expected the 5th failure to trigger a lock, got %v", lastErr)
	}

	// Even the CORRECT password should now be rejected while locked —
	// this is the check that matters most: lockout must block everyone,
	// not just continued wrong guesses.
	_, err := uc.Execute(context.Background(), usecase.LoginRequest{
		Email: "jane@test.com", Password: "password123",
	})
	if err != domain.ErrAccountLocked {
		t.Errorf("expected correct password to still be blocked while locked, got %v", err)
	}
}

func TestLogin_InactiveAccount(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.IsActive = false
	userRepo.put(user)

	uc := newAuthUseCase(userRepo, newFakeRefreshTokenRepo(), newFakeLoginChallengeRepo())

	_, err := uc.Execute(context.Background(), usecase.LoginRequest{
		Email: "jane@test.com", Password: "password123",
	})

	if err != domain.ErrUserNotActive {
		t.Errorf("expected ErrUserNotActive, got %v", err)
	}
}

func TestLogin_UnverifiedEmail(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.EmailVerified = false
	userRepo.put(user)

	uc := newAuthUseCase(userRepo, newFakeRefreshTokenRepo(), newFakeLoginChallengeRepo())

	_, err := uc.Execute(context.Background(), usecase.LoginRequest{
		Email: "jane@test.com", Password: "password123",
	})

	if err != domain.ErrEmailNotVerified {
		t.Errorf("expected ErrEmailNotVerified, got %v", err)
	}
}

func TestLogin_TwoFactorEnabled_ReturnsChallengeNotTokens(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorEnabled = true
	user.TwoFactorSecret = "SOMESECRET"
	userRepo.put(user)

	uc := newAuthUseCase(userRepo, newFakeRefreshTokenRepo(), newFakeLoginChallengeRepo())

	resp, err := uc.Execute(context.Background(), usecase.LoginRequest{
		Email: "jane@test.com", Password: "password123",
	})

	if err != nil {
		t.Fatalf("expected success (password was correct), got error: %v", err)
	}
	if !resp.RequiresTwoFactor {
		t.Error("expected RequiresTwoFactor to be true")
	}
	if resp.LoginChallenge == "" {
		t.Error("expected a login challenge to be issued")
	}
	if resp.AccessToken != "" || resp.RefreshToken != "" {
		t.Error("real tokens should NOT be issued until the 2FA step completes")
	}
}
