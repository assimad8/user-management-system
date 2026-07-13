package usecase_test

import (
	"context"
	"testing"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

// ---------- fakeTOTPProvider ----------
// A fake that doesn't do real TOTP math — instead, "the secret itself
// IS the valid code" for test purposes. This keeps tests fast and
// deterministic without needing real time-based crypto, while still
// exercising all the branching logic (right code / wrong code) that
// the real pquerna/otp library's Validate would also trigger.
type fakeTOTPProvider struct{}

func (fakeTOTPProvider) GenerateSecret() (string, error) { return "FAKESECRET123", nil }
func (fakeTOTPProvider) ProvisioningURI(secret, email, issuer string) string {
	return "otpauth://totp/" + issuer + ":" + email + "?secret=" + secret
}
func (fakeTOTPProvider) Validate(code, secret string) bool {
	return code == "VALIDCODE" && secret != ""
}

// ---------- fakeRecoveryCodeRepo ----------

type fakeRecoveryCodeRepo struct {
	codes []*usecase.RecoveryCode
}

func newFakeRecoveryCodeRepo() *fakeRecoveryCodeRepo {
	return &fakeRecoveryCodeRepo{}
}
func (f *fakeRecoveryCodeRepo) SaveAll(ctx context.Context, codes []*usecase.RecoveryCode) error {
	f.codes = append(f.codes, codes...)
	return nil
}
func (f *fakeRecoveryCodeRepo) FindUnusedByHash(ctx context.Context, userID, codeHash string) (*usecase.RecoveryCode, error) {
	for _, c := range f.codes {
		if c.UserID == userID && c.CodeHash == codeHash && c.UsedAt == nil {
			return c, nil
		}
	}
	return nil, domain.ErrInvalidTwoFactorCode
}
func (f *fakeRecoveryCodeRepo) MarkUsed(ctx context.Context, id string) error {
	for _, c := range f.codes {
		if c.ID == id {
			now := time.Now()
			c.UsedAt = &now
			return nil
		}
	}
	return nil
}
func (f *fakeRecoveryCodeRepo) DeleteAllForUser(ctx context.Context, userID string) error {
	var remaining []*usecase.RecoveryCode
	for _, c := range f.codes {
		if c.UserID != userID {
			remaining = append(remaining, c)
		}
	}
	f.codes = remaining
	return nil
}

func newTwoFactorSetupUseCase(userRepo *fakeUserRepo, recoveryRepo *fakeRecoveryCodeRepo) *usecase.TwoFactorSetupUseCase {
	return usecase.NewTwoFactorSetupUseCase(
		userRepo, recoveryRepo, fakeTOTPProvider{}, fakeTokenHasher{}, fakeHasher{}, &fakeIDGen{}, "TestApp",
	)
}

// ---------- Setup ----------

func TestTwoFactorSetup_GeneratesSecretButDoesNotEnable(t *testing.T) {
	userRepo := newFakeUserRepo()
	userRepo.put(newVerifiedActiveUser("u1", "jane@test.com", "password123"))
	uc := newTwoFactorSetupUseCase(userRepo, newFakeRecoveryCodeRepo())

	resp, err := uc.Setup(context.Background(), "u1")
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if resp.Secret == "" || resp.ProvisioningURI == "" {
		t.Error("expected both a secret and a provisioning URI")
	}

	user, _ := userRepo.FindByID(context.Background(), "u1")
	if user.TwoFactorEnabled {
		t.Error("2FA should NOT be enabled yet after Setup alone — only after Confirm")
	}
	if user.TwoFactorSecret == "" {
		t.Error("expected the pending secret to be stored on the user")
	}
}

func TestTwoFactorSetup_AlreadyEnabled(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorEnabled = true
	user.TwoFactorSecret = "EXISTINGSECRET"
	userRepo.put(user)

	uc := newTwoFactorSetupUseCase(userRepo, newFakeRecoveryCodeRepo())

	_, err := uc.Setup(context.Background(), "u1")
	if err != domain.ErrTwoFactorAlreadyEnabled {
		t.Errorf("expected ErrTwoFactorAlreadyEnabled, got %v", err)
	}
}

// ---------- Confirm ----------

func TestTwoFactorConfirm_Success(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorSecret = "PENDINGSECRET" // simulate having already called Setup
	userRepo.put(user)

	recoveryRepo := newFakeRecoveryCodeRepo()
	uc := newTwoFactorSetupUseCase(userRepo, recoveryRepo)

	resp, err := uc.Confirm(context.Background(), usecase.ConfirmTwoFactorRequest{
		UserID: "u1", Code: "VALIDCODE",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(resp.RecoveryCodes) != 10 {
		t.Errorf("expected 10 recovery codes, got %d", len(resp.RecoveryCodes))
	}

	updated, _ := userRepo.FindByID(context.Background(), "u1")
	if !updated.TwoFactorEnabled {
		t.Error("expected TwoFactorEnabled to be true after Confirm succeeds")
	}

	if len(recoveryRepo.codes) != 10 {
		t.Errorf("expected 10 recovery codes persisted, got %d", len(recoveryRepo.codes))
	}
}

func TestTwoFactorConfirm_WrongCode(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorSecret = "PENDINGSECRET"
	userRepo.put(user)

	uc := newTwoFactorSetupUseCase(userRepo, newFakeRecoveryCodeRepo())

	_, err := uc.Confirm(context.Background(), usecase.ConfirmTwoFactorRequest{
		UserID: "u1", Code: "WRONGCODE",
	})
	if err != domain.ErrInvalidTwoFactorCode {
		t.Errorf("expected ErrInvalidTwoFactorCode, got %v", err)
	}

	updated, _ := userRepo.FindByID(context.Background(), "u1")
	if updated.TwoFactorEnabled {
		t.Error("2FA must NOT become enabled when confirmation fails")
	}
}

func TestTwoFactorConfirm_NoSetupInProgress(t *testing.T) {
	userRepo := newFakeUserRepo()
	userRepo.put(newVerifiedActiveUser("u1", "jane@test.com", "password123")) // no TwoFactorSecret set at all

	uc := newTwoFactorSetupUseCase(userRepo, newFakeRecoveryCodeRepo())

	_, err := uc.Confirm(context.Background(), usecase.ConfirmTwoFactorRequest{
		UserID: "u1", Code: "VALIDCODE",
	})
	if err != domain.ErrTwoFactorNotEnabled {
		t.Errorf("expected ErrTwoFactorNotEnabled when no setup was started, got %v", err)
	}
}

// ---------- Disable ----------

func TestTwoFactorDisable_RequiresBothPasswordAndCode(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorEnabled = true
	user.TwoFactorSecret = "ACTIVESECRET"
	userRepo.put(user)

	recoveryRepo := newFakeRecoveryCodeRepo()
	recoveryRepo.codes = []*usecase.RecoveryCode{{ID: "rc1", UserID: "u1", CodeHash: "hash:leftover"}}

	uc := newTwoFactorSetupUseCase(userRepo, recoveryRepo)

	t.Run("wrong password rejected even with valid code", func(t *testing.T) {
		err := uc.Disable(context.Background(), usecase.DisableTwoFactorRequest{
			UserID: "u1", CurrentPassword: "wrongpassword", Code: "VALIDCODE",
		})
		if err != domain.ErrInvalidCredentials {
			t.Errorf("expected ErrInvalidCredentials, got %v", err)
		}
	})

	t.Run("wrong code rejected even with valid password", func(t *testing.T) {
		err := uc.Disable(context.Background(), usecase.DisableTwoFactorRequest{
			UserID: "u1", CurrentPassword: "password123", Code: "WRONGCODE",
		})
		if err != domain.ErrInvalidTwoFactorCode {
			t.Errorf("expected ErrInvalidTwoFactorCode, got %v", err)
		}
	})

	t.Run("both correct succeeds and clears recovery codes", func(t *testing.T) {
		err := uc.Disable(context.Background(), usecase.DisableTwoFactorRequest{
			UserID: "u1", CurrentPassword: "password123", Code: "VALIDCODE",
		})
		if err != nil {
			t.Fatalf("expected success, got %v", err)
		}

		updated, _ := userRepo.FindByID(context.Background(), "u1")
		if updated.TwoFactorEnabled {
			t.Error("expected TwoFactorEnabled to be false")
		}
		if len(recoveryRepo.codes) != 0 {
			t.Error("expected all recovery codes to be deleted on disable")
		}
	})
}

// ---------- Login completion (POST /login/2fa) ----------

func newTwoFactorLoginUseCase(userRepo *fakeUserRepo, challengeRepo *fakeLoginChallengeRepo, recoveryRepo *fakeRecoveryCodeRepo, refreshRepo *fakeRefreshTokenRepo) *usecase.TwoFactorLoginUseCase {
	return usecase.NewTwoFactorLoginUseCase(
		userRepo, challengeRepo, recoveryRepo, refreshRepo, fakeTOTPProvider{},
		fakeTokenHasher{}, fakeTokenGen{}, &fakeIDGen{}, time.Hour,
	)
}

func TestTwoFactorLogin_CompletesWithValidTOTPCode(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorEnabled = true
	user.TwoFactorSecret = "ACTIVESECRET"
	userRepo.put(user)

	challengeRepo := newFakeLoginChallengeRepo()
	challengeRepo.byHash["hash:validchallenge"] = &usecase.LoginChallenge{
		ID: "c1", UserID: "u1", TokenHash: "hash:validchallenge", ExpiresAt: time.Now().Add(time.Minute),
	}

	uc := newTwoFactorLoginUseCase(userRepo, challengeRepo, newFakeRecoveryCodeRepo(), newFakeRefreshTokenRepo())

	resp, err := uc.Complete(context.Background(), usecase.CompleteTwoFactorLoginRequest{
		LoginChallenge: "validchallenge", Code: "VALIDCODE",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if resp.AccessToken == "" || resp.RefreshToken == "" {
		t.Error("expected real tokens to be issued after successful 2FA completion")
	}
}

func TestTwoFactorLogin_CompletesWithRecoveryCode(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorEnabled = true
	user.TwoFactorSecret = "ACTIVESECRET"
	userRepo.put(user)

	challengeRepo := newFakeLoginChallengeRepo()
	challengeRepo.byHash["hash:validchallenge"] = &usecase.LoginChallenge{
		ID: "c1", UserID: "u1", TokenHash: "hash:validchallenge", ExpiresAt: time.Now().Add(time.Minute),
	}

	recoveryRepo := newFakeRecoveryCodeRepo()
	recoveryRepo.codes = []*usecase.RecoveryCode{{ID: "rc1", UserID: "u1", CodeHash: "hash:myrecoverycode"}}

	uc := newTwoFactorLoginUseCase(userRepo, challengeRepo, recoveryRepo, newFakeRefreshTokenRepo())

	resp, err := uc.Complete(context.Background(), usecase.CompleteTwoFactorLoginRequest{
		LoginChallenge: "validchallenge", Code: "myrecoverycode",
	})
	if err != nil {
		t.Fatalf("expected success using a recovery code, got %v", err)
	}
	if resp.AccessToken == "" {
		t.Error("expected a real access token")
	}

	// The critical single-use check: the SAME recovery code must be
	// burned after use — a second attempt with it must fail.
	challengeRepo.byHash["hash:secondchallenge"] = &usecase.LoginChallenge{
		ID: "c2", UserID: "u1", TokenHash: "hash:secondchallenge", ExpiresAt: time.Now().Add(time.Minute),
	}
	_, err = uc.Complete(context.Background(), usecase.CompleteTwoFactorLoginRequest{
		LoginChallenge: "secondchallenge", Code: "myrecoverycode",
	})
	if err != domain.ErrInvalidTwoFactorCode {
		t.Errorf("expected the reused recovery code to be rejected, got %v", err)
	}
}

func TestTwoFactorLogin_ExpiredChallenge(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorEnabled = true
	user.TwoFactorSecret = "ACTIVESECRET"
	userRepo.put(user)

	challengeRepo := newFakeLoginChallengeRepo()
	challengeRepo.byHash["hash:expiredchallenge"] = &usecase.LoginChallenge{
		ID: "c1", UserID: "u1", TokenHash: "hash:expiredchallenge",
		ExpiresAt: time.Now().Add(-time.Minute), // already expired
	}

	uc := newTwoFactorLoginUseCase(userRepo, challengeRepo, newFakeRecoveryCodeRepo(), newFakeRefreshTokenRepo())

	_, err := uc.Complete(context.Background(), usecase.CompleteTwoFactorLoginRequest{
		LoginChallenge: "expiredchallenge", Code: "VALIDCODE",
	})
	if err != domain.ErrInvalidLoginChallenge {
		t.Errorf("expected ErrInvalidLoginChallenge for an expired challenge, got %v", err)
	}
}

func TestTwoFactorLogin_InvalidCode(t *testing.T) {
	userRepo := newFakeUserRepo()
	user := newVerifiedActiveUser("u1", "jane@test.com", "password123")
	user.TwoFactorEnabled = true
	user.TwoFactorSecret = "ACTIVESECRET"
	userRepo.put(user)

	challengeRepo := newFakeLoginChallengeRepo()
	challengeRepo.byHash["hash:validchallenge"] = &usecase.LoginChallenge{
		ID: "c1", UserID: "u1", TokenHash: "hash:validchallenge", ExpiresAt: time.Now().Add(time.Minute),
	}

	uc := newTwoFactorLoginUseCase(userRepo, challengeRepo, newFakeRecoveryCodeRepo(), newFakeRefreshTokenRepo())

	_, err := uc.Complete(context.Background(), usecase.CompleteTwoFactorLoginRequest{
		LoginChallenge: "validchallenge", Code: "TOTALLYWRONG",
	})
	if err != domain.ErrInvalidTwoFactorCode {
		t.Errorf("expected ErrInvalidTwoFactorCode, got %v", err)
	}
}
