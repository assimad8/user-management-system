package usecase_test

import (
	"context"
	"testing"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

func newRegistrationUseCase(userRepo *fakeUserRepo, roleRepo *fakeRoleRepo, fakePublisher *FakePublisher, verificationRepo usecase.EmailVerificationTokenRepository, emailSender *fakeEmailSender) *usecase.UserRegistrationUseCase {
	return usecase.NewUserRegistrationUseCase(
		userRepo, roleRepo, fakePublisher, verificationRepo, fakeTxManager{},
		fakeHasher{}, fakeTokenHasher{}, &fakeIDGen{}, emailSender,
		time.Hour,
	)
}

// fakeVerificationTokenRepo — needed here since registration issues one
// as part of its transactional write.
type fakeVerificationTokenRepo struct {
	saved  []*usecase.EmailVerificationToken
	byHash map[string]*usecase.EmailVerificationToken
}

func newFakeVerificationTokenRepo() *fakeVerificationTokenRepo {
	return &fakeVerificationTokenRepo{byHash: make(map[string]*usecase.EmailVerificationToken)}
}
func (f *fakeVerificationTokenRepo) Save(ctx context.Context, t *usecase.EmailVerificationToken) error {
	f.saved = append(f.saved, t)
	f.byHash[t.TokenHash] = t
	return nil
}
func (f *fakeVerificationTokenRepo) FindByHash(ctx context.Context, hash string) (*usecase.EmailVerificationToken, error) {
	if t, ok := f.byHash[hash]; ok {
		return t, nil
	}
	return nil, domain.ErrInvalidVerificationToken
}
func (f *fakeVerificationTokenRepo) MarkUsed(ctx context.Context, id string) error { return nil }

func TestRegister_Success(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	verificationRepo := newFakeVerificationTokenRepo()
	emailSender := &fakeEmailSender{}

	uc := newRegistrationUseCase(userRepo, roleRepo, &FakePublisher{}, verificationRepo, emailSender)

	resp, err := uc.Execute(context.Background(), usecase.RegisterUserRequest{
		Email: "new@test.com", Password: "password123", FirstName: "New", LastName: "User",
	})

	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
	if resp.UserID == "" {
		t.Error("expected a user ID to be returned")
	}

	saved, err := userRepo.FindByEmail(context.Background(), "new@test.com")
	if err != nil {
		t.Fatalf("expected user to be persisted, got error: %v", err)
	}
	if saved.PasswordHash != "hashed:password123" {
		t.Errorf("expected password to be hashed before saving, got %q", saved.PasswordHash)
	}
	if saved.RoleID != "user" {
		t.Errorf("expected default role 'user', got %q", saved.RoleID)
	}
	if saved.EmailVerified {
		t.Error("expected new registrations to start UNverified")
	}

	// Confirm a verification token was actually persisted alongside the
	// user — this is the transactional pairing the whole feature exists
	// to guarantee.
	if len(verificationRepo.saved) != 1 {
		t.Fatalf("expected exactly 1 verification token to be saved, got %d", len(verificationRepo.saved))
	}
	if verificationRepo.saved[0].UserID != saved.ID {
		t.Error("verification token's UserID does not match the newly created user")
	}

	if emailSender.sentVerificationTo != "new@test.com" {
		t.Errorf("expected verification email to be sent to new@test.com, got %q", emailSender.sentVerificationTo)
	}
}

func TestRegister_PasswordTooShort(t *testing.T) {
	uc := newRegistrationUseCase(newFakeUserRepo(), newFakeRoleRepo(), &FakePublisher{}, newFakeVerificationTokenRepo(), &fakeEmailSender{})

	_, err := uc.Execute(context.Background(), usecase.RegisterUserRequest{
		Email: "new@test.com", Password: "short", FirstName: "New", LastName: "User",
	})

	if err != domain.ErrPasswordTooShort {
		t.Errorf("expected ErrPasswordTooShort, got %v", err)
	}
}

func TestRegister_DuplicateEmail(t *testing.T) {
	userRepo := newFakeUserRepo()
	userRepo.put(newVerifiedActiveUser("existing-id", "taken@test.com", "somepassword"))

	uc := newRegistrationUseCase(userRepo, newFakeRoleRepo(), &FakePublisher{}, newFakeVerificationTokenRepo(), &fakeEmailSender{})

	_, err := uc.Execute(context.Background(), usecase.RegisterUserRequest{
		Email: "taken@test.com", Password: "password123", FirstName: "New", LastName: "User",
	})

	if err != domain.ErrUserAlreadyExists {
		t.Errorf("expected ErrUserAlreadyExists, got %v", err)
	}
}

func TestRegister_InvalidEmail(t *testing.T) {
	uc := newRegistrationUseCase(newFakeUserRepo(), newFakeRoleRepo(), &FakePublisher{}, newFakeVerificationTokenRepo(), &fakeEmailSender{})

	_, err := uc.Execute(context.Background(), usecase.RegisterUserRequest{
		Email: "not-an-email", Password: "password123", FirstName: "New", LastName: "User",
	})

	if err != domain.ErrInvalidEmail {
		t.Errorf("expected ErrInvalidEmail, got %v", err)
	}
}

func TestRegister_MissingName(t *testing.T) {
	uc := newRegistrationUseCase(newFakeUserRepo(), newFakeRoleRepo(), &FakePublisher{}, newFakeVerificationTokenRepo(), &fakeEmailSender{})

	_, err := uc.Execute(context.Background(), usecase.RegisterUserRequest{
		Email: "new@test.com", Password: "password123", FirstName: "", LastName: "User",
	})

	if err != domain.ErrMissingName {
		t.Errorf("expected ErrMissingName, got %v", err)
	}
}

// TestRegister_TransactionRollsBackOnVerificationTokenFailure proves the
// atomicity this feature exists for: if saving the verification token
// fails AFTER the user save already ran inside the same fn passed to
// TxManager.Execute, the user must NOT end up persisted either.
//
// Note: fakeTxManager.Execute just calls fn directly with no real
// rollback — so this test can't verify actual DB rollback (that needs
// a real Postgres integration test). What it CAN verify is that the
// usecase correctly propagates an error from the second write as an
// overall failure of Execute, which is the usecase-level contract that
// makes atomicity possible in the first place.
type failingVerificationTokenRepo struct{}

func (failingVerificationTokenRepo) Save(ctx context.Context, t *usecase.EmailVerificationToken) error {
	return domain.ErrInvalidVerificationToken // any error will do — simulating a DB failure
}
func (failingVerificationTokenRepo) FindByHash(ctx context.Context, hash string) (*usecase.EmailVerificationToken, error) {
	return nil, domain.ErrInvalidVerificationToken
}
func (failingVerificationTokenRepo) MarkUsed(ctx context.Context, id string) error { return nil }

func TestRegister_PropagatesErrorWhenVerificationTokenSaveFails(t *testing.T) {
	uc := newRegistrationUseCase(newFakeUserRepo(), newFakeRoleRepo(), &FakePublisher{}, failingVerificationTokenRepo{}, &fakeEmailSender{})

	_, err := uc.Execute(context.Background(), usecase.RegisterUserRequest{
		Email: "new@test.com", Password: "password123", FirstName: "New", LastName: "User",
	})

	if err == nil {
		t.Fatal("expected Execute to return an error when the verification token save fails")
	}
}
