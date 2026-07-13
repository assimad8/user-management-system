package usecase_test

import (
	"context"
	"testing"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

// ---------- fakeAuditLogger ----------
// Records every call so tests can assert WHICH actions got logged,
// without needing a real AuditLogRepository behind it.
type fakeAuditLogger struct {
	entries []loggedEntry
}
type loggedEntry struct {
	actorID, actorEmail, action, targetID, targetType, details string
}

func (f *fakeAuditLogger) Record(ctx context.Context, actorID, actorEmail, action, targetID, targetType, details string) error {
	f.entries = append(f.entries, loggedEntry{actorID, actorEmail, action, targetID, targetType, details})
	return nil
}

type FakeRevocationChecker struct {
	users map[string]int
}

func (r *FakeRevocationChecker) Revoke(ctx context.Context, userID string, ttl time.Duration) error {
	r.users[userID] = 1
	return nil
}
func (r *FakeRevocationChecker) Unrevoke(ctx context.Context, userID string) error {
	delete(r.users, userID)
	return nil
}
func (r *FakeRevocationChecker) IsRevoked(ctx context.Context, userID string) (bool, error) {
	_, ok := r.users[userID]
	return ok, nil
}
func newAdminUC(userRepo *fakeUserRepo, roleRepo *fakeRoleRepo, refreshRepo *fakeRefreshTokenRepo, auditLogger *fakeAuditLogger) *usecase.AdminUserManagementUseCase {
	return usecase.NewAdminUserManagementUseCase(userRepo, roleRepo, &FakePublisher{}, refreshRepo, &FakeRevocationChecker{}, fakeHasher{}, &fakeIDGen{}, auditLogger, time.Hour)
}

func setupAdminAndTarget(userRepo *fakeUserRepo) (admin, target *domain.User) {
	admin = newVerifiedActiveUser("admin-id", "admin@test.com", "adminpass123")
	admin.RoleID = "admin"
	target = newVerifiedActiveUser("target-id", "target@test.com", "targetpass123")
	userRepo.put(admin)
	userRepo.put(target)
	return
}

// ---------- Create ----------

func TestAdminCreateUser_Success(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	auditLogger := &fakeAuditLogger{}
	admin, _ := setupAdminAndTarget(userRepo)

	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), auditLogger)

	resp, err := uc.CreateUser(context.Background(), usecase.CreateUserRequest{
		Email: "brandnew@test.com", Password: "password123",
		FirstName: "Brand", LastName: "New", RoleID: "user", ActorID: admin.ID,
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	created, err := userRepo.FindByID(context.Background(), resp.UserID)
	if err != nil {
		t.Fatalf("expected user to be persisted: %v", err)
	}
	if !created.EmailVerified {
		t.Error("expected admin-created users to start pre-verified")
	}

	if len(auditLogger.entries) != 1 || auditLogger.entries[0].action != "user.create" {
		t.Errorf("expected a user.create audit entry, got %+v", auditLogger.entries)
	}
}

func TestAdminCreateUser_DuplicateEmail(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	admin, target := setupAdminAndTarget(userRepo)

	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), &fakeAuditLogger{})

	_, err := uc.CreateUser(context.Background(), usecase.CreateUserRequest{
		Email: target.Email, Password: "password123",
		FirstName: "Dup", LastName: "Licate", RoleID: "user", ActorID: admin.ID,
	})
	if err != domain.ErrUserAlreadyExists {
		t.Errorf("expected ErrUserAlreadyExists, got %v", err)
	}
}

// ---------- Update — the immutable-fields guarantee ----------

func TestAdminUpdateUserFields_OnlyTouchesAllowedFields(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	admin, target := setupAdminAndTarget(userRepo)

	originalID := target.ID
	originalCreatedAt := target.CreatedAt
	originalPasswordHash := target.PasswordHash

	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), &fakeAuditLogger{})

	newFirstName := "Updated"
	err := uc.UpdateUserFields(context.Background(), usecase.UpdateUserFieldsRequest{
		TargetUserID: target.ID, ActorID: admin.ID,
		FirstName: &newFirstName,
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	updated, _ := userRepo.FindByID(context.Background(), target.ID)

	if updated.FirstName != "Updated" {
		t.Errorf("expected FirstName to be updated, got %q", updated.FirstName)
	}
	// The actual point of this test: NOTHING else should have moved,
	// specifically the fields that have no way to be set through this
	// request struct in the first place.
	if updated.ID != originalID {
		t.Error("ID must never change")
	}
	if !updated.CreatedAt.Equal(originalCreatedAt) {
		t.Error("CreatedAt must never change")
	}
	if updated.PasswordHash != originalPasswordHash {
		t.Error("PasswordHash must never change via this endpoint")
	}
	if updated.LastName != target.LastName {
		t.Error("LastName was not included in the request and should be untouched")
	}
}

func TestAdminUpdateUserFields_EmailUniquenessEnforced(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	admin, target := setupAdminAndTarget(userRepo)

	other := newVerifiedActiveUser("other-id", "taken@test.com", "somepass123")
	userRepo.put(other)

	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), &fakeAuditLogger{})

	takenEmail := "taken@test.com"
	err := uc.UpdateUserFields(context.Background(), usecase.UpdateUserFieldsRequest{
		TargetUserID: target.ID, ActorID: admin.ID, Email: &takenEmail,
	})
	if err != domain.ErrUserAlreadyExists {
		t.Errorf("expected ErrUserAlreadyExists when updating to another user's email, got %v", err)
	}
}

func TestAdminUpdateUserFields_CanKeepOwnEmail(t *testing.T) {
	// Regression guard: a user's OWN current email must not trigger the
	// duplicate-email check against themselves.
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	admin, target := setupAdminAndTarget(userRepo)

	sameEmail := target.Email
	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), &fakeAuditLogger{})

	err := uc.UpdateUserFields(context.Background(), usecase.UpdateUserFieldsRequest{
		TargetUserID: target.ID, ActorID: admin.ID, Email: &sameEmail,
	})
	if err != nil {
		t.Errorf("expected no error when 'changing' email to the same value, got %v", err)
	}
}

// ---------- Delete — the two safety rails ----------

func TestAdminDeleteUser_CannotDeleteSelf(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	admin, _ := setupAdminAndTarget(userRepo)

	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), &fakeAuditLogger{})

	err := uc.DeleteUser(context.Background(), usecase.DeleteUserRequest{
		TargetUserID: admin.ID, ActorID: admin.ID, // same ID both places
	})
	if err != domain.ErrCannotDeleteSelf {
		t.Errorf("expected ErrCannotDeleteSelf, got %v", err)
	}

	// Confirm the admin is genuinely still there
	if _, findErr := userRepo.FindByID(context.Background(), admin.ID); findErr != nil {
		t.Error("admin account should still exist after a blocked self-delete attempt")
	}
}

func TestAdminDeleteUser_Success_RevokesSessionsAndDeletes(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	refreshRepo := newFakeRefreshTokenRepo()
	admin, target := setupAdminAndTarget(userRepo)

	// Give the target an active session first, to prove deletion revokes it.
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "rt1", UserID: target.ID, TokenHash: "hash:sometoken",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	auditLogger := &fakeAuditLogger{}
	uc := newAdminUC(userRepo, roleRepo, refreshRepo, auditLogger)

	err := uc.DeleteUser(context.Background(), usecase.DeleteUserRequest{
		TargetUserID: target.ID, ActorID: admin.ID,
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if _, findErr := userRepo.FindByID(context.Background(), target.ID); findErr != domain.ErrUserNotFound {
		t.Error("expected the target user to be gone")
	}

	sessions, _ := refreshRepo.ListActiveForUser(context.Background(), target.ID)
	if len(sessions) != 0 {
		t.Error("expected all of the deleted user's sessions to be revoked")
	}

	found := false
	for _, e := range auditLogger.entries {
		if e.action == "user.delete" && e.targetID == target.ID {
			found = true
		}
	}
	if !found {
		t.Error("expected a user.delete audit entry for the target")
	}
}

func TestAdminDeleteUser_TargetNotFound(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	admin, _ := setupAdminAndTarget(userRepo)

	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), &fakeAuditLogger{})

	err := uc.DeleteUser(context.Background(), usecase.DeleteUserRequest{
		TargetUserID: "does-not-exist", ActorID: admin.ID,
	})
	if err != domain.ErrUserNotFound {
		t.Errorf("expected ErrUserNotFound, got %v", err)
	}
}

// ---------- Activate / Deactivate / Role change ----------

func TestAdminDeactivateThenActivate(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	admin, target := setupAdminAndTarget(userRepo)

	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), &fakeAuditLogger{})

	if err := uc.DeactivateUser(context.Background(), usecase.DeactivateUserRequest{
		TargetUserID: target.ID, ActorID: admin.ID,
	}); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	updated, _ := userRepo.FindByID(context.Background(), target.ID)
	if updated.IsActive {
		t.Error("expected user to be inactive after DeactivateUser")
	}

	if err := uc.ActivateUser(context.Background(), usecase.ActivateUserRequest{
		TargetUserID: target.ID, ActorID: admin.ID,
	}); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	updated, _ = userRepo.FindByID(context.Background(), target.ID)
	if !updated.IsActive {
		t.Error("expected user to be active again after ActivateUser")
	}
}

func TestAdminChangeUserRole_InvalidRoleRejected(t *testing.T) {
	userRepo := newFakeUserRepo()
	roleRepo := newFakeRoleRepo()
	admin, target := setupAdminAndTarget(userRepo)

	uc := newAdminUC(userRepo, roleRepo, newFakeRefreshTokenRepo(), &fakeAuditLogger{})

	err := uc.ChangeUserRole(context.Background(), usecase.ChangeUserRoleRequest{
		UserID: target.ID, RoleID: "does-not-exist", ActorID: admin.ID,
	})
	if err != domain.ErrRoleNotFound {
		t.Errorf("expected ErrRoleNotFound, got %v", err)
	}

	// Confirm the target's role was NOT changed on the failed attempt
	unchanged, _ := userRepo.FindByID(context.Background(), target.ID)
	if unchanged.RoleID != "user" {
		t.Error("role should be unchanged after a rejected role change")
	}
}
