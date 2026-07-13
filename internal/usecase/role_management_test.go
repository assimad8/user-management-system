package usecase_test

import (
	"context"
	"testing"

	"manage/internal/domain"
	"manage/internal/usecase"
)

func newRoleManagementUC(roleRepo usecase.RoleRepository) *usecase.RoleManagementUseCase {
	return usecase.NewRoleManagementUseCase(roleRepo)
}

func TestCreateRole_Success(t *testing.T) {
	roleRepo := newFakeRoleRepo()
	uc := newRoleManagementUC(roleRepo)

	resp, err := uc.CreateRole(context.Background(), usecase.CreateRoleRequest{
		ID: "moderator", Name: "moderator", Description: "Can view users",
		Permissions: []string{"users:read"},
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if resp.ID != "moderator" {
		t.Errorf("expected ID 'moderator', got %q", resp.ID)
	}

	saved, err := roleRepo.FindByID(context.Background(), "moderator")
	if err != nil {
		t.Fatalf("expected role to be persisted: %v", err)
	}
	if len(saved.Permissions) != 1 || saved.Permissions[0] != domain.PermissionReadUsers {
		t.Errorf("expected permissions to be [users:read], got %v", saved.Permissions)
	}
}

func TestCreateRole_DuplicateID(t *testing.T) {
	roleRepo := newFakeRoleRepo() // already seeded with "admin" and "user"
	uc := newRoleManagementUC(roleRepo)

	_, err := uc.CreateRole(context.Background(), usecase.CreateRoleRequest{
		ID: "admin", Name: "duplicate-admin", Permissions: []string{},
	})
	if err != domain.ErrRoleAlreadyExists {
		t.Errorf("expected ErrRoleAlreadyExists, got %v", err)
	}
}

func TestCreateRole_MissingIDOrName(t *testing.T) {
	roleRepo := newFakeRoleRepo()
	uc := newRoleManagementUC(roleRepo)

	_, err := uc.CreateRole(context.Background(), usecase.CreateRoleRequest{
		ID: "", Name: "somename",
	})
	if err != domain.ErrMissingName {
		t.Errorf("expected ErrMissingName for empty ID, got %v", err)
	}
}

// ---------- Update — protected roles ----------

func TestUpdateRole_ProtectedRolesCannotBeModified(t *testing.T) {
	roleRepo := newFakeRoleRepo()
	uc := newRoleManagementUC(roleRepo)

	for _, protectedID := range []string{domain.RoleIDAdmin, domain.RoleIDUser} {
		err := uc.UpdateRole(context.Background(), usecase.UpdateRoleRequest{
			ID: protectedID, Description: "trying to sneak a change in",
			Permissions: []string{"users:delete"},
		})
		if err != domain.ErrProtectedRole {
			t.Errorf("expected ErrProtectedRole for %q, got %v", protectedID, err)
		}
	}
}

func TestUpdateRole_CustomRoleCanBeUpdated(t *testing.T) {
	roleRepo := newFakeRoleRepo()
	roleRepo.byID["moderator"] = &domain.Role{ID: "moderator", Name: "moderator", Permissions: []domain.Permission{}}
	uc := newRoleManagementUC(roleRepo)

	err := uc.UpdateRole(context.Background(), usecase.UpdateRoleRequest{
		ID: "moderator", Description: "updated description",
		Permissions: []string{"users:read", "audit:read"},
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	updated, _ := roleRepo.FindByID(context.Background(), "moderator")
	if updated.Description != "updated description" {
		t.Error("expected description to be updated")
	}
	if len(updated.Permissions) != 2 {
		t.Errorf("expected 2 permissions, got %d", len(updated.Permissions))
	}
}

func TestUpdateRole_NotFound(t *testing.T) {
	roleRepo := newFakeRoleRepo()
	uc := newRoleManagementUC(roleRepo)

	err := uc.UpdateRole(context.Background(), usecase.UpdateRoleRequest{
		ID: "does-not-exist", Description: "whatever",
	})
	if err != domain.ErrRoleNotFound {
		t.Errorf("expected ErrRoleNotFound, got %v", err)
	}
}

// ---------- Delete — protected roles + in-use blocking ----------

// countingRoleRepo wraps fakeRoleRepo to let individual tests control
// what CountUsersWithRole returns, since the base fake always returns 0.
type countingRoleRepo struct {
	*fakeRoleRepo
	userCount int
}

func (c *countingRoleRepo) CountUsersWithRole(ctx context.Context, roleID string) (int, error) {
	return c.userCount, nil
}

func TestDeleteRole_ProtectedRolesCannotBeDeleted(t *testing.T) {
	roleRepo := &countingRoleRepo{fakeRoleRepo: newFakeRoleRepo()}
	uc := newRoleManagementUC(roleRepo)

	for _, protectedID := range []string{domain.RoleIDAdmin, domain.RoleIDUser} {
		err := uc.DeleteRole(context.Background(), protectedID)
		if err != domain.ErrProtectedRole {
			t.Errorf("expected ErrProtectedRole for %q, got %v", protectedID, err)
		}
	}
}

func TestDeleteRole_BlockedWhileInUse(t *testing.T) {
	roleRepo := &countingRoleRepo{fakeRoleRepo: newFakeRoleRepo(), userCount: 3}
	roleRepo.byID["moderator"] = &domain.Role{ID: "moderator", Name: "moderator"}
	uc := newRoleManagementUC(roleRepo)

	err := uc.DeleteRole(context.Background(), "moderator")
	if err != domain.ErrRoleInUse {
		t.Errorf("expected ErrRoleInUse when users are still assigned, got %v", err)
	}

	// Confirm the role was NOT actually deleted despite the attempt
	if _, findErr := roleRepo.FindByID(context.Background(), "moderator"); findErr != nil {
		t.Error("role should still exist after a blocked deletion")
	}
}

func TestDeleteRole_SucceedsWhenUnused(t *testing.T) {
	roleRepo := &countingRoleRepo{fakeRoleRepo: newFakeRoleRepo(), userCount: 0}
	roleRepo.byID["moderator"] = &domain.Role{ID: "moderator", Name: "moderator"}
	uc := newRoleManagementUC(roleRepo)

	err := uc.DeleteRole(context.Background(), "moderator")
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if _, findErr := roleRepo.FindByID(context.Background(), "moderator"); findErr != domain.ErrRoleNotFound {
		t.Error("expected the role to actually be gone")
	}
}

func TestDeleteRole_NotFound(t *testing.T) {
	roleRepo := &countingRoleRepo{fakeRoleRepo: newFakeRoleRepo()}
	uc := newRoleManagementUC(roleRepo)

	err := uc.DeleteRole(context.Background(), "does-not-exist")
	if err != domain.ErrRoleNotFound {
		t.Errorf("expected ErrRoleNotFound, got %v", err)
	}
}
