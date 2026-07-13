package usecase

import (
	"context"
	"errors"
	"time"

	"manage/internal/domain"
)

type CreateRoleRequest struct {
	ID          string
	Name        string
	Description string
	Permissions []string
}
type CreateRoleResponse struct {
	ID   string
	Name string
}
type RoleDetail struct {
	ID          string
	Name        string
	Description string
	Permissions []string
	CreatedAt   string
	UpdatedAt   string
}
type UpdateRoleRequest struct {
	ID          string
	Description string
	Permissions []string
}

type RoleManagementUseCase struct {
	roleRepo RoleRepository
}

func NewRoleManagementUseCase(roleRepo RoleRepository) *RoleManagementUseCase {
	return &RoleManagementUseCase{roleRepo: roleRepo}
}

type ListRolesResponse struct {
	Roles []*RoleDetail
	Total int
}

func (uc *RoleManagementUseCase) ListRoles(ctx context.Context) (*ListRolesResponse, error) {
	roles, err := uc.roleRepo.List(ctx)
	if err != nil {
		return nil, err
	}
	total, err := uc.roleRepo.Count(ctx)
	if err != nil {
		return nil, err
	}
	details := make([]*RoleDetail, 0, len(roles))
	for _, r := range roles {
		details = append(details, toRoleDetail(r))
	}
	return &ListRolesResponse{
		Roles: details,
		Total: total,
	}, nil
}

func (uc *RoleManagementUseCase) CreateRole(ctx context.Context, req CreateRoleRequest) (*CreateRoleResponse, error) {
	if req.ID == "" || req.Name == "" {
		return nil, domain.ErrMissingName
	}

	existing, err := uc.roleRepo.FindByID(ctx, req.ID)
	if err != nil && !errors.Is(err, domain.ErrRoleNotFound) {
		return nil, err
	}
	if existing != nil {
		return nil, domain.ErrRoleAlreadyExists
	}

	now := time.Now()
	role := &domain.Role{
		ID:          req.ID,
		Name:        req.Name,
		Description: req.Description,
		Permissions: toPermissions(req.Permissions),
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := uc.roleRepo.Save(ctx, role); err != nil {
		return nil, err
	}

	return &CreateRoleResponse{ID: role.ID, Name: role.Name}, nil
}

// UpdateRole changes a role's description/permissions — deliberately
// NOT its ID or Name, since those are how the system references a role
// elsewhere (e.g. RoleIDAdmin, RoleIDUser constants, FindByName("user")
// in registration). Renaming would be a much bigger, riskier operation
// than this endpoint is meant to support.
func (uc *RoleManagementUseCase) UpdateRole(ctx context.Context, req UpdateRoleRequest) error {
	role, err := uc.roleRepo.FindByID(ctx, req.ID)
	if err != nil {
		return err
	}

	if domain.IsProtectedRoleID(role.ID) {
		return domain.ErrProtectedRole
	}

	role.Description = req.Description
	role.Permissions = toPermissions(req.Permissions)
	role.UpdatedAt = time.Now()

	return uc.roleRepo.Update(ctx, role)
}

func (uc *RoleManagementUseCase) DeleteRole(ctx context.Context, roleID string) error {
	if domain.IsProtectedRoleID(roleID) {
		return domain.ErrProtectedRole
	}

	role, err := uc.roleRepo.FindByID(ctx, roleID)
	if err != nil {
		return err
	}

	count, err := uc.roleRepo.CountUsersWithRole(ctx, role.ID)
	if err != nil {
		return err
	}
	if count > 0 {
		return domain.ErrRoleInUse
	}

	return uc.roleRepo.Delete(ctx, role.ID)
}

func toPermissions(raw []string) []domain.Permission {
	perms := make([]domain.Permission, len(raw))
	for i, p := range raw {
		perms[i] = domain.Permission(p)
	}
	return perms
}

func toRoleDetail(r *domain.Role) *RoleDetail {
	perms := make([]string, len(r.Permissions))
	for i, p := range r.Permissions {
		perms[i] = string(p)
	}
	return &RoleDetail{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Permissions: perms,
		CreatedAt:   r.CreatedAt.Format(timeFormat),
		UpdatedAt:   r.UpdatedAt.Format(timeFormat),
	}
}
