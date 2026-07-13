package usecase

import (
	"context"
	"errors"
	"time"

	"manage/internal/domain"
)

type AdminUserSummary struct {
	ID        string
	Email     string
	FullName  string
	Role      string
	IsActive  bool
	CreatedAt string
}

// AdminUserDetail is the full-detail read model for GET /admin/users/{id} —
// deliberately more complete than AdminUserSummary (used for the list view).
type AdminUserDetail struct {
	ID                  string
	Email               string
	FirstName           string
	LastName            string
	Role                string
	RoleID              string
	IsActive            bool
	EmailVerified       bool
	FailedLoginAttempts int
	IsLocked            bool
	CreatedAt           string
	UpdatedAt           string
	LastLoginAt         *string
}

type ListUsersRequest struct {
	Limit    int
	Offset   int
	RoleID   string
	IsActive *bool
	Search   string
}

type CreateUserRequest struct {
	Email     string
	Password  string
	FirstName string
	LastName  string
	RoleID    string
	ActorID   string
}

type CreateUserResponse struct {
	UserID string
	Email  string
}

// UpdateUserFieldsRequest uses pointer fields so the caller can update
// JUST the fields they include — a nil pointer means "leave this field
// alone," distinguishing that from an empty string which means "set it
// to empty." This is standard practice for PATCH-style partial updates.
//
// Deliberately absent from this struct: ID, CreatedAt, PasswordHash,
// FailedLoginAttempts, LockedUntil — these are NOT accepted here at
// all, not even as optional fields, so there's no way to smuggle a
// change to them through this endpoint regardless of what a client
// sends in the raw request body.
type UpdateUserFieldsRequest struct {
	TargetUserID  string
	ActorID       string
	Email         *string
	FirstName     *string
	LastName      *string
	RoleID        *string
	IsActive      *bool
	EmailVerified *bool
}

type DeleteUserRequest struct {
	TargetUserID string
	ActorID      string
}

type DeactivateUserRequest struct {
	TargetUserID string
	ActorID      string
}
type ActivateUserRequest struct {
	TargetUserID string
	ActorID      string
}
type ChangeUserRoleRequest struct {
	UserID  string
	RoleID  string
	ActorID string
}

type AdminUserManagementUseCase struct {
	userRepo            UserRepository
	roleRepo            RoleRepository
	eventPublisher      EventPublisher
	refreshTokenRepo    RefreshTokenRepository
	revocationChecker   RevocationChecker
	hasher              PasswordHasher
	idGen               IDGenerator
	auditLogger         AuditLogger
	accessTokenLifeTime time.Duration
}

func NewAdminUserManagementUseCase(
	userRepo UserRepository,
	roleRepo RoleRepository,
	eventPublisher EventPublisher,
	refreshTokenRepo RefreshTokenRepository,
	revocationChecker RevocationChecker,
	hasher PasswordHasher,
	idGen IDGenerator,
	auditLogger AuditLogger,
	accessTokenLifeTime time.Duration,
) *AdminUserManagementUseCase {
	return &AdminUserManagementUseCase{
		userRepo:            userRepo,
		roleRepo:            roleRepo,
		eventPublisher:      eventPublisher,
		refreshTokenRepo:    refreshTokenRepo,
		revocationChecker:   revocationChecker,
		hasher:              hasher,
		idGen:               idGen,
		auditLogger:         auditLogger,
		accessTokenLifeTime: accessTokenLifeTime,
	}
}

type ListUsersResponse struct {
	Users []*AdminUserSummary
	Total int
}

func (uc *AdminUserManagementUseCase) ListUsers(ctx context.Context, req ListUsersRequest) (*ListUsersResponse, error) {
	limit := req.Limit
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	filter := domain.UserFilter{
		RoleID:   req.RoleID,
		IsActive: req.IsActive,
		Search:   req.Search,
	}

	users, err := uc.userRepo.ListFiltered(ctx, filter, limit, req.Offset)
	if err != nil {
		return nil, err
	}
	total, err := uc.userRepo.CountFiltered(ctx, filter)
	if err != nil {
		return nil, err
	}

	roleCache := make(map[string]*domain.Role)
	summaries := make([]*AdminUserSummary, 0, len(users))

	for _, u := range users {
		role, ok := roleCache[u.RoleID]
		if !ok {
			role, err = uc.roleRepo.FindByID(ctx, u.RoleID)
			if err != nil {
				return nil, err
			}
			roleCache[u.RoleID] = role
		}

		summaries = append(summaries, &AdminUserSummary{
			ID:        u.ID,
			Email:     u.Email,
			FullName:  u.FullName(),
			Role:      role.Name,
			IsActive:  u.IsActive,
			CreatedAt: u.CreatedAt.Format(timeFormat),
		})
	}

	return &ListUsersResponse{Users: summaries, Total: total}, nil
}

// GetUser returns full detail for a single user — used for the admin
// "view one user" endpoint, distinct from the list view's summaries.
func (uc *AdminUserManagementUseCase) GetUser(ctx context.Context, userID string) (*AdminUserDetail, error) {
	user, err := uc.userRepo.FindByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	role, err := uc.roleRepo.FindByID(ctx, user.RoleID)
	if err != nil {
		return nil, err
	}

	return toAdminUserDetail(user, role), nil
}

// CreateUser lets an admin create a user directly, choosing their role
// up front — distinct from the public /register flow, which always
// assigns the default "user" role and never lets the caller pick.
// Admin-created accounts start pre-verified (an admin vouching for the
// account is treated as equivalent to email verification) — this is a
// deliberate policy choice you may want to reconsider depending on your
// actual trust model.
func (uc *AdminUserManagementUseCase) CreateUser(ctx context.Context, req CreateUserRequest) (*CreateUserResponse, error) {
	if len(req.Password) < 8 {
		return nil, domain.ErrPasswordTooShort
	}

	existing, err := uc.userRepo.FindByEmail(ctx, req.Email)
	if err != nil && !errors.Is(err, domain.ErrUserNotFound) {
		return nil, err
	}
	if existing != nil {
		return nil, domain.ErrUserAlreadyExists
	}

	role, err := uc.roleRepo.FindByID(ctx, req.RoleID)
	if err != nil {
		return nil, err
	}

	user, err := domain.NewUser(req.Email, req.FirstName, req.LastName)
	if err != nil {
		return nil, err
	}
	user.ID = uc.idGen.Generate()
	user.RoleID = role.ID
	user.VerifyEmail() // admin-created accounts start verified

	hashedPassword, err := uc.hasher.Hash(req.Password)
	if err != nil {
		return nil, err
	}
	user.PasswordHash = hashedPassword

	if err := uc.userRepo.Save(ctx, user); err != nil {
		return nil, err
	}

	uc.audit(ctx, req.ActorID, "user.create", user.ID, "email="+user.Email)

	return &CreateUserResponse{UserID: user.ID, Email: user.Email}, nil
}

// UpdateUserFields applies a partial update using only the explicitly
// allowed fields (see UpdateUserFieldsRequest doc comment). Anything
// not in that struct — ID, CreatedAt, PasswordHash, lockout state —
// simply has no code path that could ever touch it here.
func (uc *AdminUserManagementUseCase) UpdateUserFields(ctx context.Context, req UpdateUserFieldsRequest) error {
	user, err := uc.userRepo.FindByID(ctx, req.TargetUserID)
	if err != nil {
		return err
	}

	if req.Email != nil {
		existing, err := uc.userRepo.FindByEmail(ctx, *req.Email)
		if err != nil && !errors.Is(err, domain.ErrUserNotFound) {
			return err
		}
		if existing != nil && existing.ID != user.ID {
			return domain.ErrUserAlreadyExists
		}
		user.Email = *req.Email
	}
	if req.FirstName != nil {
		user.FirstName = *req.FirstName
	}
	if req.LastName != nil {
		user.LastName = *req.LastName
	}
	if req.RoleID != nil {
		if _, err := uc.roleRepo.FindByID(ctx, *req.RoleID); err != nil {
			return err
		}
		user.RoleID = *req.RoleID
	}
	if req.IsActive != nil {
		user.IsActive = *req.IsActive
	}
	if req.EmailVerified != nil {
		user.EmailVerified = *req.EmailVerified
	}

	if err := user.Validate(); err != nil {
		return err
	}
	user.UpdatedAt = time.Now()

	if err := uc.userRepo.Update(ctx, user); err != nil {
		return err
	}

	uc.audit(ctx, req.ActorID, "user.update", user.ID, "")

	return nil
}

// DeleteUser hard-deletes a user. Two safety rails: an admin can't
// delete themselves (prevents an admin locking themselves — and
// potentially everyone — out by accident), and all of the target's
// refresh tokens are revoked first (though the DB-level ON DELETE
// CASCADE would clean those rows up anyway, explicitly revoking first
// means any in-flight request using one of those tokens fails cleanly
// rather than racing the delete).
func (uc *AdminUserManagementUseCase) DeleteUser(ctx context.Context, req DeleteUserRequest) error {
	if req.TargetUserID == req.ActorID {
		return domain.ErrCannotDeleteSelf
	}

	if _, err := uc.userRepo.FindByID(ctx, req.TargetUserID); err != nil {
		return err
	}

	_ = uc.refreshTokenRepo.RevokeAllForUser(ctx, req.TargetUserID)

	_ = uc.revocationChecker.Revoke(ctx, req.TargetUserID, uc.accessTokenLifeTime)

	if err := uc.userRepo.Delete(ctx, req.TargetUserID); err != nil {
		return err
	}

	uc.audit(ctx, req.ActorID, "user.delete", req.TargetUserID, "")
	uc.eventPublisher.Publish(ctx, domain.Event{
		Type:       domain.EventUserDeleted,
		Data:       map[string]any{"user_id": req.TargetUserID},
		OccurredAt: time.Now(),
	})
	return nil
}

func (uc *AdminUserManagementUseCase) DeactivateUser(ctx context.Context, req DeactivateUserRequest) error {
	user, err := uc.userRepo.FindByID(ctx, req.TargetUserID)
	if err != nil {
		return err
	}
	user.Deactivate()
	if err := uc.userRepo.Update(ctx, user); err != nil {
		return err
	}
	_ = uc.revocationChecker.Revoke(ctx, user.ID, uc.accessTokenLifeTime)

	uc.audit(ctx, req.ActorID, "user.deactivate", user.ID, "")
	uc.eventPublisher.Publish(ctx, domain.Event{
		Type:       domain.EventUserDeactivated,
		Data:       map[string]any{"user_id": user.ID, "email": user.Email},
		OccurredAt: time.Now(),
	})
	return nil
}

func (uc *AdminUserManagementUseCase) ActivateUser(ctx context.Context, req ActivateUserRequest) error {
	user, err := uc.userRepo.FindByID(ctx, req.TargetUserID)
	if err != nil {
		return err
	}
	user.Activate()
	if err := uc.userRepo.Update(ctx, user); err != nil {
		return err
	}
	_ = uc.revocationChecker.Unrevoke(ctx, user.ID)
	uc.audit(ctx, req.ActorID, "user.activate", user.ID, "")
	uc.eventPublisher.Publish(ctx, domain.Event{
		Type:       domain.EventUserActivated,
		Data:       map[string]any{"user_id": user.ID, "email": user.Email},
		OccurredAt: time.Now(),
	})
	return nil
}

func (uc *AdminUserManagementUseCase) ChangeUserRole(ctx context.Context, req ChangeUserRoleRequest) error {
	user, err := uc.userRepo.FindByID(ctx, req.UserID)
	if err != nil {
		return err
	}
	if _, err := uc.roleRepo.FindByID(ctx, req.RoleID); err != nil {
		return err
	}

	oldRoleID := user.RoleID
	user.RoleID = req.RoleID
	if err := uc.userRepo.Update(ctx, user); err != nil {
		return err
	}

	uc.audit(ctx, req.ActorID, "user.role_change", user.ID, "from "+oldRoleID+" to "+req.RoleID)
	uc.eventPublisher.Publish(ctx, domain.Event{
		Type:       domain.EventUserRoleChanged,
		Data:       map[string]any{"user_id": user.ID, "new_role_id": req.RoleID},
		OccurredAt: time.Now(),
	})
	return nil
}

// audit resolves the actor's email and records the entry — best-effort,
// consistent with the rest of this file's audit calls.
func (uc *AdminUserManagementUseCase) audit(ctx context.Context, actorID, action, targetID, details string) {
	actorEmail := ""
	if actor, err := uc.userRepo.FindByID(ctx, actorID); err == nil {
		actorEmail = actor.Email
	}
	_ = uc.auditLogger.Record(ctx, actorID, actorEmail, action, targetID, "user", details)
}

func toAdminUserDetail(u *domain.User, role *domain.Role) *AdminUserDetail {
	detail := &AdminUserDetail{
		ID:                  u.ID,
		Email:               u.Email,
		FirstName:           u.FirstName,
		LastName:            u.LastName,
		Role:                role.Name,
		RoleID:              role.ID,
		IsActive:            u.IsActive,
		EmailVerified:       u.EmailVerified,
		FailedLoginAttempts: u.FailedLoginAttempts,
		IsLocked:            u.IsLocked(),
		CreatedAt:           u.CreatedAt.Format(timeFormat),
		UpdatedAt:           u.UpdatedAt.Format(timeFormat),
	}
	if u.LastLoginAt != nil {
		s := u.LastLoginAt.Format(timeFormat)
		detail.LastLoginAt = &s
	}
	return detail
}
