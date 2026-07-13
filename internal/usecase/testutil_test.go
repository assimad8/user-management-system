package usecase_test

import (
	"context"
	"fmt"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

// ---------- fakeUserRepo ----------

type fakeUserRepo struct {
	byID    map[string]*domain.User
	byEmail map[string]*domain.User
}

func newFakeUserRepo() *fakeUserRepo {
	return &fakeUserRepo{
		byID:    make(map[string]*domain.User),
		byEmail: make(map[string]*domain.User),
	}
}

func (f *fakeUserRepo) put(u *domain.User) {
	f.byID[u.ID] = u
	f.byEmail[u.Email] = u
}

func (f *fakeUserRepo) Save(ctx context.Context, u *domain.User) error {
	f.put(u)
	return nil
}
func (f *fakeUserRepo) FindByID(ctx context.Context, id string) (*domain.User, error) {
	if u, ok := f.byID[id]; ok {
		return u, nil
	}
	return nil, domain.ErrUserNotFound
}
func (f *fakeUserRepo) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	if u, ok := f.byEmail[email]; ok {
		return u, nil
	}
	return nil, domain.ErrUserNotFound
}
func (f *fakeUserRepo) Update(ctx context.Context, u *domain.User) error {
	if _, ok := f.byID[u.ID]; !ok {
		return domain.ErrUserNotFound
	}
	f.put(u)
	return nil
}
func (f *fakeUserRepo) Delete(ctx context.Context, id string) error {
	u, ok := f.byID[id]
	if !ok {
		return domain.ErrUserNotFound
	}
	delete(f.byID, id)
	delete(f.byEmail, u.Email)
	return nil
}
func (f *fakeUserRepo) List(ctx context.Context, limit, offset int) ([]*domain.User, error) {
	return f.ListFiltered(ctx, domain.UserFilter{}, limit, offset)
}
func (f *fakeUserRepo) Count(ctx context.Context) (int, error) {
	return len(f.byID), nil
}
func (f *fakeUserRepo) ExistsWithRole(ctx context.Context, roleID string) (bool, error) {
	for _, u := range f.byID {
		if u.RoleID == roleID {
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeUserRepo) ListFiltered(ctx context.Context, filter domain.UserFilter, limit, offset int) ([]*domain.User, error) {
	var matched []*domain.User
	for _, u := range f.byID {
		if filter.RoleID != "" && u.RoleID != filter.RoleID {
			continue
		}
		if filter.IsActive != nil && u.IsActive != *filter.IsActive {
			continue
		}
		matched = append(matched, u)
	}
	if offset >= len(matched) {
		return []*domain.User{}, nil
	}
	end := offset + limit
	if end > len(matched) || limit <= 0 {
		end = len(matched)
	}
	return matched[offset:end], nil
}
func (f *fakeUserRepo) CountFiltered(ctx context.Context, filter domain.UserFilter) (int, error) {
	users, _ := f.ListFiltered(ctx, filter, len(f.byID), 0)
	return len(users), nil
}

// ---------- fakeRoleRepo ----------

type fakeRoleRepo struct {
	byID map[string]*domain.Role
}

func newFakeRoleRepo() *fakeRoleRepo {
	r := &fakeRoleRepo{byID: make(map[string]*domain.Role)}
	r.byID["user"] = &domain.Role{ID: "user", Name: "user", Permissions: []domain.Permission{domain.PermissionReadUsers}}
	r.byID["admin"] = &domain.Role{ID: "admin", Name: "admin", Permissions: []domain.Permission{
		domain.PermissionReadUsers, domain.PermissionWriteUsers, domain.PermissionDeleteUsers, domain.PermissionManageRoles,
	}}
	return r
}

func (f *fakeRoleRepo) Save(ctx context.Context, r *domain.Role) error { f.byID[r.ID] = r; return nil }
func (f *fakeRoleRepo) FindByID(ctx context.Context, id string) (*domain.Role, error) {
	if r, ok := f.byID[id]; ok {
		return r, nil
	}
	return nil, domain.ErrRoleNotFound
}
func (f *fakeRoleRepo) FindByName(ctx context.Context, name string) (*domain.Role, error) {
	for _, r := range f.byID {
		if r.Name == name {
			return r, nil
		}
	}
	return nil, domain.ErrRoleNotFound
}
func (f *fakeRoleRepo) Update(ctx context.Context, r *domain.Role) error {
	if _, ok := f.byID[r.ID]; !ok {
		return domain.ErrRoleNotFound
	}
	f.byID[r.ID] = r
	return nil
}
func (f *fakeRoleRepo) Delete(ctx context.Context, id string) error {
	if _, ok := f.byID[id]; !ok {
		return domain.ErrRoleNotFound
	}
	delete(f.byID, id)
	return nil
}
func (f *fakeRoleRepo) List(ctx context.Context) ([]*domain.Role, error) {
	var out []*domain.Role
	for _, r := range f.byID {
		out = append(out, r)
	}
	return out, nil
}
func (f *fakeRoleRepo) Count(ctx context.Context) (int, error) { return len(f.byID), nil }
func (f *fakeRoleRepo) CountUsersWithRole(ctx context.Context, roleID string) (int, error) {
	return 0, nil // override per-test via a wrapping struct if a specific test needs a nonzero count
}

// ---------- fakeRefreshTokenRepo ----------

type fakeRefreshTokenRepo struct {
	byHash map[string]*usecase.RefreshToken
}

func newFakeRefreshTokenRepo() *fakeRefreshTokenRepo {
	return &fakeRefreshTokenRepo{byHash: make(map[string]*usecase.RefreshToken)}
}
func (f *fakeRefreshTokenRepo) Save(ctx context.Context, t *usecase.RefreshToken) error {
	t.CreatedAt = time.Now()
	f.byHash[t.TokenHash] = t
	return nil
}
func (f *fakeRefreshTokenRepo) FindByHash(ctx context.Context, hash string) (*usecase.RefreshToken, error) {
	if t, ok := f.byHash[hash]; ok {
		return t, nil
	}
	return nil, domain.ErrInvalidRefreshToken
}
func (f *fakeRefreshTokenRepo) Revoke(ctx context.Context, id string) error {
	for _, t := range f.byHash {
		if t.ID == id {
			now := time.Now()
			t.RevokedAt = &now
			return nil
		}
	}
	return nil
}
func (f *fakeRefreshTokenRepo) RevokeAllForUser(ctx context.Context, userID string) error {
	now := time.Now()
	for _, t := range f.byHash {
		if t.UserID == userID {
			t.RevokedAt = &now
		}
	}
	return nil
}
func (f *fakeRefreshTokenRepo) ListActiveForUser(ctx context.Context, userID string) ([]*usecase.RefreshToken, error) {
	var out []*usecase.RefreshToken
	for _, t := range f.byHash {
		if t.UserID == userID && t.RevokedAt == nil && time.Now().Before(t.ExpiresAt) {
			out = append(out, t)
		}
	}
	return out, nil
}

// ---------- simple fakes for the remaining single-purpose interfaces ----------

type fakeHasher struct{}

func (fakeHasher) Hash(password string) (string, error) { return "hashed:" + password, nil }
func (fakeHasher) Compare(hashed, password string) error {
	if hashed != "hashed:"+password {
		return domain.ErrInvalidCredentials
	}
	return nil
}

type fakeTokenHasher struct{}

func (fakeTokenHasher) Hash(token string) string { return "hash:" + token }

type fakeTokenGen struct{ shouldFail bool }

func (f fakeTokenGen) Generate(userID, email string) (string, error) {
	if f.shouldFail {
		return "", domain.ErrInvalidCredentials
	}
	return "jwt-for-" + userID, nil
}
func (f fakeTokenGen) Validate(token string) (string, error) { return "", nil }

type fakeIDGen struct{ counter int }

func (f *fakeIDGen) Generate() string {
	f.counter++
	return "id-" + string(rune('a'-1+f.counter))
}

type fakeEmailSender struct {
	sentResetTo        string
	sentVerificationTo string
}

func (f *fakeEmailSender) SendPassswordResetEmail(ctx context.Context, toEmail, resetToken string) error {
	f.sentResetTo = toEmail
	return nil
}
func (f *fakeEmailSender) SendVerificationEmail(ctx context.Context, toEmail, verificationToken string) error {
	f.sentVerificationTo = toEmail
	return nil
}

type fakeTxManager struct{}

func (fakeTxManager) Execute(ctx context.Context, fn func(ctx context.Context) error) error {
	return fn(ctx) // no real transaction — just runs fn directly, good enough for usecase-level tests
}

// ---------- test data helpers ----------

// newVerifiedActiveUser builds a user in the state most login tests
// want to start from: active, verified, known password.
func newVerifiedActiveUser(id, email, rawPassword string) *domain.User {
	now := time.Now()
	return &domain.User{
		ID: id, Email: email, PasswordHash: "hashed:" + rawPassword,
		FirstName: "Test", LastName: "User", RoleID: "user",
		IsActive: true, EmailVerified: true,
		CreatedAt: now, UpdatedAt: now,
	}
}

// Publisher
type FakePublisher struct{}

func (p *FakePublisher) Publish(ctx context.Context, event domain.Event) {
	fmt.Printf("%s: %T [%d]", event.Type, event.Data, event.OccurredAt)
}
