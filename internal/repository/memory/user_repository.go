package memory

import (
	"context"
	"strings"
	"sync"

	"manage/internal/domain"
)

// UserRepository is thread-safe, in-memory implementation of usecase.UserRepository. Same interface, zero database - swap it in during local developement or unit tesets by changing one line in main.go

type UserRepository struct {
	mu    sync.RWMutex
	users map[string]*domain.User //keyed by id
}

func NewUserRepository() *UserRepository {
	return &UserRepository{
		users: make(map[string]*domain.User),
	}
}

func (r *UserRepository) Save(ctx context.Context, user *domain.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	// copy to avoid callers mutating our stoerd state via the pointer they passwed in
	cp := *user
	r.users[cp.ID] = &cp
	return nil
}

func (r *UserRepository) FindByID(ctx context.Context, id string) (*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	u, ok := r.users[id]
	if !ok {
		return nil, domain.ErrUserNotFound
	}
	cp := *u
	return &cp, nil
}
func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, u := range r.users {
		if u.Email == email {
			cp := *u
			return &cp, nil
		}
	}
	return nil, domain.ErrUserNotFound
}

func (r *UserRepository) Update(ctx context.Context, user *domain.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, ok := r.users[user.ID]; !ok {
		return domain.ErrUserNotFound
	}

	cp := *user
	r.users[cp.ID] = &cp
	return nil
}

func (r *UserRepository) Delete(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, ok := r.users[id]; !ok {
		return domain.ErrUserNotFound
	}
	delete(r.users, id)
	return nil
}

func (r *UserRepository) List(ctx context.Context, limit, offset int) ([]*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var all []*domain.User
	for _, u := range r.users {
		cp := *u
		all = append(all, &cp)
	}

	if offset >= len(all) {
		return []*domain.User{}, nil
	}

	end := offset + limit
	if end > len(all) || limit <= 0 {
		end = len(all)
	}
	return all[offset:end], nil
}

func (r *UserRepository) ExistsWithRole(ctx context.Context, roleID string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, u := range r.users {
		if u.RoleID == roleID {
			return true, nil
		}
	}
	return false, nil
}

func (r *UserRepository) Count(ctx context.Context) (int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.users), nil
}

func (r *UserRepository) ListFiltered(ctx context.Context, filter domain.UserFilter, limit, offset int) ([]*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var matched []*domain.User
	for _, u := range r.users {
		if !matchesFilter(u, filter) {
			continue
		}
		cp := *u
		matched = append(matched, &cp)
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

func (r *UserRepository) CountFiltered(ctx context.Context, filter domain.UserFilter) (int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	count := 0
	for _, u := range r.users {
		if matchesFilter(u, filter) {
			count++
		}
	}
	return count, nil
}

func matchesFilter(u *domain.User, filter domain.UserFilter) bool {
	if filter.RoleID != "" && u.RoleID != filter.RoleID {
		return false
	}
	if filter.IsActive != nil && u.IsActive != *filter.IsActive {
		return false
	}
	if filter.Search != "" {
		search := strings.ToLower(filter.Search)
		if !strings.Contains(strings.ToLower(u.Email), search) &&
			!strings.Contains(strings.ToLower(u.FirstName), search) &&
			!strings.Contains(strings.ToLower(u.LastName), search) {
			return false
		}
	}
	return true
}
