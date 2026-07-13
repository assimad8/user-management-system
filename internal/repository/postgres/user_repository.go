package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"manage/internal/domain"
)

// UserRepository implements usecase.UserRepository backed by Postgres.
// Note: this package does NOT import "user-management/internal/usecase" —
// it doesn't need to. Go interfaces are satisfied structurally, so as long
// as the method set matches, this type IS a usecase.UserRepository from
// the caller's point of view (see main.go later).
type UserRepository struct {
	db *sql.DB
}

func NewUserRepository(db *sql.DB) *UserRepository {
	return &UserRepository{db: db}
}

func (r *UserRepository) Save(ctx context.Context, user *domain.User) error {
	query := `
		INSERT INTO users (id, email, password_hash, first_name, last_name, role_id, is_active, email_verified, email_verified_at,failed_login_attempts,two_factor_enabled, two_factor_secret, locked_until, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,$12,$13,$14,$15)
	`
	_, err := r.exec(ctx).ExecContext(ctx, query,
		user.ID, user.Email, user.PasswordHash, user.FirstName, user.LastName,
		user.RoleID, user.IsActive, user.EmailVerified, user.EmailVerifiedAt, user.FailedLoginAttempts, user.TwoFactorEnabled, user.TwoFactorSecret, user.LockedUntil,
		user.CreatedAt, user.UpdatedAt,
	)
	return err
}

func (r *UserRepository) FindByID(ctx context.Context, id string) (*domain.User, error) {
	return r.scanOne(ctx, `
		SELECT id, email, password_hash, first_name, last_name, role_id, is_active,
		       email_verified, email_verified_at,failed_login_attempts,two_factor_enabled, two_factor_secret, locked_until, created_at, updated_at, last_login_at
		FROM users WHERE id = $1
	`, id)
}

func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	return r.scanOne(ctx, `
		SELECT id, email, password_hash, first_name, last_name, role_id, is_active,
		       email_verified, email_verified_at,failed_login_attempts,two_factor_enabled, two_factor_secret, locked_until, created_at, updated_at, last_login_at
		FROM users WHERE email = $1
	`, email)
}

// scanOne centralizes the row->entity mapping so FindByID/FindByEmail
// don't duplicate the scan logic. This is purely an internal helper —
// not part of the usecase.UserRepository interface.
func (r *UserRepository) scanOne(ctx context.Context, query string, arg any) (*domain.User, error) {
	row := r.exec(ctx).QueryRowContext(ctx, query, arg)

	var u domain.User
	var twoFactorSecret sql.NullString
	err := row.Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName,
		&u.RoleID, &u.IsActive, &u.EmailVerified, &u.EmailVerifiedAt, &u.FailedLoginAttempts, &u.TwoFactorEnabled, &twoFactorSecret, &u.LockedUntil, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}
	u.TwoFactorSecret = twoFactorSecret.String
	return &u, nil
}

func (r *UserRepository) Update(ctx context.Context, user *domain.User) error {
	query := `
		UPDATE users
		SET email = $1, password_hash = $2, first_name = $3, last_name = $4,
		    role_id = $5, is_active = $6, email_verified = $7, email_verified_at = $8,failed_login_attempts = $9,two_factor_enabled=$10, two_factor_secret=$11, locked_until = $12,
		    updated_at = $13, last_login_at = $14
		WHERE id = $15
	`
	result, err := r.exec(ctx).ExecContext(ctx, query,
		user.Email, user.PasswordHash, user.FirstName, user.LastName, user.RoleID,
		user.IsActive, user.EmailVerified, user.EmailVerifiedAt, user.FailedLoginAttempts, user.TwoFactorEnabled, user.TwoFactorSecret, user.LockedUntil,
		user.UpdatedAt,
		user.LastLoginAt, user.ID,
	)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return domain.ErrUserNotFound
	}
	return nil
}
func (r *UserRepository) Delete(ctx context.Context, id string) error {
	result, err := r.exec(ctx).ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return domain.ErrUserNotFound
	}
	return nil
}

func (r *UserRepository) List(ctx context.Context, limit, offset int) ([]*domain.User, error) {
	rows, err := r.exec(ctx).QueryContext(ctx, `
		SELECT id, email, password_hash, first_name, last_name, role_id, is_active,
		       email_verified, email_verified_at,failed_login_attempts,two_factor_enabled, two_factor_secret, locked_until, created_at, updated_at, last_login_at
		FROM users ORDER BY created_at DESC LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*domain.User
	for rows.Next() {
		var u domain.User
		var twoFactorSecret sql.NullString
		if err := rows.Scan(
			&u.ID, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName,
			&u.RoleID, &u.IsActive, &u.EmailVerified, &u.EmailVerifiedAt, &u.FailedLoginAttempts, &u.TwoFactorEnabled, &twoFactorSecret, &u.LockedUntil,
			&u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt,
		); err != nil {
			return nil, err
		}
		u.TwoFactorSecret = twoFactorSecret.String
		users = append(users, &u)
	}
	return users, rows.Err()
}

func (r *UserRepository) exec(ctx context.Context) SQLExecutor {
	return executorFromContext(ctx, r.db)
}

// ExistsWithRole is a cheap existence check — used by the bootstrap
// flow to answer "has an admin ever been created?" without fetching
// full rows.
func (r *UserRepository) ExistsWithRole(ctx context.Context, roleID string) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM users WHERE role_id = $1)`, roleID,
	).Scan(&exists)
	return exists, err
}

func (r *UserRepository) Count(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count)
	return count, err
}

// buildFilterClause constructs a WHERE clause + matching args from a
// UserFilter, shared between ListFiltered and CountFiltered so the two
// queries can never drift out of sync with each other — a common bug
// source if you write the WHERE logic twice by hand.
func buildFilterClause(filter domain.UserFilter, startArgIndex int) (string, []any) {
	var conditions []string
	var args []any
	argIndex := startArgIndex

	if filter.RoleID != "" {
		conditions = append(conditions, fmt.Sprintf("role_id = $%d", argIndex))
		args = append(args, filter.RoleID)
		argIndex++
	}
	if filter.IsActive != nil {
		conditions = append(conditions, fmt.Sprintf("is_active = $%d", argIndex))
		args = append(args, *filter.IsActive)
		argIndex++
	}
	if filter.Search != "" {
		// ILIKE = case-insensitive LIKE in Postgres. Wildcards on both
		// sides for a substring match anywhere in email/first/last name.
		conditions = append(conditions,
			fmt.Sprintf("(email ILIKE $%d OR first_name ILIKE $%d OR last_name ILIKE $%d)", argIndex, argIndex, argIndex))
		args = append(args, "%"+filter.Search+"%")
		argIndex++
	}

	if len(conditions) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conditions, " AND "), args
}

func (r *UserRepository) ListFiltered(ctx context.Context, filter domain.UserFilter, limit, offset int) ([]*domain.User, error) {
	whereClause, args := buildFilterClause(filter, 1)

	query := `
		SELECT id, email, password_hash, first_name, last_name, role_id, is_active,
		       email_verified, email_verified_at, failed_login_attempts, locked_until,
		       two_factor_enabled, two_factor_secret,
		       created_at, updated_at, last_login_at
		FROM users` + whereClause + fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2)

	args = append(args, limit, offset)

	rows, err := r.exec(ctx).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*domain.User
	for rows.Next() {
		var u domain.User
		var twoFactorSecret sql.NullString
		if err := rows.Scan(
			&u.ID, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName,
			&u.RoleID, &u.IsActive, &u.EmailVerified, &u.EmailVerifiedAt,
			&u.FailedLoginAttempts, &u.LockedUntil,
			&u.TwoFactorEnabled, &twoFactorSecret,
			&u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt,
		); err != nil {
			return nil, err
		}
		u.TwoFactorSecret = twoFactorSecret.String
		users = append(users, &u)
	}
	return users, rows.Err()
}

func (r *UserRepository) CountFiltered(ctx context.Context, filter domain.UserFilter) (int, error) {
	whereClause, args := buildFilterClause(filter, 1)

	var count int
	err := r.exec(ctx).QueryRowContext(ctx, `SELECT COUNT(*) FROM users`+whereClause, args...).Scan(&count)
	return count, err
}
