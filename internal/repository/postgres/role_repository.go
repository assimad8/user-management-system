package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lib/pq"
	"manage/internal/domain"
)

type RoleRepository struct {
	db *sql.DB
}

func NewRoleRepository(db *sql.DB) *RoleRepository {
	return &RoleRepository{db: db}
}

func (r *RoleRepository) Save(ctx context.Context, role *domain.Role) error {
	perms := make([]string, len(role.Permissions))
	for i, p := range role.Permissions {
		perms[i] = string(p)
	}
	query := `INSERT INTO roles (id,name,description,permissions,created_at,updated_at)
	VALUES ($1,$2,$3,$4,$5,$6)`
	_, err := r.db.ExecContext(ctx, query, role.ID, role.Name, role.Description, pq.Array(perms), role.CreatedAt, role.UpdatedAt)
	return err
}
func (r *RoleRepository) Update(ctx context.Context, role *domain.Role) error {
	perms := make([]string, len(role.Permissions))
	for i, p := range role.Permissions {
		perms[i] = string(p)
	}
	query := `UPDATE roles SET name=$1 , description = $2 , permissions = $3 , updated_at = $4 
	WHERE id=$5`

	result, err := r.db.ExecContext(ctx, query, role.Name, role.Description, pq.Array(perms), role.UpdatedAt, role.ID)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rows == 0 {
		return domain.ErrRoleNotFound
	}
	return nil
}

func (r *RoleRepository) Delete(ctx context.Context, id string) error {
	query := `DELETE FROM roles WHERE id = $1`
	result, err := r.db.ExecContext(ctx, query, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return nil
	}
	if rows == 0 {
		return domain.ErrRoleNotFound
	}
	return nil
}

func (r *RoleRepository) FindByID(ctx context.Context, id string) (*domain.Role, error) {
	return r.scanOne(ctx, `SELECT id, name, description, permissions, created_at, updated_at FROM roles WHERE id = $1`, id)
}

func (r *RoleRepository) FindByName(ctx context.Context, name string) (*domain.Role, error) {
	return r.scanOne(ctx, `SELECT id, name, description, permissions, created_at, updated_at FROM roles WHERE name = $1`, name)
}

func (r *RoleRepository) CountUsersWithRole(ctx context.Context, roleID string) (int, error) {
	query := `SELECT  COUNT(*) FROM users WHERE role_id=$1`
	var count int
	err := r.db.QueryRowContext(ctx, query, roleID).Scan(&count)
	return count, err
}

func (r *RoleRepository) scanOne(ctx context.Context, query string, arg any) (*domain.Role, error) {
	row := r.db.QueryRowContext(ctx, query, arg)

	var role domain.Role
	var perms []string
	err := row.Scan(&role.ID, &role.Name, &role.Description, pq.Array(&perms), &role.CreatedAt, &role.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrRoleNotFound
	}
	if err != nil {
		return nil, err
	}

	role.Permissions = make([]domain.Permission, len(perms))
	for i, p := range perms {
		role.Permissions[i] = domain.Permission(p)
	}
	return &role, nil
}

func (r *RoleRepository) List(ctx context.Context) ([]*domain.Role, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, name, description, permissions, created_at, updated_at FROM roles`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []*domain.Role
	for rows.Next() {
		var role domain.Role
		var perms []string
		if err := rows.Scan(&role.ID, &role.Name, &role.Description, pq.Array(&perms), &role.CreatedAt, &role.UpdatedAt); err != nil {
			return nil, err
		}
		role.Permissions = make([]domain.Permission, len(perms))
		for i, p := range perms {
			role.Permissions[i] = domain.Permission(p)
		}
		roles = append(roles, &role)
	}
	return roles, rows.Err()
}

func (r *RoleRepository) Count(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM roles`).Scan(&count)
	return count, err
}
