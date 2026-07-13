package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

type RefreshTokenRepository struct {
	db *sql.DB
}

func NewRefreshTokenRepository(db *sql.DB) *RefreshTokenRepository {
	return &RefreshTokenRepository{db: db}
}

func (r *RefreshTokenRepository) Save(ctx context.Context, token *usecase.RefreshToken) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at,user_agent, ip_address)
		VALUES ($1, $2, $3, $4, $5 ,$6)
	`, token.ID, token.UserID, token.TokenHash, token.ExpiresAt, token.UserAgent, token.IPAddress)
	return err
}

func (r *RefreshTokenRepository) FindByHash(ctx context.Context, tokenHash string) (*usecase.RefreshToken, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, expires_at, revoked_at,user_agent, ip_address
		FROM refresh_tokens WHERE token_hash = $1
	`, tokenHash)

	var t usecase.RefreshToken
	var revokedAt sql.NullTime
	var userAgent, ipAddress sql.NullString
	err := row.Scan(&t.ID, &t.UserID, &t.TokenHash, &t.ExpiresAt, &revokedAt, &userAgent, &ipAddress)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	if revokedAt.Valid {
		t.RevokedAt = &revokedAt.Time
	}
	t.UserAgent = userAgent.String
	t.IPAddress = ipAddress.String
	return &t, nil
}

func (r *RefreshTokenRepository) Revoke(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE refresh_tokens SET revoked_at = $1 WHERE id = $2
	`, time.Now(), id)
	return err
}

func (r *RefreshTokenRepository) RevokeAllForUser(ctx context.Context, userID string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE refresh_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL
	`, time.Now(), userID)
	return err
}

// ListActiveForUser returns only NON-revoked, NON-expired tokens — a
// "session list" the user actually cares about excludes dead sessions,
// even though the rows still exist in the table for history's sake.
func (r *RefreshTokenRepository) ListActiveForUser(ctx context.Context, userID string) ([]*usecase.RefreshToken, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, user_id, token_hash, expires_at, revoked_at, user_agent, ip_address, created_at
		FROM refresh_tokens
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tokens []*usecase.RefreshToken
	for rows.Next() {
		var t usecase.RefreshToken
		var revokedAt sql.NullTime
		var userAgent, ipAddress sql.NullString
		if err := rows.Scan(&t.ID, &t.UserID, &t.TokenHash, &t.ExpiresAt, &revokedAt, &userAgent, &ipAddress, &t.CreatedAt); err != nil {
			return nil, err
		}
		if revokedAt.Valid {
			t.RevokedAt = &revokedAt.Time
		}
		t.UserAgent = userAgent.String
		t.IPAddress = ipAddress.String
		tokens = append(tokens, &t)
	}
	return tokens, rows.Err()
}
