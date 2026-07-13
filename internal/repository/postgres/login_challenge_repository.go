package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

type LoginChallengeRepository struct {
	db *sql.DB
}

func NewLoginChallengeRepository(db *sql.DB) *LoginChallengeRepository {
	return &LoginChallengeRepository{db: db}
}

func (r *LoginChallengeRepository) Save(ctx context.Context, c *usecase.LoginChallenge) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO login_challenges (id, user_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)
	`, c.ID, c.UserID, c.TokenHash, c.ExpiresAt)
	return err
}

func (r *LoginChallengeRepository) FindByHash(ctx context.Context, tokenHash string) (*usecase.LoginChallenge, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, expires_at, used_at
		FROM login_challenges WHERE token_hash = $1
	`, tokenHash)

	var c usecase.LoginChallenge
	var usedAt sql.NullTime
	err := row.Scan(&c.ID, &c.UserID, &c.TokenHash, &c.ExpiresAt, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrInvalidLoginChallenge
	}
	if err != nil {
		return nil, err
	}
	if usedAt.Valid {
		c.UsedAt = &usedAt.Time
	}
	return &c, nil
}

func (r *LoginChallengeRepository) MarkUsed(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE login_challenges SET used_at = $1 WHERE id = $2
	`, time.Now(), id)
	return err
}
