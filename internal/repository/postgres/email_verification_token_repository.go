package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

type EmailVerificationTokenRepository struct {
	db *sql.DB
}

func NewEmailVerificationTokenRepository(db *sql.DB) *EmailVerificationTokenRepository {
	return &EmailVerificationTokenRepository{db: db}
}

func (r *EmailVerificationTokenRepository) Save(ctx context.Context, token *usecase.EmailVerificationToken) error {
	_, err := r.exec(ctx).ExecContext(ctx, `
		INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)
	`, token.ID, token.UserID, token.TokenHash, token.ExpiresAt)
	return err
}

func (r *EmailVerificationTokenRepository) FindByHash(ctx context.Context, tokenHash string) (*usecase.EmailVerificationToken, error) {
	row := r.exec(ctx).QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, expires_at, used_at
		FROM email_verification_tokens WHERE token_hash = $1
	`, tokenHash)

	var t usecase.EmailVerificationToken
	var usedAt sql.NullTime
	err := row.Scan(&t.ID, &t.UserID, &t.TokenHash, &t.ExpiresAt, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrInvalidVerificationToken
	}
	if err != nil {
		return nil, err
	}
	if usedAt.Valid {
		t.UsedAt = &usedAt.Time
	}
	return &t, nil
}

func (r *EmailVerificationTokenRepository) MarkUsed(ctx context.Context, id string) error {
	_, err := r.exec(ctx).ExecContext(ctx, `
		UPDATE email_verification_tokens SET used_at = $1 WHERE id = $2
	`, time.Now(), id)
	return err
}

func (r *EmailVerificationTokenRepository) exec(ctx context.Context) SQLExecutor {
	return executorFromContext(ctx, r.db)
}
