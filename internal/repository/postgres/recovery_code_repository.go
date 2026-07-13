package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

type RecoveryCodeRepository struct {
	db *sql.DB
}

func NewRecoveryCodeRepository(db *sql.DB) *RecoveryCodeRepository {
	return &RecoveryCodeRepository{db: db}
}

// SaveAll inserts every recovery code in one call — these are always
// generated as a batch (10 at a time) when 2FA is confirmed, never
// individually.
func (r *RecoveryCodeRepository) SaveAll(ctx context.Context, codes []*usecase.RecoveryCode) error {
	for _, c := range codes {
		_, err := r.db.ExecContext(ctx, `
			INSERT INTO two_factor_recovery_codes (id, user_id, code_hash)
			VALUES ($1, $2, $3)
		`, c.ID, c.UserID, c.CodeHash)
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *RecoveryCodeRepository) FindUnusedByHash(ctx context.Context, userID, codeHash string) (*usecase.RecoveryCode, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, user_id, code_hash, used_at
		FROM two_factor_recovery_codes
		WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
	`, userID, codeHash)

	var c usecase.RecoveryCode
	var usedAt sql.NullTime
	err := row.Scan(&c.ID, &c.UserID, &c.CodeHash, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrInvalidTwoFactorCode
	}
	if err != nil {
		return nil, err
	}
	if usedAt.Valid {
		c.UsedAt = &usedAt.Time
	}
	return &c, nil
}

func (r *RecoveryCodeRepository) MarkUsed(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE two_factor_recovery_codes SET used_at = $1 WHERE id = $2
	`, time.Now(), id)
	return err
}

func (r *RecoveryCodeRepository) DeleteAllForUser(ctx context.Context, userID string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM two_factor_recovery_codes WHERE user_id = $1`, userID)
	return err
}
