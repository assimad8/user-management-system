package postgres

import (
	"context"
	"database/sql"

	"manage/internal/usecase"
)

type AuditLogRepository struct {
	db *sql.DB
}

func NewAuditLogRepository(db *sql.DB) *AuditLogRepository {
	return &AuditLogRepository{db: db}
}

func (r *AuditLogRepository) Save(ctx context.Context, entry *usecase.AuditLogEntry) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO audit_logs (id, actor_id, actor_email, action, target_id, target_type, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, entry.ID, entry.ActorID, entry.ActorEmail, entry.Action, entry.TargetID, entry.TargetType, entry.Details)
	return err
}

func (r *AuditLogRepository) List(ctx context.Context, limit, offset int) ([]*usecase.AuditLogEntry, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, actor_id, actor_email, action, target_id, target_type, details, created_at
		FROM audit_logs ORDER BY created_at DESC LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []*usecase.AuditLogEntry
	for rows.Next() {
		var e usecase.AuditLogEntry
		var targetID, targetType, details sql.NullString
		if err := rows.Scan(&e.ID, &e.ActorID, &e.ActorEmail, &e.Action, &targetID, &targetType, &details, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.TargetID = targetID.String
		e.TargetType = targetType.String
		e.Details = details.String
		entries = append(entries, &e)
	}
	return entries, rows.Err()
}
func (r *AuditLogRepository) Count(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&count)
	return count, err
}
